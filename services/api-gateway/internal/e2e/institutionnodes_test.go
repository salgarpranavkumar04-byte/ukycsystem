//go:build dev

package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"

	"ukyc/services/api-gateway/internal/crypto/envelope"
	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/custodymigration"
	"ukyc/services/api-gateway/internal/domain/institutionreuse"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/institutionnode"
	"ukyc/services/api-gateway/internal/providers/standin"
	"ukyc/services/api-gateway/internal/provision"
	"ukyc/services/api-gateway/internal/testenv"
	"ukyc/services/api-gateway/internal/verifier"
)

// runningNode is a provisioned institution with its node up.
type runningNode struct {
	cfg   institutionnode.Config
	node  *institutionnode.Node
	dsn   string
	token string
}

// Phase 2B, institution nodes: Apex Bank and Nova Finance are provisioned as
// two independent environments on one machine — their own database and role,
// storage, cache user, key and mTLS identity — and reuse runs between them
// over mTLS. Then each separation is tried and must hold.
//
// It needs INSTITUTION_ADMIN_DSN: a PostgreSQL role allowed to create roles
// and databases (locally, the server's superuser).
func TestInstitutionNodes(t *testing.T) {
	adminDSN := os.Getenv("INSTITUTION_ADMIN_DSN")
	if adminDSN == "" {
		t.Skip("Skipping: set INSTITUTION_ADMIN_DSN")
	}
	ctx := context.Background()
	root := t.TempDir()
	pki := filepath.Join(root, "pki")
	_, err := provision.EnsurePKI(pki)
	must(t, err)
	s := testenv.New(t, testenv.WithInstitutionNodes(t, pki))
	cacheAddr := os.Getenv("VALKEY_ADDR")
	p := &provision.Provisioner{ControlPlane: s.Pool, AdminDSN: adminDSN, Root: root, PKIDir: pki, CacheAddr: cacheAddr,
		AuthorizationKeyID: s.PresentationBinding.KeyID(), AuthorizationKey: s.PresentationBinding.PublicKey()}

	// Registration creates the runtime; provisioning runs until the node is
	// needed, the node starts from the config it was given, and provisioning
	// resumes to SERVICES_READY.
	start := func(inst, tenant uuid.UUID, name string) runningNode {
		must(t, provision.Register(ctx, s.Pool, inst, tenant, name))
		state, err := p.Provision(ctx, inst)
		if state != provision.StateKeysReady || err == nil {
			t.Fatalf("%s before its node runs: %s %v", name, state, err)
		}
		r, err := provision.Load(ctx, s.Pool, inst)
		must(t, err)
		t.Cleanup(func() { dropInstitution(t, adminDSN, cacheAddr, r.Slug) })
		cfg, err := institutionnode.LoadConfig(filepath.Join(root, r.Slug, "config.json"))
		must(t, err)
		n, err := institutionnode.Open(ctx, cfg)
		must(t, err)
		l, err := n.Serve()
		must(t, err)
		t.Cleanup(func() { l.Close(); n.Close() })
		if state, err = p.Provision(ctx, inst); err != nil || state != provision.StateServicesReady {
			t.Fatalf("%s: %s %v", name, state, err)
		}
		dsn, _ := os.ReadFile(cfg.DatabaseDSNFile)
		token, _ := os.ReadFile(cfg.AppTokenFile)
		return runningNode{cfg: cfg, node: n, dsn: string(dsn), token: string(token)}
	}

	govKeyID, govKey := s.Source.IssuerKey()
	_, err = s.Governance.SetDocumentIssuerKey(ctx, trust.DocumentIssuerKeyRequest{
		DocumentIssuerID: s.Source.IssuerID(), KeyID: govKeyID, PublicKey: govKey, Environment: "dev",
		State: trust.DocumentIssuerKeyActive, ReasonCode: "ONBOARDED", Principal: "prin_gov", CommandID: uuid.NewString()})
	must(t, err)
	agents := s.Issuing(t)
	apexTenant := s.IssuingTenant(t, false)
	agents.Add(t, apexTenant.InstitutionID, "dev", apexTenant.CredentialKey, apexTenant.StatusKey)
	novaTenant := s.Tenant(t)
	apex := start(apexTenant.InstitutionID, apexTenant.ID, "Apex Bank")
	nova := start(novaTenant.InstitutionID, novaTenant.ID, "Nova Finance")
	t.Logf("Apex Bank: %s, database %s, data plane https://%s", apex.cfg.NodeID, "ukyc_inst_"+apex.cfg.Slug, apex.cfg.ListenData)
	t.Logf("Nova Finance: %s, database %s, data plane https://%s", nova.cfg.NodeID, "ukyc_inst_"+nova.cfg.Slug, nova.cfg.ListenData)

	// Demo 1 — Apex: initial KYC. The exact government-signed document, the
	// claims, the credential and Apex's attestation land in Apex's database.
	person := "node-" + uuid.NewString()[:8]
	credID, _ := s.Issued(t, apexTenant, person)
	must(t, s.Publish(t, apexTenant.ID))
	for _, table := range []string{"inst_documents", "inst_credentials", "inst_verification_attestations"} {
		if countRows(t, apex.dsn, table) == 0 {
			t.Fatalf("Apex's %s is empty after initial KYC", table)
		}
		if countRows(t, nova.dsn, table) != 0 {
			t.Fatalf("Nova's %s holds rows it never received", table)
		}
	}
	var leaked int
	must(t, s.Pool.QueryRow(ctx, `SELECT count(*) FROM credentials WHERE credential_id = $1 AND (signed_bytes IS NOT NULL OR custody_mode <> 'INSTITUTION')`,
		credID).Scan(&leaked))
	if leaked != 0 {
		t.Fatal("uKYC's database holds the credential")
	}
	t.Log("Demo 1: Apex verified the person; document, credential and attestation are in Apex's database only")

	// Demo 2 — Nova: the same person in Nova's own app records a short video
	// in Nova's storage; uKYC orchestrates; Apex's node releases to Nova.
	captureRef := "live-" + person
	media := []byte("short-video:" + captureRef)
	var captured struct {
		Digest string `json:"capture_digest"`
	}
	appCall(t, nova, http.MethodPost, "/app/v1/captures", map[string]string{"capture_ref": captureRef,
		"media": base64.StdEncoding.EncodeToString(media)}, http.StatusCreated, &captured)
	captureDigest := sha256.Sum256(media)
	if captured.Digest != base64.RawURLEncoding.EncodeToString(captureDigest[:]) {
		t.Fatalf("the node's capture digest %s", captured.Digest)
	}
	control, err := s.Source.Fetch(ctx, "nova-consent", person, "DRIVING_LICENCE")
	must(t, err)
	pub, priv, err := hpke.GenerateKey()
	must(t, err)
	oneTime, err := hpke.MarshalPublicKey(pub)
	must(t, err)
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	consent := []byte(`{"purpose":"ACCOUNT_OPENING","recipient":"nova","claims":["subject_token"],"text":"v1"}`)
	intake, err := ovd.NewSourceDocumentVerifier(ovd.NewPGTrustList(s.Pool), "dev")
	must(t, err)
	svc, err := institutionreuse.New(s.Pool, s.Digests, intake, s.Institutions, s.PresentationBinding, standin.ReusePresence{})
	must(t, err)
	req := institutionreuse.Request{TenantID: novaTenant.ID, InstitutionID: novaTenant.InstitutionID, Purpose: "ACCOUNT_OPENING",
		Claims: []string{"subject_token"}, ControlDocument: control, CaptureRef: captureRef, CaptureDigest: captureDigest[:],
		Nonce: nonce, RecipientKey: oneTime, ConsentArtefact: consent}
	res, err := svc.Reuse(ctx, req)
	must(t, err)
	if res.Outcome != institutionreuse.OutcomeReleased {
		t.Fatalf("reuse across nodes: %s (%s)", res.Outcome, res.Reason)
	}

	var listID string
	must(t, s.Pool.QueryRow(ctx, `SELECT status_list_id FROM credentials WHERE credential_id = $1`, credID).Scan(&listID))
	list, err := credential.LatestList(ctx, s.Pool, apexTenant.InstitutionID, listID)
	must(t, err)
	v, err := verifier.New(verifier.Config{Environment: "dev"})
	must(t, err)
	got := v.VerifyReuse(verifier.ReuseInput{AudienceInstitutionID: novaTenant.InstitutionID.String(),
		ControlDocument: verifier.SourceDocument{SignedBytes: control.SignedBytes, Signature: control.Signature, KeyID: control.KeyID},
		ConsentArtefact: consent, Nonce: nonce, CaptureDigest: captureDigest[:],
		Presence: verifier.Presence{Liveness: "PASS", FaceMatch: "PASS"}, OneTimeKey: priv, Package: res.Package,
		Binding: res.Binding, ReceiptSigned: res.Receipt.SignedBytes, ReceiptSig: res.Receipt.Bytes,
		StatusListSigned: list.SignedBytes, StatusListSig: list.Signature}, s.Snapshot(t))
	if !got.Accepted || got.IssuerInstitution != apexTenant.InstitutionID.String() || got.Claims["subject_token"] != person {
		t.Fatalf("Nova's verification: %+v", got)
	}
	relRef, err := svc.Accept(ctx, novaTenant.ID, res.RequestID, institutionreuse.Verdict{Accepted: true})
	must(t, err)
	t.Log("Demo 2: Apex's node released to Nova over mTLS; Nova checked the government and Apex signatures and accepted")

	// Nova creates its own customer and account in its own database.
	var customer struct {
		ID string `json:"customer_id"`
	}
	appCall(t, nova, http.MethodPost, "/app/v1/customers", map[string]string{"customer_ref": "nova-" + person,
		"ukyc_relationship_ref": relRef}, http.StatusCreated, &customer)
	appCall(t, nova, http.MethodPost, "/app/v1/customers/"+customer.ID+"/accounts", map[string]string{"product": "SAVINGS"},
		http.StatusCreated, nil)
	appCall(t, nova, http.MethodPost, "/app/v1/kyc-records", map[string]any{"customer_id": customer.ID, "kind": "REUSE",
		"reuse_request_id": res.RequestID.String(), "result": "ACCEPTED"}, http.StatusCreated, nil)
	if countRows(t, nova.dsn, "inst_customers") != 1 || countRows(t, apex.dsn, "inst_customers") != 0 {
		t.Fatal("Nova's customer is not only in Nova's database")
	}

	// The same person at Nova again is an existing customer, found in Nova's own
	// database.
	var lookup struct {
		Found bool `json:"found"`
	}
	appCall(t, nova, http.MethodGet, "/app/v1/customers?customer_ref=nova-"+person, nil, http.StatusOK, &lookup)
	if !lookup.Found {
		t.Fatal("Nova does not find its existing customer")
	}

	// Either node down: reuse is refused, naming whose store was unreachable.
	t.Run("offline", func(t *testing.T) {
		for _, c := range []struct {
			who  uuid.UUID
			want string
		}{{apexTenant.InstitutionID, institutionreuse.ReasonIssuerUnavailable},
			{novaTenant.InstitutionID, institutionreuse.ReasonRelierUnavailable}} {
			var endpoint string
			must(t, s.Pool.QueryRow(ctx, `SELECT node_endpoint FROM institution_runtimes WHERE institution_id = $1`, c.who).Scan(&endpoint))
			ref := "live-" + person + "-" + c.want
			appCall(t, nova, http.MethodPost, "/app/v1/captures", map[string]string{"capture_ref": ref,
				"media": base64.StdEncoding.EncodeToString([]byte(ref))}, http.StatusCreated, nil)
			_, err := s.Pool.Exec(ctx, `UPDATE institution_runtimes SET node_endpoint = 'https://127.0.0.1:1' WHERE institution_id = $1`, c.who)
			must(t, err)
			r := req
			r.Nonce = make([]byte, 32)
			_, _ = rand.Read(r.Nonce)
			d := sha256.Sum256([]byte(ref))
			r.CaptureRef, r.CaptureDigest = ref, d[:]
			res, err := svc.Reuse(ctx, r)
			_, _ = s.Pool.Exec(ctx, `UPDATE institution_runtimes SET node_endpoint = $2 WHERE institution_id = $1`, c.who, endpoint)
			must(t, err)
			if res.Outcome != institutionreuse.OutcomeRefused || res.Reason != c.want {
				t.Errorf("a node down: %s %s, want %s", res.Outcome, res.Reason, c.want)
			}
		}
	})

	// Demo 3 — separate environments.
	t.Log("Demo 3: trying every way across the boundary")
	t.Run("databases", func(t *testing.T) {
		for _, c := range []struct{ name, dsn, other string }{{"Apex", apex.dsn, nova.dsn}, {"Nova", nova.dsn, apex.dsn}} {
			if _, err := pgx.Connect(ctx, withDatabase(t, c.dsn, c.other)); err == nil {
				t.Errorf("%s's role connected to the other institution's database", c.name)
			}
			if _, err := pgx.Connect(ctx, withDatabase(t, c.dsn, os.Getenv("APP_DSN"))); err == nil {
				t.Errorf("%s's role connected to uKYC's control-plane database", c.name)
			}
		}
		if _, err := pgx.Connect(ctx, withDatabase(t, os.Getenv("APP_DSN"), apex.dsn)); err == nil {
			t.Error("uKYC's runtime role connected to Apex's database")
		}
		var refs string
		must(t, s.Pool.QueryRow(ctx, `SELECT string_agg(concat_ws('|', db_ref, storage_ref, cache_namespace, key_namespace,
			node_endpoint), ';') FROM institution_runtimes WHERE institution_id IN ($1, $2)`,
			apexTenant.InstitutionID, novaTenant.InstitutionID).Scan(&refs))
		for _, secret := range []string{password(t, apex.dsn), password(t, nova.dsn), apex.token, nova.token} {
			if strings.Contains(refs, secret) {
				t.Error("the control plane holds an institution secret")
			}
		}
	})
	t.Run("storage", func(t *testing.T) {
		if apex.cfg.StoragePath == nova.cfg.StoragePath {
			t.Fatal("one storage directory")
		}
		files, _ := filepath.Glob(filepath.Join(nova.cfg.StoragePath, "*"))
		if len(files) == 0 {
			t.Fatal("Nova's capture is not in Nova's storage")
		}
		for _, f := range files {
			raw, _ := os.ReadFile(f) //nolint:gosec // the test's own temp dir
			if bytes.Contains(raw, media) {
				t.Errorf("%s holds the capture in plaintext", f)
			}
		}
		if apexFiles, _ := filepath.Glob(filepath.Join(apex.cfg.StoragePath, "*")); len(apexFiles) != 0 {
			t.Errorf("Apex's storage holds %d files it never wrote", len(apexFiles))
		}
	})
	t.Run("cache", func(t *testing.T) {
		if cacheAddr == "" {
			t.Skip("no VALKEY_ADDR")
		}
		pw, err := os.ReadFile(apex.cfg.CachePasswordFile)
		must(t, err)
		c := redis.NewClient(&redis.Options{Addr: cacheAddr, Username: apex.cfg.CacheUser, Password: string(pw)})
		defer func() { _ = c.Close() }()
		must(t, c.Set(ctx, apex.cfg.CacheNamespace+"probe", "1", 0).Err())
		if err := c.Set(ctx, nova.cfg.CacheNamespace+"probe", "1", 0).Err(); err == nil || !strings.Contains(err.Error(), "NOPERM") {
			t.Errorf("Apex's cache user wrote Nova's namespace: %v", err)
		}
		if err := c.Get(ctx, nova.cfg.CacheNamespace+"probe").Err(); err == nil || !strings.Contains(err.Error(), "NOPERM") {
			t.Errorf("Apex's cache user read Nova's namespace: %v", err)
		}
	})
	t.Run("keys", func(t *testing.T) {
		var id string
		var ct []byte
		conn, err := pgx.Connect(ctx, apex.dsn)
		must(t, err)
		defer func() { _ = conn.Close(ctx) }()
		must(t, conn.QueryRow(ctx, `SELECT object_id, content_ct FROM inst_credentials LIMIT 1`).Scan(&id, &ct))
		sealed, err := envelope.Decode(ct)
		must(t, err)
		aad := envelope.DataAAD{TenantID: apex.cfg.InstitutionID.String(), InstitutionID: apex.cfg.InstitutionID.String(),
			ObjectType: "credential", ObjectID: id, Field: "content", SchemaVersion: 1, DEKID: apex.cfg.NodeID}
		apexKey, _ := os.ReadFile(apex.cfg.KeyFile)
		novaKey, _ := os.ReadFile(nova.cfg.KeyFile)
		if _, err := envelope.Open(apexKey, aad, sealed); err != nil {
			t.Fatalf("Apex cannot open its own credential: %v", err)
		}
		if _, err := envelope.Open(novaKey, aad, sealed); err == nil {
			t.Error("Nova's key opened Apex's credential")
		}
	})
	t.Run("legacy migration", func(t *testing.T) {
		// An institution that issued under platform custody gets its node, and
		// its legacy credential moves: exported, digest-checked, imported,
		// read back, held for grace — the legacy row untouched.
		legacy := testenv.New(t)
		la := legacy.Issuing(t)
		lt := legacy.IssuingTenant(t, false)
		la.Add(t, lt.InstitutionID, "dev", lt.CredentialKey, lt.StatusKey)
		legacyCred, _ := legacy.Issued(t, lt, "legacy-"+uuid.NewString()[:8])
		node := start(lt.InstitutionID, lt.ID, "Legacy Credit Union")
		// The operator asks; uKYC's core, holding the legacy keys, moves.
		_, err := s.Pool.Exec(ctx, `UPDATE institution_runtimes SET legacy_migration_requested_at = now(),
			legacy_migration_grace = '0 seconds' WHERE institution_id = $1`, lt.InstitutionID)
		must(t, err)
		migrator, err := custodymigration.New(s.Pool, s.Institutions, legacy.Records, legacy.Materials, legacy.Blocks,
			"svc_custody_migration")
		must(t, err)
		moved, err := migrator.Sweep(ctx)
		must(t, err)
		rep, err := migrator.Run(ctx, lt.ID, lt.InstitutionID, 0)
		must(t, err)
		if moved < 4 || rep.Failed != 0 || rep.Credentials.AlreadyMoved != 1 || rep.AlreadyMoved < 3 {
			t.Fatalf("moved %d, then %+v", moved, rep)
		}
		for _, table := range []string{"inst_credentials", "inst_documents", "inst_document_claims", "inst_block_claims"} {
			if countRows(t, node.dsn, table) == 0 {
				t.Errorf("the node's %s is empty after the move", table)
			}
		}
		var failed, graced int
		must(t, s.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state = 'FAILED'),
			count(*) FILTER (WHERE state IN ('GRACE', 'SHRED_ELIGIBLE')) FROM custody_migrations WHERE institution_id = $1`,
			lt.InstitutionID).Scan(&failed, &graced))
		if failed != 0 || graced < 4 {
			t.Fatalf("custody_migrations: %d failed, %d moved", failed, graced)
		}
		// During grace the legacy claims are still uKYC's to read: nothing was
		// rewritten by the move.
		var legacyCT int
		must(t, s.Pool.QueryRow(ctx, `SELECT count(*) FROM identity_block_versions WHERE institution_id = $1
			AND custody_mode = 'PLATFORM_LEGACY' AND claims_ct IS NOT NULL`, lt.InstitutionID).Scan(&legacyCT))
		if legacyCT == 0 {
			t.Fatal("the legacy block claims were removed")
		}
		var mode string
		var held bool
		must(t, s.Pool.QueryRow(ctx, `SELECT custody_mode, signed_bytes IS NOT NULL FROM credentials WHERE credential_id = $1`,
			legacyCred).Scan(&mode, &held))
		if mode != "PLATFORM_LEGACY" || !held {
			t.Fatalf("the legacy record changed: %s %v", mode, held)
		}

		// Step 13 — after grace, uKYC's copies are destroyed: the credential's
		// bytes removed, the claims' data keys and the document's material
		// shredded. The records still read, from the institution's node.
		shredded, err := migrator.Shred(ctx, lt.ID, lt.InstitutionID)
		must(t, err)
		if shredded < 4 {
			t.Fatalf("shredded %d records", shredded)
		}
		must(t, s.Pool.QueryRow(ctx, `SELECT custody_mode, signed_bytes IS NOT NULL FROM credentials WHERE credential_id = $1`,
			legacyCred).Scan(&mode, &held))
		if mode != "INSTITUTION" || held {
			t.Fatalf("after shredding the credential is %s, bytes %v", mode, held)
		}
		var liveKeys, jobBytes int
		must(t, s.Pool.QueryRow(ctx, `SELECT count(*) FROM wrapped_deks w WHERE w.destroyed_at IS NULL AND w.dek_id IN (
			SELECT claims_dek_id FROM ovd_records WHERE institution_id = $1
			UNION SELECT claims_dek_id FROM identity_block_versions WHERE institution_id = $1
			UNION SELECT m.dek_id FROM raw_document_materials m JOIN ovd_records o ON o.material_id = m.material_id
			 WHERE o.institution_id = $1)`, lt.InstitutionID).Scan(&liveKeys))
		must(t, s.Pool.QueryRow(ctx, `SELECT count(*) FROM issuance_jobs WHERE institution_id = $1
			AND (signing_object IS NOT NULL OR signature IS NOT NULL)`, lt.InstitutionID).Scan(&jobBytes))
		if liveKeys != 0 || jobBytes != 0 {
			t.Fatalf("after shredding: %d live data keys, %d jobs keeping bytes", liveKeys, jobBytes)
		}
		var ovdID, blockID uuid.UUID
		must(t, s.Pool.QueryRow(ctx, `SELECT o.ovd_id, v.block_id FROM ovd_records o, identity_block_versions v
			WHERE o.institution_id = $1 AND v.institution_id = $1 LIMIT 1`, lt.InstitutionID).Scan(&ovdID, &blockID))
		authz := keyprovider.DecryptAuthorization{Principal: "prin_reviewer", PrincipalKind: keyprovider.KindInstitution,
			InstitutionID: lt.InstitutionID.String(), PurposeOfUse: keyprovider.UseCDDReview, BasisRef: "drill"}
		if c, err := legacy.Records.WithCustody(s.Institutions).ReadClaims(ctx, lt.ID, ovdID, authz); err != nil || c.SubjectToken == "" {
			t.Fatalf("a shredded document no longer reads: %v", err)
		}
		if _, err := legacy.Blocks.WithCustody(s.Institutions).ReadClaims(ctx, lt.ID, blockID, 1, authz); err != nil {
			t.Fatalf("a shredded block version no longer reads: %v", err)
		}
		if _, err := legacy.Records.ReadClaims(ctx, lt.ID, ovdID, authz); err == nil {
			t.Fatal("uKYC's own copy of a shredded document still opens")
		}
	})
	t.Run("governance", func(t *testing.T) {
		// Registration starts provisioning in the same unit; approval refuses
		// ACTIVE until the institution's node is up, then moves both.
		gov := s.Governance.WithInstitutionNodes()
		admin := testenv.LocalKey(t, "admin-"+uuid.NewString()[:8], signing.PurposeInstitutionAdmin)
		reg, err := gov.Register(ctx, trust.RegisterRequest{LegalEntityRef: "LEI-" + uuid.NewString(),
			DisplayName: "Orbit Credit", Environment: "dev", AdminKeyID: admin.KeyID(), AdminPublicKey: admin.PublicKey(),
			CanIssue: true, CanRely: true, Principal: "prin_gov", CommandID: uuid.NewString()})
		must(t, err)
		r, err := provision.Load(ctx, s.Pool, reg.InstitutionID)
		if err != nil || r.State != provision.StateProvisioning {
			t.Fatalf("after registration the runtime is %+v, %v", r, err)
		}
		pop, err := trust.PoPFor(s.Registry.RegistryID(), reg.InstitutionID, admin.KeyID(), signing.PurposeInstitutionAdmin,
			admin.PublicKey(), "dev", reg.Nonce)
		must(t, err)
		popSig, err := admin.Sign(pop)
		must(t, err)
		must(t, gov.SubmitAdminProof(ctx, trust.AdminProofRequest{InstitutionID: reg.InstitutionID, Nonce: reg.Nonce,
			Signature: popSig, Principal: "prin_gov", CommandID: uuid.NewString()}))
		approve := trust.DecisionRequest{InstitutionID: reg.InstitutionID, ReasonCode: "DUE_DILIGENCE_COMPLETE",
			CanIssue: true, CanRely: true, Principal: "prin_gov", CommandID: uuid.NewString()}
		if err := gov.Approve(ctx, approve); err == nil || !strings.Contains(err.Error(), trust.ReasonRuntimeNotReady) {
			t.Fatalf("approved without a node: %v", err)
		}
		start(reg.InstitutionID, reg.TenantID, "Orbit Credit")
		approve.CommandID = uuid.NewString()
		must(t, gov.Approve(ctx, approve))
		if r, err := provision.Load(ctx, s.Pool, reg.InstitutionID); err != nil || r.State != provision.StateActive {
			t.Fatalf("after approval the runtime is %+v, %v", r, err)
		}
	})
	t.Run("mtls", func(t *testing.T) {
		caPEM, _ := os.ReadFile(filepath.Join(pki, "ca.pem"))
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(caPEM)
		nodeCert, err := tls.LoadX509KeyPair(nova.cfg.TLSCert, nova.cfg.TLSKey)
		must(t, err)
		for name, certs := range map[string][]tls.Certificate{"no certificate": nil, "Nova's node certificate": {nodeCert}} {
			c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: certs,
				MinVersion: tls.VersionTLS13}}}
			res, err := c.Get("https://" + apex.cfg.ListenData + "/v1/objects/credential/" + credID.String())
			if err == nil {
				_ = res.Body.Close()
				if res.StatusCode == http.StatusOK {
					t.Errorf("%s read Apex's credential", name)
				}
			}
		}
	})
}

func appCall(t *testing.T, n runningNode, method, path string, body any, want int, out any) {
	t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req, _ := http.NewRequest(method, "http://"+n.cfg.ListenApp+path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+n.token)
	res, err := http.DefaultClient.Do(req)
	must(t, err)
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != want {
		t.Fatalf("%s %s: %d", method, path, res.StatusCode)
	}
	if out != nil {
		must(t, json.NewDecoder(res.Body).Decode(out))
	}
}

func countRows(t *testing.T, dsn, table string) int {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), dsn)
	must(t, err)
	defer func() { _ = conn.Close(context.Background()) }()
	var n int
	must(t, conn.QueryRow(context.Background(), "SELECT count(*) FROM "+pgx.Identifier{table}.Sanitize()).Scan(&n))
	return n
}

// withDatabase is dsn's credentials pointed at other's database.
func withDatabase(t *testing.T, dsn, other string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	must(t, err)
	o, err := url.Parse(other)
	must(t, err)
	u.Path = o.Path
	return u.String()
}

func password(t *testing.T, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	must(t, err)
	pw, _ := u.User.Password()
	return pw
}

// dropInstitution removes a test institution's database, role and cache user.
func dropInstitution(t *testing.T, adminDSN, cacheAddr, slug string) {
	ctx := context.Background()
	name := pgx.Identifier{"ukyc_inst_" + slug}.Sanitize()
	if conn, err := pgx.Connect(ctx, adminDSN); err == nil {
		_, _ = conn.Exec(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", name))
		_, _ = conn.Exec(ctx, fmt.Sprintf("DROP ROLE IF EXISTS %s", name))
		_ = conn.Close(ctx)
	}
	if cacheAddr != "" {
		c := redis.NewClient(&redis.Options{Addr: cacheAddr})
		_ = c.Do(ctx, "ACL", "DELUSER", "inst_"+slug).Err()
		_ = c.Close()
	}
}
