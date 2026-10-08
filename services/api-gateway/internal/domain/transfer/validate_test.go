package transfer_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/db"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/testenv"
	"ukyc/services/api-gateway/internal/verifier"
)

// selected carries a transfer to CREDENTIAL_SELECTED for a bound credential,
// and returns the transfer and the credential.
func (w world) selected(t *testing.T, person string, ask ...func(*transfer.RequestInput)) (uuid.UUID, uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	cred, _ := w.s.IssuedBound(t, w.issuer, person)
	in := transfer.RequestInput{}
	for _, fn := range ask {
		fn(&in)
	}
	r, err := w.ask(in)
	must(t, err)
	sess := w.engage(t, r.RequestCode.QR)
	must(t, w.svc.Select(ctx, transfer.SelectInput{Holder: sess.Holder, Code: w.share(t, cred).Code.QR, CommandID: uuid.NewString()}))
	return r.TransferID, cred
}

// trusted publishes the issuer's status list and checkpoints the registry, so
// a verifier has everything it needs.
func (w world) trusted(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	_, err := w.s.Publisher.PublishDue(ctx, []uuid.UUID{w.issuer.ID}, 10)
	must(t, err)
	_, _, err = w.s.Registry.IssueCheckpoint(ctx)
	must(t, err)
}

type evidenceRow struct {
	typ, result, context string
	reasons              []string
	transfer             *uuid.UUID
	session              *uuid.UUID
}

func (w world) evidence(t *testing.T, transferID uuid.UUID) []evidenceRow {
	t.Helper()
	rows, err := w.s.Pool.Query(context.Background(), `
		SELECT evidence_type, result, context, reason_codes, transfer_session_id, session_id
		  FROM evidence WHERE transfer_session_id = $1 ORDER BY recorded_at`, transferID)
	must(t, err)
	defer rows.Close()
	var out []evidenceRow
	for rows.Next() {
		var e evidenceRow
		must(t, rows.Scan(&e.typ, &e.result, &e.context, &e.reasons, &e.transfer, &e.session))
		out = append(out, e)
	}
	must(t, rows.Err())
	return out
}

// §30.14 rows 4 and 8, assertions A and B: the platform verifies the
// credential the holder chose and validates its status, time and assurance,
// records both findings as evidence, and drafts the consent — the artefact
// naming the provider, the recipient, the purpose and the exact claims, with
// the digest of the very text the holder will read.
func TestAChosenCredentialIsVerifiedThenValidated(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	transferID, credentialID := w.selected(t, "validated-"+uuid.NewString()[:8])
	w.trusted(t)
	must(t, w.s.Validator.Validate(ctx, transferID))

	if got := w.state(t, transferID); got != "CREDENTIAL_VALIDATED" {
		var reason *string
		_ = w.s.Pool.QueryRow(ctx, `SELECT terminal_reason_code FROM credential_transfer_sessions WHERE transfer_session_id = $1`,
			transferID).Scan(&reason)
		t.Fatalf("after validation: %s (%v); evidence %+v", got, reason, w.evidence(t, transferID))
	}
	ev := w.evidence(t, transferID)
	if len(ev) != 2 {
		t.Fatalf("evidence %+v", ev)
	}
	for i, want := range []string{"CREDENTIAL_AUTHENTICITY", "CREDENTIAL_VALIDITY"} {
		if ev[i].typ != want || ev[i].result != "PASS" || ev[i].context != "CREDENTIAL_PRESENTATION" || ev[i].session != nil {
			t.Fatalf("evidence %d: %+v", i, ev[i])
		}
	}
	var authenticity, validity, consentID uuid.UUID
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT authenticity_evidence_id, validity_evidence_id, consent_id FROM credential_transfer_sessions
		 WHERE transfer_session_id = $1`, transferID).Scan(&authenticity, &validity, &consentID))
	if authenticity == uuid.Nil || validity == uuid.Nil {
		t.Fatal("the transfer does not name the evidence it rests on")
	}

	var (
		state, textVersion string
		artefactRaw        []byte
		artefactDigest     []byte
		grantedAt          *string
	)
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT state, consent_text_version, artefact, artefact_digest, granted_at::text FROM consents WHERE consent_id = $1`,
		consentID).Scan(&state, &textVersion, &artefactRaw, &artefactDigest, &grantedAt))
	if state != "REQUESTED" || textVersion != transfer.ConsentTemplateVersion || grantedAt != nil {
		t.Fatalf("the drafted consent: %s, %s, %v", state, textVersion, grantedAt)
	}
	var a transfer.Artefact
	must(t, json.Unmarshal(artefactRaw, &a))
	if a.RecipientInstitutionID != w.relier.InstitutionID.String() || a.DataProviderInstitutionID != w.issuer.InstitutionID.String() ||
		a.Resource.CredentialID != credentialID.String() || a.PurposeCode != "ACCOUNT_OPENING" || a.Action != "MATERIALIZE_CLAIMS" {
		t.Fatalf("artefact %+v", a)
	}
	if len(a.Scope.Claims) != 1 || a.Scope.Claims[0] != "subject_token" {
		t.Fatalf("artefact scope %+v", a.Scope)
	}
	// The digest is of the artefact as stored, canonicalised again here rather
	// than taken from the code that wrote it.
	canonical, err := canonjson.Canonicalize(artefactRaw)
	must(t, err)
	stored := sha256.Sum256(canonical)
	if base64.RawURLEncoding.EncodeToString(stored[:]) != base64.RawURLEncoding.EncodeToString(artefactDigest) {
		t.Fatal("the stored digest is not of the stored artefact")
	}
	text := transfer.RenderConsent(a, "Relying Bank", "Issuing Bank")
	sum := sha256.Sum256([]byte(text))
	if a.RenderedTextDigest != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatal("the artefact's digest is not of the text the holder is shown")
	}
	// The relier still sees nothing of the credential.
	view, err := transfer.RelierProjection(ctx, w.s.Pool, w.relier.InstitutionID, transferID)
	must(t, err)
	if view.Status != transfer.RelierInProgress || view.IssuerInstitutionID != nil {
		t.Fatalf("the relier's view after validation: %+v", view)
	}
}

// T-TR-04, -05, -06: what the credential's own state ends the transfer for,
// each with its terminal, its reason and its evidence — and no consent.
func TestValidationStopsAtWhatTheCredentialIs(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		prepare func(w world, credentialID uuid.UUID)
		ask     func(*transfer.RequestInput)
		state   string
		reason  string
		// evidence is the finding that ended it: the credential's authenticity,
		// or its validity.
		evidence string
	}{
		"revoked": {
			prepare: func(w world, id uuid.UUID) {
				must(t, w.s.Statuses.Revoke(ctx, credentialRequest(w, id)))
			},
			state: "CREDENTIAL_REVOKED", reason: transfer.ReasonRevoked, evidence: "CREDENTIAL_VALIDITY",
		},
		"suspended": {
			prepare: func(w world, id uuid.UUID) {
				must(t, w.s.Statuses.Suspend(ctx, credentialRequest(w, id, credential.ReasonInvestigation)))
			},
			state: "CREDENTIAL_INVALID", reason: transfer.ReasonSuspended, evidence: "CREDENTIAL_VALIDITY",
		},
		"signed by a key since declared compromised": {
			prepare: func(w world, id uuid.UUID) {
				k, err := trust.LoadKey(ctx, w.s.Pool, w.s.Registry.RegistryID(), w.issuer.CredentialKey.KeyID())
				must(t, err)
				must(t, w.s.Governance.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{KeyID: k.KeyID,
					CompromisedSinceLogSeq: k.RegisteredLogSeq, Principal: "prin_gov", CommandID: uuid.NewString()}))
			},
			state: "CREDENTIAL_INVALID", reason: verifier.ReasonCompromiseWindow, evidence: "CREDENTIAL_AUTHENTICITY",
		},
		"below the assurance asked for": {
			ask:   func(in *transfer.RequestInput) { in.MinAssurance = "AL3" },
			state: "CREDENTIAL_INVALID", reason: transfer.ReasonAssuranceBelow, evidence: "CREDENTIAL_VALIDITY",
		},
		"none of the claims asked for": {
			ask:   func(in *transfer.RequestInput) { in.Claims = []string{"nationality"} },
			state: "CREDENTIAL_INVALID", reason: transfer.ReasonNoRequestedClaims, evidence: "CREDENTIAL_VALIDITY",
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			ask := []func(*transfer.RequestInput){}
			if c.ask != nil {
				ask = append(ask, c.ask)
			}
			transferID, credentialID := w.selected(t, "stopped-"+uuid.NewString()[:8], ask...)
			if c.prepare != nil {
				c.prepare(w, credentialID)
			}
			w.trusted(t)
			must(t, w.s.Validator.Validate(ctx, transferID))
			if got := w.state(t, transferID); got != c.state {
				t.Fatalf("%s: the transfer is %s, want %s", name, got, c.state)
			}
			var reason string
			var consentID *uuid.UUID
			must(t, w.s.Pool.QueryRow(ctx, `SELECT terminal_reason_code, consent_id FROM credential_transfer_sessions
				 WHERE transfer_session_id = $1`, transferID).Scan(&reason, &consentID))
			if reason != c.reason || consentID != nil {
				t.Fatalf("%s: reason %s (want %s), consent %v", name, reason, c.reason, consentID)
			}
			ev := w.evidence(t, transferID)
			last := ev[len(ev)-1]
			if last.result != "FAIL" || last.typ != c.evidence || len(last.reasons) == 0 || last.reasons[0] != c.reason {
				t.Fatalf("%s: the evidence behind it: %+v", name, last)
			}
			// Nothing passed after the finding that ended it.
			if len(ev) != 1 && c.evidence == "CREDENTIAL_AUTHENTICITY" {
				t.Fatalf("%s: %d findings, though authenticity failed: %+v", name, len(ev), ev)
			}
		})
	}
}

// T-TR-04 and HG-ENV: a credential whose signature does not verify is refused
// as a forgery; one for another environment is refused as not ours. Neither
// asks the holder for anything.
func TestValidationRefusesForgeriesAndOtherEnvironments(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	forged, credentialID := w.selected(t, "forged-"+uuid.NewString()[:8])
	w.trusted(t)
	tamper(t, credentialID)
	must(t, w.s.Validator.Validate(ctx, forged))
	if got := w.state(t, forged); got != "CREDENTIAL_SIGNATURE_INVALID" {
		t.Fatalf("a tampered credential: %s", got)
	}

	elsewhere, _ := w.selected(t, "elsewhere-"+uuid.NewString()[:8])
	w.trusted(t)
	other := w.validatorFor(t, "test")
	must(t, other.Validate(ctx, elsewhere))
	var reason string
	must(t, w.s.Pool.QueryRow(ctx, `SELECT terminal_reason_code FROM credential_transfer_sessions WHERE transfer_session_id = $1`,
		elsewhere).Scan(&reason))
	if got := w.state(t, elsewhere); got != "CREDENTIAL_INVALID" || reason != transfer.ReasonEnvironmentMismatch {
		t.Fatalf("a credential of another environment: %s, %s", got, reason)
	}
}

// §30.14 rows 7 and 11: trust data that cannot be read is not a verdict. It is
// retried, and only then INCONCLUSIVE — first with no checkpoint to verify
// against, then with no published list to read.
func TestUnknownTrustDataIsRetriedThenInconclusive(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	unseen, _ := w.selected(t, "unseen-"+uuid.NewString()[:8])
	// No checkpoint yet: the registry cannot be verified.
	for range 2 {
		must(t, w.s.Validator.Validate(ctx, unseen))
		if got := w.state(t, unseen); got != "CREDENTIAL_SELECTED" {
			t.Fatalf("an unknown answer ended the transfer at once: %s", got)
		}
	}
	must(t, w.s.Validator.Validate(ctx, unseen))
	if got := w.state(t, unseen); got != "INCONCLUSIVE" {
		t.Fatalf("after the attempts: %s", got)
	}
	if ev := w.evidence(t, unseen); ev[len(ev)-1].result != "UNKNOWN" {
		t.Fatalf("the evidence behind it: %+v", ev[len(ev)-1])
	}

	// A credential whose list has never been published: authenticity passes,
	// and the status cannot be read.
	unpublished, _ := w.selected(t, "unpublished-"+uuid.NewString()[:8])
	_, _, err := w.s.Registry.IssueCheckpoint(ctx)
	must(t, err)
	must(t, w.s.Validator.Validate(ctx, unpublished))
	if got := w.state(t, unpublished); got != "ISSUER_SIGNATURE_VERIFIED" {
		t.Fatalf("with no list published: %s", got)
	}
	for range 3 {
		must(t, w.s.Validator.Validate(ctx, unpublished))
	}
	if got := w.state(t, unpublished); got != "INCONCLUSIVE" {
		t.Fatalf("after the attempts on the list: %s", got)
	}
}

// validatorFor builds a validator for another environment.
func (w world) validatorFor(t *testing.T, env string) *transfer.Validator {
	t.Helper()
	pool, err := dbVerifierPool(t, w.s)
	must(t, err)
	v, err := transfer.NewValidator(w.svc, pool, w.s.Registry.RegistryID(), w.s.Roots, w.s.Checks, w.s.Policies,
		transfer.ValidatorOptions{Env: env, Name: "other-env"})
	must(t, err)
	return v
}

// tamper changes a byte of a credential's signature, with the immutability
// trigger disabled inside one transaction, so a forged credential can be
// presented at all.
func tamper(t *testing.T, credentialID uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	dsn := os.Getenv("MIGRATE_DSN")
	if dsn == "" {
		t.Skip("Skipping: set MIGRATE_DSN")
	}
	conn, err := pgx.Connect(ctx, dsn)
	must(t, err)
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `ALTER TABLE credentials DISABLE TRIGGER trg_credentials_immutable`)
	must(t, err)
	_, err = tx.Exec(ctx, `UPDATE credentials SET signature = overlay(signature placing '\x00'::bytea from 1 for 1)
		 WHERE credential_id = $1`, credentialID)
	must(t, err)
	_, err = tx.Exec(ctx, `ALTER TABLE credentials ENABLE TRIGGER trg_credentials_immutable`)
	must(t, err)
	must(t, tx.Commit(ctx))
}

func dbVerifierPool(t *testing.T, s *testenv.Stack) (*pgxpool.Pool, error) {
	t.Helper()
	p, err := db.VerifierPool(context.Background(), s.Pool)
	if err == nil {
		t.Cleanup(p.Close)
	}
	return p, err
}

// 11 §33.2: the pool the platform's verifier reads the registry with may read
// the registry, its checkpoints and the published lists — and nothing an
// institution holds, even though it borrows the app's connection settings.
func TestTheVerifiersPoolReadsOnlyTheRegistry(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	pool, err := dbVerifierPool(t, w.s)
	must(t, err)
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM registry_entries`).Scan(&n); err != nil {
		t.Fatalf("the registry: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM status_list_versions`).Scan(&n); err != nil {
		t.Fatalf("the published lists: %v", err)
	}
	for _, table := range []string{"credentials", "identity_blocks", "credential_disclosures", "holder_biometric_references",
		"credential_transfer_sessions", "consents"} {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err == nil {
			t.Errorf("the verifier's pool read %s", table)
		}
	}
}
