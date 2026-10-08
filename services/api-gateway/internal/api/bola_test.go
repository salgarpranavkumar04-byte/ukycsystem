package api_test

import (
	"context"
	"crypto/sha256"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/api"
	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/domain/kycchange"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/webhook"
)

// bodies are valid request bodies for every mutating object route, so a refusal
// comes from ownership and not from a malformed request. A new object route
// without an entry fails the suite rather than being skipped.
var bodies = map[string]any{
	"POST /api/v1/verification-sessions/{session_id}/consents": map[string]any{
		"consent_type": "BIOMETRIC_AUTH", "text_version": "v1", "valid_until": "2099-01-01T00:00:00Z"},
	"POST /api/v1/verification-sessions/{session_id}/ovd-sources": map[string]any{
		"subject_ref": "intruder", "document_type": "PAN"},
	"POST /api/v1/verification-sessions/{session_id}/captures": map[string]any{
		"capture_ref": "intruder:capture:" + uuid.NewString()},
	"POST /api/v1/verification-sessions/{session_id}/manual-review-resolutions": map[string]any{
		"resolution": "VERIFIED", "reason_codes": []string{"INTRUDER"}},
	// A check id that belongs to nobody: the route must refuse on the session
	// it names, not on the check being absent, or an intruder could tell a
	// real session from an imaginary one by which error came back.
	"POST /api/v1/verification-sessions/{session_id}/step-up-submissions": map[string]any{
		"check_id": uuid.NewString()},
	"POST /api/v1/verification-sessions/{session_id}/cancel":                        nil,
	"POST /api/v1/ovds/{ovd_id}/claims:read":                                        map[string]any{"purpose_of_use": "CDD_REVIEW"},
	"POST /api/v1/identity-blocks/{block_id}/claims:read":                           map[string]any{"purpose_of_use": "CDD_REVIEW"},
	"POST /api/v1/webhook-endpoints/{endpoint_id}/disable":                          map[string]any{"reason_code": "INTRUDER"},
	"POST /api/v1/identity-blocks/{block_id}/suspend":                               map[string]any{"reason_code": "INTRUDER"},
	"POST /api/v1/identity-blocks/{block_id}/reinstate":                             map[string]any{"reason_code": "INTRUDER"},
	"POST /api/v1/identity-blocks/{block_id}/close":                                 map[string]any{"reason_code": "INTRUDER"},
	"POST /api/v1/identity-blocks/{block_id}/revoke":                                map[string]any{"reason_code": "INTRUDER"},
	"POST /api/v1/audit/checkpoints/{checkpoint_seq}/acknowledge":                   map[string]any{"head_hash": "AAAA"},
	"POST /api/v1/trust/keys/{key_id}/revoke":                                       map[string]any{"revocation_reason": "ADMINISTRATIVE", "admin_signature": "AAAA"},
	"POST /api/v1/verification-sessions/{session_id}/issuance-jobs":                 nil,
	"POST /api/v1/credentials/{credential_id}/suspend":                              map[string]any{"reason_code": "INVESTIGATION"},
	"POST /api/v1/credentials/{credential_id}/reinstate":                            map[string]any{"reason_code": "INVESTIGATION_CLOSED"},
	"POST /api/v1/credentials/{credential_id}/revoke":                               map[string]any{"reason_code": "ISSUER_REVOKED"},
	"POST /api/v1/credentials/{credential_id}/share-codes":                          nil,
	"POST /api/v1/credential-transfer-sessions/{presentation_id}/cancel":            nil,
	"POST /api/v1/credential-transfer-sessions/{presentation_id}/delivery:retrieve": nil,
	"POST /api/v1/notices/{notice_id}/acknowledge":                                  nil,
	"POST /api/v1/evidence/{evidence_id}/invalidate":                                map[string]any{"reason_code": "REVIEWER_FINDING"},
	"POST /api/v1/reuse-requests/{request_id}/acceptance":                           map[string]any{"accepted": true},
	"POST /api/v1/reuse-notices/{change_notice_id}/release": map[string]any{
		"nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "recipient_key": "AAAA"},
	"POST /api/v1/reuse-notices/{change_notice_id}/acknowledgement": nil,
	"POST /api/v1/review-tasks/{task_id}/resolve":                   map[string]any{"resolution": "RELIANCE_UPHELD"},
	"POST /api/v1/reliance-links/{link_id}/suspend":                 map[string]any{"reason_code": "INTRUDER"},
	"POST /api/v1/reliance-links/{link_id}/reinstate":               map[string]any{"reason_code": "INTRUDER"},
	"POST /api/v1/reliance-links/{link_id}/revoke":                  map[string]any{"reason_code": "INTRUDER"},
	"POST /api/v1/identity-blocks/{block_id}/changes": map[string]any{
		"source": "CUSTOMER_REQUEST", "change_type": "ADDRESS_CHANGE", "claims": []string{"address"}},
	"POST /api/v1/change-notifications/{notification_id}/acknowledge": map[string]any{
		"outcome": "APPLIED", "lineage_seq": 2},
	"POST /api/v1/change-notifications/{notification_id}/retrieve": nil,
}

var idPattern = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b\d+\b`)

// T-AZ-02: every object route, called by another tenant holding every role,
// answers exactly as it does for a resource that does not exist, and changes
// nothing that belongs to the owner.
func TestEveryObjectRouteHidesAnotherTenantsResources(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()

	// The owner's resources: a verified session with its document and block,
	// and two audit checkpoints.
	session := w.toCapture(t, "bola-person-"+uuid.NewString()[:8])
	w.onboarding.post("/api/v1/verification-sessions/"+session+"/captures", map[string]any{"capture_ref": "o:capture:" + uuid.NewString()}).
		must(t, http.StatusAccepted)
	w.stack.Drive(t, w.tenant, uuid.MustParse(session))
	view := w.onboarding.get("/api/v1/verification-sessions/"+session).must(t, http.StatusOK)
	block := view.str("block_id")
	var ovd string
	if err := w.stack.Pool.QueryRow(ctx, `SELECT ovd_id::text FROM ovd_records WHERE session_id = $1`, session).Scan(&ovd); err != nil {
		t.Fatalf("read document: %v", err)
	}
	for range 2 {
		w.onboarding.post("/api/v1/verification-sessions", map[string]any{"subtype": "INITIAL"}).must(t, http.StatusCreated)
		if _, _, err := w.stack.Checkpoints.Issue(ctx, w.tenant.ID); err != nil {
			t.Fatalf("Issue: %v", err)
		}
	}
	// A signing key belongs to a registry bank, not to the world's tenant; the
	// intruder is neither.
	key := registeredKeyOverAPI(t, w)
	job, credential := ownedCredential(t, w, session, block)
	// A transfer belongs to the relier that asked; the intruder is not it.
	transferID := ownedTransfer(t, w)
	// A notice belongs to the institution it was written for, and a reliance
	// link to the relier that made it.
	notice := ownedNotice(t, w, block)
	link := ownedLink(t, w, block)
	// A change belongs to the institution whose customer changed, and a change
	// notification to the institution that relied on what changed.
	change := ownedChange(t, w, block)
	notification := ownedNotification(t, w, link)
	// And an endpoint of this institution's own, so the webhook route is
	// tested on ownership rather than on a missing object.
	endpoint := ownedWebhookEndpoint(t, w)
	// A finding belongs to the institution that recorded it, and a review
	// task to the institution asked to answer it.
	evidence, task := ownedEvidenceAndTask(t, w, session)
	reuseRequest := ownedReuseRequest(t, w)
	changeNotice := ownedChangeNotice(t, w, credential)
	owned := map[string]string{"evidence_id": evidence, "task_id": task, "request_id": reuseRequest, "change_notice_id": changeNotice, "session_id": session, "ovd_id": ovd, "block_id": block, "checkpoint_seq": "2", "key_id": key,
		"job_id": job, "credential_id": credential, "presentation_id": transferID, "notice_id": notice,
		"link_id": link, "change_id": change, "notification_id": notification, "endpoint_id": endpoint}
	absent := map[string]string{"evidence_id": uuid.NewString(), "task_id": uuid.NewString(), "request_id": uuid.NewString(), "change_notice_id": uuid.NewString(), "session_id": uuid.NewString(), "ovd_id": uuid.NewString(), "block_id": uuid.NewString(),
		"checkpoint_seq": "999999", "key_id": uuid.NewString() + ".credential_signing.v1", "job_id": uuid.NewString(),
		"credential_id": uuid.NewString(), "presentation_id": uuid.NewString(), "notice_id": uuid.NewString(),
		"link_id": uuid.NewString(), "change_id": uuid.NewString(),
		"notification_id": uuid.NewString(), "endpoint_id": uuid.NewString()}

	// The intruder: another tenant, every role the matrix has, and an
	// institution that may issue and rely — so the credential and transfer
	// routes answer on ownership, not on a missing capability.
	other := w.stack.IssuingTenant(t, false).Tenant
	intruder := client{t, w.srv, w.stack.Key(t, other,
		auth.RoleOnboarding, auth.RoleReviewer, auth.RoleIssuerAdmin, auth.RoleAuditReader, auth.RoleRelier)}

	before := w.snapshot(t, session, block)

	var routes []string
	for route, spec := range api.Routes {
		if spec.Object {
			routes = append(routes, route)
		}
	}
	sort.Strings(routes)
	if len(routes) < 15 {
		t.Fatalf("only %d object routes; the suite is not reading the route table", len(routes))
	}

	param := regexp.MustCompile(`\{([a-z_]+)\}`)
	for _, route := range routes {
		t.Run(route, func(t *testing.T) {
			method, template, _ := strings.Cut(route, " ")
			body, known := bodies[route]
			if method == http.MethodPost && !known {
				t.Fatalf("no request body for %s; add one so the route is tested", route)
			}
			fill := func(values map[string]string) string {
				return param.ReplaceAllStringFunc(template, func(m string) string {
					v, ok := values[m[1:len(m)-1]]
					if !ok {
						t.Fatalf("no value for %s in %s", m, route)
					}
					return v
				})
			}

			call := func(path string) response {
				if method == http.MethodGet {
					return intruder.get(path)
				}
				return intruder.post(path, body)
			}
			foreign, missing := call(fill(owned)), call(fill(absent))

			if foreign.status != http.StatusNotFound || foreign.str("code") != "NOT_FOUND" {
				t.Fatalf("another tenant's resource answered %d: %s", foreign.status, foreign.raw)
			}
			if foreign.status != missing.status || foreign.str("code") != missing.str("code") ||
				idPattern.ReplaceAllString(foreign.str("message"), "ID") != idPattern.ReplaceAllString(missing.str("message"), "ID") {
				t.Fatalf("another tenant's resource is distinguishable from a missing one:\nforeign %s\nmissing %s", foreign.raw, missing.raw)
			}
		})
	}

	if after := w.snapshot(t, session, block); after != before {
		t.Fatalf("the intruder changed the owner's data:\nbefore %s\nafter  %s", before, after)
	}
	var state string
	if err := w.stack.Pool.QueryRow(ctx, `SELECT state FROM credentials WHERE credential_id = $1`, credential).Scan(&state); err != nil || state != "ACTIVE" {
		t.Fatalf("the intruder changed the owner's credential: %s, %v", state, err)
	}
	var shared int
	if err := w.stack.Pool.QueryRow(ctx, `SELECT count(*) FROM share_codes WHERE credential_id = $1`, credential).Scan(&shared); err != nil || shared != 0 {
		t.Fatalf("the intruder issued a share code for the owner's credential: %d, %v", shared, err)
	}
	if err := w.stack.Pool.QueryRow(ctx, `SELECT state FROM credential_transfer_sessions WHERE transfer_session_id = $1`, transferID).
		Scan(&state); err != nil || state != "REQUESTED" {
		t.Fatalf("the intruder changed the relier's transfer: %s, %v", state, err)
	}
}

// ownedTransfer is a transfer a relying bank asked for.
func ownedTransfer(t *testing.T, w *world) string {
	t.Helper()
	relier := w.stack.RelyingTenant(t)
	r := client{t, w.srv, w.stack.Key(t, relier, auth.RoleRelier)}
	created := r.post("/api/v1/credential-transfer-sessions", map[string]any{
		"purpose_code": "ACCOUNT_OPENING", "requested_claims": []string{"legal_name"}, "min_assurance": "AL1", "rp_nonce": rpNonce(),
	}).must(t, http.StatusCreated)
	return created.str("presentation_id")
}

// ownedNotice is a notice written for this world's institution, about its own
// block: what an intruder must not be able to acknowledge.
func ownedNotice(t *testing.T, w *world, block string) string {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	_, err := w.stack.Pool.Exec(context.Background(), `
		INSERT INTO institution_notices (notice_id, tenant_id, institution_id, notice_type, subject_type, subject_id)
		VALUES ($1,$2,$3,'UPSTREAM_CREDENTIAL_REVOKED','identity_block',$4)`,
		id, w.tenant.ID, w.tenant.InstitutionID, block)
	if err != nil {
		t.Fatalf("insert notice: %v", err)
	}
	return id.String()
}

// ownedReuseRequest is a reuse request this world's institution made, written
// directly: what an intruder must not be able to accept or reject.
func ownedReuseRequest(t *testing.T, w *world) string {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	digest := make([]byte, 32)
	_, err := w.stack.Pool.Exec(context.Background(), `
		INSERT INTO reuse_requests (request_id, tenant_id, relier_institution_id, purpose_code, requested_claims,
			consent_artefact_digest, outcome, reason_code)
		VALUES ($1,$2,$3,'ACCOUNT_OPENING','{subject_token}',$4,'NO_ELIGIBLE_VERIFICATION','IDENTITY_NOT_RESOLVED')`,
		id, w.tenant.ID, w.tenant.InstitutionID, digest)
	if err != nil {
		t.Fatalf("insert reuse request: %v", err)
	}
	return id.String()
}

// ownedChangeNotice is a change notice for a reliance this world's institution
// holds on a credential, written directly: what an intruder must not be able
// to collect or acknowledge.
func ownedChangeNotice(t *testing.T, w *world, credential string) string {
	t.Helper()
	ctx := context.Background()
	anchor, request, reliance, notice := uuid.New(), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	ref := "rel_" + uuid.NewString()
	issuer := w.stack.IssuingTenant(t, false)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity_anchors (anchor_id) VALUES ($1)`, []any{anchor}},
		{`INSERT INTO reuse_requests (request_id, tenant_id, relier_institution_id, purpose_code, requested_claims,
			consent_artefact_digest, outcome, credential_id, anchor_id, issuer_institution_id)
			VALUES ($1,$2,$3,'ACCOUNT_OPENING','{subject_token}',$4,'ACCEPTED',$5,$6,$7)`,
			[]any{request, w.tenant.ID, w.tenant.InstitutionID, make([]byte, 32), credential, anchor, issuer.InstitutionID}},
		{`INSERT INTO anchor_relationships (relationship_ref, anchor_id, institution_id, tenant_id, reuse_request_id)
			VALUES ($1,$2,$3,$4,$5)`, []any{ref, anchor, w.tenant.InstitutionID, w.tenant.ID, request}},
		{`INSERT INTO institution_reliances (reliance_id, tenant_id, relier_institution_id, issuer_institution_id,
			relationship_ref, reuse_request_id, lineage_id, credential_id, purpose_code, claims, consent_artefact_digest)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'ACCOUNT_OPENING','{subject_token}',$9)`,
			[]any{reliance, w.tenant.ID, w.tenant.InstitutionID, issuer.InstitutionID, ref, request, uuid.New(), credential,
				make([]byte, 32)}},
		{`INSERT INTO institution_change_notices (notice_id, reliance_id, tenant_id, change_kind, predecessor_credential_id)
			VALUES ($1,$2,$3,'REVOKED',$4)`, []any{notice, reliance, w.tenant.ID, credential}},
	} {
		if _, err := w.stack.Pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("change notice fixture: %v", err)
		}
	}
	return notice.String()
}

// ownedEvidenceAndTask is one of the session's findings, and a review task
// written directly for this world's institution about that session.
func ownedEvidenceAndTask(t *testing.T, w *world, session string) (string, string) {
	t.Helper()
	ctx := context.Background()
	var evidence, event uuid.UUID
	if err := w.stack.Pool.QueryRow(ctx, `
		SELECT evidence_id FROM evidence WHERE session_id = $1 ORDER BY recorded_at LIMIT 1`, session).
		Scan(&evidence); err != nil {
		t.Fatalf("find evidence: %v", err)
	}
	if err := w.stack.Pool.QueryRow(ctx, `
		SELECT event_id FROM domain_events WHERE tenant_id = $1 LIMIT 1`, w.tenant.ID).Scan(&event); err != nil {
		t.Fatalf("find an event: %v", err)
	}
	id := uuid.Must(uuid.NewV7())
	_, err := w.stack.Pool.Exec(ctx, `
		INSERT INTO review_tasks (task_id, tenant_id, institution_id, task_type, subject_type, subject_id,
			source_event_id)
		VALUES ($1,$2,$3,'DECISION_REVIEW','verification_session',$4,$5)`,
		id, w.tenant.ID, w.tenant.InstitutionID, session, event)
	if err != nil {
		t.Fatalf("insert review task: %v", err)
	}
	return evidence.String(), id.String()
}

// ownedLink is a reliance link this world's institution holds for its own
// block: what an intruder must not read, suspend, reinstate or revoke. It is
// written directly, because only a verified reuse session makes one.
func ownedLink(t *testing.T, w *world, block string) string {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	ref := make([]byte, 32)
	copy(ref, id[:])
	_, err := w.stack.Pool.Exec(context.Background(), `
		INSERT INTO reliance_links (link_id, tenant_id, relier_institution_id, relier_block_id, issuer_institution_id,
			issuer_lineage_ref, link_type, purpose_code, reliance_valid_until, upstream_assurance,
			holder_verification_assurance, state)
		VALUES ($1,$2,$3,$4,$3,$5,'CREDENTIAL_RELIANCE','ACCOUNT_OPENING',now() + interval '90 days','AL2',
			'ISSUER_ENROLLED_FACE_1TO1/STAND_IN/AL2','ACTIVE')`,
		id, w.tenant.ID, w.tenant.InstitutionID, block, ref)
	if err != nil {
		t.Fatalf("insert link: %v", err)
	}
	return id.String()
}

func ownedChange(t *testing.T, w *world, block string) string {
	t.Helper()
	ch, err := w.stack.Changes.Detect(context.Background(), kycchange.DetectRequest{
		TenantID: w.tenant.ID, InstitutionID: w.tenant.InstitutionID, BlockID: uuid.MustParse(block),
		Source: kycchange.SourceCustomerRequest, ChangeType: "ADDRESS_CHANGE", Claims: []string{"address"},
		Principal: "prin_owner", CommandID: uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("record change: %v", err)
	}
	return ch.ChangeID.String()
}

// ownedNotification is one upstream change this institution has been told
// about, on its own link.
func ownedNotification(t *testing.T, w *world, link string) string {
	t.Helper()
	ctx := context.Background()
	var platform, event uuid.UUID
	if err := w.stack.Pool.QueryRow(ctx, `SELECT tenant_id FROM tenants WHERE kind = 'PLATFORM' LIMIT 1`).
		Scan(&platform); err != nil {
		t.Fatalf("platform tenant: %v", err)
	}
	if err := w.stack.Pool.QueryRow(ctx, `
		SELECT event_id FROM domain_events WHERE tenant_id = $1 ORDER BY occurred_at DESC LIMIT 1`,
		w.tenant.ID).Scan(&event); err != nil {
		t.Fatalf("an event to propagate: %v", err)
	}
	propagation, notification := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	if _, err := w.stack.Pool.Exec(ctx, `
		INSERT INTO change_propagations (propagation_id, tenant_id, source_event_id, class,
			issuer_institution_id, lineage_id, propagation_seq, state)
		VALUES ($1,$2,$3,'REISSUED',$4,$5,1,'ACKNOWLEDGEMENT_TRACKING')`,
		propagation, platform, event, w.tenant.InstitutionID, uuid.New()); err != nil {
		t.Fatalf("insert propagation: %v", err)
	}
	if _, err := w.stack.Pool.Exec(ctx, `
		INSERT INTO change_notifications (notification_id, tenant_id, propagation_id, link_id,
			relier_tenant_id, relier_institution_id, class, from_lineage_seq, to_lineage_seq,
			predecessor_status, state)
		VALUES ($1,$2,$3,$4,$5,$6,'REISSUED',1,2,'SUPERSEDED','DISPATCHED')`,
		notification, platform, propagation, uuid.MustParse(link), w.tenant.ID, w.tenant.InstitutionID); err != nil {
		t.Fatalf("insert notification: %v", err)
	}
	return notification.String()
}

// snapshot is everything an intruder's request could have changed.
func (w *world) snapshot(t *testing.T, session, block string) string {
	t.Helper()
	var out string
	err := w.stack.Pool.QueryRow(context.Background(), `
		SELECT concat_ws('|',
		  (SELECT state || ':' || version FROM verification_sessions WHERE session_id = $1),
		  (SELECT state || ':' || version FROM identity_blocks WHERE block_id = $2),
		  (SELECT count(*) FROM consents WHERE session_id = $1),
		  (SELECT count(*) FROM ovd_records WHERE session_id = $1),
		  (SELECT count(*) FROM decisions WHERE session_id = $1),
		  (SELECT count(*) FROM audit_checkpoint_acknowledgments WHERE tenant_id = $3),
		  (SELECT max(seq) FROM audit_records WHERE tenant_id = $3))`,
		session, block, w.tenant.ID).Scan(&out)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	return out
}

// ownedCredential gives the owner an issuance job and its credential, written
// directly: the rows the credential routes read, owned by the world's tenant.
func ownedCredential(t *testing.T, w *world, session, block string) (job, credential string) {
	t.Helper()
	ctx := context.Background()
	signed := []byte(`{"ctx":"ukyc/credential/v1","run":"` + uuid.NewString() + `"}`)
	digest := sha256.Sum256(signed)
	jobID, credentialID, list := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), "sl-bola-"+uuid.NewString()[:8]
	if _, err := w.stack.Pool.Exec(ctx, `
		INSERT INTO issuance_jobs (issuance_job_id, tenant_id, institution_id, block_id, block_version, session_id, decision_id,
			policy_version, state, credential_id, lineage_id, key_id, signing_object, credential_digest, status_list_id,
			status_index, valid_until, signature)
		VALUES ($1,$2,$3,$4,1,$5,$6,'policy-v1.0.0','RECEIPT_PENDING',$7,$8,'bank.credential_signing.v1',$9,$10,$11,7,
			now() + interval '1 year', $12)`,
		jobID, w.tenant.ID, w.tenant.InstitutionID, block, session, uuid.New(), credentialID, uuid.New(), signed, digest[:],
		list, make([]byte, 64)); err != nil {
		t.Fatalf("insert job: %v", err)
	}
	if _, err := w.stack.Pool.Exec(ctx, `
		INSERT INTO credentials (credential_id, tenant_id, institution_id, issuance_job_id, lineage_id, block_id, block_version,
			session_id, decision_id, policy_version, signed_bytes, signature, receipt, credential_digest, key_id, receipt_log_seq,
			status_list_id, status_index, valid_until, state)
		VALUES ($1,$2,$3,$4,$5,$6,1,$7,$8,'policy-v1.0.0',$9,$10,'{"sig":"x"}',$11,'bank.credential_signing.v1',42,$12,7,
			now() + interval '1 year','ACTIVE')`,
		credentialID, w.tenant.ID, w.tenant.InstitutionID, jobID, uuid.New(), block, session, uuid.New(), signed,
		make([]byte, 64), digest[:], list); err != nil {
		t.Fatalf("insert credential: %v", err)
	}
	if _, err := w.stack.Pool.Exec(ctx, `
		INSERT INTO status_lists (list_id, tenant_id, institution_id, size) VALUES ($1,$2,$3,131072)`,
		list, w.tenant.ID, w.tenant.InstitutionID); err != nil {
		t.Fatalf("insert status list: %v", err)
	}
	return jobID.String(), credentialID.String()
}

// ownedWebhookEndpoint registers an endpoint for the world's own institution,
// so the disable route can be asked about one that exists and is not the
// intruder's.
func ownedWebhookEndpoint(t *testing.T, w *world) string {
	t.Helper()
	store, err := webhook.NewEndpoints(w.stack.Pool)
	if err != nil {
		t.Fatalf("NewEndpoints: %v", err)
	}
	id, err := store.WithApplier(w.stack.App).Register(context.Background(), w.tenant.ID,
		w.tenant.InstitutionID, "https://owner.example/ukyc/hooks",
		[]string{webhook.EventNotice}, applier.Actor{Kind: fsm.ActorInstitution, ID: "prin_owner"},
		uuid.NewString())
	if err != nil {
		t.Fatalf("register an owned endpoint: %v", err)
	}
	return id.String()
}
