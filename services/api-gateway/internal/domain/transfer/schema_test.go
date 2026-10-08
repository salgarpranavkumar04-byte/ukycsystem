package transfer_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/testenv"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func digest32() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

// locator is a random four-character human-code locator; live locators are
// unique across the whole database, which tests share.
func locator() string {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

func constraintOf(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		if pgErr.ConstraintName != "" {
			return pgErr.ConstraintName
		}
		return pgErr.Code
	}
	return ""
}

// schemaWorld is an issued credential at Bank A and a relier, Bank B.
type schemaWorld struct {
	s          *testenv.Stack
	issuer     testenv.IssuingTenant
	relier     testenv.Tenant
	credential uuid.UUID
}

func newSchemaWorld(t *testing.T) schemaWorld {
	t.Helper()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	cred, _ := s.Issued(t, issuer, "transfer-schema-"+uuid.NewString()[:8])
	return schemaWorld{s: s, issuer: issuer, relier: s.Tenant(t), credential: cred}
}

func (w schemaWorld) exec(sql string, args ...any) error {
	_, err := w.s.Pool.Exec(context.Background(), sql, args...)
	return err
}

// transfer inserts a REQUESTED transfer for the relier with a fresh nonce.
func (w schemaWorld) transfer(t *testing.T) (uuid.UUID, []byte) {
	t.Helper()
	id, nonce := uuid.New(), digest32()
	must(t, w.exec(`
		INSERT INTO credential_transfer_sessions (transfer_session_id, tenant_id, relying_institution_id, purpose_code,
			requested_claims, min_assurance, rp_nonce_digest, state, expires_at)
		VALUES ($1,$2,$3,'ACCOUNT_OPENING','{legal_name}','AL1',$4,'REQUESTED', now() + interval '30 minutes')`,
		id, w.relier.ID, w.relier.InstitutionID, nonce))
	return id, nonce
}

// The transfer record keeps what was asked for, and whom for; a relier's nonce
// is used once; a selected credential stays selected and, past selection, is
// always named.
func TestATransferKeepsItsRequestAndSelection(t *testing.T) {
	w := newSchemaWorld(t)
	id, nonce := w.transfer(t)

	err := w.exec(`
		INSERT INTO credential_transfer_sessions (transfer_session_id, tenant_id, relying_institution_id, purpose_code,
			requested_claims, min_assurance, rp_nonce_digest, state, expires_at)
		VALUES ($1,$2,$3,'ACCOUNT_OPENING','{}','AL1',$4,'REQUESTED', now() + interval '30 minutes')`,
		uuid.New(), w.relier.ID, w.relier.InstitutionID, nonce)
	if constraintOf(err) != "credential_transfer_sessions_nonce_once" {
		t.Fatalf("a relier's nonce used twice: %v", err)
	}
	err = w.exec(`
		INSERT INTO credential_transfer_sessions (transfer_session_id, tenant_id, relying_institution_id, purpose_code,
			requested_claims, min_assurance, rp_nonce_digest, link_only, state, expires_at)
		VALUES ($1,$2,$3,'LINK_EXISTING_RELATIONSHIP','{legal_name}','AL1',$4,true,'REQUESTED', now() + interval '30 minutes')`,
		uuid.New(), w.relier.ID, w.relier.InstitutionID, digest32())
	if constraintOf(err) != "credential_transfer_sessions_link_only_asks_nothing" {
		t.Fatalf("a link-only request asking for claims: %v", err)
	}

	for name, stmt := range map[string]string{
		"purpose":  `UPDATE credential_transfer_sessions SET purpose_code = 'LOAN_ORIGINATION' WHERE transfer_session_id = $1`,
		"claims":   `UPDATE credential_transfer_sessions SET requested_claims = '{legal_name,date_of_birth}' WHERE transfer_session_id = $1`,
		"relier":   `UPDATE credential_transfer_sessions SET relying_institution_id = gen_random_uuid() WHERE transfer_session_id = $1`,
		"expiry":   `UPDATE credential_transfer_sessions SET expires_at = expires_at + interval '1 day' WHERE transfer_session_id = $1`,
		"selected": `UPDATE credential_transfer_sessions SET state = 'CREDENTIAL_SELECTED' WHERE transfer_session_id = $1`,
	} {
		if err := w.exec(stmt, id); err == nil {
			t.Errorf("the transfer's %s changed", name)
		}
	}
	must(t, w.exec(`UPDATE credential_transfer_sessions SET state = 'CREDENTIAL_SELECTED', credential_id = $2,
		issuer_institution_id = $3, credential_lineage_id = gen_random_uuid() WHERE transfer_session_id = $1`,
		id, w.credential, w.issuer.InstitutionID))
	if err := w.exec(`UPDATE credential_transfer_sessions SET credential_lineage_id = gen_random_uuid() WHERE transfer_session_id = $1`, id); err == nil {
		t.Error("a selected credential was swapped")
	}
}

// A share code names its credential and nothing of any transfer: the issuer's
// records cannot say which relier a code was used with (§15.2).
func TestAShareCodeNamesNoRelier(t *testing.T) {
	w := newSchemaWorld(t)
	rows, err := w.s.Pool.Query(context.Background(), `
		SELECT column_name FROM information_schema.columns WHERE table_name = 'share_codes'`)
	must(t, err)
	defer rows.Close()
	for rows.Next() {
		var c string
		must(t, rows.Scan(&c))
		switch c {
		case "code_id", "tenant_id", "institution_id", "credential_id", "code_hash", "locator", "human_hash", "attempts",
			"state", "version", "issued_at", "expires_at", "redeemed_at", "updated_at":
		default:
			t.Errorf("share_codes.%s: a column the issuer blindness review has not seen", c)
		}
	}
	must(t, rows.Err())
}

// Codes and challenges keep their secrets and bindings; each is redeemed once,
// with its time; a live human locator is unique; a capture answers one
// challenge, and a transfer has one live challenge.
func TestTokensAreSingleUseAndImmutable(t *testing.T) {
	w := newSchemaWorld(t)
	transfer, _ := w.transfer(t)
	code, loc := uuid.New(), locator()
	must(t, w.exec(`
		INSERT INTO share_codes (code_id, tenant_id, institution_id, credential_id, code_hash, locator, human_hash, state, expires_at)
		VALUES ($1,$2,$3,$4,$5,$7,$6,'ISSUED', now() + interval '10 minutes')`,
		code, w.issuer.ID, w.issuer.InstitutionID, w.credential, digest32(), digest32(), loc))
	err := w.exec(`
		INSERT INTO share_codes (code_id, tenant_id, institution_id, credential_id, code_hash, locator, human_hash, state, expires_at)
		VALUES ($1,$2,$3,$4,$5,$7,$6,'ISSUED', now() + interval '10 minutes')`,
		uuid.New(), w.issuer.ID, w.issuer.InstitutionID, w.credential, digest32(), digest32(), loc)
	if constraintOf(err) != "share_codes_live_locator" {
		t.Fatalf("two live codes with one locator: %v", err)
	}
	for name, stmt := range map[string]string{
		"secret":  `UPDATE share_codes SET code_hash = $2 WHERE code_id = $1`,
		"human":   `UPDATE share_codes SET human_hash = $2 WHERE code_id = $1`,
		"expiry":  `UPDATE share_codes SET expires_at = expires_at + interval '1 day' WHERE code_id = $1 AND $2::bytea IS NOT NULL`,
		"redeemd": `UPDATE share_codes SET state = 'REDEEMED' WHERE code_id = $1 AND $2::bytea IS NOT NULL`,
	} {
		if err := w.exec(stmt, code, digest32()); err == nil {
			t.Errorf("a share code's %s changed", name)
		}
	}

	artefact := digest32()
	challenge := func() (uuid.UUID, error) {
		id := uuid.New()
		return id, w.exec(`
			INSERT INTO capture_challenges (challenge_id, tenant_id, context, transfer_session_id, server_nonce_hash, visual_code_hash,
				active_sequence, consent_artefact_digest, min_capture_ms, max_capture_ms, state, respond_by)
			VALUES ($1,$2,'CREDENTIAL_PRESENTATION',$3,$4,$5,'{TURN_LEFT,BLINK}',$6,3000,15000,'ISSUED', now() + interval '120 seconds')`,
			id, w.relier.ID, transfer, digest32(), digest32(), artefact)
	}
	first, err := challenge()
	must(t, err)
	if _, err := challenge(); constraintOf(err) != "capture_challenges_one_live" {
		t.Fatalf("two live challenges for one transfer: %v", err)
	}
	if err := w.exec(`UPDATE capture_challenges SET consent_artefact_digest = $2 WHERE challenge_id = $1`, first, digest32()); err == nil {
		t.Error("a challenge was rebound to another consent")
	}
	capture := digest32()
	must(t, w.exec(`UPDATE capture_challenges SET state = 'REDEEMED', redeemed_at = now(), capture_digest = $2 WHERE challenge_id = $1`,
		first, capture))
	second, err := challenge()
	must(t, err)
	err = w.exec(`UPDATE capture_challenges SET state = 'REDEEMED', redeemed_at = now(), capture_digest = $2 WHERE challenge_id = $1`,
		second, capture)
	if constraintOf(err) != "capture_challenges_capture_digest_key" {
		t.Fatalf("one capture answered two challenges: %v", err)
	}
}

// A transfer consent names its transfer and carries its artefact; the
// onboarding types never take the transfer's states; the artefact never
// changes; and the grant is written once, when a captured consent is granted.
func TestATransferConsentIsBoundAndGrantedOnce(t *testing.T) {
	w := newSchemaWorld(t)
	transfer, _ := w.transfer(t)
	artefact := []byte(`{"action":"MATERIALIZE_CLAIMS"}`)
	sum := sha256.Sum256(artefact)
	insert := func(id uuid.UUID, transferID any, art any) error {
		return w.exec(`
			INSERT INTO consents (consent_id, tenant_id, institution_id, transfer_session_id, consent_type, consent_text_version,
				granted_at, valid_until, state, artefact, artefact_digest)
			VALUES ($1,$2,$3,$4,'TRANSFER_DISCLOSURE','consent-template-v1',NULL, now() + interval '30 minutes','REQUESTED',$5,$6)`,
			id, w.relier.ID, w.relier.InstitutionID, transferID, art, sum[:])
	}
	if err := insert(uuid.New(), nil, artefact); constraintOf(err) != "consents_bound_to_one_session" {
		t.Fatalf("a transfer consent with no transfer: %v", err)
	}
	if err := insert(uuid.New(), transfer, nil); constraintOf(err) != "consents_bound_to_one_session" {
		t.Fatalf("a transfer consent with no artefact: %v", err)
	}
	id := uuid.New()
	must(t, insert(id, transfer, artefact))
	if err := w.exec(`UPDATE consents SET artefact = '{"action":"LINK_ONLY"}' WHERE consent_id = $1`, id); err == nil {
		t.Error("a consent artefact changed")
	}
	if err := w.exec(`UPDATE consents SET state = 'GRANTED', captured_at = now(), version = version + 1 WHERE consent_id = $1`, id); constraintOf(err) != "consents_granted_has_grant" {
		t.Fatalf("granted with no grant: %v", err)
	}
	must(t, w.exec(`UPDATE consents SET state = 'CAPTURED', captured_at = now(), version = version + 1 WHERE consent_id = $1`, id))
	must(t, w.exec(`UPDATE consents SET state = 'GRANTED', granted_at = now(), granted_by = 'svc_transfer', version = version + 1
		WHERE consent_id = $1`, id))
	if err := w.exec(`UPDATE consents SET granted_at = now() + interval '1 minute' WHERE consent_id = $1`, id); err == nil {
		t.Error("a consent's grant was rewritten")
	}

	session, _ := w.s.Verified(t, w.issuer.Tenant, "onboarding-consent-"+uuid.NewString()[:8])
	err := w.exec(`
		INSERT INTO consents (consent_id, tenant_id, institution_id, session_id, consent_type, consent_text_version, granted_by,
			valid_until, state)
		VALUES ($1,$2,$3,$4,'BIOMETRIC_AUTH','auth-v1','prin_bank', now() + interval '1 day','REQUESTED')`,
		uuid.New(), w.issuer.ID, w.issuer.InstitutionID, session)
	if constraintOf(err) != "consents_transfer_states" {
		t.Fatalf("an onboarding consent in a transfer state: %v", err)
	}
}

// An authorization's terms never change; it names its invalidation reason, and
// a link-only authorization discloses nothing.
func TestAnAuthorizationKeepsItsTerms(t *testing.T) {
	w := newSchemaWorld(t)
	transfer, _ := w.transfer(t)
	artefact := []byte(`{}`)
	sum := sha256.Sum256(artefact)
	consent := uuid.New()
	must(t, w.exec(`
		INSERT INTO consents (consent_id, tenant_id, institution_id, transfer_session_id, consent_type, consent_text_version,
			granted_at, valid_until, state, artefact, artefact_digest)
		VALUES ($1,$2,$3,$4,'TRANSFER_DISCLOSURE','consent-template-v1',NULL, now() + interval '30 minutes','REQUESTED',$5,$6)`,
		consent, w.relier.ID, w.relier.InstitutionID, transfer, artefact, sum[:]))
	insert := func(action, claims string) (uuid.UUID, error) {
		id := uuid.New()
		return id, w.exec(`
			INSERT INTO authorizations (authorization_id, tenant_id, transfer_session_id, consent_id, audience_institution_id,
				purpose_code, action, disclosed_claims, credential_digest, expires_at, state)
			VALUES ($1,$2,$3,$4,$5,'ACCOUNT_OPENING',$6,$7,$8, now() + interval '24 hours','ISSUED')`,
			id, w.relier.ID, transfer, consent, w.relier.InstitutionID, action, claims, digest32())
	}
	if _, err := insert("LINK_ONLY", "{legal_name}"); constraintOf(err) != "authorizations_link_only_discloses_nothing" {
		t.Fatalf("a link-only authorization disclosing claims: %v", err)
	}
	id, err := insert("MATERIALIZE_CLAIMS", "{legal_name}")
	must(t, err)
	for name, stmt := range map[string]string{
		"claims":   `UPDATE authorizations SET disclosed_claims = '{legal_name,date_of_birth}' WHERE authorization_id = $1`,
		"audience": `UPDATE authorizations SET audience_institution_id = gen_random_uuid() WHERE authorization_id = $1`,
		"expiry":   `UPDATE authorizations SET expires_at = expires_at + interval '1 day' WHERE authorization_id = $1`,
	} {
		if err := w.exec(stmt, id); err == nil {
			t.Errorf("the authorization's %s changed", name)
		}
	}
	if err := w.exec(`UPDATE authorizations SET state = 'INVALIDATED' WHERE authorization_id = $1`, id); constraintOf(err) != "authorizations_invalidated_has_reason" {
		t.Fatalf("invalidated with no reason: %v", err)
	}
}
