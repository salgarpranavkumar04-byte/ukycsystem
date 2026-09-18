package api_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
)

// entriesFromAPI reads the registry the way an institution does: over the API,
// with each body kept as the raw JSON the server sent.
func entriesFromAPI(t *testing.T, c client) (string, []trust.Entry) {
	t.Helper()
	res := c.get("/api/v1/trust/registry/entries?limit=100").must(t, http.StatusOK)
	var page struct {
		RegistryID string `json:"registry_id"`
		Entries    []struct {
			LogSeq        int64           `json:"log_seq"`
			EntryType     string          `json:"entry_type"`
			Body          json.RawMessage `json:"body"`
			BodyDigest    string          `json:"body_digest"`
			PrevEntryHash string          `json:"prev_entry_hash"`
			EntryHash     string          `json:"entry_hash"`
			SignedBytes   string          `json:"signed_bytes"`
			Signature     string          `json:"signature"`
			SignerKeyID   string          `json:"signer_key_id"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(res.raw, &page); err != nil {
		t.Fatalf("decode entries: %v", err)
	}
	d := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("decode %q: %v", s, err)
		}
		return b
	}
	var out []trust.Entry
	for _, e := range page.Entries {
		out = append(out, trust.Entry{RegistryID: page.RegistryID, LogSeq: e.LogSeq, Type: trust.EntryType(e.EntryType),
			Body: e.Body, BodyDigest: d(e.BodyDigest), PrevHash: d(e.PrevEntryHash), EntryHash: d(e.EntryHash),
			SignedBytes: d(e.SignedBytes), Signature: d(e.Signature), SignerKeyID: e.SignerKeyID})
	}
	return page.RegistryID, out
}

// Governance registers, proves and approves an institution over the API, and
// any institution can then verify the whole registry from what the API
// returns, against the root it pins — trusting nothing else the platform says.
func TestGovernanceRunsAnInstitutionThroughTheRegistryOverTheAPI(t *testing.T) {
	w := newWorld(t)
	governor := client{t, w.srv, w.stack.PlatformKey(t, auth.RoleGovernance)}

	pub, admin, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reg := governor.post("/api/v1/admin/institutions", map[string]any{
		"legal_entity_ref": "LEI-API-" + uuid.NewString()[:8], "display_name": "API Bank", "environment": "dev",
		"admin_key_id": "api-bank/institution_admin/v1", "admin_public_key": base64.RawURLEncoding.EncodeToString(pub),
		"can_issue": true, "can_rely": true,
	}).must(t, http.StatusCreated)
	id, nonce := reg.str("institution_id"), reg.str("nonce")
	if reg.str("state") != "REGISTERED" || nonce == "" {
		t.Fatalf("registration %s", reg.raw)
	}

	signed, err := trust.PoPFor(w.stack.Registry.RegistryID(), uuid.MustParse(id), "api-bank/institution_admin/v1",
		signing.PurposeInstitutionAdmin, pub, "dev", nonce)
	if err != nil {
		t.Fatal(err)
	}
	proof := governor.post("/api/v1/admin/institutions/"+id+"/verification", map[string]any{
		"nonce": nonce, "signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(admin, signed)),
	}).must(t, http.StatusOK)
	if proof.str("state") != "PENDING_VERIFICATION" {
		t.Fatalf("after the proof: %s", proof.raw)
	}
	approved := governor.post("/api/v1/admin/institutions/"+id+"/activate", map[string]any{"can_issue": true, "can_rely": false}).
		must(t, http.StatusOK)
	if approved.str("state") != "ACTIVE" || approved.body["can_issue"] != true || approved.body["can_rely"] != false {
		t.Fatalf("after approval: %s", approved.raw)
	}

	// Any institution reads the registry — here, the world's onboarding key —
	// and learns the institution from the log itself: there is no per-institution
	// read, so nothing here enumerates institutions outside the signed log.
	registryID, entries := entriesFromAPI(t, w.onboarding)
	keys, err := trust.KeysFromLog(registryID, entries, w.stack.Roots)
	if err != nil {
		t.Fatalf("root certifications from the API: %v", err)
	}
	if err := trust.VerifyEntries(registryID, trust.Genesis(), entries, keys); err != nil {
		t.Fatalf("the registry does not verify from the API's data: %v", err)
	}
	projected, err := trust.ProjectInstitutions(entries)
	if err != nil {
		t.Fatal(err)
	}
	if p := projected[uuid.MustParse(id)]; string(p.State) != "ACTIVE" || !p.CanIssue || p.CanRely ||
		!bytes.Equal(p.AdminPublicKey, pub) {
		t.Fatalf("the log, read over the API, says %+v", p)
	}

	if _, _, err := w.stack.Registry.IssueCheckpoint(context.Background()); err != nil {
		t.Fatal(err)
	}
	cp := w.onboarding.get("/api/v1/trust/registry/checkpoints/latest").must(t, http.StatusOK)
	if cp.str("registry_id") != registryID || cp.str("signature") == "" {
		t.Fatalf("checkpoint %s", cp.raw)
	}

	for _, step := range []struct{ path, state string }{{"suspend", "SUSPENDED"}, {"reinstate", "ACTIVE"}, {"revoke", "REVOKED"}} {
		res := governor.post("/api/v1/admin/institutions/"+id+"/"+step.path, map[string]any{"reason_code": "API_TEST"}).must(t, http.StatusOK)
		if res.str("state") != step.state {
			t.Fatalf("%s: %s", step.path, res.raw)
		}
	}
	governor.post("/api/v1/admin/institutions/"+id+"/reinstate", map[string]any{"reason_code": "API_TEST"}).
		must(t, http.StatusConflict)
}

// Only the platform tenant's governance principals change the registry: the
// governance role on any other tenant's key, and every other role, grant
// nothing — while reading stays open to everyone.
func TestPlatformRoutesRefuseOtherTenants(t *testing.T) {
	w := newWorld(t)
	rogue := client{t, w.srv, w.stack.Key(t, w.tenant, auth.RoleGovernance)}
	platformReader := client{t, w.srv, w.stack.PlatformKey(t, auth.RoleAuditReader)}
	register := map[string]any{
		"legal_entity_ref": "LEI-ROGUE-" + uuid.NewString()[:8], "display_name": "Rogue", "environment": "dev",
		"admin_key_id": "rogue/v1", "admin_public_key": base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
	}
	if res := rogue.post("/api/v1/admin/institutions", register); res.status != http.StatusForbidden {
		t.Fatalf("a governance key of an institution tenant registered an institution: %d %s", res.status, res.raw)
	}
	if res := platformReader.post("/api/v1/admin/institutions", register); res.status != http.StatusForbidden {
		t.Fatalf("a platform key without the governance role registered an institution: %d %s", res.status, res.raw)
	}
	// An institution's own issuer_admin may attempt a suspension by the rule
	// table (a co-signed self-suspension, later); the platform check refuses it now.
	if res := w.admin.post("/api/v1/admin/institutions/"+uuid.NewString()+"/suspend", map[string]any{"reason_code": "SELF"}); res.status != http.StatusForbidden {
		t.Fatalf("an institution's issuer_admin suspended through the registry: %d %s", res.status, res.raw)
	}
	governor := client{t, w.srv, w.stack.PlatformKey(t, auth.RoleGovernance)}
	governor.post("/api/v1/admin/institutions/"+uuid.NewString()+"/suspend", map[string]any{"reason_code": "API_TEST"}).
		must(t, http.StatusNotFound)
	// The world's own institution is a Phase 1A fixture, never registered: even
	// the platform cannot govern it through a registry that does not know it.
	governor.post("/api/v1/admin/institutions/"+w.tenant.InstitutionID.String()+"/suspend", map[string]any{"reason_code": "API_TEST"}).
		must(t, http.StatusUnprocessableEntity)
	w.auditor.get("/api/v1/trust/registry/entries").must(t, http.StatusOK)
	w.reviewer.get("/api/v1/trust/registry/entries").must(t, http.StatusOK)
}
