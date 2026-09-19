package api_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/testenv"
)

// apiBank is an institution registered through the registry over the API, and
// its issuer_admin's API key.
type apiBank struct {
	id      string
	tenant  uuid.UUID
	adminID string
	admin   ed25519.PrivateKey
	c       client
}

func newAPIBank(t *testing.T, w *world, governor client, name string) *apiBank {
	t.Helper()
	pub, admin, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	adminID := "bank-" + uuid.NewString()[:8] + ".institution_admin.v1"
	reg := governor.post("/api/v1/admin/institutions", map[string]any{
		"legal_entity_ref": "LEI-" + uuid.NewString()[:8], "display_name": name, "environment": "dev",
		"admin_key_id": adminID, "admin_public_key": base64.RawURLEncoding.EncodeToString(pub), "can_issue": true,
	}).must(t, http.StatusCreated)
	id := reg.str("institution_id")
	signed, err := trust.PoPFor(w.stack.Registry.RegistryID(), uuid.MustParse(id), adminID, signing.PurposeInstitutionAdmin, pub, "dev", reg.str("nonce"))
	if err != nil {
		t.Fatal(err)
	}
	governor.post("/api/v1/admin/institutions/"+id+"/verification", map[string]any{
		"nonce": reg.str("nonce"), "signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(admin, signed)),
	}).must(t, http.StatusOK)
	governor.post("/api/v1/admin/institutions/"+id+"/activate", map[string]any{"can_issue": true, "can_rely": false}).must(t, http.StatusOK)
	tenant := uuid.MustParse(reg.str("tenant_id"))
	return &apiBank{id: id, tenant: tenant, adminID: adminID, admin: admin,
		c: client{t, w.srv, w.stack.Key(t, testenv.Tenant{ID: tenant}, auth.RoleIssuerAdmin)}}
}

type apiKey struct {
	id      string
	private ed25519.PrivateKey
}

func (b *apiBank) newKey(t *testing.T, purpose string, version int) apiKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return apiKey{id: fmt.Sprintf("%s.%s.v%d", b.id, purpose, version), private: priv}
}

// registration builds a key registration the way an institution does: a
// nonce from the registry, then the record signed by the new key, the admin
// key and, on a rotation, the key it replaces.
func (b *apiBank) registration(t *testing.T, registryID string, k apiKey, purpose string, prev *apiKey) map[string]any {
	t.Helper()
	previous := ""
	if prev != nil {
		previous = prev.id
	}
	return b.registrationOf(t, registryID, k, purpose, previous, prev)
}

// registrationOf names previous, and has continuity sign when it is not nil.
func (b *apiBank) registrationOf(t *testing.T, registryID string, k apiKey, purpose, previous string, continuity *apiKey) map[string]any {
	t.Helper()
	nonce := b.c.post("/api/v1/trust/registry/nonces", nil).must(t, http.StatusCreated).str("nonce")
	r := trust.KeyRecord{
		RegistryID: registryID, InstitutionID: b.id, KeyID: k.id, Purpose: purpose, Alg: "Ed25519",
		PublicKey: base64.RawURLEncoding.EncodeToString(k.private.Public().(ed25519.PublicKey)), Environment: "dev",
		ValidUntil: time.Now().Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339), RegistryNonce: nonce, PreviousKeyID: previous,
	}
	pop, err := r.PoP()
	if err != nil {
		t.Fatal(err)
	}
	cosign, err := r.Cosign(b.adminID)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"record": map[string]any{
			"registry_id": r.RegistryID, "institution_id": r.InstitutionID, "key_id": r.KeyID, "purpose": r.Purpose,
			"alg": r.Alg, "public_key": r.PublicKey, "environment": r.Environment, "previous_key_id": r.PreviousKeyID,
			"valid_until": r.ValidUntil, "registry_nonce": r.RegistryNonce,
		},
		"pop_signature":   base64.RawURLEncoding.EncodeToString(ed25519.Sign(k.private, pop)),
		"admin_signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(b.admin, cosign)),
	}
	if continuity != nil {
		cont, err := r.Continuity()
		if err != nil {
			t.Fatal(err)
		}
		body["continuity_signature"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(continuity.private, cont))
	}
	return body
}

// revocation is the admin key's co-signed revocation of one of the bank's keys.
func (b *apiBank) revocation(t *testing.T, registryID, keyID, reason string) map[string]any {
	t.Helper()
	signed, err := trust.RevocationRecord{RegistryID: registryID, InstitutionID: b.id, KeyID: keyID, RevocationReason: reason}.Cosign(b.adminID)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"revocation_reason": reason, "admin_signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(b.admin, signed))}
}

// registeredKeyOverAPI is a key some registry bank registered: an object that
// belongs to a tenant other than the world's.
func registeredKeyOverAPI(t *testing.T, w *world) string {
	t.Helper()
	governor := client{t, w.srv, w.stack.PlatformKey(t, auth.RoleGovernance)}
	b := newAPIBank(t, w, governor, "Owner Bank")
	k := b.newKey(t, "credential_signing", 1)
	b.c.post("/api/v1/trust/key-registrations", b.registration(t, w.stack.Registry.RegistryID(), k, "credential_signing", nil)).
		must(t, http.StatusCreated)
	return k.id
}

// An institution registered through the registry manages its own keys over
// the API — registration, a rotation with a continuity signature, a co-signed
// revocation — governance activates and declares a compromise, and any other
// tenant reads the keys and re-verifies all of it from the registry's entries.
func TestAnInstitutionManagesItsKeysOverTheAPI(t *testing.T) {
	w := newWorld(t)
	governor := client{t, w.srv, w.stack.PlatformKey(t, auth.RoleGovernance)}
	registry := w.stack.Registry.RegistryID()
	b := newAPIBank(t, w, governor, "Key Bank")

	v1 := b.newKey(t, "credential_signing", 1)
	got := b.c.post("/api/v1/trust/key-registrations", b.registration(t, registry, v1, "credential_signing", nil)).must(t, http.StatusCreated)
	if got.str("state") != "REGISTERED" || got.str("key_id") != v1.id {
		t.Fatalf("registration: %s", got.raw)
	}
	governor.post("/api/v1/admin/trust/keys/"+v1.id+"/activate", map[string]any{}).must(t, http.StatusOK)

	v2 := b.newKey(t, "credential_signing", 2)
	b.c.post("/api/v1/trust/key-registrations", b.registration(t, registry, v2, "credential_signing", &v1)).must(t, http.StatusCreated)
	governor.post("/api/v1/admin/trust/keys/"+v2.id+"/activate", map[string]any{"reason_code": "PLANNED_ROTATION"}).must(t, http.StatusOK)

	// Another tenant reads both keys.
	old := w.onboarding.get("/api/v1/trust/keys/"+v1.id).must(t, http.StatusOK)
	if old.str("state") != "RETIRING" || old.str("successor_key_id") != v2.id {
		t.Fatalf("the rotated key: %s", old.raw)
	}
	cur := w.onboarding.get("/api/v1/trust/keys/"+v2.id).must(t, http.StatusOK)
	if cur.str("state") != "ACTIVE" || cur.str("previous_key_id") != v1.id ||
		cur.str("public_key") != base64.RawURLEncoding.EncodeToString(v2.private.Public().(ed25519.PublicKey)) {
		t.Fatalf("the new key: %s", cur.raw)
	}

	revoked := b.c.post("/api/v1/trust/keys/"+v1.id+"/revoke", b.revocation(t, registry, v1.id, "SUPERSEDED")).must(t, http.StatusOK)
	if revoked.str("state") != "REVOKED" || revoked.str("revocation_reason") != "SUPERSEDED" {
		t.Fatalf("after revocation: %s", revoked.raw)
	}
	since := int64(cur.body["registered_log_seq"].(float64))
	compromised := governor.post("/api/v1/admin/trust/keys/"+v2.id+"/compromise", map[string]any{"compromised_since_log_seq": since}).
		must(t, http.StatusOK)
	if compromised.str("state") != "REVOKED" || compromised.str("revocation_reason") != "COMPROMISED" ||
		int64(compromised.body["compromised_since_log_seq"].(float64)) != since {
		t.Fatalf("after the compromise: %s", compromised.raw)
	}

	// Everything above, checked from the registry's own entries by a tenant
	// that trusts only the root it pins.
	registryID, entries := entriesFromAPI(t, w.onboarding)
	keys, err := trust.KeysFromLog(registryID, entries, w.stack.Roots)
	if err != nil {
		t.Fatal(err)
	}
	if err := trust.VerifyEntries(registryID, trust.Genesis(), entries, keys); err != nil {
		t.Fatalf("the registry does not verify from the API: %v", err)
	}
	projected, err := trust.ProjectKeys(entries)
	if err != nil {
		t.Fatalf("the registry does not project from the API: %v", err)
	}
	for _, id := range []string{v1.id, v2.id} {
		view := w.onboarding.get("/api/v1/trust/keys/"+id).must(t, http.StatusOK)
		if p := projected[id]; string(p.State) != view.str("state") || p.RevocationReason != view.str("revocation_reason") {
			t.Fatalf("key %s: the log says %s/%s, the API %s", id, p.State, p.RevocationReason, view.raw)
		}
	}
}

// Keys are managed only by their own institution's issuer_admin, decided on
// only by the platform's governance, and a malformed or unsigned registration
// changes nothing.
func TestKeyRoutesRefuseTheWrongCaller(t *testing.T) {
	w := newWorld(t)
	governor := client{t, w.srv, w.stack.PlatformKey(t, auth.RoleGovernance)}
	registry := w.stack.Registry.RegistryID()
	b := newAPIBank(t, w, governor, "Guarded Bank")
	k := b.newKey(t, "status_signing", 1)
	body := b.registration(t, registry, k, "status_signing", nil)

	// Another role of the same institution may not register keys.
	onboarding := client{t, w.srv, w.stack.Key(t, testenv.Tenant{ID: b.tenant}, auth.RoleOnboarding)}
	if res := onboarding.post("/api/v1/trust/key-registrations", body); res.status != http.StatusForbidden {
		t.Fatalf("an onboarding key registered a signing key: %d %s", res.status, res.raw)
	}
	// An institution outside the registry cannot even get a nonce.
	if res := w.admin.post("/api/v1/trust/registry/nonces", nil); res.status != http.StatusUnprocessableEntity {
		t.Fatalf("a nonce for an institution the registry never recorded: %d %s", res.status, res.raw)
	}
	// Another registry bank replaying this bank's correctly signed request: an
	// institution registers only its own keys, whatever signatures it carries.
	other := newAPIBank(t, w, governor, "Replaying Bank")
	if res := other.c.post("/api/v1/trust/key-registrations", body); res.status != http.StatusUnprocessableEntity {
		t.Fatalf("another institution submitted this bank's registration: %d %s", res.status, res.raw)
	}
	// Without the admin co-signature: refused, nothing appended.
	_, before := entriesFromAPI(t, w.onboarding)
	unsigned := map[string]any{"record": body["record"], "pop_signature": body["pop_signature"], "admin_signature": ""}
	b.c.post("/api/v1/trust/key-registrations", unsigned).must(t, http.StatusUnprocessableEntity)
	if _, after := entriesFromAPI(t, w.onboarding); len(after) != len(before) {
		t.Fatalf("a refused registration appended %d entries", len(after)-len(before))
	}
	b.c.post("/api/v1/trust/key-registrations", body).must(t, http.StatusCreated)

	// Governance decisions are the platform's: the bank's own admin, and a
	// governance role on the bank's tenant, are both refused.
	bankGovernor := client{t, w.srv, w.stack.Key(t, testenv.Tenant{ID: b.tenant}, auth.RoleGovernance)}
	for _, c := range []client{b.c, bankGovernor} {
		for _, path := range []string{"activate", "compromise"} {
			if res := c.post("/api/v1/admin/trust/keys/"+k.id+"/"+path, map[string]any{"compromised_since_log_seq": 1}); res.status != http.StatusForbidden {
				t.Fatalf("%s by a bank principal: %d %s", path, res.status, res.raw)
			}
		}
	}
	if res := governor.post("/api/v1/trust/key-registrations", body); res.status != http.StatusForbidden {
		t.Fatalf("the platform registered an institution's key: %d %s", res.status, res.raw)
	}
	w.reviewer.get("/api/v1/trust/keys/"+uuid.NewString()+".status_signing.v1").must(t, http.StatusNotFound)
	if v := w.reviewer.get("/api/v1/trust/keys/"+k.id).must(t, http.StatusOK); v.str("state") != "REGISTERED" {
		t.Fatalf("the key after the refusals: %s", v.raw)
	}
}

// An institution replaces its admin key over the API — co-signed by the old
// key, activated by governance — and from then on co-signs with the new one.
// It can also suspend itself, co-signed, from the position it read in the
// registry; the same request cannot be replayed once governance reinstates it.
func TestAnInstitutionRotatesItsAdminKeyAndSuspendsItself(t *testing.T) {
	w := newWorld(t)
	governor := client{t, w.srv, w.stack.PlatformKey(t, auth.RoleGovernance)}
	registry := w.stack.Registry.RegistryID()
	b := newAPIBank(t, w, governor, "Admin Rotating Bank")

	next := b.newKey(t, "institution_admin", 2)
	reg := b.c.post("/api/v1/trust/key-registrations", b.registrationOf(t, registry, next, "institution_admin", b.adminID, nil)).
		must(t, http.StatusCreated)
	if reg.str("purpose") != "institution_admin" || reg.str("previous_key_id") != b.adminID {
		t.Fatalf("the admin key registration: %s", reg.raw)
	}
	governor.post("/api/v1/admin/trust/keys/"+next.id+"/activate", map[string]any{}).must(t, http.StatusOK)
	// The old admin key no longer co-signs for the bank.
	v1 := b.newKey(t, "credential_signing", 1)
	b.c.post("/api/v1/trust/key-registrations", b.registration(t, registry, v1, "credential_signing", nil)).
		must(t, http.StatusUnprocessableEntity)
	b.adminID, b.admin = next.id, next.private
	b.c.post("/api/v1/trust/key-registrations", b.registration(t, registry, v1, "credential_signing", nil)).must(t, http.StatusCreated)

	_, entries := entriesFromAPI(t, w.onboarding)
	projected, err := trust.ProjectInstitutions(entries)
	if err != nil {
		t.Fatal(err)
	}
	if got := projected[uuid.MustParse(b.id)]; got.AdminKeyID != next.id {
		t.Fatalf("the log says the admin key is %s", got.AdminKeyID)
	}
	rec := trust.SuspensionRecord{RegistryID: registry, InstitutionID: b.id, ReasonCode: "SUSPECTED_KEY_MISUSE",
		AfterLogSeq: projected[uuid.MustParse(b.id)].LastLogSeq}
	signed, err := rec.Cosign(b.adminID)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"reason_code": rec.ReasonCode, "after_log_seq": rec.AfterLogSeq,
		"admin_signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(b.admin, signed))}
	if res := governor.post("/api/v1/trust/suspensions", body); res.status != http.StatusForbidden {
		t.Fatalf("the platform suspending as an institution: %d %s", res.status, res.raw)
	}
	if res := b.c.post("/api/v1/trust/suspensions", body).must(t, http.StatusOK); res.str("state") != "SUSPENDED" {
		t.Fatalf("after suspending itself: %s", res.raw)
	}
	governor.post("/api/v1/admin/institutions/"+b.id+"/reinstate", map[string]any{"reason_code": "INVESTIGATION_CLOSED"}).must(t, http.StatusOK)
	if res := b.c.post("/api/v1/trust/suspensions", body); res.status != http.StatusUnprocessableEntity || !strings.Contains(string(res.raw), trust.ReasonStaleRequest) {
		t.Fatalf("the same request replayed after reinstatement: %d %s", res.status, res.raw)
	}
}
