package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/testenv"
)

// §34.2 E and G, query G5: the holder sees every institution that received this
// credential — they consented to each one — and can say of any resulting link
// that it was not them, which suspends it.
func TestTheHolderSeesTheirOwnConsentsAndChallengesALink(t *testing.T) {
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	person := "holder-history-" + uuid.NewString()[:8]
	delivered := s.Delivered(t, issuer, relier, person)
	s.Retrieve(t, relier, delivered.TransferID)

	srv := s.Server(t)
	rp := client{t, srv, s.Key(t, relier, auth.RoleOnboarding, auth.RoleRelier)}
	created := rp.post("/api/v1/verification-sessions", map[string]any{
		"subtype": "CLAIMS", "transfer_session_id": delivered.TransferID.String(),
	}).must(t, http.StatusCreated)
	s.Drive(t, relier, uuid.MustParse(created.str("session_id")))

	// The holder's own session, as their page holds it after they were verified.
	csrf, err := s.Transfers.CSRFToken(delivered.Holder.Holder)
	if err != nil {
		t.Fatalf("CSRFToken: %v", err)
	}
	holder := holderClient{t: t, srv: srv, cookie: delivered.Holder.Token, csrf: csrf}

	list := holder.get("/api/v1/holder/sessions/current/consents").must(t, http.StatusOK)
	consents, _ := list.body["consents"].([]any)
	// Two permissions were put to this holder: the disclosure they gave, and
	// the standing one they were offered and did not take (18 §G.3). Both are
	// on their own record, and they can tell them apart.
	byType := map[string]map[string]any{}
	for _, c := range consents {
		m, _ := c.(map[string]any)
		typ, _ := m["type"].(string)
		byType[typ] = m
	}
	if len(consents) != 2 || byType["TRANSFER_DISCLOSURE"] == nil || byType["UPDATE_DELIVERY"] == nil {
		t.Fatalf("the holder sees %s", list.raw)
	}
	if byType["UPDATE_DELIVERY"]["state"] != "DENIED" {
		t.Fatalf("the standing permission is %v", byType["UPDATE_DELIVERY"]["state"])
	}
	first := byType["TRANSFER_DISCLOSURE"]
	// The recipient is named as the holder chose it, and the link it produced
	// is theirs to see.
	if first["recipient"] == "" || first["link_id"] == nil || first["link_state"] != "ACTIVE" {
		t.Fatalf("consent %v", first)
	}
	if first["purpose_code"] != "ACCOUNT_OPENING" {
		t.Fatalf("purpose %v", first["purpose_code"])
	}
	// Nothing of the relier's internal records: not its block, not its session.
	if body := string(list.raw); strings.Contains(body, created.str("block_id")) ||
		strings.Contains(body, created.str("session_id")) {
		t.Fatalf("the holder's history names the relier's records: %s", body)
	}

	linkID, _ := first["link_id"].(string)
	holder.post("/api/v1/holder/reliance-challenges", map[string]any{"link_id": linkID}).must(t, http.StatusAccepted)

	// The relier sees its link suspended, with the holder's challenge on it.
	detail := rp.get("/api/v1/reliance-links/"+linkID).must(t, http.StatusOK)
	link, _ := detail.body["link"].(map[string]any)
	if link["state"] != "SUSPENDED" {
		t.Fatalf("after the challenge: %s", detail.raw)
	}
	events, _ := detail.body["events"].([]any)
	last, _ := events[len(events)-1].(map[string]any)
	if last["reason_code"] != "CHALLENGED" || last["actor_kind"] != "HOLDER" {
		t.Fatalf("the history says %v", last)
	}
	// Which holder said so is on the record — the session that was verified,
	// not the platform's word for it. The relier's view does not carry it.
	var actorID string
	if err := s.Pool.QueryRow(t.Context(), `
		SELECT actor_id FROM reliance_link_events WHERE link_id = $1 ORDER BY seq DESC LIMIT 1`,
		uuid.MustParse(linkID)).Scan(&actorID); err != nil {
		t.Fatalf("read the challenge: %v", err)
	}
	if actorID != "holder:"+delivered.Holder.SessionID.String() {
		t.Fatalf("the challenge is recorded as %s", actorID)
	}
	if strings.Contains(string(detail.raw), delivered.Holder.SessionID.String()) {
		t.Fatalf("the relier's view carries the holder's session: %s", detail.raw)
	}

	// A link of someone else's credential is not theirs to challenge.
	elsewhere := s.Delivered(t, issuer, relier, "other-"+uuid.NewString()[:8])
	s.Retrieve(t, relier, elsewhere.TransferID)
	other := rp.post("/api/v1/verification-sessions", map[string]any{
		"subtype": "CLAIMS", "transfer_session_id": elsewhere.TransferID.String(),
	}).must(t, http.StatusCreated)
	s.Drive(t, relier, uuid.MustParse(other.str("session_id")))
	otherLinks := rp.get("/api/v1/reliance-links?block_id="+other.str("block_id")).must(t, http.StatusOK)
	otherLink, _ := otherLinks.body["links"].([]any)[0].(map[string]any)
	holder.post("/api/v1/holder/reliance-challenges", map[string]any{"link_id": otherLink["link_id"]}).
		must(t, http.StatusNotFound)
}
