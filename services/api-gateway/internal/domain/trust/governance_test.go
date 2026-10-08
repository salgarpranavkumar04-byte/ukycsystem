package trust_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/institution"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// bank is an institution's side: its agent, holding its institution_admin key.
type bank struct {
	id    uuid.UUID
	admin *signing.LocalSigner
	agent *agent.Agent
}

func newBank(t *testing.T, id uuid.UUID) *bank {
	t.Helper()
	admin := key(t, id.String()+".institution_admin.v1", signing.PurposeInstitutionAdmin)
	log, err := agent.OpenSigningLog(filepath.Join(t.TempDir(), "signing-log.jsonl"))
	must(t, err)
	a, err := agent.New(agent.Config{Mode: agent.ModeInstitution, InstitutionID: id.String(), Environment: "dev", PerMinute: 100, PerDay: 1000},
		[]agent.Key{admin}, log)
	must(t, err)
	return &bank{id: id, admin: admin, agent: a}
}

func key(t *testing.T, id string, purpose signing.Purpose) *signing.LocalSigner {
	t.Helper()
	s := newSigner(t, id)
	k, err := signing.NewLocalSigner(id, purpose, privateOf(t, s))
	must(t, err)
	return k
}

// prove has the bank's agent sign the proof of possession for its admin key.
func (b *bank) prove(t *testing.T, registryID, nonce string) []byte {
	t.Helper()
	signed, err := trust.PoPFor(registryID, b.id, b.admin.KeyID(), signing.PurposeInstitutionAdmin, b.admin.PublicKey(), "dev", nonce)
	must(t, err)
	resp, err := b.agent.Sign(agent.SignRequest{SigningObject: base64.RawURLEncoding.EncodeToString(signed),
		Authorization: agent.Authorization{JobID: "pop", RequestID: uuid.NewString(), RequestedBy: "bank-admin"}})
	must(t, err)
	sig, err := base64.RawURLEncoding.DecodeString(resp.Signature)
	must(t, err)
	return sig
}

const gov = "prin_governance-test"

func (e *env) governance(t *testing.T) (*trust.Log, *trust.Governance) {
	t.Helper()
	l := e.registry(t)
	g, err := trust.NewGovernance(l)
	must(t, err)
	return l, g
}

// register records an institution; the bank's agent is built after, for the
// institution id governance assigns.
func register(t *testing.T, g *trust.Governance, name string) (trust.Registration, *bank) {
	t.Helper()
	// The admin key exists before registration: the institution brings it.
	pending := newBank(t, uuid.New())
	reg, err := g.Register(context.Background(), trust.RegisterRequest{
		LegalEntityRef: "LEI-" + name + "-" + uuid.NewString()[:8], DisplayName: name, Environment: "dev",
		AdminKeyID: pending.admin.KeyID(), AdminPublicKey: pending.admin.PublicKey(), CanIssue: true, CanRely: true,
		Principal: gov, CommandID: uuid.NewString(),
	})
	must(t, err)
	// The same key, now held by the agent configured for the assigned institution.
	b := &bank{id: reg.InstitutionID, admin: pending.admin}
	log, err := agent.OpenSigningLog(filepath.Join(t.TempDir(), "signing-log.jsonl"))
	must(t, err)
	b.agent, err = agent.New(agent.Config{Mode: agent.ModeInstitution, InstitutionID: reg.InstitutionID.String(), Environment: "dev", PerMinute: 100, PerDay: 1000},
		[]agent.Key{pending.admin}, log)
	must(t, err)
	return reg, b
}

func decision(id uuid.UUID, reason string) trust.DecisionRequest {
	return trust.DecisionRequest{InstitutionID: id, ReasonCode: reason, Principal: gov, CommandID: uuid.NewString()}
}

func (e *env) institutionRow(t *testing.T, id uuid.UUID) trust.InstitutionRow {
	t.Helper()
	v, _, err := trust.LoadInstitution(context.Background(), e.pool, id)
	must(t, err)
	return v
}

// The whole path: registered, proven, approved — each step a verified registry
// entry, and the institutions table exactly what the log says.
func TestAnInstitutionIsRegisteredProvenAndApproved(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	reg, b := register(t, g, "Bank A")
	if reg.Nonce == "" || reg.LogSeq < 2 {
		t.Fatalf("registration %+v", reg)
	}
	if v := e.institutionRow(t, reg.InstitutionID); v.State != institution.StateRegistered || v.CanIssue || v.CanRely {
		t.Fatalf("after registration: %+v", v)
	}

	must(t, g.SubmitAdminProof(ctx, trust.AdminProofRequest{InstitutionID: reg.InstitutionID, Nonce: reg.Nonce,
		Signature: b.prove(t, l.RegistryID(), reg.Nonce), Principal: gov, CommandID: uuid.NewString()}))
	if v := e.institutionRow(t, reg.InstitutionID); v.State != institution.StatePendingVerification {
		t.Fatalf("after the proof: %s", v.State)
	}
	req := decision(reg.InstitutionID, "DUE_DILIGENCE_COMPLETE")
	req.CanIssue, req.CanRely = true, false
	must(t, g.Approve(ctx, req))

	row := e.institutionRow(t, reg.InstitutionID)
	if row.State != institution.StateActive || !row.CanIssue || row.CanRely {
		t.Fatalf("after approval: %+v", row)
	}
	entries := e.entries(t, l)
	must(t, e.verify(t, l, entries))
	projected, err := trust.ProjectInstitutions(entries)
	must(t, err)
	got := projected[reg.InstitutionID]
	if got.State != row.State || got.CanIssue != row.CanIssue || got.CanRely != row.CanRely ||
		got.LastLogSeq != row.LastLogSeq || got.RegisteredLogSeq != row.RegisteredLogSeq || got.AdminKeyID != row.AdminKeyID {
		t.Fatalf("the log says %+v, the table %+v", got, row)
	}
}

// The admin key must prove itself over a nonce it has not used before, issued
// for its own institution.
func TestTheAdminKeyMustProveItself(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	reg, b := register(t, g, "Bank B")
	other, otherBank := register(t, g, "Bank C")

	proof := func(id uuid.UUID, nonce string, sig []byte) error {
		return g.SubmitAdminProof(ctx, trust.AdminProofRequest{InstitutionID: id, Nonce: nonce, Signature: sig, Principal: gov, CommandID: uuid.NewString()})
	}
	// A signature by some other key.
	impostor := newBank(t, reg.InstitutionID)
	forged, err := trust.PoPFor(l.RegistryID(), reg.InstitutionID, b.admin.KeyID(), signing.PurposeInstitutionAdmin, b.admin.PublicKey(), "dev", reg.Nonce)
	must(t, err)
	sig, err := impostor.admin.Sign(forged)
	must(t, err)
	if err := proof(reg.InstitutionID, reg.Nonce, sig); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("a signature by another key: %v", err)
	}
	// Another institution's nonce, properly signed by this admin key.
	if err := proof(reg.InstitutionID, other.Nonce, b.prove(t, l.RegistryID(), other.Nonce)); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("another institution's nonce: %v", err)
	}
	// The real proof, then the same proof again. The second is refused twice
	// over — the institution has moved on, and the nonce is spent — so the
	// nonce's own state is checked directly.
	must(t, proof(reg.InstitutionID, reg.Nonce, b.prove(t, l.RegistryID(), reg.Nonce)))
	var state string
	must(t, e.pool.QueryRow(ctx, `SELECT state FROM registry_nonces WHERE institution_id = $1`, reg.InstitutionID).Scan(&state))
	if state != string(trust.NonceRedeemed) {
		t.Fatalf("the nonce is %s after its proof, want REDEEMED", state)
	}
	if err := proof(reg.InstitutionID, reg.Nonce, b.prove(t, l.RegistryID(), reg.Nonce)); err == nil {
		t.Fatal("a used nonce proved possession a second time")
	}
	// An expired nonce.
	_, err = e.pool.Exec(ctx, `UPDATE registry_nonces SET expires_at = now() - interval '1 second' WHERE institution_id = $1`, other.InstitutionID)
	must(t, err)
	if err := proof(other.InstitutionID, other.Nonce, otherBank.prove(t, l.RegistryID(), other.Nonce)); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("an expired nonce: %v", err)
	}
	if v := e.institutionRow(t, other.InstitutionID); v.State != institution.StateRegistered {
		t.Fatalf("a refused proof moved the institution to %s", v.State)
	}
}

// Suspension, reinstatement and revocation are entries too, and the projection
// keeps agreeing with the table; the state machine still refuses what it
// always refused.
func TestTheInstitutionLifecycleIsTheLog(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	reg, b := register(t, g, "Bank D")
	must(t, g.SubmitAdminProof(ctx, trust.AdminProofRequest{InstitutionID: reg.InstitutionID, Nonce: reg.Nonce,
		Signature: b.prove(t, l.RegistryID(), reg.Nonce), Principal: gov, CommandID: uuid.NewString()}))
	approve := decision(reg.InstitutionID, "DUE_DILIGENCE_COMPLETE")
	approve.CanIssue, approve.CanRely = true, true
	must(t, g.Approve(ctx, approve))

	if err := g.Approve(ctx, approve); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("approving an active institution: %v", err)
	}
	must(t, g.Suspend(ctx, decision(reg.InstitutionID, "INVESTIGATION")))
	must(t, g.Reinstate(ctx, decision(reg.InstitutionID, "INVESTIGATION_CLOSED")))
	must(t, g.Revoke(ctx, decision(reg.InstitutionID, "FRAUD_CONFIRMED")))
	if err := g.Reinstate(ctx, decision(reg.InstitutionID, "MISTAKE")); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("reinstating a revoked institution: %v", err)
	}
	if err := g.Suspend(ctx, decision(reg.InstitutionID, "lower case")); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("a malformed reason code: %v", err)
	}

	row := e.institutionRow(t, reg.InstitutionID)
	entries := e.entries(t, l)
	must(t, e.verify(t, l, entries))
	projected, err := trust.ProjectInstitutions(entries)
	must(t, err)
	got := projected[reg.InstitutionID]
	if row.State != institution.StateRevoked || row.CanIssue || row.CanRely ||
		got.State != row.State || got.CanIssue || got.CanRely || got.LastLogSeq != row.LastLogSeq {
		t.Fatalf("the log says %+v, the table %+v", got, row)
	}
}

func TestALegalEntityIsRegisteredOnce(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	_, g := e.governance(t)
	b := newBank(t, uuid.New())
	req := trust.RegisterRequest{LegalEntityRef: "LEI-ONCE-" + uuid.NewString()[:8], DisplayName: "Once", Environment: "dev",
		AdminKeyID: b.admin.KeyID(), AdminPublicKey: b.admin.PublicKey(), Principal: gov, CommandID: uuid.NewString()}
	first, err := g.Register(ctx, req)
	must(t, err)

	replay, err := g.Register(ctx, req)
	must(t, err)
	if !replay.Replayed || replay.InstitutionID != first.InstitutionID || replay.LogSeq != first.LogSeq {
		t.Fatalf("the same command twice: %+v then %+v", first, replay)
	}
	req.CommandID = uuid.NewString()
	req.AdminKeyID, req.AdminPublicKey = "other."+req.AdminKeyID, newBank(t, uuid.New()).admin.PublicKey()
	if _, err := g.Register(ctx, req); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("the same legal entity under a new command: %v", err)
	}
	var registered int
	must(t, e.pool.QueryRow(ctx, `SELECT count(*) FROM registry_entries WHERE entry_type = 'INSTITUTION_REGISTERED' AND body->>'institution_id' = $1`,
		first.InstitutionID.String()).Scan(&registered))
	if registered != 1 {
		t.Fatalf("%d registrations in the log for one institution", registered)
	}
}

// Governance acts only on institutions whose history is in its registry.
func TestGovernanceRefusesAnInstitutionOutsideItsRegistry(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	_, g := e.governance(t)
	tenant, inst := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	_, err := e.pool.Exec(ctx, `INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','fixture')`, tenant)
	must(t, err)
	_, err = e.pool.Exec(ctx, `INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		VALUES ($1,$2,$3,'Fixture','ACTIVE','dev')`, inst, tenant, "LEI-FIX-"+inst.String())
	must(t, err)
	if err := g.Suspend(ctx, decision(inst, "INVESTIGATION")); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("suspending an institution the registry never recorded: %v", err)
	}

	_, other := e.governance(t)
	reg, _ := register(t, other, "Elsewhere")
	if err := g.Suspend(ctx, decision(reg.InstitutionID, "INVESTIGATION")); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("suspending another registry's institution: %v", err)
	}
}

// A log whose transitions do not follow from each other is refused, not
// projected.
func TestTheProjectionRefusesAnInconsistentLog(t *testing.T) {
	e := newEnv(t)
	l, g := e.governance(t)
	reg, _ := register(t, g, "Bank E")
	entries := e.entries(t, l)
	jump := trust.Entry{RegistryID: l.RegistryID(), LogSeq: int64(len(entries) + 1), Type: trust.EntryInstitutionStatusChanged,
		Body: []byte(`{"institution_id":"` + reg.InstitutionID.String() + `","from":"ACTIVE","to":"SUSPENDED","reason_code":"X","decided_by":"p"}`)}
	if _, err := trust.ProjectInstitutions(append(entries, jump)); err == nil {
		t.Fatal("a status change from a state the institution was never in was projected")
	}
}

// §30.1: an institution may suspend itself, on its admin key's co-signature —
// a bank that suspects its keys are misused stops itself at once. The request
// names the institution's latest registry position, so it cannot be replayed
// after governance reinstates the bank.
func TestAnInstitutionSuspendsItself(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Cautious Bank")
	other := activeBank(t, l, g, "Other Cautious Bank")
	rec := trust.SuspensionRecord{RegistryID: l.RegistryID(), InstitutionID: b.id.String(), ReasonCode: "SUSPECTED_KEY_MISUSE",
		AfterLogSeq: e.institutionRow(t, b.id).LastLogSeq}
	signed, err := rec.Cosign(b.admin.KeyID())
	must(t, err)
	suspend := func(r trust.SuspensionRecord, sig []byte) error {
		return g.SuspendSelf(ctx, trust.SelfSuspensionRequest{Record: r, AdminSignature: sig, InstitutionID: b.id,
			Principal: "prin_bank-admin", CommandID: uuid.NewString()})
	}
	byOther, err := other.admin.Sign(signed)
	must(t, err)
	if err := suspend(rec, byOther); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("a suspension co-signed by another bank's admin key: %v", err)
	}
	stale := rec
	stale.AfterLogSeq--
	staleSigned, err := stale.Cosign(b.admin.KeyID())
	must(t, err)
	if err := suspend(stale, b.cosign(t, staleSigned)); !strings.Contains(fmt.Sprint(err), trust.ReasonStaleRequest) {
		t.Fatalf("a suspension naming a past position: %v", err)
	}
	sig := b.cosign(t, signed)
	must(t, suspend(rec, sig))
	if v := e.institutionRow(t, b.id); v.State != institution.StateSuspended {
		t.Fatalf("after its own suspension the bank is %s", v.State)
	}
	must(t, g.Reinstate(ctx, decision(b.id, "INVESTIGATION_CLOSED")))
	if err := suspend(rec, sig); !strings.Contains(fmt.Sprint(err), trust.ReasonStaleRequest) {
		t.Fatalf("the same signed request replayed after reinstatement: %v", err)
	}

	entries := e.entries(t, l)
	projected, err := trust.ProjectInstitutions(entries)
	must(t, err)
	if row := e.institutionRow(t, b.id); projected[b.id].State != row.State || projected[b.id].LastLogSeq != row.LastLogSeq {
		t.Fatalf("the log says %+v, the table %+v", projected[b.id], row)
	}
	// A self-suspension in the log with a signature the admin key did not make
	// does not project.
	forged := trust.InstitutionStatusChangedBody{InstitutionID: other.id.String(), From: "ACTIVE", To: "SUSPENDED",
		ReasonCode: "FORGED", DecidedBy: "prin_operator", InitiatedBy: trust.InitiatedByInstitution,
		AfterLogSeq: e.institutionRow(t, other.id).LastLogSeq, AdminKeyID: other.admin.KeyID(), AdminSignature: b64(byOther)}
	raw, err := json.Marshal(forged)
	must(t, err)
	if _, err := trust.Project(append(entries, trust.Entry{RegistryID: l.RegistryID(), LogSeq: int64(len(entries) + 1),
		Type: trust.EntryInstitutionStatusChanged, Body: raw})); err == nil || !strings.Contains(err.Error(), "suspension co-signature") {
		t.Fatalf("a forged self-suspension: %v", err)
	}
}
