// Package reconcile compares what a signing agent says it signed with what the
// trust registry holds (docs/phase-1/06-signatures-trust-registry-keys.md
// §20.3, §21.4 and the Key Compromise Procedure; T-SIG-15).
//
// Neither side is trusted to speak for the other. An agent records every
// signature in a hash-chained log before releasing it, so a signature in the
// registry that the agent never logged was made with its key somewhere else —
// a key-compromise indicator. A signature the agent logged that never reached
// the registry is either a unit that failed after signing or a signature used
// for something else; either way someone should look.
//
// A trust agent is reconciled against the registry's entries, checkpoints and
// issuance receipts; an institution's agent against its co-signatures, the
// credentials logged in its name and the status lists anchored in its name.
package reconcile

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
)

// Kind is what a finding says.
type Kind string

// Kinds of finding.
const (
	// RecordWithoutSignature: the registry holds a signature the agent never
	// logged. Its key was used outside the agent.
	RecordWithoutSignature Kind = "RECORD_WITHOUT_SIGNATURE"
	// SignatureWithoutRecord: the agent logged a signature the registry does
	// not hold — a unit that failed after signing, or a signature used for
	// something else.
	SignatureWithoutRecord Kind = "SIGNATURE_WITHOUT_RECORD"
	// UninitiatedKeyRegistration is the §21.4 monitoring rule: a key registered
	// in the institution's name whose admin co-signature its own agent never
	// made.
	UninitiatedKeyRegistration Kind = "UNINITIATED_KEY_REGISTRATION"
	// UninitiatedKeyActivation: a key activated in the institution's name that
	// the institution never registered.
	UninitiatedKeyActivation Kind = "UNINITIATED_KEY_ACTIVATION"
	// UninitiatedKeyRevocation: an institution-initiated revocation whose
	// co-signature its agent never made.
	UninitiatedKeyRevocation Kind = "UNINITIATED_KEY_REVOCATION"
	// UninitiatedSuspension: a suspension in the institution's own name whose
	// co-signature its agent never made.
	UninitiatedSuspension Kind = "UNINITIATED_SUSPENSION"
	// ReceiptWithoutSignature: a credential logged in the institution's name
	// whose signature its agent never made — its credential key signed
	// outside it (§20.3).
	ReceiptWithoutSignature Kind = "RECEIPT_WITHOUT_SIGNATURE"
	// SignatureWithoutReceipt: a credential the agent signed that was never
	// logged. An issuance that failed after signing leaves one, and the issuer
	// knows it as an orphan; any other is unexplained.
	SignatureWithoutReceipt Kind = "SIGNATURE_WITHOUT_RECEIPT"
	// ListWithoutSignature: a status list anchored in the institution's name
	// that its agent never signed.
	ListWithoutSignature Kind = "STATUS_LIST_WITHOUT_SIGNATURE"
)

// Severity is how urgently a finding needs a person.
type Severity string

// Severities.
const (
	// Critical findings mean a key was used, or the institution was acted for,
	// without its agent: start the Key Compromise Procedure.
	Critical Severity = "CRITICAL"
	// Warning findings have innocent explanations as well as guilty ones.
	Warning Severity = "WARNING"
)

// Finding is one mismatch. It names digests and positions, never objects.
type Finding struct {
	Kind     Kind
	Severity Severity
	Ctx      string
	// ObjectHash is the base64url SHA-256 of the signed object.
	ObjectHash string
	KeyID      string
	// LogSeq is the registry position concerned, when there is one.
	LogSeq int64
	// AgentCounter is the signing-log line concerned, when there is one.
	AgentCounter int64
	Detail       string
}

// ID identifies a finding across runs, so it is reported once.
func (f Finding) ID() string {
	return fmt.Sprintf("%s:%s:%d:%d", f.Kind, f.ObjectHash, f.LogSeq, f.AgentCounter)
}

// Report is one reconciliation's result.
type Report struct {
	Findings []Finding
	// Compared counts the registry signatures and log lines examined.
	Compared int
}

// Critical returns the findings that need the compromise procedure.
func (r Report) Critical() []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if f.Severity == Critical {
			out = append(out, f)
		}
	}
	return out
}

// Snapshot is what a reconciliation compares. Read the registry first and the
// signing log second: an agent logs every signature before releasing it, so
// any signature in the registry snapshot is already in a log read afterwards.
// A log line from shortly before the registry read may belong to an append
// still committing; lines within Settle of RegistryReadAt are not judged.
type Snapshot struct {
	Entries        []trust.Entry
	Checkpoints    []trust.Checkpoint
	Receipts       []trust.StoredReceipt
	RegistryReadAt time.Time
	Log            []agent.LogRecord
	Settle         time.Duration
	// Orphans are the institution's own record of credential signatures made
	// for issuances that then failed (issuance_jobs.orphan_signature_digest),
	// base64url. Reconciling an institution, a signature without a receipt that
	// is one of these is expected; any other is not.
	Orphans []string
}

// DefaultSettle comfortably exceeds the registry's signing deadline.
const DefaultSettle = time.Minute

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// settled reports whether a log line is old enough to judge.
func (s Snapshot) settled(r agent.LogRecord) bool {
	at, err := time.Parse(time.RFC3339Nano, r.Time)
	return err == nil && !at.After(s.RegistryReadAt.Add(-s.Settle))
}

func sorted(fs []Finding) []Finding {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].LogSeq != fs[j].LogSeq {
			return fs[i].LogSeq < fs[j].LogSeq
		}
		return fs[i].AgentCounter < fs[j].AgentCounter
	})
	return fs
}

// TrustAgent reconciles a trust agent's log with the registry objects it signs:
// entries, checkpoints and issuance receipts. A deployment signs its registry through one trust
// agent, so every registry signature — whichever key made it, whether or not
// the agent still holds that key — must be in that agent's log. Judging only
// the keys the log names would let a truncated log shrink the check to
// nothing.
func TrustAgent(s Snapshot) Report {
	registryCtx := map[string]bool{
		string(signing.CtxRegistryEntry): true, string(signing.CtxRegistryCheckpoint): true, string(signing.CtxIssuanceReceipt): true,
	}
	logged := map[string]agent.LogRecord{}
	for _, r := range s.Log {
		if registryCtx[r.Ctx] {
			logged[r.ObjectHash] = r
		}
	}
	var out Report
	held := map[string]bool{}
	check := func(ctx signing.Context, signed []byte, keyID string, seq int64, what string) {
		out.Compared++
		h := digestOf(signed)
		held[h] = true
		if _, ok := logged[h]; !ok {
			out.Findings = append(out.Findings, Finding{Kind: RecordWithoutSignature, Severity: Critical, Ctx: string(ctx),
				ObjectHash: h, KeyID: keyID, LogSeq: seq,
				Detail: what + " is signed by " + keyID + ", but the agent never logged that signature"})
		}
	}
	for _, e := range s.Entries {
		check(signing.CtxRegistryEntry, e.SignedBytes, e.SignerKeyID, e.LogSeq, fmt.Sprintf("registry entry %d", e.LogSeq))
	}
	for _, cp := range s.Checkpoints {
		check(signing.CtxRegistryCheckpoint, cp.SignedBytes, cp.SignerKeyID, cp.TreeSize, fmt.Sprintf("registry checkpoint %d", cp.Seq))
	}
	for _, rc := range s.Receipts {
		check(signing.CtxIssuanceReceipt, rc.SignedBytes, rc.SignerKeyID, rc.LogSeq, fmt.Sprintf("the receipt for entry %d", rc.LogSeq))
	}
	for _, r := range s.Log {
		if !registryCtx[r.Ctx] {
			continue
		}
		out.Compared++
		if !held[r.ObjectHash] && s.settled(r) {
			out.Findings = append(out.Findings, Finding{Kind: SignatureWithoutRecord, Severity: Warning, Ctx: r.Ctx,
				ObjectHash: r.ObjectHash, KeyID: r.KeyID, AgentCounter: r.Counter,
				Detail: "the agent signed this " + r.Ctx + " object, and the registry does not hold it"})
		}
	}
	out.Findings = sorted(out.Findings)
	return out
}

// Institution reconciles an institution's own agent log with what the registry
// records in the institution's name — the §21.4 monitoring rule, run by the
// institution: a key registered, activated or revoked for it that its agent
// never co-signed is an alert even though the co-signature should have stopped
// it.
func Institution(s Snapshot, institutionID string) (Report, error) {
	adminKeyID := ""
	for _, e := range s.Entries {
		if e.Type != trust.EntryInstitutionRegistered {
			continue
		}
		var b trust.InstitutionRegisteredBody
		if err := json.Unmarshal(e.Body, &b); err != nil {
			return Report{}, fmt.Errorf("reconcile: entry %d: %w", e.LogSeq, err)
		}
		if b.InstitutionID == institutionID {
			adminKeyID = b.AdminKeyID
		}
	}
	if adminKeyID == "" {
		return Report{}, fmt.Errorf("reconcile: institution %s is not in this registry", institutionID)
	}
	logged := map[string]agent.LogRecord{}
	for _, r := range s.Log {
		logged[r.ObjectHash] = r
	}
	var out Report
	matched := map[string]bool{}
	initiated := map[string]bool{}
	expect := func(signed []byte, err error) (string, bool) {
		if err != nil {
			return "", false
		}
		out.Compared++
		h := digestOf(signed)
		_, ok := logged[h]
		if ok {
			matched[h] = true
		}
		return h, ok
	}
	for _, e := range s.Entries {
		switch e.Type {
		case trust.EntryKeyRegistered:
			var b trust.KeyRegisteredBody
			if err := json.Unmarshal(e.Body, &b); err != nil {
				return Report{}, fmt.Errorf("reconcile: entry %d: %w", e.LogSeq, err)
			}
			r := b.Record
			if r.InstitutionID != institutionID {
				continue
			}
			if h, ok := expect(r.Cosign(b.AdminKeyID)); ok {
				initiated[r.KeyID] = true
			} else {
				out.Findings = append(out.Findings, Finding{Kind: UninitiatedKeyRegistration, Severity: Critical,
					Ctx: string(signing.CtxInstitutionCosign), ObjectHash: h, KeyID: r.KeyID, LogSeq: e.LogSeq,
					Detail: "key " + r.KeyID + " was registered in this institution's name with an admin co-signature its agent never made"})
			}
			if h, ok := expect(r.PoP()); !ok {
				out.Findings = append(out.Findings, Finding{Kind: RecordWithoutSignature, Severity: Warning,
					Ctx: string(signing.CtxKeyRegistrationPoP), ObjectHash: h, KeyID: r.KeyID, LogSeq: e.LogSeq,
					Detail: "key " + r.KeyID + " proved possession outside this agent"})
			}
			if b.ContinuitySignature != "" {
				if h, ok := expect(r.Continuity()); !ok {
					out.Findings = append(out.Findings, Finding{Kind: RecordWithoutSignature, Severity: Critical,
						Ctx: string(signing.CtxKeyContinuity), ObjectHash: h, KeyID: r.PreviousKeyID, LogSeq: e.LogSeq,
						Detail: "key " + r.PreviousKeyID + " vouched for " + r.KeyID + " outside this agent"})
				}
			}
		case trust.EntryCredentialLogged:
			var b trust.CredentialLoggedBody
			if err := json.Unmarshal(e.Body, &b); err != nil {
				return Report{}, fmt.Errorf("reconcile: entry %d: %w", e.LogSeq, err)
			}
			if b.IssuerInstitutionID != institutionID {
				continue
			}
			out.Compared++
			if r, ok := logged[b.CredentialDigest]; ok && r.Ctx == string(signing.CtxCredential) {
				matched[b.CredentialDigest] = true
				continue
			}
			out.Findings = append(out.Findings, Finding{Kind: ReceiptWithoutSignature, Severity: Critical,
				Ctx: string(signing.CtxCredential), ObjectHash: b.CredentialDigest, KeyID: b.KeyID, LogSeq: e.LogSeq,
				Detail: "a credential was logged in this institution's name under " + b.KeyID + ", and its agent never signed it"})
		case trust.EntryStatusListPublished:
			var b trust.StatusListPublishedBody
			if err := json.Unmarshal(e.Body, &b); err != nil {
				return Report{}, fmt.Errorf("reconcile: entry %d: %w", e.LogSeq, err)
			}
			if b.IssuerInstitutionID != institutionID {
				continue
			}
			out.Compared++
			if r, ok := logged[b.ListDigest]; ok && r.Ctx == string(signing.CtxStatusList) {
				matched[b.ListDigest] = true
				continue
			}
			out.Findings = append(out.Findings, Finding{Kind: ListWithoutSignature, Severity: Critical,
				Ctx: string(signing.CtxStatusList), ObjectHash: b.ListDigest, KeyID: b.KeyID, LogSeq: e.LogSeq,
				Detail: "status list " + b.ListID + " was anchored in this institution's name under " + b.KeyID + ", and its agent never signed it"})
		case trust.EntryKeyActivated:
			var b trust.KeyDecisionBody
			if err := json.Unmarshal(e.Body, &b); err != nil {
				return Report{}, fmt.Errorf("reconcile: entry %d: %w", e.LogSeq, err)
			}
			if b.InstitutionID == institutionID && !initiated[b.KeyID] {
				out.Findings = append(out.Findings, Finding{Kind: UninitiatedKeyActivation, Severity: Critical,
					KeyID: b.KeyID, LogSeq: e.LogSeq,
					Detail: "key " + b.KeyID + " was activated in this institution's name; its agent never registered it"})
			}
		case trust.EntryInstitutionStatusChanged:
			var b trust.InstitutionStatusChangedBody
			if err := json.Unmarshal(e.Body, &b); err != nil {
				return Report{}, fmt.Errorf("reconcile: entry %d: %w", e.LogSeq, err)
			}
			if b.InstitutionID != institutionID || b.InitiatedBy != trust.InitiatedByInstitution {
				continue
			}
			record := trust.SuspensionRecord{RegistryID: e.RegistryID, InstitutionID: institutionID, ReasonCode: b.ReasonCode,
				AfterLogSeq: b.AfterLogSeq}
			if h, ok := expect(record.Cosign(b.AdminKeyID)); !ok {
				out.Findings = append(out.Findings, Finding{Kind: UninitiatedSuspension, Severity: Critical,
					Ctx: string(signing.CtxInstitutionCosign), ObjectHash: h, KeyID: b.AdminKeyID, LogSeq: e.LogSeq,
					Detail: "the institution was suspended in its own name with a co-signature its agent never made"})
			}
		case trust.EntryKeyRevoked:
			var b trust.KeyRevokedBody
			if err := json.Unmarshal(e.Body, &b); err != nil {
				return Report{}, fmt.Errorf("reconcile: entry %d: %w", e.LogSeq, err)
			}
			if b.Record.InstitutionID != institutionID || b.InitiatedBy != trust.InitiatedByInstitution {
				continue
			}
			if h, ok := expect(b.Record.Cosign(b.AdminKeyID)); !ok {
				out.Findings = append(out.Findings, Finding{Kind: UninitiatedKeyRevocation, Severity: Critical,
					Ctx: string(signing.CtxInstitutionCosign), ObjectHash: h, KeyID: b.Record.KeyID, LogSeq: e.LogSeq,
					Detail: "key " + b.Record.KeyID + " was revoked in this institution's name with a co-signature its agent never made"})
			}
		}
	}
	for _, r := range s.Log {
		// The admin key's own proof of possession, made once at registration,
		// is not carried in the log (INSTITUTION_STATUS_CHANGED holds no
		// signature); every other line should have landed.
		if matched[r.ObjectHash] || (r.Ctx == string(signing.CtxKeyRegistrationPoP) && r.KeyID == adminKeyID) {
			continue
		}
		out.Compared++
		if !s.settled(r) {
			continue
		}
		if r.Ctx == string(signing.CtxCredential) {
			// T-SIG-15: a credential signature with no receipt is a
			// compromise indicator, unless the issuer knows the failed
			// issuance behind it.
			f := Finding{Kind: SignatureWithoutReceipt, Severity: Critical, Ctx: r.Ctx, ObjectHash: r.ObjectHash, KeyID: r.KeyID,
				AgentCounter: r.Counter, Detail: "the agent signed a credential that was never logged, and no failed issuance explains it"}
			if slices.Contains(s.Orphans, r.ObjectHash) {
				f.Severity, f.Detail = Warning, "the agent signed a credential for an issuance that then failed (a known orphan)"
			}
			out.Findings = append(out.Findings, f)
			continue
		}
		out.Findings = append(out.Findings, Finding{Kind: SignatureWithoutRecord, Severity: Warning, Ctx: r.Ctx,
			ObjectHash: r.ObjectHash, KeyID: r.KeyID, AgentCounter: r.Counter,
			Detail: "the agent signed this " + strings.TrimPrefix(r.Ctx, "ukyc/") + " object, and the registry does not hold it"})
	}
	out.Findings = sorted(out.Findings)
	return out, nil
}
