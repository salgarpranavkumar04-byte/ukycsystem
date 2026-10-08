package policy

import (
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// Pre-disclosure acceptance (docs/phase-1/04 §15.9, 09 §28.4): the relier's
// own decision, taken before any claim is materialised, on metadata alone —
// which institution verified this person, how the evidence behind it was
// produced, and on what basis. It never sees a claim value, and there is no
// score to see: what Bank A concluded is Bank A's, and Bank B decides for
// itself whether to accept the credential at all.

// Pre-disclosure outcomes. They are never combined with an onboarding outcome;
// severity exists so that an outcome the code does not know is still refused.
const (
	OutcomeAccept Outcome = "ACCEPT"
	OutcomeReject Outcome = "REJECT"
)

// Pre-disclosure rules (§28.4, transfer table).
const (
	RuleTransferGateFailed Rule = "R1_TRANSFER_GATE_FAILED"
	RuleProvenanceRefused  Rule = "R2_PROVENANCE_NOT_ACCEPTED"
	RuleTransferOtherwise  Rule = "R3_OTHERWISE"
)

// ReasonNoRelyingPolicy is an institution asking to rely without a relying
// section. It is a rejection, not a default acceptance: an institution that
// has not said what it accepts accepts nothing.
const ReasonNoRelyingPolicy = "RELYING_POLICY_NOT_CONFIGURED"

// EvidenceBasis is how the credential's own verification was arrived at.
const (
	BasisDirectVerification = "DIRECT_VERIFICATION"
	BasisReliance           = "RELIANCE"
)

// PreDisclosureInput is everything the decision reads. Every field is
// metadata: no claim, no score, nothing about the person.
type PreDisclosureInput struct {
	Purpose string
	// Issuer is the institution that verified the person, and Trusted whether
	// the registry has it ACTIVE and permitted to issue.
	Issuer  uuid.UUID
	Trusted bool
	// EvidenceBasis is the credential's own basis: a verification it did, or
	// reliance on someone else's.
	EvidenceBasis string
	// ProviderClasses are the classes behind the credential's evidence, as its
	// assurance metadata records them.
	ProviderClasses []verification.ProviderClass
	// StatusAge is how old the status list the credential was checked against
	// is; the re-checks at authorization bound it again against the clock.
	StatusAge time.Duration
}

// PreDisclose applies §28.4's transfer table. It is pure.
func (p *Policy) PreDisclose(in PreDisclosureInput) Decision {
	d := Decision{
		Type: TypePreDisclosure, Basis: BasisAutomated, Outcome: OutcomeAccept, Rule: RuleTransferOtherwise,
		PolicyVersion: p.version, PolicyDigest: p.digest,
		GateResults: map[gates.ID]verification.Result{},
	}
	relying, configured := p.Relying()
	if !configured {
		d.Outcome, d.Rule = OutcomeReject, RuleTransferGateFailed
		d.ReasonCodes = []string{ReasonNoRelyingPolicy}
		for _, g := range []gates.ID{gates.IssuerTrust, gates.RelianceBasis, gates.Provenance} {
			d.GateResults[g] = verification.ResultUnknown
		}
		return d
	}

	// HG-ISSUER-TRUST: the registry's word that the issuer may issue, and this
	// institution's own word that it accepts that issuer for this purpose.
	d.GateResults[gates.IssuerTrust] = verification.ResultPass
	if !in.Trusted || !relying.Accepts(in.Purpose, in.Issuer) {
		d.GateResults[gates.IssuerTrust] = verification.ResultFail
		d.ReasonCodes = append(d.ReasonCodes, gates.ReasonIssuerNotAccepted)
	}
	// HG-RELIANCE-BASIS: relying on reliance is not reliance on a verification.
	d.GateResults[gates.RelianceBasis] = verification.ResultPass
	if in.EvidenceBasis == BasisReliance && !relying.AcceptRelianceBasis {
		d.GateResults[gates.RelianceBasis] = verification.ResultFail
		d.ReasonCodes = append(d.ReasonCodes, gates.ReasonRelianceBasisNotAccepted)
	}
	// HG-PROV: what kind of provider stands behind the evidence.
	d.GateResults[gates.Provenance] = verification.ResultPass
	for _, class := range in.ProviderClasses {
		if !relying.AllowsClass(class) {
			d.GateResults[gates.Provenance] = verification.ResultFail
			d.ReasonCodes = append(d.ReasonCodes, gates.ReasonProvenanceNotAccepted)
			break
		}
	}
	if len(in.ProviderClasses) == 0 {
		// A credential that says nothing about what produced its evidence is
		// not acceptable for saying nothing.
		d.GateResults[gates.Provenance] = verification.ResultUnknown
		d.ReasonCodes = append(d.ReasonCodes, gates.ReasonProvenanceNotAccepted)
	}

	switch {
	case d.GateResults[gates.IssuerTrust] == verification.ResultFail ||
		d.GateResults[gates.RelianceBasis] == verification.ResultFail:
		d.Outcome, d.Rule = OutcomeReject, RuleTransferGateFailed
	case d.GateResults[gates.Provenance] != verification.ResultPass:
		d.Outcome, d.Rule = OutcomeReject, RuleProvenanceRefused
	}
	return d
}
