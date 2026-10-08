// Package policy turns gate results, evidence and a score result into a
// decision, under an institution's versioned configuration
// (docs/phase-1/09-scoring-and-policy-boundaries.md §28).
//
// It does not call providers, compute features or change evidence. Decide is a
// pure function of its input and the policy file; the file's digest is on every
// decision, so any decision can be traced to the exact rules that produced it.
package policy

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/verification"
)

//go:embed policy-v1.schema.json
var schemaV1 []byte

// compiledSchema is compiled once; a schema that does not compile is a build
// defect, not a runtime condition.
var compiledSchema = func() *jsonschema.Schema {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemaV1))
	if err != nil {
		panic(fmt.Sprintf("policy: embedded schema is not JSON: %v", err))
	}
	// Registered under its $id, so validation errors name the schema rather
	// than a path on whichever machine the service happens to run.
	const id = "https://ukyc.local/schemas/policy-v1.schema.json"
	c := jsonschema.NewCompiler()
	if err := c.AddResource(id, doc); err != nil {
		panic(fmt.Sprintf("policy: add schema: %v", err))
	}
	s, err := c.Compile(id)
	if err != nil {
		panic(fmt.Sprintf("policy: compile schema: %v", err))
	}
	return s
}()

// Rule names in the configuration.
const (
	RuleDuplicateBlockFound = "duplicate_block_found"
	RuleSanctionsHit        = "sanctions_hit"
	RuleSanctionsUnknown    = "sanctions_unknown"
)

// ruleEvidence is the check a rule reads. A rule over a check the policy never
// runs could never fire, which is a configuration mistake worth refusing.
var ruleEvidence = map[string]verification.EvidenceType{
	RuleDuplicateBlockFound: verification.EvidenceDuplicateCheck,
	RuleSanctionsHit:        verification.EvidenceSanctionsScreening,
	RuleSanctionsUnknown:    verification.EvidenceSanctionsScreening,
}

// file is the configuration as written.
type file struct {
	PolicyVersion string `yaml:"policy_version"`
	InstitutionID string `yaml:"institution_id"`
	Environment   string `yaml:"environment"`
	Onboarding    struct {
		Initial    contextFile  `yaml:"initial"`
		CDDRefresh *contextFile `yaml:"cdd_refresh"`
	} `yaml:"onboarding"`
	ReuseOnboarding *reuseFile     `yaml:"reuse_onboarding"`
	KYCChange       *changeFile    `yaml:"kyc_change"`
	Issuance        *issuanceFile  `yaml:"issuance"`
	Relying         *relyingFile   `yaml:"relying"`
	Retention       *retentionFile `yaml:"retention"`
}

type reuseFile struct {
	Purposes []string     `yaml:"purposes"`
	Claims   contextFile  `yaml:"claims"`
	LinkOnly *contextFile `yaml:"link_only"`
}

type changeFile struct {
	Types []struct {
		Type   string   `yaml:"type"`
		Claims []string `yaml:"claims"`
	} `yaml:"types"`
	RateLimit *struct {
		Changes int `yaml:"changes"`
		Days    int `yaml:"days"`
	} `yaml:"rate_limit"`
}

type retentionFile struct {
	RetentionPeriodDays   int  `yaml:"retention_period_days"`
	RetainRejected        bool `yaml:"retain_rejected"`
	RejectedRetentionDays int  `yaml:"rejected_retention_days"`
}

type relyingFile struct {
	AcceptedIssuers        map[string][]string `yaml:"accepted_issuers"`
	AllowedProviderClasses []string            `yaml:"allowed_provider_classes"`
	AcceptRelianceBasis    bool                `yaml:"accept_reliance_basis"`
	MaxStatusAgeMinutes    int                 `yaml:"max_status_age_minutes"`
	ChangeClasses          *[]string           `yaml:"change_classes"`
}

// Relying is what an institution accepts when it relies on another's
// credential (04 §15.9). It reads metadata only: which issuer, how the
// evidence behind it was produced, how fresh the status is — never a claim
// value, and never a score, because there is no such thing as a global score.
type Relying struct {
	// AcceptedIssuers maps a purpose to the issuers accepted for it. AnyIssuer
	// accepts every registered issuer; a purpose that is not listed accepts
	// none, so adding a purpose is a deliberate act.
	AcceptedIssuers map[string][]string
	// AllowedProviderClasses are the classes of provider this institution
	// accepts behind the credential's evidence.
	AllowedProviderClasses []verification.ProviderClass
	// AcceptRelianceBasis: whether a credential that itself rests on reliance
	// is accepted. Default no (HG-RELIANCE-BASIS).
	AcceptRelianceBasis bool
	// MaxStatusAge bounds how old the status list behind an acceptance may be.
	MaxStatusAge time.Duration
	// ChangeClasses are the classes of upstream change this institution has
	// subscribed to (18 §G.1). Nil means it has said nothing, and hears about
	// re-issuances; an empty list means it has opted out of them.
	ChangeClasses []string
}

// Subscribes reports whether this institution is told about a class of upstream
// change. A revocation, a suspension and a reinstatement are always delivered:
// a relier may not opt out of being told that what it relied on is no longer
// valid. Only a re-issuance — an offer of a newer credential — is a choice.
func (r Relying) Subscribes(class string) bool {
	if class != "REISSUED" {
		return true
	}
	if r.ChangeClasses == nil {
		return true
	}
	return slices.Contains(r.ChangeClasses, class)
}

// ReusePurposes are the purposes this institution onboards by reuse for
// (§8.5). The second result is false for an institution that has no reuse
// configuration at all, which cannot onboard by reuse.
func (p *Policy) ReusePurposes() ([]string, bool) {
	if p.reusePurposes == nil {
		return nil, false
	}
	return slices.Clone(p.reusePurposes), true
}

// AnyIssuer accepts every registered issuer for a purpose.
const AnyIssuer = "*"

// Accepts reports whether an issuer is accepted for a purpose.
func (r Relying) Accepts(purpose string, issuer uuid.UUID) bool {
	for _, id := range r.AcceptedIssuers[purpose] {
		if id == AnyIssuer || id == issuer.String() {
			return true
		}
	}
	return false
}

// AllowsClass reports whether a provider class is acceptable here.
func (r Relying) AllowsClass(class verification.ProviderClass) bool {
	return slices.Contains(r.AllowedProviderClasses, class)
}

type issuanceFile struct {
	IssueCredential      bool     `yaml:"issue_credential"`
	PortableClaims       []string `yaml:"portable_claims"`
	MaxCredentialAgeDays int      `yaml:"max_credential_age_days"`
	RequireHolderBinding bool     `yaml:"require_holder_binding"`
}

// Issuance is what a policy says about issuing PortableCredentials (04 §14).
type Issuance struct {
	// IssueCredential: a VERIFIED onboarding issues a credential on its own.
	// Without it, credentials are issued when the institution asks (§34.2 C).
	IssueCredential bool
	// PortableClaims are the claims a credential commits to, where the block
	// holds them.
	PortableClaims []string
	// MaxCredentialAge bounds valid_until from valid_from (§14.4).
	MaxCredentialAge time.Duration
	// RequireHolderBinding: no credential without the block's ACTIVE holder
	// biometric reference.
	RequireHolderBinding bool
}

// ClaimSubjectToken is a stand-in fixture's subject, portable in dev only.
const ClaimSubjectToken = "subject_token"

type contextFile struct {
	Gates                []string          `yaml:"gates"`
	RequiredChecks       []string          `yaml:"required_checks"`
	OptionalChecks       []string          `yaml:"optional_checks"`
	AttemptCaps          map[string]int    `yaml:"attempt_caps"`
	InsufficientEvidence map[string]string `yaml:"insufficient_evidence"`
	Rules                map[string]string `yaml:"rules"`
	// Precedence ranks the outcomes, strictest first, for when two rules fire
	// and disagree. Absent, it is REJECTED, MANUAL_REVIEW, VERIFIED — the
	// strictest-wins behaviour Phase 1 hard-coded. It must rank *every*
	// outcome: a precedence that leaves one out leaves a conflict undecided,
	// which is the thing it exists to prevent.
	Precedence []string `yaml:"precedence"`
	Scoring    struct {
		ModelVersion string `yaml:"model_version"`
		UseScore     bool   `yaml:"use_score"`
		// Weights are parts per million per feature, summing to 1,000,000 —
		// integers for the same reason feature values are: a float has more
		// than one encoding, and anything that is hashed or persisted must
		// have exactly one. It also makes a NaN or an infinite weight
		// unrepresentable rather than merely rejected.
		//
		// Validated here and consumed by nothing yet: score-stub-v0 has no
		// weights (§27.7 forbids giving it any). The validation is what Phase 2
		// owes Phase 3 — a weight set that is wrong should be refused when it
		// is written, not discovered when a model is trained on it.
		Weights map[string]int `yaml:"weights"`
	} `yaml:"scoring"`
	ManualReview struct {
		SLAHours int  `yaml:"sla_hours"`
		FourEyes bool `yaml:"four_eyes"`
	} `yaml:"manual_review"`
}

// Policy is a validated, immutable institution policy.
type Policy struct {
	version       string
	digest        string
	institutionID uuid.UUID
	environment   string
	contexts      map[contextKey]*Context
	issuance      *Issuance
	relying       *Relying
	reusePurposes []string
	change        *Changes
	retention     Retention
}

// Retention is an institution's retention schedule (§41.7, P2.9). Both values
// need legal review; until an institution states them, the defaults below are
// what the platform does, and they are written down here rather than implied.
type Retention struct {
	// Period is how long a closed or revoked block — its claims, its raw
	// documents — is kept before it may be purged.
	Period time.Duration
	// RetainRejected keeps the raw material of a session that did not verify,
	// for RejectedPeriod. False purges it when the session ends.
	RetainRejected bool
	RejectedPeriod time.Duration
}

// DefaultRetention is the schedule of an institution whose policy states none:
// five years for what was verified, nothing kept of what was not.
var DefaultRetention = Retention{Period: 1826 * 24 * time.Hour}

// Retention is the policy's retention schedule, the defaults filled in.
func (p *Policy) Retention() Retention { return p.retention }

// Changes is what an institution will record a KYC change for (18 §C, §D):
// which change types, the claim names each may touch, and how often one
// customer's block may change. An institution with no such section records no
// changes at all — re-verifying a customer and re-issuing what was signed is a
// deliberate capability, not a default.
type Changes struct {
	// Claims maps a change type to the claim names it may change.
	Claims map[string][]string
	// RateLimit is how many changes one block may have in Window. Zero means
	// the institution set none.
	RateLimit int
	Window    time.Duration
}

// Allows reports whether a change type may change exactly these claim names.
// An unlisted type allows nothing, and a claim outside the type's own list is
// a change the institution did not say it would make.
func (c Changes) Allows(changeType string, claims []string) bool {
	allowed, ok := c.Claims[changeType]
	if !ok || len(claims) == 0 {
		return false
	}
	for _, claim := range claims {
		if !slices.Contains(allowed, claim) {
			return false
		}
	}
	return true
}

// KYCChange is the policy's change section; false when it has none.
func (p *Policy) KYCChange() (Changes, bool) {
	if p.change == nil {
		return Changes{}, false
	}
	out := Changes{Claims: map[string][]string{}, RateLimit: p.change.RateLimit, Window: p.change.Window}
	for t, claims := range p.change.Claims {
		out.Claims[t] = slices.Clone(claims)
	}
	return out, true
}

// Relying is the policy's relying section; false when it has none, which means
// the institution relies on no one else's credentials.
func (p *Policy) Relying() (Relying, bool) {
	if p.relying == nil {
		return Relying{}, false
	}
	out := *p.relying
	out.AcceptedIssuers = map[string][]string{}
	for purpose, issuers := range p.relying.AcceptedIssuers {
		out.AcceptedIssuers[purpose] = slices.Clone(issuers)
	}
	out.AllowedProviderClasses = slices.Clone(p.relying.AllowedProviderClasses)
	out.ChangeClasses = slices.Clone(p.relying.ChangeClasses)
	return out, true
}

// Issuance is the policy's issuance section; false when it has none, which
// means the institution does not issue.
func (p *Policy) Issuance() (Issuance, bool) {
	if p.issuance == nil {
		return Issuance{}, false
	}
	out := *p.issuance
	out.PortableClaims = slices.Clone(p.issuance.PortableClaims)
	return out, true
}

type contextKey struct{ sessionType, subtype string }

// Context is the policy for one session type and subtype.
type Context struct {
	SessionType    string
	Subtype        string
	Gates          []gates.ID
	RequiredChecks []verification.EvidenceType
	OptionalChecks []verification.EvidenceType
	attemptCaps    map[string]int
	insufficient   map[string]Outcome
	rules          map[string]Outcome
	precedence     map[Outcome]int
	weights        map[string]int
	ModelVersion   string
	ReviewSLA      time.Duration
	FourEyes       bool
}

// Version is the policy_version.
func (p *Policy) Version() string { return p.version }

// Digest is "sha256:" and the hex SHA-256 of the file exactly as loaded.
func (p *Policy) Digest() string { return p.digest }

// InstitutionID is the institution the policy governs.
func (p *Policy) InstitutionID() uuid.UUID { return p.institutionID }

// Context returns the policy for a session type and subtype.
func (p *Policy) Context(sessionType, subtype string) (*Context, error) {
	c, ok := p.contexts[contextKey{sessionType, subtype}]
	if !ok {
		return nil, fmt.Errorf("policy %s has no configuration for %s/%s sessions", p.version, sessionType, subtype)
	}
	return c, nil
}

// AttemptCap is the attempt cap for a check type.
func (c *Context) AttemptCap(check verification.EvidenceType) int {
	if n, ok := c.attemptCaps[string(check)]; ok {
		return n
	}
	return c.attemptCaps["default"]
}

// ErrInvalid wraps every reason a policy file is refused.
var ErrInvalid = errors.New("policy: invalid policy file")

// Parse validates and loads a policy file for a deployment environment.
//
// Three layers, each catching what the one before cannot: the JSON Schema
// (shape, enums, ranges, unknown keys), a strict decode (the struct and the
// schema agree), and semantic checks that span fields (a policy cannot drop a
// catalogued gate, or configure a rule for a check it never runs).
func Parse(raw []byte, deploymentEnv string) (*Policy, error) {
	var generic any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		return nil, fmt.Errorf("%w: not YAML: %v", ErrInvalid, err)
	}
	instance, err := toJSONValue(generic, "$")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := compiledSchema.Validate(instance); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}

	var f file
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}

	if f.Environment != deploymentEnv {
		return nil, fmt.Errorf("%w: policy is for environment %q, this deployment is %q", ErrInvalid, f.Environment, deploymentEnv)
	}
	institutionID, err := uuid.Parse(f.InstitutionID)
	if err != nil {
		return nil, fmt.Errorf("%w: institution_id: %v", ErrInvalid, err)
	}

	initial, err := buildContext(gates.SessionFull, "INITIAL", f.Onboarding.Initial)
	if err != nil {
		return nil, fmt.Errorf("%w: onboarding.initial: %v", ErrInvalid, err)
	}
	contexts := map[contextKey]*Context{{gates.SessionFull, "INITIAL"}: initial}
	if f.Onboarding.CDDRefresh != nil {
		refresh, err := buildContext(gates.SessionFull, "CDD_REFRESH", *f.Onboarding.CDDRefresh)
		if err != nil {
			return nil, fmt.Errorf("%w: onboarding.cdd_refresh: %v", ErrInvalid, err)
		}
		contexts[contextKey{gates.SessionFull, "CDD_REFRESH"}] = refresh
	}

	var reusePurposes []string
	if f.ReuseOnboarding != nil {
		claims, err := buildContext(gates.SessionReuse, "CLAIMS", f.ReuseOnboarding.Claims)
		if err != nil {
			return nil, fmt.Errorf("%w: reuse_onboarding.claims: %v", ErrInvalid, err)
		}
		contexts[contextKey{gates.SessionReuse, "CLAIMS"}] = claims
		if f.ReuseOnboarding.LinkOnly != nil {
			linkOnly, err := buildContext(gates.SessionReuse, "LINK_ONLY", *f.ReuseOnboarding.LinkOnly)
			if err != nil {
				return nil, fmt.Errorf("%w: reuse_onboarding.link_only: %v", ErrInvalid, err)
			}
			contexts[contextKey{gates.SessionReuse, "LINK_ONLY"}] = linkOnly
		}
		reusePurposes = slices.Clone(f.ReuseOnboarding.Purposes)
		sort.Strings(reusePurposes)
	}

	var issuance *Issuance
	if f.Issuance != nil {
		if slices.Contains(f.Issuance.PortableClaims, ClaimSubjectToken) && f.Environment != "dev" {
			// A stand-in subject identifies a fixture, never a person.
			return nil, fmt.Errorf("%w: issuance: %s is portable in dev only", ErrInvalid, ClaimSubjectToken)
		}
		claims := slices.Clone(f.Issuance.PortableClaims)
		sort.Strings(claims)
		issuance = &Issuance{
			IssueCredential: f.Issuance.IssueCredential, PortableClaims: claims,
			MaxCredentialAge:     time.Duration(f.Issuance.MaxCredentialAgeDays) * 24 * time.Hour,
			RequireHolderBinding: f.Issuance.RequireHolderBinding,
		}
	}

	var change *Changes
	if f.KYCChange != nil {
		change = &Changes{Claims: map[string][]string{}}
		for _, t := range f.KYCChange.Types {
			if _, seen := change.Claims[t.Type]; seen {
				return nil, fmt.Errorf("%w: kyc_change: change type %s is listed twice", ErrInvalid, t.Type)
			}
			claims := slices.Clone(t.Claims)
			sort.Strings(claims)
			change.Claims[t.Type] = claims
		}
		if f.KYCChange.RateLimit != nil {
			change.RateLimit = f.KYCChange.RateLimit.Changes
			change.Window = time.Duration(f.KYCChange.RateLimit.Days) * 24 * time.Hour
		}
	}

	var relying *Relying
	if f.Relying != nil {
		classes := make([]verification.ProviderClass, 0, len(f.Relying.AllowedProviderClasses))
		for _, c := range f.Relying.AllowedProviderClasses {
			class := verification.ProviderClass(c)
			if class == verification.ClassStandIn && f.Environment != "dev" {
				// A stand-in's finding is about a fixture, not a person. No
				// deployment outside dev may accept one, whatever it writes.
				return nil, fmt.Errorf("%w: relying: %s evidence is acceptable in dev only", ErrInvalid, class)
			}
			classes = append(classes, class)
		}
		accepted := map[string][]string{}
		for purpose, issuers := range f.Relying.AcceptedIssuers {
			list := slices.Clone(issuers)
			sort.Strings(list)
			accepted[purpose] = list
		}
		relying = &Relying{
			AcceptedIssuers: accepted, AllowedProviderClasses: classes,
			AcceptRelianceBasis: f.Relying.AcceptRelianceBasis,
			MaxStatusAge:        time.Duration(f.Relying.MaxStatusAgeMinutes) * time.Minute,
		}
		if f.Relying.ChangeClasses != nil {
			relying.ChangeClasses = slices.Clone(*f.Relying.ChangeClasses)
			sort.Strings(relying.ChangeClasses)
		}
	}

	retention := DefaultRetention
	if f.Retention != nil {
		if f.Retention.RetentionPeriodDays > 0 {
			retention.Period = time.Duration(f.Retention.RetentionPeriodDays) * 24 * time.Hour
		}
		if f.Retention.RetainRejected {
			if f.Retention.RejectedRetentionDays <= 0 {
				return nil, fmt.Errorf("%w: retention: retain_rejected needs rejected_retention_days", ErrInvalid)
			}
			retention.RetainRejected = true
			retention.RejectedPeriod = time.Duration(f.Retention.RejectedRetentionDays) * 24 * time.Hour
		}
	}

	sum := sha256.Sum256(raw)
	return &Policy{
		version:       f.PolicyVersion,
		digest:        fmt.Sprintf("sha256:%x", sum),
		institutionID: institutionID,
		environment:   f.Environment,
		contexts:      contexts,
		issuance:      issuance,
		relying:       relying,
		reusePurposes: reusePurposes,
		change:        change,
		retention:     retention,
	}, nil
}

// rankedOutcomes is every outcome a decision can have, strictest first, which
// is the default precedence.
var rankedOutcomes = []Outcome{OutcomeRejected, OutcomeManualReview, OutcomeStepUp, OutcomeVerified}

// heldBackOutcomes are what an insufficient-evidence reason or a rule may
// produce. None of them verifies a session: a rule exists to hold one back, and
// one that could verify would let a policy declare success on the strength of
// the thing it was worried about.
var heldBackOutcomes = []Outcome{OutcomeRejected, OutcomeManualReview, OutcomeStepUp}

// buildPrecedence validates and freezes the outcome precedence.
func buildPrecedence(c *Context, declared []string) error {
	order := rankedOutcomes
	if len(declared) > 0 {
		seen := map[Outcome]bool{}
		order = nil
		for _, name := range declared {
			o := Outcome(name)
			if !slices.Contains(rankedOutcomes, o) {
				return fmt.Errorf("precedence names %q, which is not an outcome", name)
			}
			if seen[o] {
				return fmt.Errorf("precedence names %s twice", name)
			}
			seen[o] = true
			order = append(order, o)
		}
		if len(order) != len(rankedOutcomes) {
			// A partial ranking cannot settle every conflict, and a conflict it
			// cannot settle would be settled by accident.
			return fmt.Errorf("precedence ranks %d of %d outcomes; it must rank them all",
				len(order), len(rankedOutcomes))
		}
	}
	for i, o := range order {
		c.precedence[o] = len(order) - i
	}
	return nil
}

// buildWeights validates a feature weight set.
func buildWeights(c *Context, declared map[string]int, modelVersion string) error {
	if len(declared) == 0 {
		return nil
	}
	schema, err := scoring.SchemaFor(modelVersion)
	if err != nil {
		return fmt.Errorf("weights are declared for model %q: %w", modelVersion, err)
	}
	total := 0
	for name, w := range declared {
		if !slices.Contains(schema.Names(), name) {
			// A weight on a feature the schema does not have would silently
			// weigh nothing, and a model trained against it would be wrong in
			// a way no test could see.
			return fmt.Errorf("weight names feature %q, which %s does not have", name, schema.Version)
		}
		if w < 0 {
			return fmt.Errorf("weight for %s is %d; a weight is not negative", name, w)
		}
		if w > scoring.MaxPPM {
			return fmt.Errorf("weight for %s is %d, above %d parts per million", name, w, scoring.MaxPPM)
		}
		total += w
		c.weights[name] = w
	}
	if total != scoring.MaxPPM {
		return fmt.Errorf("weights sum to %d parts per million, not %d — a weighted score needs them normalised",
			total, scoring.MaxPPM)
	}
	return nil
}

// Weights is the frozen weight set, in parts per million, or empty when the
// policy declares none. Nothing in Phase 2 reads it; a scoring engine will.
func (c *Context) Weights() map[string]int {
	out := make(map[string]int, len(c.weights))
	for k, v := range c.weights {
		out[k] = v
	}
	return out
}

// Precedence ranks an outcome: higher wins a conflict.
func (c *Context) Precedence(o Outcome) int { return c.precedence[o] }

func buildContext(sessionType, subtype string, cf contextFile) (*Context, error) {
	c := &Context{
		SessionType: sessionType, Subtype: subtype,
		attemptCaps:  map[string]int{},
		insufficient: map[string]Outcome{},
		rules:        map[string]Outcome{},
		precedence:   map[Outcome]int{},
		weights:      map[string]int{},
		ModelVersion: cf.Scoring.ModelVersion,
		ReviewSLA:    time.Duration(cf.ManualReview.SLAHours) * time.Hour,
		FourEyes:     cf.ManualReview.FourEyes,
	}

	if err := buildPrecedence(c, cf.Precedence); err != nil {
		return nil, err
	}
	if err := buildWeights(c, cf.Scoring.Weights, cf.Scoring.ModelVersion); err != nil {
		return nil, err
	}

	catalogue, err := gates.Catalogue(sessionType)
	if err != nil {
		return nil, err
	}
	for _, g := range cf.Gates {
		id := gates.ID(g)
		if !slices.Contains(catalogue, id) {
			// Known to the schema, but not evaluated for this session type: a
			// decision would wait for a result that never comes.
			return nil, fmt.Errorf("gate %s is not evaluated for %s sessions", g, sessionType)
		}
		c.Gates = append(c.Gates, id)
	}
	for _, id := range catalogue {
		if !slices.Contains(c.Gates, id) {
			return nil, fmt.Errorf("gate %s is in the catalogue for %s sessions and cannot be removed", id, sessionType)
		}
	}

	for _, ch := range cf.RequiredChecks {
		c.RequiredChecks = append(c.RequiredChecks, verification.EvidenceType(ch))
	}
	for _, ch := range cf.OptionalChecks {
		if slices.Contains(cf.RequiredChecks, ch) {
			return nil, fmt.Errorf("check %s is both required and optional", ch)
		}
		c.OptionalChecks = append(c.OptionalChecks, verification.EvidenceType(ch))
	}
	gated, err := gates.GatedEvidence(sessionType)
	if err != nil {
		return nil, err
	}
	for _, t := range gated {
		if !slices.Contains(c.RequiredChecks, t) {
			return nil, fmt.Errorf("check %s backs a hard gate and must be required", t)
		}
	}

	for k, v := range cf.AttemptCaps {
		if k != "default" && !c.runs(verification.EvidenceType(k)) {
			return nil, fmt.Errorf("attempt cap for %s, which this policy does not run", k)
		}
		c.attemptCaps[k] = v
	}
	for k, v := range cf.InsufficientEvidence {
		if !slices.Contains(heldBackOutcomes, Outcome(v)) {
			return nil, fmt.Errorf("insufficient_evidence maps %s to %q, which cannot hold a session back", k, v)
		}
		c.insufficient[k] = Outcome(v)
	}
	for k, v := range cf.Rules {
		if !c.runs(ruleEvidence[k]) {
			return nil, fmt.Errorf("rule %s reads %s, which this policy does not run", k, ruleEvidence[k])
		}
		if !slices.Contains(heldBackOutcomes, Outcome(v)) {
			return nil, fmt.Errorf("rule %s maps to %q, which cannot hold a session back", k, v)
		}
		c.rules[k] = Outcome(v)
	}
	return c, nil
}

func (c *Context) runs(t verification.EvidenceType) bool {
	return slices.Contains(c.RequiredChecks, t) || slices.Contains(c.OptionalChecks, t)
}

// toJSONValue converts decoded YAML into the value space JSON Schema
// validates, refusing what JSON cannot express. YAML can spell .inf and .nan;
// a policy threshold that is not a finite number is refused here, before any
// rule could compare against it.
func toJSONValue(v any, path string) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			conv, err := toJSONValue(x[k], path+"."+k)
			if err != nil {
				return nil, err
			}
			out[k] = conv
		}
		return out, nil
	case map[any]any:
		return nil, fmt.Errorf("%s: mapping keys must be strings", path)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			conv, err := toJSONValue(e, fmt.Sprintf("%s[%d]", path, i))
			if err != nil {
				return nil, err
			}
			out[i] = conv
		}
		return out, nil
	case float64:
		if math.IsInf(x, 0) || math.IsNaN(x) {
			return nil, fmt.Errorf("%s: non-finite number", path)
		}
		return json.Number(fmt.Sprint(x)), nil
	case int:
		return json.Number(fmt.Sprint(x)), nil
	case int64:
		return json.Number(fmt.Sprint(x)), nil
	case uint64:
		return json.Number(fmt.Sprint(x)), nil
	case string, bool, nil:
		return x, nil
	}
	return nil, fmt.Errorf("%s: unsupported value of type %T", path, v)
}
