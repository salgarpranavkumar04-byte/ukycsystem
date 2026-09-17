package ids

// The aggregate kinds. Prefixes are fixed by
// docs/phase-1/01-overview-scope-principles.md §6.2 and must never be reused
// across aggregates: a prefix collision would let one aggregate's identifier
// parse as another's, which is exactly what the type parameter exists to stop.
//
// Types marked Phase 1B are declared now so the vocabulary is settled in one
// place; the aggregates themselves arrive with their epics.

type (
	tenantKind      struct{}
	institutionKind struct{}
	principalKind   struct{}

	sessionKind   struct{}
	checkKind     struct{}
	evidenceKind  struct{}
	ovdKind       struct{}
	rawDocKind    struct{}
	captureKind   struct{}
	challengeKind struct{}

	featureKind  struct{}
	scoreKind    struct{}
	decisionKind struct{}

	blockKind        struct{}
	biometricRefKind struct{}

	auditKind struct{}
	eventKind struct{}
	dekKind   struct{}

	// Phase 1B.
	signingKeyKind    struct{}
	registryEntryKind struct{}
	issuanceJobKind   struct{}
	credentialKind    struct{}
	lineageKind       struct{}
	statusListKind    struct{}
	transferKind      struct{}
	consentKind       struct{}
	authorizationKind struct{}
	deliveryKind      struct{}
	relianceLinkKind  struct{}
	holderSessionKind struct{}
	tokenKind         struct{}
)

func (tenantKind) Prefix() string      { return "tnt" }
func (tenantKind) Name() string        { return "tenant" }
func (institutionKind) Prefix() string { return "inst" }
func (institutionKind) Name() string   { return "institution" }
func (principalKind) Prefix() string   { return "prin" }
func (principalKind) Name() string     { return "api principal" }

func (sessionKind) Prefix() string   { return "vs" }
func (sessionKind) Name() string     { return "verification session" }
func (checkKind) Prefix() string     { return "chk" }
func (checkKind) Name() string       { return "verification check" }
func (evidenceKind) Prefix() string  { return "ev" }
func (evidenceKind) Name() string    { return "evidence" }
func (ovdKind) Prefix() string       { return "ovd" }
func (ovdKind) Name() string         { return "OVD record" }
func (rawDocKind) Prefix() string    { return "rdm" }
func (rawDocKind) Name() string      { return "raw document material" }
func (captureKind) Prefix() string   { return "cap" }
func (captureKind) Name() string     { return "capture" }
func (challengeKind) Prefix() string { return "chl" }
func (challengeKind) Name() string   { return "capture challenge" }

func (featureKind) Prefix() string  { return "ftr" }
func (featureKind) Name() string    { return "feature" }
func (scoreKind) Prefix() string    { return "scr" }
func (scoreKind) Name() string      { return "score result" }
func (decisionKind) Prefix() string { return "dec" }
func (decisionKind) Name() string   { return "decision" }

func (blockKind) Prefix() string        { return "ib" }
func (blockKind) Name() string          { return "identity block" }
func (biometricRefKind) Prefix() string { return "hbr" }
func (biometricRefKind) Name() string   { return "holder biometric reference" }

func (auditKind) Prefix() string { return "aud" }
func (auditKind) Name() string   { return "audit record" }
func (eventKind) Prefix() string { return "evt" }
func (eventKind) Name() string   { return "domain event" }
func (dekKind) Prefix() string   { return "dek" }
func (dekKind) Name() string     { return "data encryption key" }

func (signingKeyKind) Prefix() string    { return "key" }
func (signingKeyKind) Name() string      { return "signing key" }
func (registryEntryKind) Prefix() string { return "tre" }
func (registryEntryKind) Name() string   { return "trust registry entry" }
func (issuanceJobKind) Prefix() string   { return "iss" }
func (issuanceJobKind) Name() string     { return "issuance job" }
func (credentialKind) Prefix() string    { return "crd" }
func (credentialKind) Name() string      { return "credential" }
func (lineageKind) Prefix() string       { return "lin" }
func (lineageKind) Name() string         { return "credential lineage" }
func (statusListKind) Prefix() string    { return "sl" }
func (statusListKind) Name() string      { return "status list" }
func (transferKind) Prefix() string      { return "cts" }
func (transferKind) Name() string        { return "credential transfer session" }
func (consentKind) Prefix() string       { return "cns" }
func (consentKind) Name() string         { return "consent" }
func (authorizationKind) Prefix() string { return "athz" }
func (authorizationKind) Name() string   { return "authorization" }
func (deliveryKind) Prefix() string      { return "dlv" }
func (deliveryKind) Name() string        { return "delivery" }
func (relianceLinkKind) Prefix() string  { return "lnk" }
func (relianceLinkKind) Name() string    { return "reliance link" }
func (holderSessionKind) Prefix() string { return "hs" }
func (holderSessionKind) Name() string   { return "holder session" }
func (tokenKind) Prefix() string         { return "tok" }
func (tokenKind) Name() string           { return "single-use token" }

// Exported identifier types. These are aliases, so ID[sessionKind] and
// ID[checkKind] remain distinct to the compiler while callers write SessionID.
type (
	TenantID      = ID[tenantKind]
	InstitutionID = ID[institutionKind]
	PrincipalID   = ID[principalKind]

	SessionID   = ID[sessionKind]
	CheckID     = ID[checkKind]
	EvidenceID  = ID[evidenceKind]
	OVDID       = ID[ovdKind]
	RawDocID    = ID[rawDocKind]
	CaptureID   = ID[captureKind]
	ChallengeID = ID[challengeKind]

	FeatureID  = ID[featureKind]
	ScoreID    = ID[scoreKind]
	DecisionID = ID[decisionKind]

	BlockID        = ID[blockKind]
	BiometricRefID = ID[biometricRefKind]

	AuditID = ID[auditKind]
	EventID = ID[eventKind]
	DEKID   = ID[dekKind]

	SigningKeyID    = ID[signingKeyKind]
	RegistryEntryID = ID[registryEntryKind]
	IssuanceJobID   = ID[issuanceJobKind]
	CredentialID    = ID[credentialKind]
	LineageID       = ID[lineageKind]
	StatusListID    = ID[statusListKind]
	TransferID      = ID[transferKind]
	ConsentID       = ID[consentKind]
	AuthorizationID = ID[authorizationKind]
	DeliveryID      = ID[deliveryKind]
	RelianceLinkID  = ID[relianceLinkKind]
	HolderSessionID = ID[holderSessionKind]
	TokenID         = ID[tokenKind]
)

// allKinds backs the uniqueness test. Every Kind above must appear here.
var allKinds = []Kind{
	tenantKind{}, institutionKind{}, principalKind{},
	sessionKind{}, checkKind{}, evidenceKind{}, ovdKind{}, rawDocKind{}, captureKind{}, challengeKind{},
	featureKind{}, scoreKind{}, decisionKind{},
	blockKind{}, biometricRefKind{},
	auditKind{}, eventKind{}, dekKind{},
	signingKeyKind{}, registryEntryKind{}, issuanceJobKind{}, credentialKind{}, lineageKind{},
	statusListKind{}, transferKind{}, consentKind{}, authorizationKind{}, deliveryKind{},
	relianceLinkKind{}, holderSessionKind{}, tokenKind{},
}
