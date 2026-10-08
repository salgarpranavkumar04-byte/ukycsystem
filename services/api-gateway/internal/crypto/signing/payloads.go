package signing

// Payloads that more than one component builds or checks: the registry builds
// them to verify, the signing agent checks them before signing. They live here
// because the agent may not import the domain.

// HeaderPoP and HeaderCosign are the header types of the two signatures an
// institution's agent makes for its own registry actions (§21.4).
const (
	HeaderPoP        = "KeyRegistrationPoP"
	HeaderCosign     = "InstitutionCosign"
	HeaderContinuity = "KeyContinuity"
	// HeaderHPKEKeyBinding is the admin signature that stands in for an
	// encryption key's proof of possession (P2.2).
	HeaderHPKEKeyBinding = "HPKEKeyBinding"
)

// PoPPayload is what a key signs to prove its holder has it: a single-use
// registry nonce bound to the key, its purpose, its institution and its
// environment (ctx ukyc/key-registration-pop/v1).
type PoPPayload struct {
	RegistryID    string `json:"registry_id"`
	InstitutionID string `json:"institution_id"`
	KeyID         string `json:"key_id"`
	Purpose       string `json:"purpose"`
	Alg           string `json:"alg"`
	PublicKey     string `json:"public_key"`
	Environment   string `json:"environment"`
	RegistryNonce string `json:"registry_nonce"`
}

// HPKEKeyBindingPayload is what an institution's admin key signs to assert an
// encryption key as its own. It names the KEM rather than a signature
// algorithm, because the key it describes cannot sign.
type HPKEKeyBindingPayload struct {
	RegistryID    string `json:"registry_id"`
	InstitutionID string `json:"institution_id"`
	KeyID         string `json:"key_id"`
	Purpose       string `json:"purpose"`
	KEM           string `json:"kem"`
	PublicKey     string `json:"public_key"`
	Environment   string `json:"environment"`
	RegistryNonce string `json:"registry_nonce"`
}

// CosignPayload is what an institution_admin key signs to approve a registry
// action naming its institution: the entry it approves, by digest (ctx
// ukyc/institution-cosign/v1).
type CosignPayload struct {
	RegistryID    string `json:"registry_id"`
	InstitutionID string `json:"institution_id"`
	EntryType     string `json:"entry_type"`
	BodyDigest    string `json:"body_digest"`
}

// ContinuityPayload is what an institution's current ACTIVE key signs to vouch
// for its successor of the same purpose: the registration it approves, by
// digest (ctx ukyc/key-continuity/v1). A stolen admin key alone cannot then
// replace a working key; the working key has to agree (§21.4 step 5).
type ContinuityPayload struct {
	RegistryID       string `json:"registry_id"`
	InstitutionID    string `json:"institution_id"`
	Purpose          string `json:"purpose"`
	PredecessorKeyID string `json:"predecessor_key_id"`
	SuccessorKeyID   string `json:"successor_key_id"`
	RecordDigest     string `json:"record_digest"`
}
