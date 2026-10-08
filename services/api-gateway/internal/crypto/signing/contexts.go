package signing

import "sort"

// Context is the domain-separation tag every signature carries (§20.2).
//
// A signature is made over bytes that begin with its context, so a signature
// produced for one artefact can never be replayed as another — a status list
// cannot be reinterpreted as a credential, and a proof of possession cannot be
// reinterpreted as an institution's approval.
type Context string

const (
	CtxCredential          Context = "ukyc/credential/v1"
	CtxStatusList          Context = "ukyc/status-list/v1"
	CtxKeyRegistrationPoP  Context = "ukyc/key-registration-pop/v1"
	CtxKeyContinuity       Context = "ukyc/key-continuity/v1"
	CtxInstitutionCosign   Context = "ukyc/institution-cosign/v1"
	CtxRegistryEntry       Context = "ukyc/registry-entry/v1"
	CtxRegistryCheckpoint  Context = "ukyc/registry-checkpoint/v1"
	CtxAuditCheckpoint     Context = "ukyc/audit-checkpoint/v1"
	CtxIssuanceReceipt     Context = "ukyc/issuance-receipt/v1"
	CtxPresentationReceipt Context = "ukyc/presentation-receipt/v1"
	CtxRootCertification   Context = "ukyc/root-certification/v1"
	CtxSourceDocument      Context = "ukyc/source-document/v1"
	// CtxProviderResponse signs a verification provider's response, so the core
	// can tell a genuine answer from one altered in transit or forged. Phase 1
	// uses it for stand-in providers; a real provider integration signs with a
	// key registered under the same purpose.
	CtxProviderResponse Context = "ukyc/provider-response/v1"
	// CtxWebhookNotification signs the platform's outbound notification to an
	// institution (P2.3). It carries no personal data: a webhook says only
	// that there is something to collect, and the thing itself is fetched over
	// the authenticated API. Its own context and purpose, so a webhook key can
	// never sign a receipt and a receipt key can never sign a webhook.
	CtxWebhookNotification Context = "ukyc/webhook-notification/v1"
	// CtxSigningApproval is an institution permitting the platform to ask its
	// agent for signatures, within a window and up to a count (P2.9, OD-17).
	// It is the one context the agent *verifies* and never signs: the key
	// behind it is the institution's own, held where the platform cannot
	// reach it.
	CtxSigningApproval Context = "ukyc/signing-approval/v1"
	// CtxHPKEKeyBinding is an institution's admin key asserting an HPKE
	// encryption key as its own (P2.2, §20.2).
	//
	// Every signing key proves possession of itself by signing. An encryption
	// key cannot: an X25519 KEM key makes no signatures, so there is nothing it
	// could sign to show it is held. The institution's admin signature is what
	// binds it instead — which is why registering one is an admin act and not
	// something a key can do for itself.
	CtxHPKEKeyBinding Context = "ukyc/hpke-key-binding/v1"
	// CtxReleaseAuthorization is uKYC asking an issuing institution to release
	// a credential to a relier's one-time key (Phase 2B, ADR-030). The
	// institution's store verifies it before releasing anything.
	CtxReleaseAuthorization Context = "ukyc/release-authorization/v1"
	// CtxReuseReceipt is uKYC's statement to a relier of what it resolved and
	// released for a reuse request: the credential, the anchor commitment and
	// the consent it acted on (ADR-030).
	CtxReuseReceipt Context = "ukyc/reuse-receipt/v1"
	// CtxChangeReceipt is uKYC's statement to a relier that the credential it
	// relied on was replaced, and what it released in its place under the
	// consent the relier already holds (Phase 2B step 10).
	CtxChangeReceipt Context = "ukyc/change-receipt/v1"
	// CtxVerificationAttestation is an institution stating that it verified
	// one exact government-signed document and the person behind it (ADR-030).
	// Signed by the institution's own credential_signing key, but under its own
	// context: it is not a credential, and cannot be mistaken for one.
	CtxVerificationAttestation Context = "ukyc/verification-attestation/v1"
)

// Purpose is what a key is for (§20.2). A key has exactly one, and may sign
// only the contexts listed for it.
type Purpose string

const (
	PurposeCredentialSigning   Purpose = "credential_signing"
	PurposeStatusSigning       Purpose = "status_signing"
	PurposeInstitutionAdmin    Purpose = "institution_admin"
	PurposeRegistryOps         Purpose = "registry_ops"
	PurposeTrustLog            Purpose = "trust_log"
	PurposePresentationBinding Purpose = "presentation_binding"
	PurposeTrustRoot           Purpose = "trust_root"
	PurposeDocumentIssuer      Purpose = "document_issuer"
	PurposeProviderResponse    Purpose = "provider_response"
	// PurposeWebhookSigning is the platform signing its outbound
	// notifications (P2.3, OD-24). Its own purpose rather than reusing
	// presentation_binding: one key, one meaning, so a key compromise has one
	// consequence rather than two.
	PurposeWebhookSigning Purpose = "webhook_signing"
	// PurposeSigningApproval is an institution's approval key (P2.9, OD-17).
	//
	// It is deliberately never held by a signing agent. An approval the agent
	// could mint would be no protection at all: the platform asks the agent
	// for signatures, so if the agent held this key the platform could ask for
	// an approval too. The institution keeps it where the platform has no
	// connection — offline, or on the institution's own machine — and the
	// agent is given only the public half to check against.
	PurposeSigningApproval Purpose = "institution_approval"
	// PurposeKeyRegistration is the new key proving possession of itself. It is
	// not stored as a key's purpose; a key uses it once, before it has one.
	// PurposeHPKEEncryption receives HPKE-sealed deliveries (P2.2, §20.2).
	//
	// It is the only purpose that signs nothing at all, and that is structural
	// rather than a rule somebody has to remember: its entry in the table below
	// is empty, so Allows refuses every context without a list to maintain. A
	// key that cannot sign cannot be misused as one.
	PurposeHPKEEncryption Purpose = "hpke_encryption"
	// PurposeKeyRegistration is the new key proving possession of itself. It is
	PurposeKeyRegistration Purpose = "key_registration"
	// PurposeKeyContinuity is a key vouching for its successor of the same
	// purpose (§21.4 step 5). Like key_registration it is never a key's stored
	// purpose: an ACTIVE key uses it once, when it is rotated out.
	PurposeKeyContinuity Purpose = "key_continuity"
)

// purposeContexts is the §20.2 table.
//
// The separation it encodes is the point: platform keys (registry_ops,
// trust_log, presentation_binding) never appear against a credential or
// status-list context. A compromised trust log can mis-state what was logged;
// it cannot mint a credential that verifies as Bank A's.
var purposeContexts = map[Purpose][]Context{
	PurposeCredentialSigning:   {CtxCredential, CtxVerificationAttestation},
	PurposeStatusSigning:       {CtxStatusList},
	PurposeInstitutionAdmin:    {CtxInstitutionCosign, CtxHPKEKeyBinding},
	PurposeRegistryOps:         {CtxRegistryEntry, CtxRegistryCheckpoint, CtxAuditCheckpoint},
	PurposeTrustLog:            {CtxIssuanceReceipt},
	PurposePresentationBinding: {CtxPresentationReceipt, CtxReleaseAuthorization, CtxReuseReceipt, CtxChangeReceipt},
	PurposeTrustRoot:           {CtxRootCertification},
	PurposeDocumentIssuer:      {CtxSourceDocument},
	PurposeProviderResponse:    {CtxProviderResponse},
	PurposeWebhookSigning:      {CtxWebhookNotification},
	PurposeSigningApproval:     {CtxSigningApproval},
	PurposeKeyRegistration:     {CtxKeyRegistrationPoP},
	PurposeKeyContinuity:       {CtxKeyContinuity},
	// Empty on purpose: see PurposeHPKEEncryption. A KEM key signs nothing.
	PurposeHPKEEncryption: {},
}

// Allows reports whether a key of this purpose may sign this context.
func (p Purpose) Allows(ctx Context) bool {
	for _, allowed := range purposeContexts[p] {
		if allowed == ctx {
			return true
		}
	}
	return false
}

// Contexts lists the contexts a purpose may sign, sorted.
func (p Purpose) Contexts() []Context {
	out := append([]Context(nil), purposeContexts[p]...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Known reports whether the purpose is one the system defines.
func (p Purpose) Known() bool {
	_, ok := purposeContexts[p]
	return ok
}

// Purposes lists every purpose, sorted.
func Purposes() []Purpose {
	out := make([]Purpose, 0, len(purposeContexts))
	for p := range purposeContexts {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Contexts lists every context, sorted.
func Contexts() []Context {
	seen := map[Context]struct{}{}
	var out []Context
	for _, ctxs := range purposeContexts {
		for _, c := range ctxs {
			if _, dup := seen[c]; dup {
				continue
			}
			seen[c] = struct{}{}
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// PurposeFor returns the purpose permitted to sign a context, and whether the
// context is known. Exactly one purpose signs each context, which is what makes
// "who could have produced this signature" answerable.
func PurposeFor(ctx Context) (Purpose, bool) {
	for p, ctxs := range purposeContexts {
		for _, c := range ctxs {
			if c == ctx {
				return p, true
			}
		}
	}
	return "", false
}
