package keyprovider

import "sort"

// PurposeOfUse is why data is being decrypted (§22.7).
//
// Not a free-text reason: a static set, each entry naming exactly which key
// classes it may open and which kind of principal may ask. "The service needed
// it" is not a purpose of use.
type PurposeOfUse string

const (
	UseCDDReview              PurposeOfUse = "CDD_REVIEW"
	UseVerificationProcessing PurposeOfUse = "VERIFICATION_PROCESSING"
	UseIssuanceAssembly       PurposeOfUse = "ISSUANCE_ASSEMBLY"
	UseHolderMatch            PurposeOfUse = "HOLDER_MATCH"
	UseInitialEnrollment      PurposeOfUse = "INITIAL_ENROLLMENT"
	UseMaterialization        PurposeOfUse = "MATERIALIZATION"
	UseRelierAccess           PurposeOfUse = "RELIER_ACCESS"
	UseRetentionExport        PurposeOfUse = "RETENTION_EXPORT"
	UseCustodyMigration       PurposeOfUse = "CUSTODY_MIGRATION"
)

// PrincipalKind is the class of caller. The purpose table gates on it because
// "the institution's own reviewer" and "a platform service acting for the
// institution" are different answers to "who saw this".
type PrincipalKind string

const (
	// KindInstitution is a tenant API principal of the owning institution.
	KindInstitution PrincipalKind = "INSTITUTION"
	// KindService is a named platform service identity.
	KindService PrincipalKind = "SERVICE"
	// KindInstitutionAdmin is an institution administrator.
	KindInstitutionAdmin PrincipalKind = "INSTITUTION_ADMIN"
)

// Known reports whether a principal kind is one the table recognises.
func (k PrincipalKind) Known() bool {
	switch k {
	case KindInstitution, KindService, KindInstitutionAdmin:
		return true
	}
	return false
}

// rule is what a purpose of use permits.
type rule struct {
	// keys are the KEK purposes this use may open.
	keys []KEKPurpose
	// principals are the caller kinds that may invoke it.
	principals []PrincipalKind
	// ownKeysOnly means the key's owning institution must be the institution
	// the caller is acting for. Every Phase 1A purpose sets this; it is a field
	// rather than an assumption so that a future exception has to be written
	// down rather than merely permitted.
	ownKeysOnly bool
	doc         string
}

// rules is the §22.7 table.
//
// Deny by default: a purpose of use with no entry permits nothing, so adding a
// flow without adding its rule fails closed.
var rules = map[PurposeOfUse]rule{
	UseCDDReview: {
		keys:        []KEKPurpose{PurposePII, PurposeDocument},
		principals:  []PrincipalKind{KindInstitution},
		ownKeysOnly: true,
		doc:         "§22.7 reviewer reads own institution's claims and documents",
	},
	UseVerificationProcessing: {
		keys:        []KEKPurpose{PurposePII, PurposeDocument},
		principals:  []PrincipalKind{KindService},
		ownKeysOnly: true,
		doc:         "§22.7 platform service processing a session for the institution",
	},
	UseIssuanceAssembly: {
		keys:        []KEKPurpose{PurposePII},
		principals:  []PrincipalKind{KindService},
		ownKeysOnly: true,
		doc:         "§22.7 issuance service assembling a credential payload",
	},
	UseHolderMatch: {
		keys:        []KEKPurpose{PurposeBiometric, PurposeBiometricEphemeral},
		principals:  []PrincipalKind{KindService},
		ownKeysOnly: true,
		doc:         "§22.7 transfer orchestrator matching a holder against the issuer's reference",
	},
	UseInitialEnrollment: {
		keys:        []KEKPurpose{PurposeBiometricEphemeral},
		principals:  []PrincipalKind{KindService},
		ownKeysOnly: true,
		doc:         "§22.7 verification orchestrator enrolling a reuse template",
	},
	UseMaterialization: {
		keys:        []KEKPurpose{PurposePII},
		principals:  []PrincipalKind{KindService},
		ownKeysOnly: true,
		doc:         "§22.7 delivery service materialising disclosed claims",
	},
	UseRelierAccess: {
		keys:        []KEKPurpose{PurposePII},
		principals:  []PrincipalKind{KindInstitution},
		ownKeysOnly: true,
		doc:         "§22.7 relying institution reading its own materialised delivery",
	},
	UseRetentionExport: {
		keys:        []KEKPurpose{PurposePII, PurposeBiometric, PurposeDocument, PurposeBiometricEphemeral},
		principals:  []PrincipalKind{KindInstitutionAdmin},
		ownKeysOnly: true,
		doc:         "§22.7 institution admin export under legal hold or regulatory request",
	},
	UseCustodyMigration: {
		keys:        []KEKPurpose{PurposePII, PurposeDocument},
		principals:  []PrincipalKind{KindService},
		ownKeysOnly: true,
		doc:         "Phase 2B step 12: moving an institution's own legacy records into its own node",
	},
}

// Reason codes a denial carries. They name a rule, never data.
const (
	ReasonUnknownPurpose     = "PURPOSE_OF_USE_UNKNOWN"
	ReasonKeyPurposeDenied   = "KEY_PURPOSE_NOT_PERMITTED"
	ReasonPrincipalDenied    = "PRINCIPAL_KIND_NOT_PERMITTED"
	ReasonForeignInstitution = "KEY_BELONGS_TO_ANOTHER_INSTITUTION"
	ReasonRateLimited        = "RATE_LIMITED"
	ReasonReadQuotaExceeded  = "READ_QUOTA_EXCEEDED"
	ReasonQuotaUnavailable   = "READ_QUOTA_UNAVAILABLE"
	ReasonMalformedRequest   = "AUTHORIZATION_INCOMPLETE"
)

// Known reports whether a purpose of use has a rule.
func (p PurposeOfUse) Known() bool {
	_, ok := rules[p]
	return ok
}

// Doc returns where a purpose of use comes from in the design.
func (p PurposeOfUse) Doc() string { return rules[p].doc }

// KeyPurposes lists the KEK purposes a use may open, sorted.
func (p PurposeOfUse) KeyPurposes() []KEKPurpose {
	out := append([]KEKPurpose(nil), rules[p].keys...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// PrincipalKinds lists the caller kinds a use permits, sorted.
func (p PurposeOfUse) PrincipalKinds() []PrincipalKind {
	out := append([]PrincipalKind(nil), rules[p].principals...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// PurposesOfUse lists every purpose of use, sorted.
func PurposesOfUse() []PurposeOfUse {
	out := make([]PurposeOfUse, 0, len(rules))
	for p := range rules {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// authorize decides whether an unwrap may proceed, returning a reason code when
// it may not.
func authorize(w WrappedDEK, authz DecryptAuthorization) (allowed bool, reason string) {
	r, known := rules[authz.PurposeOfUse]
	if !known {
		return false, ReasonUnknownPurpose
	}

	if !containsKey(r.keys, w.Purpose) {
		return false, ReasonKeyPurposeDenied
	}
	if !containsPrincipal(r.principals, authz.PrincipalKind) {
		return false, ReasonPrincipalDenied
	}
	if r.ownKeysOnly && w.OwnerInstitutionID != authz.InstitutionID {
		// The caller is acting for one institution and the key belongs to
		// another. Nothing in Phase 1A crosses that line.
		return false, ReasonForeignInstitution
	}
	return true, ""
}

func containsKey(set []KEKPurpose, want KEKPurpose) bool {
	for _, k := range set {
		if k == want {
			return true
		}
	}
	return false
}

func containsPrincipal(set []PrincipalKind, want PrincipalKind) bool {
	for _, k := range set {
		if k == want {
			return true
		}
	}
	return false
}

// rateLimited reports whether a key class is rate-limited per principal.
// Biometric and document material is the most sensitive and the most likely
// target of bulk extraction, so it is the class that gets a ceiling (§22.7).
func rateLimited(p KEKPurpose) bool {
	return p == PurposeBiometric || p == PurposeBiometricEphemeral || p == PurposeDocument
}
