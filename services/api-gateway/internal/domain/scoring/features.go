package scoring

import (
	"sort"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// featureSources maps each features-v0 feature to the evidence it is derived
// from.
var featureSources = map[string]verification.EvidenceType{
	FeatureDocumentAuthenticity: verification.EvidenceDocumentSourceSignature,
	FeatureLivenessAssurance:    verification.EvidenceLiveness,
	FeatureIdentityAssurance:    verification.EvidenceIdentityMatch,
	FeatureReuseIntake:          verification.EvidenceCredentialReuse,
}

// BuildInput derives ScoringInput v1 from a session's gate input and verdict.
//
// A feature is derived only from evidence that answered the question. UNKNOWN
// evidence yields no feature at all — so a required feature goes missing and
// the engine returns ERRORED(MISSING_FEATURE) — rather than a zero that would
// read as a confident negative.
func BuildInput(in gates.Input, verdict gates.Results, institutionID, sessionID uuid.UUID, modelVersion string) Input {
	out := Input{
		Schema:                InputSchemaV1,
		SessionID:             sessionID,
		InstitutionID:         institutionID,
		SessionType:           in.SessionType,
		FeatureSchemaVersion:  FeaturesV0.Version,
		RequestedModelVersion: modelVersion,
		EvidenceResults:       map[string]string{},
		HardGatesAllPassed:    !verdict.Failed(),
	}

	byType := map[verification.EvidenceType][]gates.Evidence{}
	for _, e := range in.Evidence {
		byType[e.Type] = append(byType[e.Type], e)
		out.EvidenceResults[string(e.Type)] = worst(out.EvidenceResults[string(e.Type)], string(e.Result))
	}

	names := make([]string, 0, len(featureSources))
	for name := range featureSources {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		records := byType[featureSources[name]]
		if len(records) == 0 {
			continue
		}
		f := Feature{Name: name, ValuePPM: MaxPPM, ConfidencePPM: MaxPPM, ProviderClass: string(records[0].ProviderClass)}
		usable := true
		for _, e := range records {
			f.SourceEvidenceIDs = append(f.SourceEvidenceIDs, e.ID)
			switch e.Result {
			case verification.ResultPass:
			case verification.ResultFail:
				f.ValuePPM = 0
			default:
				usable = false
			}
			if e.ProviderClass != verification.ProviderClass(f.ProviderClass) {
				// Mixed provenance is reported as the weakest class present.
				f.ProviderClass = string(weakerClass(verification.ProviderClass(f.ProviderClass), e.ProviderClass))
			}
		}
		if usable {
			out.Features = append(out.Features, f)
		}
	}
	return out.Normalise()
}

// worst keeps FAIL over UNKNOWN over PASS, so a summary never looks better than
// its worst record.
func worst(current, next string) string {
	rank := map[string]int{"": 0, "PASS": 1, "UNKNOWN": 2, "FAIL": 3}
	if rank[next] > rank[current] {
		return next
	}
	return current
}

func weakerClass(a, b verification.ProviderClass) verification.ProviderClass {
	rank := map[verification.ProviderClass]int{
		verification.ClassValidated: 3, verification.ClassUnvalidatedModel: 2, verification.ClassStandIn: 1,
	}
	if rank[b] < rank[a] {
		return b
	}
	return a
}
