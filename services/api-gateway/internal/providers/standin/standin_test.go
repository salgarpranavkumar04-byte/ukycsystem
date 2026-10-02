//go:build dev

package standin

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/verification"
)

func request(typ verification.EvidenceType, subject string) verification.ProviderRequest {
	return verification.ProviderRequest{
		TenantID: uuid.Must(uuid.NewV7()), InstitutionID: uuid.Must(uuid.NewV7()),
		SessionID: uuid.Must(uuid.NewV7()), CheckID: uuid.Must(uuid.NewV7()),
		CheckType: typ, SubjectRef: subject, AttemptNo: 1,
	}
}

func adapters(t *testing.T) map[verification.EvidenceType]*Adapter {
	t.Helper()
	bio, err := NewBiometricAuth("dev")
	if err != nil {
		t.Fatalf("NewBiometricAuth: %v", err)
	}
	scr, err := NewScreening("dev")
	if err != nil {
		t.Fatalf("NewScreening: %v", err)
	}
	live, err := NewLiveness("dev", verification.ThresholdsV0)
	if err != nil {
		t.Fatalf("NewLiveness: %v", err)
	}
	match, err := NewIdentityMatch("dev", verification.ThresholdsV0)
	if err != nil {
		t.Fatalf("NewIdentityMatch: %v", err)
	}
	return map[verification.EvidenceType]*Adapter{
		verification.EvidenceBiometricAuth:      bio,
		verification.EvidenceSanctionsScreening: scr,
		verification.EvidenceLiveness:           live,
		verification.EvidenceIdentityMatch:      match,
	}
}

// ---------------------------------------------------------------- dev only

func TestEveryConstructorRefusesToRunOutsideDev(t *testing.T) {
	// The second of four controls. A stand-in that came up in test or prod
	// would produce findings about fixture people as if they were customers.
	for _, env := range []string{"", "test", "prod", "staging", "DEV", " dev-ish"} {
		t.Run("ENV="+env, func(t *testing.T) {
			builds := map[string]func() error{
				"biometric": func() error { _, err := NewBiometricAuth(env); return err },
				"screening": func() error { _, err := NewScreening(env); return err },
				"liveness":  func() error { _, err := NewLiveness(env, verification.ThresholdsV0); return err },
				"match":     func() error { _, err := NewIdentityMatch(env, verification.ThresholdsV0); return err },
				"documents": func() error { _, err := NewDocumentSource(env); return err },
				"templates": func() error { _, err := NewTemplateExtractor(env); return err },
				"presence":  func() error { _, err := NewPresence(env, verification.ThresholdsV0); return err },
				"all":       func() error { _, err := All(env, verification.ThresholdsV0); return err },
			}
			for name, build := range builds {
				if err := build(); !errors.Is(err, ErrNotDev) {
					t.Errorf("%s started with ENV=%q: %v", name, env, err)
				}
			}
		})
	}
}

// ---------------------------------------------------------------- fixtures

func TestFixturesNeverResembleRealIdentifiers(t *testing.T) {
	// A fixture that looked real would eventually be mistaken for real data in
	// a log, a screenshot or a bug report.
	realLooking := map[string]*regexp.Regexp{
		"PAN":      regexp.MustCompile(`\b[A-Z]{5}[0-9]{4}[A-Z]\b`),
		"Aadhaar":  regexp.MustCompile(`\b[2-9][0-9]{3}\s?[0-9]{4}\s?[0-9]{4}\b`),
		"phone":    regexp.MustCompile(`\b[6-9][0-9]{9}\b`),
		"passport": regexp.MustCompile(`\b[A-Z][0-9]{7}\b`),
	}
	token := regexp.MustCompile(`^fx-[a-z-]+-[0-9]{3}$`)

	src, err := NewDocumentSource("dev")
	if err != nil {
		t.Fatalf("NewDocumentSource: %v", err)
	}

	for _, f := range Catalogue {
		if !token.MatchString(f.Token) {
			t.Errorf("fixture token %q is not an fx-* token", f.Token)
		}

		texts := []string{f.Token, f.Purpose}
		if f.Document == DocumentValid || f.Document == DocumentExpired || f.Document == DocumentTampered {
			doc, err := src.Fetch(context.Background(), "consent", f.Token, DocumentPAN)
			if err != nil {
				t.Fatalf("Fetch %s: %v", f.Token, err)
			}
			texts = append(texts, string(doc.SignedBytes))
		}
		for _, text := range texts {
			for kind, re := range realLooking {
				if m := re.FindString(text); m != "" {
					t.Errorf("fixture %s contains %q, which looks like a real %s", f.Token, m, kind)
				}
			}
		}
	}
}

func TestFixtureTokensAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range Catalogue {
		if seen[f.Token] {
			t.Errorf("fixture token %s appears twice", f.Token)
		}
		seen[f.Token] = true
	}
}

func TestLookupAcceptsATokenOrATokenWithASuffix(t *testing.T) {
	for _, ref := range []string{"fx-pass-001", "fx-pass-001:capture-2"} {
		if f, ok := Lookup(ref); !ok || f.Token != "fx-pass-001" {
			t.Errorf("Lookup(%q) = %v, %v", ref, f.Token, ok)
		}
	}
	for _, ref := range []string{"", "fx-pass", "fx-pass-0011", "real-customer-42", "FX-PASS-001"} {
		if _, ok := Lookup(ref); ok {
			t.Errorf("Lookup(%q) resolved to a fixture", ref)
		}
	}
}

// ---------------------------------------------------------------- outcomes

func TestEveryFixtureProducesTheCataloguedResult(t *testing.T) {
	as := adapters(t)

	expected := func(f Fixture, typ verification.EvidenceType) (verification.Result, bool) {
		switch typ {
		case verification.EvidenceBiometricAuth:
			return verification.Result(f.BiometricAuth), f.BiometricAuth != OutcomeNone
		case verification.EvidenceSanctionsScreening:
			return verification.Result(f.Screening), f.Screening != OutcomeNone
		case verification.EvidenceLiveness:
			if !f.Liveness.Present {
				return "", false
			}
			r, _, _ := verification.ThresholdsV0.Interpret(typ, map[string]int{"liveness_ppm": f.Liveness.PPM}, f.Liveness.Quality)
			return r, true
		case verification.EvidenceIdentityMatch:
			if !f.Match.Present {
				return "", false
			}
			r, _, _ := verification.ThresholdsV0.Interpret(typ, map[string]int{"match_ppm": f.Match.PPM}, f.Match.Quality)
			return r, true
		}
		return "", false
	}

	for _, f := range Catalogue {
		for typ, a := range as {
			t.Run(f.Token+"/"+string(typ), func(t *testing.T) {
				want, applies := expected(f, typ)
				finding, err := a.Evaluate(context.Background(), request(typ, f.Token))

				if !applies {
					if err == nil || !verification.IsPermanent(err) {
						t.Fatalf("a contract that does not apply to %s returned %v, %v; want a permanent error", f.Token, finding.Result, err)
					}
					return
				}
				if err != nil {
					t.Fatalf("Evaluate: %v", err)
				}
				if finding.Result != want {
					t.Fatalf("got %s, want %s", finding.Result, want)
				}
			})
		}
	}
}

func TestEveryContractCoversPassFailAndUnknown(t *testing.T) {
	// The backlog's acceptance criterion, asserted rather than assumed: a
	// contract whose failure path is never exercised is a contract whose
	// failure handling is untested.
	as := adapters(t)

	for typ, a := range as {
		seen := map[verification.Result]string{}
		for _, f := range Catalogue {
			finding, err := a.Evaluate(context.Background(), request(typ, f.Token))
			if err != nil {
				continue
			}
			if _, ok := seen[finding.Result]; !ok {
				seen[finding.Result] = f.Token
			}
		}
		for _, r := range []verification.Result{verification.ResultPass, verification.ResultFail, verification.ResultUnknown} {
			if _, ok := seen[r]; !ok {
				t.Errorf("no fixture makes %s return %s", typ, r)
			}
		}
	}
}

func TestEveryFindingIsMarkedAsAStandInWithCompleteProvenance(t *testing.T) {
	// The third control. Provenance.Validate is the same check the evidence
	// insert runs, so a finding that passes here is one the database accepts.
	for typ, a := range adapters(t) {
		finding, err := a.Evaluate(context.Background(), request(typ, "fx-pass-001"))
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		if finding.Provenance.ProviderClass != verification.ClassStandIn {
			t.Errorf("%s finding has provider class %s", typ, finding.Provenance.ProviderClass)
		}
		if err := finding.Provenance.Validate(typ); err != nil {
			t.Errorf("%s finding has incomplete provenance: %v", typ, err)
		}
		if finding.ResponseSignatureStatus != "VERIFIED" {
			t.Errorf("%s response signature is %s", typ, finding.ResponseSignatureStatus)
		}
	}
}

func TestSignalledContractsCarryTheCoresThresholdsVersion(t *testing.T) {
	// The finding must say which thresholds file decided it, or "why was this
	// rejected" has no answer once the thresholds change.
	a := adapters(t)[verification.EvidenceLiveness]
	finding, err := a.Evaluate(context.Background(), request(verification.EvidenceLiveness, "fx-pass-001"))
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if finding.Provenance.ThresholdsVersion != verification.ThresholdsV0.Version {
		t.Fatalf("thresholds version is %q, want %q", finding.Provenance.ThresholdsVersion, verification.ThresholdsV0.Version)
	}
	if _, ok := finding.Signals["liveness_ppm"]; !ok {
		t.Fatal("the signal the decision rested on was not kept")
	}
}

func TestLowQualityAndSpoofAreDistinguished(t *testing.T) {
	// A spoof is a FAIL; a bad capture of a real person is UNKNOWN. Confusing
	// them would reject honest customers for poor lighting.
	a := adapters(t)[verification.EvidenceLiveness]

	spoof, err := a.Evaluate(context.Background(), request(verification.EvidenceLiveness, "fx-spoof-005"))
	if err != nil {
		t.Fatalf("Evaluate spoof: %v", err)
	}
	low, err := a.Evaluate(context.Background(), request(verification.EvidenceLiveness, "fx-lowquality-007"))
	if err != nil {
		t.Fatalf("Evaluate low quality: %v", err)
	}

	if spoof.Result != verification.ResultFail || spoof.ReasonCodes[0] != "LIVENESS_FAILED" {
		t.Errorf("spoof gave %s %v", spoof.Result, spoof.ReasonCodes)
	}
	if low.Result != verification.ResultUnknown || low.ReasonCodes[0] != verification.ReasonLowQuality {
		t.Errorf("low quality gave %s %v", low.Result, low.ReasonCodes)
	}
}

// ---------------------------------------------------------------- signed responses

// T-LV-06 (F40): a provider response whose signature does not verify becomes
// UNKNOWN(RESPONSE_SIGNATURE_INVALID), never a finding.
func TestAResponseThatFailsVerificationIsUnknownNotAFinding(t *testing.T) {
	// Verified against a key the responder did not use, as if the response had
	// been forged or the provider's key replaced.
	a := adapters(t)[verification.EvidenceBiometricAuth]
	other, err := signing.NewLocalSigner("someone-else", signing.PurposeProviderResponse, devKey("not-the-provider"))
	if err != nil {
		t.Fatalf("NewLocalSigner: %v", err)
	}
	forged := other.RegistryKey()
	forged.KeyID = a.verifier.key.KeyID
	a.verifier = verifier{key: forged}

	finding, err := a.Evaluate(context.Background(), request(verification.EvidenceBiometricAuth, "fx-pass-001"))
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if finding.Result != verification.ResultUnknown {
		t.Fatalf("a response failing verification gave %s; it must never become a PASS", finding.Result)
	}
	if finding.ReasonCodes[0] != ReasonResponseSignatureInvalid || finding.ResponseSignatureStatus != "INVALID" {
		t.Fatalf("got %v with status %s", finding.ReasonCodes, finding.ResponseSignatureStatus)
	}
}

func TestAValidlySignedResponseToADifferentRequestIsRejected(t *testing.T) {
	// The signature proves who sent a response, not that it answers this
	// request. The nonce echo is what ties the two together.
	a := adapters(t)[verification.EvidenceSanctionsScreening]
	a.tamperNonce = true

	finding, err := a.Evaluate(context.Background(), request(verification.EvidenceSanctionsScreening, "fx-pass-001"))
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if finding.Result != verification.ResultUnknown || finding.ReasonCodes[0] != ReasonResponseInvalid {
		t.Fatalf("a mis-echoed nonce gave %s %v", finding.Result, finding.ReasonCodes)
	}
	if finding.ResponseSignatureStatus != "VERIFIED" {
		t.Fatalf("the signature itself was valid, but status is %s", finding.ResponseSignatureStatus)
	}
}

func TestResponsesAreDeterministic(t *testing.T) {
	a := adapters(t)[verification.EvidenceIdentityMatch]
	req := request(verification.EvidenceIdentityMatch, "fx-pass-001")

	first, err := a.Evaluate(context.Background(), req)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	second, err := a.Evaluate(context.Background(), req)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if first.Result != second.Result || string(first.InputDigest) != string(second.InputDigest) {
		t.Fatal("the same request gave different findings")
	}
}

// ---------------------------------------------------------------- misuse

func TestMisuseIsAPermanentErrorNotAFinding(t *testing.T) {
	a := adapters(t)[verification.EvidenceLiveness]

	cases := map[string]verification.ProviderRequest{
		"unknown subject":    request(verification.EvidenceLiveness, "real-customer-42"),
		"wrong check type":   request(verification.EvidenceSanctionsScreening, "fx-pass-001"),
		"no liveness signal": request(verification.EvidenceLiveness, "fx-docsig-fail-002"),
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := a.Evaluate(context.Background(), req)
			if err == nil || !verification.IsPermanent(err) {
				t.Fatalf("got %v; misuse must be permanent so the worker does not retry it", err)
			}
		})
	}
}

func TestACancelledContextIsHonoured(t *testing.T) {
	a := adapters(t)[verification.EvidenceBiometricAuth]
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Evaluate(ctx, request(verification.EvidenceBiometricAuth, "fx-pass-001")); err == nil {
		t.Fatal("Evaluate ignored a cancelled context")
	}
}

// ---------------------------------------------------------------- documents

func TestAValidDocumentVerifiesAgainstTheIssuerKey(t *testing.T) {
	src, err := NewDocumentSource("dev")
	if err != nil {
		t.Fatalf("NewDocumentSource: %v", err)
	}
	doc, err := src.Fetch(context.Background(), "consent", "fx-pass-001", DocumentPAN)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	obj, err := signing.Verify(src.IssuerKey(), signing.CtxSourceDocument, doc.SignedBytes, doc.Signature)
	if err != nil {
		t.Fatalf("a valid stand-in document does not verify: %v", err)
	}
	if !strings.Contains(string(obj.Payload), `"subject_token":"fx-pass-001"`) {
		t.Fatalf("payload does not name its subject: %s", obj.Payload)
	}
	if len(doc.PhotoDigest) != 32 {
		t.Fatal("the document carries no photo digest for identity matching")
	}
}

func TestATamperedDocumentFailsVerification(t *testing.T) {
	src, err := NewDocumentSource("dev")
	if err != nil {
		t.Fatalf("NewDocumentSource: %v", err)
	}
	doc, err := src.Fetch(context.Background(), "consent", "fx-docsig-fail-002", DocumentPAN)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if _, err := signing.Verify(src.IssuerKey(), signing.CtxSourceDocument, doc.SignedBytes, doc.Signature); !errors.Is(err, signing.ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
}

func TestAnExpiredDocumentIsSignedButPastItsExpiry(t *testing.T) {
	// Signature valid, content expired: the expiry gate, not the signature
	// gate, is what must catch it.
	src, err := NewDocumentSource("dev")
	if err != nil {
		t.Fatalf("NewDocumentSource: %v", err)
	}
	doc, err := src.Fetch(context.Background(), "consent", "fx-doc-expired-003", DocumentDrivingLicence)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if _, err := signing.Verify(src.IssuerKey(), signing.CtxSourceDocument, doc.SignedBytes, doc.Signature); err != nil {
		t.Fatalf("the expired document's signature should still verify: %v", err)
	}
	if !strings.Contains(string(doc.SignedBytes), `"expires_on":"`+time.Now().UTC().AddDate(0, 0, -30).Format("2006-01-02")) {
		t.Fatalf("the expired document does not carry a past expiry: %s", doc.SignedBytes)
	}
}

func TestADocumentSourceThatNeverAnswersIsEndedByTheCallersDeadline(t *testing.T) {
	src, err := NewDocumentSource("dev")
	if err != nil {
		t.Fatalf("NewDocumentSource: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = src.Fetch(ctx, "consent", "fx-provider-unknown-004", DocumentPAN)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want the caller's deadline", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("the fetch outlived its deadline")
	}
}

func TestDocumentSourceEdgeCases(t *testing.T) {
	src, err := NewDocumentSource("dev")
	if err != nil {
		t.Fatalf("NewDocumentSource: %v", err)
	}
	if _, err := src.Fetch(context.Background(), "", "fx-pass-001", DocumentPAN); err == nil {
		t.Error("a document was fetched without the holder's consent code")
	}
	if _, err := src.Fetch(context.Background(), "consent", "fx-osv-address-008", DocumentPAN); !errors.Is(err, ErrNoDocument) {
		t.Errorf("a customer-uploaded fixture returned %v, want ErrNoDocument", err)
	}
	if _, err := src.Fetch(context.Background(), "consent", "not-a-fixture", DocumentPAN); err == nil {
		t.Error("an unknown subject returned a document")
	}
}

func TestAllBuildsOneProviderPerContract(t *testing.T) {
	set, err := All("dev", verification.ThresholdsV0)
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	for _, id := range []string{BiometricAuthID, LivenessID, MatchID, ScreeningID} {
		if _, ok := set.Provider(id); !ok {
			t.Errorf("All is missing %s", id)
		}
	}
}
