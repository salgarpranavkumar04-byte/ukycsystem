package gates

import (
	"math/rand"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/verification"
)

var now = time.Date(2026, 9, 17, 12, 0, 0, 0, time.UTC)

func ev(typ verification.EvidenceType, result verification.Result, subject string, reasons ...string) Evidence {
	return Evidence{
		ID: uuid.Must(uuid.NewV7()), Type: typ, Context: "INITIAL_KYC", Result: result,
		ReasonCodes: reasons, ProviderClass: verification.ClassStandIn,
		ValidUntil: now.Add(time.Hour), SubjectRef: subject,
	}
}

// happy is a complete, all-passing FULL onboarding for one identity document.
func happy() Input {
	doc := "ovd-1"
	return Input{
		SessionType: SessionFull, Env: "dev", At: now,
		IdentityDocuments: []string{doc},
		Evidence: []Evidence{
			ev(verification.EvidenceDocumentSourceSignature, verification.ResultPass, doc),
			ev(verification.EvidenceDocumentIntegrity, verification.ResultPass, doc),
			ev(verification.EvidenceDocumentExpiry, verification.ResultPass, doc),
			ev(verification.EvidenceLiveness, verification.ResultPass, "capture-1"),
			ev(verification.EvidenceIdentityMatch, verification.ResultPass, "capture-1"),
		},
	}
}

func outcome(t *testing.T, r Results, gate ID) Outcome {
	t.Helper()
	for _, o := range r.Outcomes {
		if o.Gate == gate {
			return o
		}
	}
	t.Fatalf("no outcome for %s", gate)
	return Outcome{}
}

func TestACompleteAllPassingSessionPassesEveryGate(t *testing.T) {
	r, err := Evaluate(happy())
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !r.Passed() {
		for _, o := range r.Outcomes {
			t.Logf("%s: %s %v", o.Gate, o.Result, o.ReasonCodes)
		}
		t.Fatal("a complete, all-passing session did not pass its gates")
	}
	wantGates := []ID{DocSig, DocIntegrity, DocExpiry, LiveInitial, IdentityMat, Capture, Provenance, Freshness}
	var got []ID
	for _, o := range r.Outcomes {
		got = append(got, o.Gate)
	}
	if !slices.Equal(got, wantGates) {
		t.Fatalf("gates evaluated %v, want the onboarding catalogue %v", got, wantGates)
	}
}

func TestEachEvidenceFailureFailsItsGateWithTheCataloguedReason(t *testing.T) {
	cases := []struct {
		typ    verification.EvidenceType
		gate   ID
		reason string
	}{
		{verification.EvidenceDocumentSourceSignature, DocSig, "DOC_SIG_INVALID"},
		{verification.EvidenceDocumentIntegrity, DocIntegrity, ReasonDocIntegrityFailed},
		{verification.EvidenceDocumentExpiry, DocExpiry, ReasonDocExpired},
		{verification.EvidenceLiveness, LiveInitial, ReasonLivenessFailed},
		{verification.EvidenceIdentityMatch, IdentityMat, ReasonIdentityMismatch},
	}
	for _, tc := range cases {
		t.Run(string(tc.gate), func(t *testing.T) {
			in := happy()
			for i := range in.Evidence {
				if in.Evidence[i].Type == tc.typ {
					in.Evidence[i].Result = verification.ResultFail
					in.Evidence[i].ReasonCodes = []string{"DOC_SIG_INVALID"}
				}
			}
			r, err := Evaluate(in)
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			o := outcome(t, r, tc.gate)
			if o.Result != verification.ResultFail || !slices.Contains(o.ReasonCodes, tc.reason) {
				t.Fatalf("%s gave %s %v, want FAIL with %s", tc.gate, o.Result, o.ReasonCodes, tc.reason)
			}
			if !r.Failed() {
				t.Fatal("a failed gate did not fail the results")
			}
		})
	}
}

func TestMissingEvidenceIsUnknownNeverAPass(t *testing.T) {
	// The absence of a failure is not a success. A session whose liveness check
	// never ran must not pass the liveness gate.
	in := happy()
	in.Evidence = slices.DeleteFunc(in.Evidence, func(e Evidence) bool {
		return e.Type == verification.EvidenceLiveness
	})

	r, err := Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	o := outcome(t, r, LiveInitial)
	if o.Result != verification.ResultUnknown || o.ReasonCodes[0] != ReasonEvidenceMissing {
		t.Fatalf("missing liveness gave %s %v", o.Result, o.ReasonCodes)
	}
	if r.Passed() {
		t.Fatal("a session with no liveness evidence passed its gates")
	}
}

func TestUnknownEvidenceKeepsItsReasons(t *testing.T) {
	// INSUFFICIENT_EVIDENCE is mapped by policy per reason — LOW_QUALITY may
	// reject where PROVIDER_UNAVAILABLE goes to review — so the reason must
	// survive the gate.
	in := happy()
	for i := range in.Evidence {
		if in.Evidence[i].Type == verification.EvidenceLiveness {
			in.Evidence[i].Result = verification.ResultUnknown
			in.Evidence[i].ReasonCodes = []string{verification.ReasonLowQuality}
		}
	}
	r, err := Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !r.Unknown() || !slices.Contains(r.ReasonCodes(verification.ResultUnknown), verification.ReasonLowQuality) {
		t.Fatalf("unknown reasons were %v", r.ReasonCodes(verification.ResultUnknown))
	}
}

func TestEveryIdentityDocumentIsGatedSeparately(t *testing.T) {
	// Two documents, one forged. A passing signature on the other must not
	// carry the session.
	in := happy()
	in.IdentityDocuments = []string{"ovd-1", "ovd-2"}
	in.Evidence = append(in.Evidence,
		ev(verification.EvidenceDocumentSourceSignature, verification.ResultFail, "ovd-2", "DOC_SIG_INVALID"),
		ev(verification.EvidenceDocumentIntegrity, verification.ResultPass, "ovd-2"),
		ev(verification.EvidenceDocumentExpiry, verification.ResultPass, "ovd-2"),
	)

	r, err := Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if o := outcome(t, r, DocSig); o.Result != verification.ResultFail {
		t.Fatalf("one forged document of two gave %s", o.Result)
	}

	// And a document with no signature evidence at all is not waved through
	// because another document has some.
	in = happy()
	in.IdentityDocuments = []string{"ovd-1", "ovd-unchecked"}
	r, err = Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if o := outcome(t, r, DocSig); o.Result != verification.ResultUnknown {
		t.Fatalf("an unchecked second document gave %s", o.Result)
	}
}

func TestAnExhaustionRecordCoversEveryDocumentOfItsType(t *testing.T) {
	in := happy()
	in.Evidence = slices.DeleteFunc(in.Evidence, func(e Evidence) bool {
		return e.Type == verification.EvidenceDocumentSourceSignature
	})
	exhausted := ev(verification.EvidenceDocumentSourceSignature, verification.ResultUnknown, "", verification.ReasonProviderUnavailable)
	in.Evidence = append(in.Evidence, exhausted)

	r, err := Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	o := outcome(t, r, DocSig)
	if o.Result != verification.ResultUnknown || !slices.Contains(o.EvidenceIDs, exhausted.ID) {
		t.Fatalf("exhaustion evidence gave %s resting on %v", o.Result, o.EvidenceIDs)
	}
}

func TestAnOnboardingSessionWithNoIdentityDocumentCannotPass(t *testing.T) {
	in := happy()
	in.IdentityDocuments = nil
	r, err := Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if r.Passed() {
		t.Fatal("a session with no identity document passed its gates")
	}
	if o := outcome(t, r, DocSig); o.ReasonCodes[0] != ReasonNoIdentityDocument {
		t.Fatalf("got %v", o.ReasonCodes)
	}
}

// ---------------------------------------------------------------- HG-CAPTURE

func TestLivenessAndMatchFromDifferentCapturesFail(t *testing.T) {
	// A live person passing liveness while a photograph of someone else passes
	// the match: two genuine findings about two different people.
	in := happy()
	a, b := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	for i := range in.Evidence {
		switch in.Evidence[i].Type {
		case verification.EvidenceLiveness:
			in.Evidence[i].CaptureID = &a
		case verification.EvidenceIdentityMatch:
			in.Evidence[i].CaptureID = &b
		}
	}
	for _, env := range []string{"dev", "prod"} {
		in.Env = env
		for i := range in.Evidence {
			in.Evidence[i].ProviderClass = verification.ClassValidated
		}
		r, err := Evaluate(in)
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if o := outcome(t, r, Capture); o.Result != verification.ResultFail {
			t.Fatalf("ENV=%s: two different captures gave %s", env, o.Result)
		}
	}
}

func TestAMissingCaptureIsToleratedOnlyInDev(t *testing.T) {
	in := happy() // stand-in evidence carries no capture ids

	r, err := Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if o := outcome(t, r, Capture); o.Result != verification.ResultPass {
		t.Fatalf("dev with no capture ids gave %s", o.Result)
	}

	in.Env = "prod"
	for i := range in.Evidence {
		in.Evidence[i].ProviderClass = verification.ClassValidated
	}
	r, err = Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if o := outcome(t, r, Capture); o.Result != verification.ResultFail {
		t.Fatalf("prod with no capture ids gave %s", o.Result)
	}
}

func TestTheSameCapturePasses(t *testing.T) {
	in := happy()
	c := uuid.Must(uuid.NewV7())
	for i := range in.Evidence {
		if in.Evidence[i].Type == verification.EvidenceLiveness || in.Evidence[i].Type == verification.EvidenceIdentityMatch {
			in.Evidence[i].CaptureID = &c
		}
	}
	in.Env = "prod"
	for i := range in.Evidence {
		in.Evidence[i].ProviderClass = verification.ClassValidated
	}
	r, err := Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !r.Passed() {
		t.Fatalf("a validated prod session on one capture did not pass: %+v", r.Outcomes)
	}
}

// ---------------------------------------------------------------- HG-PROV

func TestStandInEvidenceIsRejectedOutsideDev(t *testing.T) {
	// The fourth control that keeps stand-ins out of a real decision, after the
	// build tag, the ENV refusal and the provider_class stamp.
	for _, env := range []string{"test", "prod"} {
		in := happy()
		in.Env = env
		r, err := Evaluate(in)
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		o := outcome(t, r, Provenance)
		if o.Result != verification.ResultFail || o.ReasonCodes[0] != ReasonProviderClassNotPermitted {
			t.Fatalf("ENV=%s: stand-in evidence gave %s %v", env, o.Result, o.ReasonCodes)
		}
		if !r.Failed() {
			t.Fatalf("ENV=%s: stand-in evidence did not fail the session", env)
		}
	}
}

func TestTheProviderClassTableFromTheDesign(t *testing.T) {
	// §13.6.
	want := map[verification.ProviderClass]map[string]bool{
		verification.ClassStandIn:          {"dev": true, "test": false, "prod": false},
		verification.ClassUnvalidatedModel: {"dev": true, "test": true, "prod": false},
		verification.ClassValidated:        {"dev": true, "test": true, "prod": true},
		"MADE_UP":                          {"dev": false, "test": false, "prod": false},
	}
	for class, envs := range want {
		for env, permitted := range envs {
			if got := classPermitted(class, env); got != permitted {
				t.Errorf("%s in %s: permitted=%v, want %v", class, env, got, permitted)
			}
		}
	}
}

// ---------------------------------------------------------------- HG-FRESH

func TestStaleEvidenceIsUnknownAtDecisionTime(t *testing.T) {
	// Evaluated at decision time, so a sweeper that has fallen behind cannot
	// make stale evidence count.
	in := happy()
	in.Evidence[3].ValidUntil = now.Add(-time.Second)

	r, err := Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	o := outcome(t, r, Freshness)
	if o.Result != verification.ResultUnknown || o.ReasonCodes[0] != ReasonEvidenceStale {
		t.Fatalf("stale evidence gave %s %v", o.Result, o.ReasonCodes)
	}

	in.Evidence[3].ValidUntil = now // exactly at the bound is already stale
	r, _ = Evaluate(in)
	if outcome(t, r, Freshness).Result != verification.ResultUnknown {
		t.Fatal("evidence valid until exactly the decision time was treated as fresh")
	}
}

// ---------------------------------------------------------------- reuse

func TestReuseSessionsAreGatedOnTheirIntake(t *testing.T) {
	in := Input{SessionType: SessionReuse, Env: "dev", At: now, Evidence: []Evidence{
		ev(verification.EvidenceCredentialReuse, verification.ResultFail, "transfer-1", "RECEIPT_INVALID"),
	}}
	r, err := Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if o := outcome(t, r, ReuseIntake); o.Result != verification.ResultFail || o.ReasonCodes[0] != ReasonReuseIntakeFailed {
		t.Fatalf("a failed reuse intake gave %s %v", o.Result, o.ReasonCodes)
	}
}

// ---------------------------------------------------------------- properties

// TestAnyGateFailureFailsTheSessionWhateverElseIsTrue is the backlog's property
// test (P1.4/S1): a FAIL on any gated evidence yields a failed result no matter
// what the rest of the evidence says. Scoring cannot see this result until it
// has already been decided.
//
// Generated from a fixed seed, so a failure reproduces exactly.
func TestAnyGateFailureFailsTheSessionWhateverElseIsTrue(t *testing.T) {
	rng := rand.New(rand.NewSource(20260917))
	gated := []verification.EvidenceType{
		verification.EvidenceDocumentSourceSignature, verification.EvidenceDocumentIntegrity,
		verification.EvidenceDocumentExpiry, verification.EvidenceLiveness, verification.EvidenceIdentityMatch,
	}
	results := []verification.Result{verification.ResultPass, verification.ResultFail, verification.ResultUnknown}
	classes := []verification.ProviderClass{verification.ClassStandIn, verification.ClassUnvalidatedModel, verification.ClassValidated}
	envs := []string{"dev", "test", "prod"}

	const iterations = 5000
	for i := range iterations {
		docs := []string{"ovd-a", "ovd-b"}[:1+rng.Intn(2)]
		in := Input{SessionType: SessionFull, Env: envs[rng.Intn(len(envs))], At: now, IdentityDocuments: docs}

		anyFail, anyUnknown := false, false
		for _, typ := range gated {
			subjects := []string{"capture"}
			if typ == verification.EvidenceDocumentSourceSignature || typ == verification.EvidenceDocumentIntegrity ||
				typ == verification.EvidenceDocumentExpiry {
				subjects = docs
			}
			for _, s := range subjects {
				if rng.Intn(6) == 0 {
					continue // sometimes missing
				}
				r := results[rng.Intn(len(results))]
				anyFail = anyFail || r == verification.ResultFail
				anyUnknown = anyUnknown || r == verification.ResultUnknown
				e := ev(typ, r, s, "SOME_REASON")
				if rng.Intn(3) == 0 {
					// Providers do not always explain themselves.
					e.ReasonCodes = nil
				}
				e.ProviderClass = classes[rng.Intn(len(classes))]
				if rng.Intn(10) == 0 {
					e.ValidUntil = now.Add(-time.Minute)
				}
				in.Evidence = append(in.Evidence, e)
			}
		}

		got, err := Evaluate(in)
		if err != nil {
			t.Fatalf("iteration %d: Evaluate: %v", i, err)
		}
		if anyFail && !got.Failed() {
			t.Fatalf("iteration %d: gated evidence failed but the session did not: %+v", i, got.Outcomes)
		}
		if got.Passed() && (anyFail || anyUnknown || len(in.Evidence) == 0) {
			t.Fatalf("iteration %d: passed despite a failure, an unknown or no evidence", i)
		}
		for _, o := range got.Outcomes {
			if o.Result != verification.ResultPass && len(o.ReasonCodes) == 0 {
				t.Fatalf("iteration %d: %s is %s with no reason", i, o.Gate, o.Result)
			}
		}
	}
}

func TestEvaluateIsDeterministic(t *testing.T) {
	in := happy()
	in.Evidence[0].Result = verification.ResultUnknown
	in.Evidence[0].ReasonCodes = []string{"B", "A"}

	first, err := Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	for range 50 {
		again, err := Evaluate(in)
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		for i := range first.Outcomes {
			a, b := first.Outcomes[i], again.Outcomes[i]
			if a.Gate != b.Gate || a.Result != b.Result || !slices.Equal(a.ReasonCodes, b.ReasonCodes) ||
				!slices.Equal(a.EvidenceIDs, b.EvidenceIDs) {
				t.Fatalf("Evaluate gave different outcomes for the same input: %+v vs %+v", a, b)
			}
		}
	}
}

func TestEvaluateRejectsIncompleteInput(t *testing.T) {
	in := happy()
	in.At = time.Time{}
	if _, err := Evaluate(in); err == nil {
		t.Error("Evaluate accepted a zero decision time")
	}
	in = happy()
	in.Env = ""
	if _, err := Evaluate(in); err == nil {
		t.Error("Evaluate accepted no environment")
	}
	in = happy()
	in.SessionType = "SOMETHING_ELSE"
	if _, err := Evaluate(in); err == nil {
		t.Error("Evaluate accepted an unknown session type")
	}
}

// Catalogue is what policy validation trusts; it must be exactly what Evaluate
// runs, or a policy could be accepted for gates that never execute.
func TestCatalogueMatchesWhatEvaluateRuns(t *testing.T) {
	for _, sessionType := range []string{SessionFull, SessionReuse} {
		in := happy()
		in.SessionType = sessionType
		r, err := Evaluate(in)
		if err != nil {
			t.Fatalf("%s: Evaluate: %v", sessionType, err)
		}
		var ran []ID
		for _, o := range r.Outcomes {
			ran = append(ran, o.Gate)
		}
		want, err := Catalogue(sessionType)
		if err != nil {
			t.Fatalf("Catalogue: %v", err)
		}
		if !slices.Equal(ran, want) {
			t.Fatalf("%s: Evaluate ran %v, Catalogue says %v", sessionType, ran, want)
		}
	}
	if _, err := Catalogue("TRANSFER"); err == nil {
		t.Fatal("a catalogue was returned for a session type Phase 1A does not have")
	}
}

// A FAIL or UNKNOWN is what it says whether or not the provider gave a reason.
// Found by the policy property test: HG-DOC-SIG takes its reasons from the
// evidence, and a FAIL with none used to read as a pass.
func TestAResultWithoutReasonCodesKeepsItsVerdict(t *testing.T) {
	gated := map[verification.EvidenceType]ID{
		verification.EvidenceDocumentSourceSignature: DocSig,
		verification.EvidenceDocumentIntegrity:       DocIntegrity,
		verification.EvidenceDocumentExpiry:          DocExpiry,
		verification.EvidenceLiveness:                LiveInitial,
		verification.EvidenceIdentityMatch:           IdentityMat,
	}
	for typ, gate := range gated {
		for _, result := range []verification.Result{verification.ResultFail, verification.ResultUnknown} {
			t.Run(string(gate)+"/"+string(result), func(t *testing.T) {
				in := happy()
				for i := range in.Evidence {
					if in.Evidence[i].Type == typ {
						in.Evidence[i].Result, in.Evidence[i].ReasonCodes = result, nil
					}
				}
				r, err := Evaluate(in)
				if err != nil {
					t.Fatalf("Evaluate: %v", err)
				}
				o := outcome(t, r, gate)
				if o.Result != result || len(o.ReasonCodes) == 0 {
					t.Fatalf("%s evidence without reasons gave %s %v", result, o.Result, o.ReasonCodes)
				}
			})
		}
	}
}
