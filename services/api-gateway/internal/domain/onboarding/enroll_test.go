package onboarding_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/testenv"
)

type enrolledReference struct {
	state, format, provider string
	session, capture        uuid.UUID
	template                []byte
	quality                 int
}

func referencesOf(t *testing.T, s *testenv.Stack, block uuid.UUID) []enrolledReference {
	t.Helper()
	rows, err := s.Pool.Query(context.Background(), `
		SELECT state, template_format, provider_class, session_id, capture_id, template_ct, template_quality_ppm
		  FROM holder_biometric_references WHERE block_id = $1`, block)
	must(t, err)
	defer rows.Close()
	var out []enrolledReference
	for rows.Next() {
		var r enrolledReference
		must(t, rows.Scan(&r.state, &r.format, &r.provider, &r.session, &r.capture, &r.template, &r.quality))
		out = append(out, r)
	}
	must(t, rows.Err())
	return out
}

// §16 and §30.10: a holder who consents to reuse enrollment at initial KYC is
// enrolled from the very capture that passed liveness and identity match, the
// template sealed, and the reference activated with the block.
func TestAConsentingHolderIsEnrolledFromTheVerifiedCapture(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	tn := s.Tenant(t)
	person := "enrolled-" + uuid.NewString()[:8]
	session, block := s.Enrolled(t, tn, person)
	refs := referencesOf(t, s, block)
	if len(refs) != 1 {
		t.Fatalf("%d references for the block", len(refs))
	}
	r := refs[0]
	if r.state != "ACTIVE" || r.session != session || r.format != testenv.TemplateFormat || r.provider != "STAND_IN" || r.quality != 900_000 {
		t.Fatalf("reference %+v", r)
	}
	var captures int
	must(t, s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM evidence WHERE session_id = $1 AND capture_id = $2 AND result = 'PASS'
		   AND evidence_type IN ('LIVENESS', 'IDENTITY_MATCH')`, session, r.capture).Scan(&captures))
	if captures != 2 {
		t.Fatalf("the reference's capture has %d passing liveness and match evidence", captures)
	}
	if bytes.Contains(r.template, []byte(person)) || bytes.Contains(r.template, []byte(testenv.TemplateFormat)) {
		t.Fatal("the template is stored in the clear")
	}
}

// Enrollment is the holder's option. Without consent there is no reference; a
// capture with no template, or one below the quality minimum, enrolls nothing.
// Either way the block activates.
func TestWithoutConsentOrQualityTheBlockActivatesUnbound(t *testing.T) {
	s := testenv.New(t)
	tn := s.Tenant(t)
	_, plain := s.Verified(t, tn, "unenrolled-"+uuid.NewString()[:8])
	if refs := referencesOf(t, s, plain); len(refs) != 0 {
		t.Fatalf("a reference without consent: %+v", refs)
	}
	_, low := s.Enrolled(t, tn, "lowquality-"+uuid.NewString()[:8])
	if refs := referencesOf(t, s, low); len(refs) != 0 {
		t.Fatalf("a reference below the quality minimum: %+v", refs)
	}
	_, none := s.Enrolled(t, tn, "notemplate-"+uuid.NewString()[:8])
	if refs := referencesOf(t, s, none); len(refs) != 0 {
		t.Fatalf("a reference with no template: %+v", refs)
	}
}

// An extractor that cannot be reached stops the step, to be retried; the
// holder's option is not silently lost, and the block does not activate
// without it.
func TestAnUnreachableExtractorHoldsTheSession(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	tn := s.Tenant(t)
	session, err := s.TryEnrolled(t, tn, "extractor-down-"+uuid.NewString()[:8])
	if err == nil {
		t.Fatal("an unreachable extractor reported no error")
	}
	var state, blockState string
	must(t, s.Pool.QueryRow(ctx, `
		SELECT s.state, b.state FROM verification_sessions s JOIN identity_blocks b ON b.block_id = s.block_id
		 WHERE s.session_id = $1`, session).Scan(&state, &blockState))
	if state == "VERIFIED" || blockState != "PROVISIONAL" {
		t.Fatalf("with the extractor down: session %s, block %s", state, blockState)
	}
}
