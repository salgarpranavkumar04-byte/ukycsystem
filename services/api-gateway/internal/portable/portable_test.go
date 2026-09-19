package portable

import (
	"reflect"
	"strings"
	"testing"
)

// jsonNames lists every JSON field name reachable from a type.
func jsonNames(t reflect.Type, seen map[reflect.Type]bool, out map[string]string, path string) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || seen[t] {
		return
	}
	seen[t] = true
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			name = f.Name
		}
		out[name] = path + "." + name
		jsonNames(f.Type, seen, out, path+"."+name)
	}
}

// T-TR-25: the portable credential has nowhere to put a score, a tier, a
// decision, internal reason codes, or anything naming the subject, block or
// session. Those stay in the issuer's own record.
func TestThePortableCredentialCarriesNoScoreDecisionOrSubject(t *testing.T) {
	names := map[string]string{}
	jsonNames(reflect.TypeOf(Envelope{}), map[reflect.Type]bool{}, names, "envelope")
	jsonNames(reflect.TypeOf(Payload{}), map[reflect.Type]bool{}, names, "payload")
	jsonNames(reflect.TypeOf(ReceiptPayload{}), map[reflect.Type]bool{}, names, "receipt")
	for _, forbidden := range []string{
		"score", "scores", "tier", "risk", "decision", "decision_id", "outcome", "reason_codes", "reasons",
		"subject", "subject_reference", "subject_id", "subject_token", "block_id", "identity_block_reference",
		"session_id", "customer_id", "legal_name", "date_of_birth", "address", "name_value", "value",
		"distance", "similarity", "template",
	} {
		if path, ok := names[forbidden]; ok {
			t.Errorf("the portable credential has a %q field (%s)", forbidden, path)
		}
	}
	if len(names) < 30 {
		t.Fatalf("only %d field names found; the walk is not reading the types", len(names))
	}
}

// A field the schema does not declare is refused, not ignored: nothing the
// issuer did not mean to sign rides along in a verified payload.
func TestAPayloadIsParsedStrictly(t *testing.T) {
	good := `{"schema":"ukyc.portable-credential.v1","credential_id":"c","credential_lineage_id":"l","environment":"dev",` +
		`"issued_at":"t","valid_from":"t","valid_until":"t","evidence_basis":"DIRECT_VERIFICATION",` +
		`"assurance":{"overall_level":"AL2","claims":[]},"verification_summary":{"document":{"result":"PASS","ovd_types":[],"provider_classes":[]}},` +
		`"provenance":{"credential_schema_version":"1","policy_version":"p","scoring_engine_version":"s","feature_schema_version":"f","thresholds_version":"th","model_versions":[]},` +
		`"document_commitments":[],"evidence_commitments":[],"status":{"list_id":"sl","index":7}}`
	if p, err := ParsePayload([]byte(good)); err != nil || p.Status.Index != 7 {
		t.Fatalf("a well-formed payload: %+v, %v", p, err)
	}
	for name, raw := range map[string]string{
		"an extra field":   strings.Replace(good, `"environment":"dev",`, `"environment":"dev","score":712,`, 1),
		"another schema":   strings.Replace(good, "ukyc.portable-credential.v1", "ukyc.portable-credential.v2", 1),
		"trailing content": good + `{}`,
	} {
		if _, err := ParsePayload([]byte(raw)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
