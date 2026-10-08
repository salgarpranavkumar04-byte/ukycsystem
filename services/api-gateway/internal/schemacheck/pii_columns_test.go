package schemacheck_test

import (
	"context"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// piiShaped matches column names that suggest personal data. It is broader
// than scripts/lint-pii.py on purpose: a column is a place data rests, and a
// false positive here costs one reviewed line in the allowlist below.
var piiShaped = regexp.MustCompile(`name|dob|birth|phone|mobile|email|address|pan|aadhaar|passport|document_number|` +
	`template|embedding|image|frame|similarity|distance|subject|legal|nationality|photo|face|biometric|claim`)

// reviewedColumns are the PII-shaped columns that hold no personal data in the
// clear, each with the reason. A new entry is a design decision, and belongs in
// review with the migration that needs it.
var reviewedColumns = map[string]string{
	// 18 §G.3: what a relier was given under the holder's standing permission.
	// The names are names; the values are an envelope, and the key id is a key
	// id.
	"change_deliveries.claims":        "claim names only, never a value",
	"change_deliveries.claims_ct":     "the claims as an envelope, in the relier's own custody",
	"change_deliveries.claims_dek_id": "the identifier of the key that opens them",
	// The claims a holder's standing permission covers: names only.
	"consents.standing_claims":                         "claim names the holder allowed to be updated, never a value",
	"authorizations.disclosed_claims":                  "names of the claims consented to, never values (§24.5)",
	"credential_transfer_sessions.requested_claims":    "names of the claims a relier asked for, never values (§15.12)",
	"holder_biometric_references.template_ct":          "AES-256-GCM envelope under the biometric key (C4); emptied on destruction",
	"holder_biometric_references.template_dek_id":      "id of the wrapped key for that envelope",
	"holder_biometric_references.template_format":      "the template encoding's name, not the template",
	"holder_biometric_references.template_quality_ppm": "a quality measure of the template, not the template",
	"identity_block_versions.changed_claim_names":      "names of claims that changed, never values",
	"identity_block_versions.claim_names":              "names of claims present, never values",
	"identity_block_versions.claim_fingerprints":       "institution-keyed HMACs of claim values (§7.2)",
	"identity_block_versions.claim_schema_version":     "the layout version of the claims envelope",
	"identity_block_versions.claims_ct":                "AES-256-GCM envelope under the owner's pii key (C3)",
	"institution_notices.subject_type":                 "names the kind of the recipient's own record: link, block, credential",
	"institution_notices.subject_id":                   "the recipient's own record's id, never another institution's",
	"reuse_requests.face_match":                        "PASS, FAIL or UNKNOWN — a result, never a face or a score",
	"reuse_requests.requested_claims":                  "claim names a relier asked for, never their values",
	"issuance_jobs.claim_names":                        "the names of the claims a credential states, never their values",
	"institution_reliances.claims":                     "claim names the relier consented to, never their values",
	"institution_runtimes.cache_namespace":             "an institution's Valkey key prefix (its slug), not a person's",
	"institution_runtimes.key_namespace":               "a file: or vault: reference to an institution key directory",
	"review_tasks.subject_type":                        "names the kind of the recipient's own record: link or session",
	"review_tasks.subject_id":                          "the recipient's own record's id, never another institution's",
	"reliance_link_basis.disclosed_claims":             "the claim names a presentation disclosed, never their values",
	"kyc_changes.requested_claims":                     "the claim names a change asks to re-verify, never their values",
	"kyc_changes.changed_claims":                       "the claim names a new block version changed, never their values",
	"change_propagations.changed_claims":               "the claim names a change touched, as the block version recorded them",
	"change_notifications.changed_claims_in_scope":     "the changed claim names, intersected with what this relier was disclosed (§G.2): names only",
	"delivered_claims.claims_ct":                       "AES-256-GCM envelope under the RELIER's pii key (C6, §22.11): the claims in its own custody",
	"delivered_claims.claims_dek_id":                   "names the wrapped key, never a value",
	"identity_block_versions.claims_dek_id":            "id of the wrapped key for that envelope",
	"ovd_records.claims_dek_id":                        "id of the wrapped key for the claims envelope",
	"ovd_records.normalised_claims_ct":                 "AES-256-GCM envelope under the owner's pii key (C2)",
	"identity_blocks.subject_reference":                "random, institution-scoped; not derived from the person",
	"institutions.display_name":                        "an institution's name, not a person's",
	"institutions.legal_entity_ref":                    "an institution's legal entity identifier",
	"ovd_records.claim_names":                          "names of claims present, never values",
	"ovd_records.document_number_index":                "institution-keyed HMAC of the number (§12.3)",
	"ovd_records.document_number_index_key_version":    "key version of that HMAC",
	"ovd_records.document_number_masked":               "last four characters at most, CHECK-enforced",
	"raw_document_materials.legal_hold_ref":            "a reference to a legal hold, not to a person",
	"tenants.display_name":                             "a tenant's name, not a person's",
	"verification_checks.subject_ref":                  "the id of the record checked (an OVD or capture), not a person",
}

// TestNoColumnHoldsPlaintextPersonalData is the Sprint 1.2 schema assertion
// (backlog P1.5/S2): claim values live only inside envelopes, and anything else
// that looks like personal data has been reviewed and explained.
func TestNoColumnHoldsPlaintextPersonalData(t *testing.T) {
	conn := connect(t)
	rows, err := conn.Query(context.Background(), `
		SELECT table_name, column_name
		  FROM information_schema.columns
		 WHERE table_schema = 'public' AND table_name <> 'schema_migrations'
		 ORDER BY table_name, column_name`)
	if err != nil {
		t.Fatalf("list columns: %v", err)
	}
	defer rows.Close()

	var flagged []string
	seen := map[string]bool{}
	for rows.Next() {
		var table, column string
		if err := rows.Scan(&table, &column); err != nil {
			t.Fatalf("scan: %v", err)
		}
		key := table + "." + column
		seen[key] = true
		if piiShaped.MatchString(column) {
			if _, ok := reviewedColumns[key]; !ok {
				flagged = append(flagged, key)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate: %v", err)
	}
	if len(flagged) > 0 {
		sort.Strings(flagged)
		t.Fatalf("columns that look like personal data and have not been reviewed:\n  %s\n"+
			"Store the value in an envelope, or add the column to reviewedColumns with the reason it holds no personal data.",
			strings.Join(flagged, "\n  "))
	}

	// A stale allowlist entry would quietly pre-approve a future column of the
	// same name.
	for key := range reviewedColumns {
		if !seen[key] {
			t.Errorf("reviewedColumns lists %s, which no longer exists", key)
		}
	}
}
