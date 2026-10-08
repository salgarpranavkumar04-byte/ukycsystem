package agent_test

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/portable"
)

func credentialPayload() portable.Payload {
	return portable.Payload{
		Schema: portable.Schema, CredentialID: "cred-1", CredentialLineageID: "lineage-1", Environment: "dev",
		IssuedAt: "2026-09-19T10:00:00Z", ValidFrom: "2026-09-19T10:00:00Z", ValidUntil: "2027-09-19T10:00:00Z",
		EvidenceBasis: portable.BasisDirect,
		Assurance: portable.Assurance{OverallLevel: portable.AL2, Claims: []portable.ClaimAssurance{
			{Name: "legal_name", Level: portable.AL2, Methods: []string{"OVD_SIGNED_SOURCE"}, VerifiedAt: "2026-09-19T09:59:00Z", Commitment: digest()},
			{Name: "date_of_birth", Level: portable.AL2, Methods: []string{"OVD_SIGNED_SOURCE"}, VerifiedAt: "2026-09-19T09:59:00Z", Commitment: digest()},
		}},
		VerificationSummary: portable.VerificationSummary{Document: portable.DocumentSummary{
			Result: "PASS", OVDTypes: []string{"AADHAAR_XML"}, ProviderClasses: []string{"STAND_IN"}}},
		Provenance: portable.Provenance{CredentialSchemaVersion: portable.SchemaVersion, PolicyVersion: "policy-v1.0.0",
			ScoringEngineVersion: "score-stub-v0", FeatureSchemaVersion: "fs-v0", ThresholdsVersion: "th-v0", ModelVersions: []string{}},
		DocumentCommitments: []string{digest()},
		EvidenceCommitments: []string{digest(), digest()},
		Status:              portable.StatusRef{ListID: "sl-bank-a-1", Index: 90210},
	}
}

func statusListPayload(t *testing.T) portable.StatusListPayload {
	t.Helper()
	bits := make([]byte, portable.MinStatusListSize*portable.BitsPerEntry/8)
	must(t, portable.SetEntry(bits, 90210, portable.StatusRevoked))
	encoded, err := portable.EncodeBits(bits)
	must(t, err)
	return portable.StatusListPayload{ListID: "sl-bank-a-1", ListVersion: 3, BitsPerEntry: portable.BitsPerEntry,
		Size: portable.MinStatusListSize, Encoding: portable.StatusListEncoding, Bits: encoded,
		PublishedAt: "2026-09-19T10:00:00Z", NextPublicationBy: "2026-09-19T10:15:00Z"}
}

func receiptPayload() portable.ReceiptPayload {
	return portable.ReceiptPayload{RegistryID: registryID, LogSeq: 42, CredentialDigest: digest(),
		IssuerInstitutionID: uuid.NewString(), KeyID: "bank-a.credential_signing.v1", LoggedAt: "2026-09-19T10:00:01Z"}
}

func presentationReceiptPayload() portable.PresentationReceiptPayload {
	return portable.PresentationReceiptPayload{
		PresentationID: uuid.NewString(), AudienceInstitutionID: uuid.NewString(), RPNonceDigest: digest(),
		PurposeCode: "ACCOUNT_OPENING", CredentialDigest: digest(),
		HolderVerification: portable.HolderVerificationRef{
			CaptureID: uuid.NewString(), LivenessEvidenceDigest: digest(), MatchEvidenceDigest: digest(), Result: "PASS",
		},
		ConsentID: uuid.NewString(), DisclosedClaims: []string{"legal_name"}, AuthorizedAt: "2026-09-19T10:00:01Z",
	}
}

// An institution agent signs a well-formed credential and status list with the
// key of each one's purpose, and a trust agent signs a receipt with its
// trust_log key; each signature verifies.
func TestAgentsSignIssuanceArtefacts(t *testing.T) {
	inst := newAgent(t, agent.ModeInstitution, 100, signing.PurposeCredentialSigning, signing.PurposeStatusSigning)
	trust := newAgent(t, agent.ModeTrust, 100, signing.PurposeTrustLog, signing.PurposePresentationBinding)
	for _, tc := range []struct {
		name    string
		f       *fixture
		ctx     signing.Context
		typ     string
		issuer  string
		key     *signing.LocalSigner
		payload any
	}{
		{"a credential", inst, signing.CtxCredential, portable.HeaderType, institution, inst.keys[signing.PurposeCredentialSigning], credentialPayload()},
		{"a status list", inst, signing.CtxStatusList, portable.StatusListHeaderType, institution, inst.keys[signing.PurposeStatusSigning], statusListPayload(t)},
		{"a receipt", trust, signing.CtxIssuanceReceipt, portable.ReceiptHeaderType, "", trust.keys[signing.PurposeTrustLog], receiptPayload()},
		{"a presentation receipt", trust, signing.CtxPresentationReceipt, portable.PresentationReceiptHeaderType, "",
			trust.keys[signing.PurposePresentationBinding], presentationReceiptPayload()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := request(t, tc.ctx, signing.Header{Typ: tc.typ, IssuerInstitutionID: tc.issuer, KeyID: tc.key.KeyID(), Alg: signing.Ed25519}, tc.payload)
			resp, err := tc.f.agent.Sign(req)
			must(t, err)
			signed, _ := base64.RawURLEncoding.DecodeString(req.SigningObject)
			sig, _ := base64.RawURLEncoding.DecodeString(resp.Signature)
			if _, err := signing.Verify(tc.key.RegistryKey(), tc.ctx, signed, sig); err != nil {
				t.Fatalf("the signature does not verify: %v", err)
			}
		})
	}
}

// The agent signs a credential, a status list or a receipt only when it is one:
// each malformed variant is refused as outside the schema, and none is logged.
func TestAgentsRefuseMalformedIssuanceArtefacts(t *testing.T) {
	inst := newAgent(t, agent.ModeInstitution, 100, signing.PurposeCredentialSigning, signing.PurposeStatusSigning)
	trust := newAgent(t, agent.ModeTrust, 100, signing.PurposeTrustLog, signing.PurposePresentationBinding)
	credKey, statusKey, logKey := inst.keys[signing.PurposeCredentialSigning], inst.keys[signing.PurposeStatusSigning], trust.keys[signing.PurposeTrustLog]
	presentationKey := trust.keys[signing.PurposePresentationBinding]

	credential := func(edit func(p *portable.Payload)) agent.SignRequest {
		p := credentialPayload()
		edit(&p)
		return request(t, signing.CtxCredential, signing.Header{Typ: portable.HeaderType, IssuerInstitutionID: institution, KeyID: credKey.KeyID(), Alg: signing.Ed25519}, p)
	}
	statusList := func(edit func(p *portable.StatusListPayload)) agent.SignRequest {
		p := statusListPayload(t)
		edit(&p)
		return request(t, signing.CtxStatusList, signing.Header{Typ: portable.StatusListHeaderType, IssuerInstitutionID: institution, KeyID: statusKey.KeyID(), Alg: signing.Ed25519}, p)
	}
	receipt := func(edit func(p *portable.ReceiptPayload)) agent.SignRequest {
		p := receiptPayload()
		edit(&p)
		return request(t, signing.CtxIssuanceReceipt, signing.Header{Typ: portable.ReceiptHeaderType, KeyID: logKey.KeyID(), Alg: signing.Ed25519}, p)
	}
	presentation := func(edit func(p *portable.PresentationReceiptPayload)) agent.SignRequest {
		p := presentationReceiptPayload()
		edit(&p)
		return request(t, signing.CtxPresentationReceipt, signing.Header{Typ: portable.PresentationReceiptHeaderType,
			KeyID: presentationKey.KeyID(), Alg: signing.Ed25519}, p)
	}
	// A well-formed credential with one field more: a score.
	var scored map[string]any
	raw, err := json.Marshal(credentialPayload())
	must(t, err)
	must(t, json.Unmarshal(raw, &scored))
	scored["score"] = 712

	for name, tc := range map[string]struct {
		f   *fixture
		req agent.SignRequest
	}{
		"a credential for another environment": {inst, credential(func(p *portable.Payload) { p.Environment = "prod" })},
		"a credential of another schema":       {inst, credential(func(p *portable.Payload) { p.Schema = "ukyc.portable-credential.v99" })},
		"a credential with a score":            {inst, request(t, signing.CtxCredential, signing.Header{Typ: portable.HeaderType, IssuerInstitutionID: institution, KeyID: credKey.KeyID(), Alg: signing.Ed25519}, scored)},
		"a credential with no id":              {inst, credential(func(p *portable.Payload) { p.CredentialID = " " })},
		"a credential with no lineage":         {inst, credential(func(p *portable.Payload) { p.CredentialLineageID = "" })},
		"an unknown evidence basis":            {inst, credential(func(p *portable.Payload) { p.EvidenceBasis = "HEARSAY" })},
		"an issued_at that is not a time":      {inst, credential(func(p *portable.Payload) { p.IssuedAt = "yesterday" })},
		"a validity that ends as it starts":    {inst, credential(func(p *portable.Payload) { p.ValidUntil = p.ValidFrom })},
		"an unknown overall level":             {inst, credential(func(p *portable.Payload) { p.Assurance.OverallLevel = "AL9" })},
		"no claims":                            {inst, credential(func(p *portable.Payload) { p.Assurance.Claims = []portable.ClaimAssurance{} })},
		"a claim named twice": {inst, credential(func(p *portable.Payload) {
			p.Assurance.Claims[1].Name = p.Assurance.Claims[0].Name
		})},
		"a claim with no method":         {inst, credential(func(p *portable.Payload) { p.Assurance.Claims[0].Methods = []string{} })},
		"a claim at an unknown level":    {inst, credential(func(p *portable.Payload) { p.Assurance.Claims[0].Level = "HIGH" })},
		"a claim commitment too short":   {inst, credential(func(p *portable.Payload) { p.Assurance.Claims[0].Commitment = "c2hvcnQ" })},
		"a claim verified at no time":    {inst, credential(func(p *portable.Payload) { p.Assurance.Claims[0].VerifiedAt = "" })},
		"a document commitment in clear": {inst, credential(func(p *portable.Payload) { p.DocumentCommitments = []string{"XXXX1234"} })},
		"an evidence commitment in clear": {inst, credential(func(p *portable.Payload) {
			p.EvidenceCommitments = append(p.EvidenceCommitments, "not-a-digest")
		})},
		"another schema version":          {inst, credential(func(p *portable.Payload) { p.Provenance.CredentialSchemaVersion = "99" })},
		"a malformed status list id":      {inst, credential(func(p *portable.Payload) { p.Status.ListID = "../lists" })},
		"a negative status index":         {inst, credential(func(p *portable.Payload) { p.Status.Index = -1 })},
		"a list below the herd size":      {inst, statusList(func(p *portable.StatusListPayload) { p.Size = portable.MinStatusListSize / 2 })},
		"a list of another width":         {inst, statusList(func(p *portable.StatusListPayload) { p.BitsPerEntry = 1 })},
		"a list of another encoding":      {inst, statusList(func(p *portable.StatusListPayload) { p.Encoding = "base64url" })},
		"a list whose bits are not gzip":  {inst, statusList(func(p *portable.StatusListPayload) { p.Bits = digest() })},
		"a list with no version":          {inst, statusList(func(p *portable.StatusListPayload) { p.ListVersion = 0 })},
		"a malformed list id":             {inst, statusList(func(p *portable.StatusListPayload) { p.ListID = "" })},
		"a list due before it is out":     {inst, statusList(func(p *portable.StatusListPayload) { p.NextPublicationBy = p.PublishedAt })},
		"a receipt for another registry":  {trust, receipt(func(p *portable.ReceiptPayload) { p.RegistryID = "prod-registry" })},
		"a receipt at no log position":    {trust, receipt(func(p *portable.ReceiptPayload) { p.LogSeq = 0 })},
		"a receipt with a short digest":   {trust, receipt(func(p *portable.ReceiptPayload) { p.CredentialDigest = "c2hvcnQ" })},
		"a receipt naming no institution": {trust, receipt(func(p *portable.ReceiptPayload) { p.IssuerInstitutionID = "bank-a" })},
		"a receipt naming no key":         {trust, receipt(func(p *portable.ReceiptPayload) { p.KeyID = "" })},
		"a receipt logged at no time":     {trust, receipt(func(p *portable.ReceiptPayload) { p.LoggedAt = "soon" })},
		"a presentation receipt for no audience": {trust, presentation(func(p *portable.PresentationReceiptPayload) {
			p.AudienceInstitutionID = "bank-b"
		})},
		"a presentation receipt of a failed check": {trust, presentation(func(p *portable.PresentationReceiptPayload) {
			p.HolderVerification.Result = "FAIL"
		})},
		"a presentation receipt naming no capture": {trust, presentation(func(p *portable.PresentationReceiptPayload) {
			p.HolderVerification.CaptureID = ""
		})},
		"a presentation receipt with a short digest": {trust, presentation(func(p *portable.PresentationReceiptPayload) {
			p.CredentialDigest = "c2hvcnQ"
		})},
		"a presentation receipt for no purpose": {trust, presentation(func(p *portable.PresentationReceiptPayload) {
			p.PurposeCode = "account opening"
		})},
		"a presentation receipt disclosing a value": {trust, presentation(func(p *portable.PresentationReceiptPayload) {
			p.DisclosedClaims = []string{"legal_name=Ada Lovelace"}
		})},
		"a presentation receipt authorized at no time": {trust, presentation(func(p *portable.PresentationReceiptPayload) {
			p.AuthorizedAt = "later"
		})},
	} {
		t.Run(name, func(t *testing.T) { refused(t, tc.f, tc.req, agent.ReasonSchemaInvalid) })
	}
	for _, f := range []*fixture{inst, trust} {
		if records, _ := agent.ReadSigningLog(f.logPath); len(records) != 0 {
			t.Fatalf("%d refused requests reached the signing log", len(records))
		}
	}
}

// An institution agent will not start without knowing its environment: the
// environment is what it checks every credential against.
func TestAnInstitutionAgentNamesItsEnvironment(t *testing.T) {
	log, err := agent.OpenSigningLog(t.TempDir() + "/log.jsonl")
	must(t, err)
	for _, env := range []string{"", "staging"} {
		cfg := agent.Config{Mode: agent.ModeInstitution, InstitutionID: institution, Environment: env, PerMinute: 1, PerDay: 1}
		if _, err := agent.New(cfg, []agent.Key{key(t, "c", signing.PurposeCredentialSigning)}, log); err == nil {
			t.Errorf("an institution agent started in environment %q", env)
		}
	}
}
