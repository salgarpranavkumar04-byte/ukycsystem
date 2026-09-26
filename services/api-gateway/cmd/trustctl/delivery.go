package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/snapshot"
	"ukyc/services/api-gateway/internal/verifier"
)

// deliveryVerify is what a relying party does with what it receives, run from
// outside the platform: it checks the issuer's signature and receipt against
// the registry, that the presentation receipt is for itself and signed by the
// platform's presentation_binding key as the registry certifies it, and that
// every claim it was given opens the issuer's own commitment to it.
//
// It trusts the platform for nothing here: the values are checked against Bank
// A's signature, and the receipt against a key the registry names.
func deliveryVerify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("delivery verify", flag.ContinueOnError)
	gateway := fs.String("gateway", "", "the gateway's base URL")
	registry := fs.String("registry", os.Getenv("TRUST_REGISTRY_ID"), "registry id; defaults to TRUST_REGISTRY_ID")
	rootsFlag := fs.String("roots", os.Getenv("TRUST_ROOT_PUBKEYS"), "pinned roots (key-id=base64url,...); defaults to TRUST_ROOT_PUBKEYS")
	in := fs.String("in", "", "a file holding the delivery exactly as the API returned it")
	audience := fs.String("audience", "", "this institution's id: the receipt must name it")
	env := fs.String("env", os.Getenv("ENV"), "the environment credentials are accepted from; defaults to ENV")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *gateway == "" || *registry == "" || *in == "" || *audience == "" {
		return errors.New("--gateway, --registry, --in and --audience are required")
	}
	roots, err := trust.ParseRoots(*rootsFlag)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*in) //nolint:gosec // an operator-named file
	if err != nil {
		return err
	}
	var d struct {
		PresentationID      string `json:"presentation_id"`
		IssuerInstitutionID string `json:"issuer_institution_id"`
		PurposeCode         string `json:"purpose_code"`
		Credential          signed `json:"credential"`
		IssuanceReceipt     signed `json:"issuance_receipt"`
		PresentationReceipt signed `json:"presentation_receipt"`
		Claims              []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
			Salt  string `json:"salt"`
		} `json:"claims"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return fmt.Errorf("read the delivery: %w", err)
	}

	credentialBytes, err := d.Credential.bytes()
	if err != nil {
		return err
	}
	receiptBytes, err := d.IssuanceReceipt.bytes()
	if err != nil {
		return err
	}
	dec := func(s string) []byte { b, _ := base64.RawURLEncoding.DecodeString(s); return b }
	envelope := verifier.Envelope{Signed: credentialBytes, Sig: dec(d.Credential.Sig),
		ReceiptSigned: receiptBytes, ReceiptSig: dec(d.IssuanceReceipt.Sig)}

	v, err := verifier.New(verifier.Config{Environment: *env, Version: "trustctl-verifier-v1"})
	if err != nil {
		return err
	}
	cp, err := checkpointFromAPI(ctx, *gateway)
	if err != nil {
		return err
	}
	entries, err := entriesFromAPI(ctx, *gateway)
	if err != nil {
		return err
	}
	snap, err := trust.SnapshotAt(*registry, roots, cp, entries, snapshot.Checkpoint{})
	if err != nil {
		return fmt.Errorf("the registry does not verify: %w", err)
	}
	res := v.Verify(envelope, snap)
	out := map[string]any{
		"verdict": res.Verdict, "reasons": nonNil(res.ReasonCodes), "issuer_institution_id": res.IssuerInstitution,
		"presentation_id": d.PresentationID,
	}

	// The presentation receipt: signed by the key the registry certifies for
	// presentation binding, and addressed to this institution alone.
	presentationBytes, presentationErr := d.PresentationReceipt.bytes()
	reasons := []string{verifier.ReasonPresentationMissing}
	var receipt portable.PresentationReceiptPayload
	if presentationErr == nil {
		receipt, reasons = verifier.PresentationReceipt(verifier.Presentation{
			Signed: presentationBytes, Sig: dec(d.PresentationReceipt.Sig), Audience: *audience,
			PresentationID: d.PresentationID, Credential: credentialBytes}, snap)
	}
	out["receipt_verdict"], out["receipt_reasons"] = verifier.Valid, nonNil(reasons)
	if len(reasons) > 0 {
		out["receipt_verdict"] = verifier.Invalid
	}
	out["disclosed_claims"] = nonNil(receipt.DisclosedClaims)

	// And every claim opens the issuer's own commitment to it.
	disclosures := make([]verifier.Disclosure, 0, len(d.Claims))
	for _, c := range d.Claims {
		disclosures = append(disclosures, verifier.Disclosure{Name: c.Name, Value: c.Value, Salt: c.Salt})
	}
	opened, claimReasons := verifier.OpenDisclosures(res.Payload, disclosures)
	out["claims_opened"], out["claim_reasons"] = opened, nonNil(claimReasons)
	out["claims_verdict"] = verifier.Valid
	if len(claimReasons) > 0 || opened != len(d.Claims) {
		out["claims_verdict"] = verifier.Invalid
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

// signed is a signing object and its detached signature, as the API returns
// them: the object itself, so it is verified over exactly those bytes.
type signed struct {
	Signed json.RawMessage `json:"signed"`
	Sig    string          `json:"sig"`
}

// bytes is the signing object in the canonical form it was signed in. The API
// returns it as an object; a signature is over its canonical bytes, so it is
// canonicalised again here rather than trusted as it arrived.
func (s signed) bytes() ([]byte, error) {
	if len(s.Signed) == 0 {
		return nil, errors.New("the delivery carries no signing object")
	}
	return canonjson.Canonicalize(s.Signed)
}
