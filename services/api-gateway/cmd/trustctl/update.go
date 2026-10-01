package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/snapshot"
	"ukyc/services/api-gateway/internal/verifier"
)

// updateVerify is what a relying institution does with a successor it collected
// under the holder's standing permission (18 §G.3), run from outside the
// platform: the issuer's signature and receipt against the registry, the claims
// against the issuer's own commitments, and the **lineage continuity** that
// makes this credential the successor of the one it holds rather than merely a
// credential of the same institution.
//
// There is no presentation receipt to check, because there was no presentation.
// That is precisely why continuity matters here: the relier has nothing but the
// credential itself to tell it that this is its customer's next credential, so
// it checks that for itself.
func updateVerify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("update verify", flag.ContinueOnError)
	gateway := fs.String("gateway", "", "the gateway's base URL")
	registry := fs.String("registry", os.Getenv("TRUST_REGISTRY_ID"), "registry id; defaults to TRUST_REGISTRY_ID")
	rootsFlag := fs.String("roots", os.Getenv("TRUST_ROOT_PUBKEYS"), "pinned roots (key-id=base64url,...); defaults to TRUST_ROOT_PUBKEYS")
	in := fs.String("in", "", "a file holding the update exactly as the API returned it")
	holds := fs.String("holds", "", "the credential id this institution holds now: the update must supersede it")
	at := fs.Int("at", 0, "the lineage position this institution stands on: the update must be later")
	env := fs.String("env", os.Getenv("ENV"), "the environment credentials are accepted from; defaults to ENV")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *gateway == "" || *registry == "" || *in == "" {
		return errors.New("--gateway, --registry and --in are required")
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
		DeliveryID          string `json:"delivery_id"`
		NotificationID      string `json:"notification_id"`
		IssuerInstitutionID string `json:"issuer_institution_id"`
		LineageSeq          int    `json:"lineage_seq"`
		Credential          signed `json:"credential"`
		IssuanceReceipt     signed `json:"issuance_receipt"`
		Claims              []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
			Salt  string `json:"salt"`
		} `json:"claims"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return fmt.Errorf("read the update: %w", err)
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
		"notification_id": d.NotificationID, "delivery_id": d.DeliveryID,
	}

	// Lineage continuity, from the credential's own signed payload: the same
	// lineage, superseding what this institution holds, and later in it.
	continuity := []string{}
	if res.Payload == nil {
		continuity = append(continuity, "CREDENTIAL_UNREADABLE")
	} else {
		p := *res.Payload
		if *holds != "" && p.Supersedes != *holds {
			continuity = append(continuity, verifier.ReasonNotTheSuccessor)
		}
		if p.Supersedes == "" {
			continuity = append(continuity, verifier.ReasonNoPredecessor)
		}
		if *at > 0 && d.LineageSeq <= *at {
			continuity = append(continuity, verifier.ReasonNotLater)
		}
		out["lineage_id"], out["supersedes"] = p.CredentialLineageID, p.Supersedes
	}
	out["continuity_verdict"], out["continuity_reasons"] = verifier.Valid, nonNil(continuity)
	if len(continuity) > 0 {
		out["continuity_verdict"] = verifier.Invalid
	}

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
