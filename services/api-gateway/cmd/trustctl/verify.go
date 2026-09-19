package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/verifier"
)

// credentialVerify is a relying party's verifier, run from outside: it reads
// only the credential envelope it was handed and what the registry's API
// serves any tenant — the entries, the latest checkpoint, the issuer's status
// list — verifies the registry from genesis against the pinned roots, and
// prints the verdict as JSON. With --state it keeps the verifier's last
// accepted checkpoint and list versions between runs, so a registry or a
// list rolled back since the last run is refused.
func credentialVerify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("credential verify", flag.ContinueOnError)
	gateway := fs.String("gateway", "", "the gateway's base URL")
	registry := fs.String("registry", os.Getenv("TRUST_REGISTRY_ID"), "registry id; defaults to TRUST_REGISTRY_ID")
	rootsFlag := fs.String("roots", os.Getenv("TRUST_ROOT_PUBKEYS"), "pinned roots (key-id=base64url,...); defaults to TRUST_ROOT_PUBKEYS")
	credentialFile := fs.String("credential", "", "a file holding the envelope: {envelope: {signed_bytes, sig}, receipt: {signed_bytes, sig}}")
	env := fs.String("env", os.Getenv("ENV"), "the environment credentials are accepted from; defaults to ENV")
	statePath := fs.String("state", "", "a file the verifier keeps its state in between runs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *gateway == "" || *registry == "" || *credentialFile == "" {
		return errors.New("--gateway, --registry and --credential are required")
	}
	roots, err := trust.ParseRoots(*rootsFlag)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*credentialFile) //nolint:gosec // an operator-named file
	if err != nil {
		return err
	}
	var held struct {
		Envelope struct {
			SignedBytes string `json:"signed_bytes"`
			Sig         string `json:"sig"`
		} `json:"envelope"`
		Receipt struct {
			SignedBytes string `json:"signed_bytes"`
			Sig         string `json:"sig"`
		} `json:"receipt"`
	}
	if err := json.Unmarshal(raw, &held); err != nil {
		return fmt.Errorf("read the credential: %w", err)
	}
	env64 := func(s string) []byte { b, _ := base64.RawURLEncoding.DecodeString(s); return b }
	envelope := verifier.Envelope{Signed: env64(held.Envelope.SignedBytes), Sig: env64(held.Envelope.Sig),
		ReceiptSigned: env64(held.Receipt.SignedBytes), ReceiptSig: env64(held.Receipt.Sig)}

	v, err := verifier.New(verifier.Config{Environment: *env, Version: "trustctl-verifier-v1"})
	if err != nil {
		return err
	}
	if *statePath != "" {
		if saved, err := os.ReadFile(*statePath); err == nil { //nolint:gosec // an operator-named file
			var s verifier.State
			if err := json.Unmarshal(saved, &s); err != nil {
				return fmt.Errorf("read the verifier's state: %w", err)
			}
			v.Restore(s)
		}
	}

	cp, err := checkpointFromAPI(ctx, *gateway)
	if err != nil {
		return err
	}
	entries, err := entriesFromAPI(ctx, *gateway)
	if err != nil {
		return err
	}
	last, _ := v.Accepted()
	snap, err := trust.SnapshotAt(*registry, roots, cp, entries, last)
	if err != nil {
		return fmt.Errorf("the registry does not verify: %w", err)
	}

	res := v.Verify(envelope, snap)
	out := map[string]any{
		"verdict": res.Verdict, "reasons": nonNil(res.ReasonCodes), "issuer_institution_id": res.IssuerInstitution, "key_id": res.KeyID,
		"receipt_log_seq": res.ReceiptLogSeq, "checkpoint_seq": res.CheckpointSeq, "verifier_version": res.VerifierVersion,
	}
	if res.Payload != nil {
		if reason, err := v.Validity(*res.Payload); err != nil {
			out["validity"] = reason
		} else {
			out["validity"] = "WITHIN"
		}
		listRaw, err := gatewayDo(ctx, *gateway, http.MethodGet,
			"/api/v1/trust/status-lists/"+res.IssuerInstitution+"/"+res.Payload.Status.ListID, nil)
		if err != nil {
			out["status_verdict"], out["status_reasons"] = verifier.Unknown, []string{"STATUS_LIST_UNAVAILABLE"}
		} else {
			var list struct {
				SignedBytes string `json:"signed_bytes"`
				Sig         string `json:"sig"`
			}
			if err := json.Unmarshal(listRaw, &list); err != nil {
				return fmt.Errorf("read the status list: %w", err)
			}
			s := v.Status(*res.Payload, res.IssuerInstitution, env64(list.SignedBytes), env64(list.Sig), snap)
			out["status_verdict"], out["status"], out["status_reasons"], out["list_version"] = s.Verdict, s.Status, nonNil(s.ReasonCodes), s.ListVersion
		}
	}

	if *statePath != "" {
		state, err := json.Marshal(v.State())
		if err != nil {
			return err
		}
		if err := os.WriteFile(*statePath, state, 0o600); err != nil {
			return fmt.Errorf("keep the verifier's state: %w", err)
		}
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func checkpointFromAPI(ctx context.Context, base string) (trust.Checkpoint, error) {
	raw, err := gatewayDo(ctx, base, http.MethodGet, "/api/v1/trust/registry/checkpoints/latest", nil)
	if err != nil {
		return trust.Checkpoint{}, err
	}
	var c struct {
		RegistryID    string    `json:"registry_id"`
		CheckpointSeq int64     `json:"checkpoint_seq"`
		TreeSize      int64     `json:"tree_size"`
		HeadHash      string    `json:"head_hash"`
		IssuedAt      time.Time `json:"issued_at"`
		SignedBytes   string    `json:"signed_bytes"`
		Signature     string    `json:"signature"`
		SignerKeyID   string    `json:"signer_key_id"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return trust.Checkpoint{}, fmt.Errorf("read the checkpoint: %w", err)
	}
	d := func(s string) []byte { b, _ := base64.RawURLEncoding.DecodeString(s); return b }
	return trust.Checkpoint{RegistryID: c.RegistryID, Seq: c.CheckpointSeq, TreeSize: c.TreeSize, HeadHash: d(c.HeadHash),
		IssuedAt: c.IssuedAt, SignedBytes: d(c.SignedBytes), Signature: d(c.Signature), SignerKeyID: c.SignerKeyID}, nil
}

// entriesFromAPI reads every entry, with what verifying it needs.
func entriesFromAPI(ctx context.Context, base string) ([]trust.Entry, error) {
	var entries []trust.Entry
	d := func(s string) []byte { b, _ := base64.RawURLEncoding.DecodeString(s); return b }
	for after := int64(0); ; {
		raw, err := gatewayDo(ctx, base, http.MethodGet, fmt.Sprintf("/api/v1/trust/registry/entries?after_seq=%d&limit=100", after), nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			RegistryID string `json:"registry_id"`
			Entries    []struct {
				LogSeq      int64           `json:"log_seq"`
				EntryType   string          `json:"entry_type"`
				Body        json.RawMessage `json:"body"`
				BodyDigest  string          `json:"body_digest"`
				PrevHash    string          `json:"prev_entry_hash"`
				EntryHash   string          `json:"entry_hash"`
				SignedBytes string          `json:"signed_bytes"`
				Signature   string          `json:"signature"`
				SignerKeyID string          `json:"signer_key_id"`
			} `json:"entries"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, fmt.Errorf("read registry entries: %w", err)
		}
		for _, e := range page.Entries {
			entries = append(entries, trust.Entry{RegistryID: page.RegistryID, LogSeq: e.LogSeq, Type: trust.EntryType(e.EntryType),
				Body: e.Body, BodyDigest: d(e.BodyDigest), PrevHash: d(e.PrevHash), EntryHash: d(e.EntryHash),
				SignedBytes: d(e.SignedBytes), Signature: d(e.Signature), SignerKeyID: e.SignerKeyID})
		}
		if len(page.Entries) < 100 {
			return entries, nil
		}
		after = page.Entries[len(page.Entries)-1].LogSeq
	}
}
