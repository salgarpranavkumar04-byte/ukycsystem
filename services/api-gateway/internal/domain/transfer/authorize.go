package transfer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/institution"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/portable"
)

// Pre-disclosure acceptance (§30.14 rows 20–21, 04 §15.9, 09 §28.4).
//
// The holder has been verified; now the relier's own policy decides whether to
// accept this credential at all, on metadata alone. Nothing of the person is
// read here, and nothing is disclosed: a rejection costs the holder nothing
// but the transfer.

// Reason codes pre-disclosure records.
const (
	ReasonPolicyRejected = "POLICY_REJECTED"
	ReasonNoPolicy       = "RELYING_POLICY_NOT_CONFIGURED"
)

// PreDiscloseDue leases a verified transfer and decides it.
func (va *Validator) PreDiscloseDue(ctx context.Context, id uuid.UUID) error {
	leased, err := va.leaseFor(ctx, id, StateHolderVerified)
	if err != nil || !leased {
		return err
	}
	defer va.release(ctx, id)
	return va.PreDisclose(ctx, id)
}

// PreDisclose applies the relier's policy to a verified transfer.
func (va *Validator) PreDisclose(ctx context.Context, id uuid.UUID) error {
	t, err := va.load(ctx, id)
	if err != nil {
		return err
	}
	if t.state != StateHolderVerified {
		return nil // another worker, or the holder, moved it
	}
	in, err := va.preDisclosureInput(ctx, t)
	if err != nil {
		return err
	}
	pol, err := va.policies.Current(t.relier)
	if err != nil {
		return fmt.Errorf("transfer: read the relier's policy: %w", err)
	}
	decision := pol.PreDisclose(in)

	trigger, reasons := TriggerAcceptPreDisclosure, []string(nil)
	if decision.Outcome != policy.OutcomeAccept {
		trigger, reasons = TriggerRejectPreDisclosure, decision.ReasonCodes
	}
	cmd := "pre-disclose:" + t.id.String()
	return va.svc.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		// The consent is locked with the transfer, because a refusal takes it
		// back in the same unit.
		c, err := va.svc.consentOf(ctx, u.Tx(), t.id)
		if err != nil {
			return err
		}
		if err := u.Lock(ctx, va.svc.lock(t.id), consent.LockRef(va.svc.platform, c.id)); err != nil {
			return err
		}
		var state string
		if err = u.Tx().QueryRow(ctx, `SELECT state FROM credential_transfer_sessions WHERE transfer_session_id = $1`,
			t.id).Scan(&state); err != nil {
			return fmt.Errorf("transfer: read the transfer: %w", err)
		}
		if State(state) != StateHolderVerified {
			return nil
		}
		// The decision is the platform's record, taken for the relier: its own
		// audit export can hold no transfer, and this is a transfer's fact.
		recorded, err := va.decisions.RecordIn(ctx, u, policy.RecordRequest{
			TenantID: va.svc.platform, InstitutionID: t.relier, TransferSessionID: t.id,
			Decision: decision, Actor: va.svc.service(), CommandID: cmd + ":decision",
		})
		if err != nil {
			return err
		}
		columns := map[string]any{"pre_disclosure_decision_id": recorded.DecisionID}
		if trigger == TriggerRejectPreDisclosure {
			columns["terminal_reason_code"] = ReasonPolicyRejected
			if err := va.svc.revokeConsentIn(ctx, u, t.id); err != nil {
				return err
			}
		}
		_, err = applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: t.id,
			TenantID: va.svc.platform, Columns: columns,
			Command: applier.Command{Trigger: trigger, Actor: va.svc.service(), CommandID: cmd, ReasonCodes: reasons,
				PolicyVersion: decision.PolicyVersion},
		})
		return err
	})
}

// preDisclosureInput gathers the metadata the relier decides on: who issued,
// whether the registry still permits them to, what the credential rests on,
// and what produced the evidence behind it.
func (va *Validator) preDisclosureInput(ctx context.Context, t transferRow) (policy.PreDisclosureInput, error) {
	in := policy.PreDisclosureInput{Purpose: t.purpose, Issuer: t.issuer}
	var (
		state    string
		canIssue bool
	)
	if err := va.svc.db.QueryRow(ctx, `SELECT state, can_issue FROM institutions WHERE institution_id = $1`,
		t.issuer).Scan(&state, &canIssue); err != nil {
		return policy.PreDisclosureInput{}, fmt.Errorf("transfer: read the issuer: %w", err)
	}
	in.Trusted = institution.State(state) == institution.StateActive && canIssue

	var signed []byte
	if err := va.svc.db.QueryRow(ctx, `SELECT signed_bytes FROM credentials WHERE credential_id = $1`,
		t.credential).Scan(&signed); err != nil {
		return policy.PreDisclosureInput{}, fmt.Errorf("transfer: read the credential: %w", err)
	}
	var obj struct {
		Payload portable.Payload `json:"payload"`
	}
	if err := json.Unmarshal(signed, &obj); err != nil {
		return policy.PreDisclosureInput{}, fmt.Errorf("transfer: read the credential's payload: %w", err)
	}
	in.EvidenceBasis = obj.Payload.EvidenceBasis
	in.ProviderClasses = providerClasses(obj.Payload.VerificationSummary)
	return in, nil
}

// providerClasses is every class behind the credential's own evidence, as its
// verification summary records them.
func providerClasses(s portable.VerificationSummary) []verification.ProviderClass {
	var out []verification.ProviderClass
	add := func(c string) {
		if c == "" {
			return
		}
		class := verification.ProviderClass(c)
		for _, seen := range out {
			if seen == class {
				return
			}
		}
		out = append(out, class)
	}
	for _, c := range s.Document.ProviderClasses {
		add(c)
	}
	if s.InitialLiveness != nil {
		add(s.InitialLiveness.ProviderClass)
	}
	if s.IdentityMatch != nil {
		add(s.IdentityMatch.ProviderClass)
	}
	return out
}

// revokeConsentIn ends a consent whose transfer has been refused, so nothing
// the holder gave stands behind a transfer that is over.
func (s *Service) revokeConsentIn(ctx context.Context, u *applier.Unit, transferID uuid.UUID) error {
	var (
		consentID uuid.UUID
		state     string
	)
	switch err := u.Tx().QueryRow(ctx, `SELECT consent_id, state FROM consents WHERE transfer_session_id = $1`,
		transferID).Scan(&consentID, &state); {
	case errors.Is(err, pgx.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("transfer: read the consent: %w", err)
	}
	change, ok := consentEnd(TriggerCancel, consent.State(state))
	if !ok {
		return nil
	}
	change.Columns["revocation_reason"] = consent.ReasonSessionFailed
	change.Command.ReasonCodes = []string{consent.ReasonSessionFailed}
	change.Table, change.IDColumn, change.ID, change.TenantID = "consents", "consent_id", consentID, s.platform
	change.Machine = consent.Machine
	change.Command.Actor, change.Command.CommandID = s.service(), "end:"+transferID.String()+":consent"
	_, err := applier.ApplyIn(ctx, u, change)
	return err
}
