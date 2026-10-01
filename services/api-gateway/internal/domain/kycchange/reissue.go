package kycchange

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

// Re-issuance and the hand-off (§D.2's last three rows, §D.3).
//
// What the institution signed about a customer is now out of date, so a
// successor is issued: a new credential, naming its predecessor and taking the
// next place in the lineage. The predecessor is never edited. A non-material
// change leaves it ACTIVE until the successor exists and then SUPERSEDED,
// because it was a true statement of what had been verified until it was
// replaced; a material one is already REVOKED, because it is not.
//
// `KYCIdentityChanged` is where the issuer's half ends and the platform's
// begins.

// Topics this half reads: the institution's own issuance jobs and credentials.
const (
	JobTopic        = "issuance_job"
	CredentialTopic = "credential"
)

// Reissuer requests the successor. It is the credential issuer; a gateway that
// does not issue has none, and a change that needs one there fails with its
// reason rather than waiting for a successor nobody can make.
type Reissuer interface {
	Request(ctx context.Context, req credential.IssueRequest) (uuid.UUID, error)
}

// WithReissuer gives the change service its issuer.
func (c *Changes) WithReissuer(r Reissuer) *Changes {
	c.reissuer = r
	return c
}

// requestReissuance requests the successor for every lineage the change touched, records
// what it is about to replace, and leaves the change waiting for the job.
func (c *Changes) requestReissuance(ctx context.Context, ch Change, affected []Affected) error {
	if err := c.move(ctx, ch, TriggerReissue, c.service(), "", map[string]any{
		"affected_lineages": len(affected), "material_change": ch.Material,
	}); err != nil {
		return err
	}
	// What this change is replacing, one row per lineage. It is written before
	// the job, so a successor that arrives can always be matched to what it
	// succeeded, even if this process stops here.
	for _, a := range affected {
		if _, err := c.db.Exec(ctx, `
			INSERT INTO kyc_change_credentials (change_id, lineage_id, predecessor)
			VALUES ($1,$2,$3) ON CONFLICT (change_id, lineage_id) DO NOTHING`,
			ch.ChangeID, a.LineageID, a.CredentialID); err != nil {
			return fmt.Errorf("kycchange: record what the change replaces: %w", err)
		}
	}
	if c.reissuer == nil {
		return c.failReissuance(ctx, ch, ReasonNoIssuer, "this deployment issues no credentials")
	}
	job, err := c.reissuer.Request(ctx, credential.IssueRequest{
		TenantID: ch.TenantID, SessionID: *ch.SessionID, Actor: c.service(),
		CommandID: ch.ChangeID.String() + ":reissue",
	})
	var fe *fsm.Error
	if errors.As(err, &fe) {
		// The institution cannot issue right now — no key, no issuance policy,
		// an agent that is down. It is the issuer's to clear and retry; the
		// predecessor stands or is revoked exactly as it already was.
		return c.failReissuance(ctx, ch, fe.Reason, "%s", fe.Error())
	}
	if err != nil {
		return err
	}
	if _, err := c.db.Exec(ctx, `
		UPDATE kyc_change_credentials SET issuance_job_id = $2 WHERE change_id = $1 AND issuance_job_id IS NULL`,
		ch.ChangeID, job); err != nil {
		return fmt.Errorf("kycchange: record the issuance job: %w", err)
	}
	return nil
}

// ReasonNoIssuer is a change that needs a successor where nothing issues.
const ReasonNoIssuer = "ISSUANCE_NOT_AVAILABLE"

func (c *Changes) failReissuance(ctx context.Context, ch Change, reason, format string, args ...any) error {
	ch, err := c.Read(ctx, ch.TenantID, ch.ChangeID)
	if err != nil {
		return err
	}
	return c.move(ctx, ch, TriggerReissueFailed, c.service(), reason,
		map[string]any{"detail": fmt.Sprintf(format, args...)})
}

// Job follows the issuance job the change asked for. A job that failed after
// its own retries is the issuer's to clear: the change says so and stops, and
// the credentials are exactly where the version left them.
func (c *Changes) Job(ctx context.Context, m outbox.Message) error {
	eventType, jobID, err := c.eventOn(ctx, m.EventID)
	if err != nil || eventType != "IssuanceFailed" {
		return err
	}
	ch, found, err := c.byJob(ctx, jobID)
	if err != nil || !found || ch.State != StateReissuancePending {
		return err
	}
	var reason string
	if err := c.db.QueryRow(ctx, `SELECT coalesce(failure_reason, '') FROM issuance_jobs WHERE issuance_job_id = $1`,
		jobID).Scan(&reason); err != nil {
		return fmt.Errorf("kycchange: read why the job failed: %w", err)
	}
	if !changeReason.MatchString(reason) {
		reason = ReasonReissuanceFailed
	}
	return c.move(ctx, ch, TriggerReissueFailed, c.service(), reason,
		map[string]any{"issuance_job_id": jobID.String()})
}

// ReasonReissuanceFailed is the fallback when the job recorded no reason of
// its own.
const ReasonReissuanceFailed = "REISSUANCE_FAILED"

// Credential is the hand-off. The successor exists, signed and receipted, with
// its predecessor named and the lineage's next place taken; the change records
// it and emits KYCIdentityChanged, which is the last thing the issuer's half
// does and the first thing the platform's half reads.
func (c *Changes) Credential(ctx context.Context, m outbox.Message) error {
	eventType, credentialID, err := c.eventOn(ctx, m.EventID)
	if err != nil || eventType != "CredentialIssued" {
		return err
	}
	successor, err := c.successor(ctx, credentialID)
	if err != nil || successor.predecessor == uuid.Nil {
		return err
	}
	ch, found, err := c.byPredecessor(ctx, successor.lineageID, successor.predecessor)
	if err != nil || !found || ch.State != StateReissuancePending {
		return err
	}
	if _, err := c.db.Exec(ctx, `
		UPDATE kyc_change_credentials SET successor = $3 WHERE change_id = $1 AND lineage_id = $2`,
		ch.ChangeID, successor.lineageID, credentialID); err != nil {
		return fmt.Errorf("kycchange: record the successor: %w", err)
	}
	if outstanding, err := c.outstanding(ctx, ch.ChangeID); err != nil || outstanding > 0 {
		return err
	}
	var predecessorState string
	if err := c.db.QueryRow(ctx, `SELECT state FROM credentials WHERE credential_id = $1`,
		successor.predecessor).Scan(&predecessorState); err != nil {
		return fmt.Errorf("kycchange: read the predecessor's status: %w", err)
	}
	class := ClassReissued
	// The payload is the platform's whole brief: which lineage, from what to
	// what, and the claim names. Never a value, and never a person.
	return c.move(ctx, ch, TriggerIssued, c.service(), "", map[string]any{
		"lineage_id": successor.lineageID.String(), "from_credential_id": successor.predecessor.String(),
		"to_credential_id": credentialID.String(), "from_lineage_seq": successor.seq - 1,
		"to_lineage_seq": successor.seq, "class": class, "material_change": ch.Material,
		"changed_claim_names": ch.ChangedClaims, "predecessor_status": predecessorState,
	})
}

// issued is a successor as its own row states it.
type issued struct {
	lineageID   uuid.UUID
	predecessor uuid.UUID
	seq         int
}

func (c *Changes) successor(ctx context.Context, credentialID uuid.UUID) (issued, error) {
	var (
		s           issued
		predecessor *uuid.UUID
	)
	err := c.db.QueryRow(ctx, `
		SELECT lineage_id, supersedes, lineage_seq FROM credentials WHERE credential_id = $1`,
		credentialID).Scan(&s.lineageID, &predecessor, &s.seq)
	if errors.Is(err, pgx.ErrNoRows) {
		return issued{}, nil
	}
	if err != nil {
		return issued{}, fmt.Errorf("kycchange: read the successor: %w", err)
	}
	if predecessor != nil {
		s.predecessor = *predecessor
	}
	return s, nil
}

// byPredecessor is the open change that named this credential as one it would
// replace.
func (c *Changes) byPredecessor(ctx context.Context, lineageID, predecessor uuid.UUID) (Change, bool, error) {
	var tenantID, changeID uuid.UUID
	err := c.db.QueryRow(ctx, `
		SELECT k.tenant_id, k.change_id FROM kyc_changes k
		  JOIN kyc_change_credentials kc ON kc.change_id = k.change_id
		 WHERE kc.lineage_id = $1 AND kc.predecessor = $2 AND kc.successor IS NULL`,
		lineageID, predecessor).Scan(&tenantID, &changeID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Change{}, false, nil
	}
	if err != nil {
		return Change{}, false, fmt.Errorf("kycchange: find the change this succeeds: %w", err)
	}
	ch, err := c.Read(ctx, tenantID, changeID)
	return ch, err == nil, err
}

func (c *Changes) byJob(ctx context.Context, jobID uuid.UUID) (Change, bool, error) {
	var tenantID, changeID uuid.UUID
	err := c.db.QueryRow(ctx, `
		SELECT k.tenant_id, k.change_id FROM kyc_changes k
		  JOIN kyc_change_credentials kc ON kc.change_id = k.change_id
		 WHERE kc.issuance_job_id = $1 LIMIT 1`, jobID).Scan(&tenantID, &changeID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Change{}, false, nil
	}
	if err != nil {
		return Change{}, false, fmt.Errorf("kycchange: find the job's change: %w", err)
	}
	ch, err := c.Read(ctx, tenantID, changeID)
	return ch, err == nil, err
}

// outstanding is how many of the change's lineages have no successor yet.
func (c *Changes) outstanding(ctx context.Context, changeID uuid.UUID) (int, error) {
	var n int
	if err := c.db.QueryRow(ctx, `
		SELECT count(*) FROM kyc_change_credentials WHERE change_id = $1 AND successor IS NULL`,
		changeID).Scan(&n); err != nil {
		return 0, fmt.Errorf("kycchange: count the successors still to come: %w", err)
	}
	return n, nil
}

// Retry asks for the successor again, after the issuer has cleared whatever
// stopped it. It is the institution's to make, or governance's.
func (c *Changes) Retry(ctx context.Context, tenantID, changeID uuid.UUID, actor applier.Actor, commandID string) (Change, error) {
	ch, err := c.Read(ctx, tenantID, changeID)
	if err != nil {
		return Change{}, err
	}
	if ch.State != StateReissuanceFailed {
		return Change{}, fsm.PreconditionFailed(ReasonNotRetriable, "a change is retried from %s, not from %s",
			StateReissuanceFailed, ch.State)
	}
	if err := c.moveWith(ctx, ch, TriggerRetryReissue, actor, "", nil, commandID); err != nil {
		return Change{}, err
	}
	ch, err = c.Read(ctx, tenantID, changeID)
	if err != nil {
		return Change{}, err
	}
	if c.reissuer == nil {
		if err := c.failReissuance(ctx, ch, ReasonNoIssuer, "this deployment issues no credentials"); err != nil {
			return Change{}, err
		}
		return Change{}, fsm.PreconditionFailed(ReasonNoIssuer, "this deployment issues no credentials")
	}
	// The institution retries the change; the platform makes the issuance
	// request, as it did the first time. Who asked is on the change's own
	// transition, where it belongs.
	job, err := c.reissuer.Request(ctx, credential.IssueRequest{
		TenantID: ch.TenantID, SessionID: *ch.SessionID, Actor: c.service(),
		CommandID: commandID + ":reissue",
	})
	var fe *fsm.Error
	if errors.As(err, &fe) {
		// The cause is not cleared after all: the change goes back to where it
		// was, and the issuer is told why rather than left reading a state.
		if err := c.failReissuance(ctx, ch, fe.Reason, "%s", fe.Error()); err != nil {
			return Change{}, err
		}
		return Change{}, err
	}
	if err != nil {
		return Change{}, err
	}
	if _, err := c.db.Exec(ctx, `
		UPDATE kyc_change_credentials SET issuance_job_id = $2 WHERE change_id = $1`, ch.ChangeID, job); err != nil {
		return Change{}, fmt.Errorf("kycchange: record the retried job: %w", err)
	}
	return c.Read(ctx, tenantID, changeID)
}

// ReasonNotRetriable is a retry of a change that is not waiting for one.
const ReasonNotRetriable = "CHANGE_NOT_RETRIABLE"
