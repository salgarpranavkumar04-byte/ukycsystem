package kycchange

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
	"ukyc/services/api-gateway/internal/portable"
)

// What a change waits for (§D.2's worker rows).
//
// A change does not poll its re-verification, and it does not sit inside the
// session's transaction either. The session and the block publish what they
// did, and the change reads those events from the institution's own outbox: the
// refresh decides on its own terms, and the change follows.

// Topics this consumer reads: the institution's own sessions and blocks.
const (
	SessionTopic = "verification_session"
	BlockTopic   = "identity_block"
)

// Handlers are the outbox handlers a change registers.
func (c *Changes) Handlers() map[string]outbox.Handler {
	return map[string]outbox.Handler{
		SessionTopic:    c.Session,
		BlockTopic:      c.Block,
		JobTopic:        c.Job,
		CredentialTopic: c.Credential,
	}
}

// Session follows the change's own re-verification to its end. A session that
// verified is what lets the block take a new version; one that did not is an
// end for the change, and the block is left exactly as it was.
func (c *Changes) Session(ctx context.Context, m outbox.Message) error {
	eventType, sessionID, err := c.eventOn(ctx, m.EventID)
	if err != nil {
		return err
	}
	trigger := reverification(eventType)
	if trigger == "" {
		return nil
	}
	ch, found, err := c.byRefreshSession(ctx, sessionID)
	if err != nil || !found {
		return err
	}
	if ch.State != StateReverificationPend {
		// Already followed, or the change ended some other way. A message is
		// delivered at least once, and this is what that costs.
		return nil
	}
	reason := ""
	if trigger == TriggerReverifyFail {
		reason = ReasonSessionNotVerified
	}
	if err := c.move(ctx, ch, trigger, c.service(), reason, map[string]any{"session_id": sessionID.String()}); err != nil {
		return err
	}
	if trigger != TriggerReverified {
		return nil
	}
	// The version is appended by the session's own verification, so its event
	// may well have been consumed before this one — the two arrive in either
	// order. Whichever comes second takes the change on, and the version is
	// read from the block's record rather than from either message.
	version, err := c.versionOf(ctx, ch.BlockID, sessionID)
	if err != nil || version.no == 0 {
		return err
	}
	ch, err = c.Read(ctx, ch.TenantID, ch.ChangeID)
	if err != nil {
		return err
	}
	return c.record(ctx, ch, version)
}

// reverification maps a session's end to what it means for the change. A
// session that was rejected, expired or cancelled all mean the same thing here:
// the change was not verified, so nothing about the customer moves.
func reverification(eventType string) fsm.Trigger {
	switch eventType {
	case "VerificationSessionVerified":
		return TriggerReverified
	case "VerificationSessionRejected", "VerificationSessionExpired", "VerificationSessionCancelled":
		return TriggerReverifyFail
	}
	return ""
}

// Block records the version the re-verification produced, and then decides
// whether anything the institution signed carries a changed claim. If nothing
// does, the change is complete: the block has moved on and no credential is
// contradicted, so there is nothing to propagate.
func (c *Changes) Block(ctx context.Context, m outbox.Message) error {
	eventType, blockID, err := c.eventOn(ctx, m.EventID)
	if err != nil || eventType != "IdentityBlockVersionAppended" {
		return err
	}
	version, err := c.versionFrom(ctx, m.EventID, blockID)
	if err != nil || version.sessionID == uuid.Nil {
		return err
	}
	ch, found, err := c.byRefreshSession(ctx, version.sessionID)
	if err != nil || !found {
		return err
	}
	return c.record(ctx, ch, version)
}

// record puts the new version on the change and decides what it means for what
// the institution signed. It is where both orders of arrival meet, so it is
// written to be run twice: a change that has moved on already is left alone.
func (c *Changes) record(ctx context.Context, ch Change, version appended) error {
	if ch.State != StateReverificationDone {
		return nil
	}
	if err := c.move(ctx, ch, TriggerVersion, c.service(), "", map[string]any{
		"block_version_no": version.no, "changed_claims": version.changed, "material_change": version.material,
	}); err != nil {
		return err
	}
	ch, err := c.Read(ctx, ch.TenantID, ch.ChangeID)
	if err != nil {
		return err
	}
	return c.settle(ctx, ch)
}

// settle decides what the new version means for what the institution signed: a
// successor for every lineage it touched, or an end where it touched none.
func (c *Changes) settle(ctx context.Context, ch Change) error {
	affected, err := c.affected(ctx, ch)
	if err != nil {
		return err
	}
	if len(affected) > 0 {
		return c.requestReissuance(ctx, ch, affected)
	}
	return c.move(ctx, ch, TriggerNoReissue, c.service(), "", map[string]any{"affected_lineages": 0})
}

// Affected is one live credential a change touches: the lineage a successor
// would continue, and the claims that credential states.
type Affected struct {
	LineageID    uuid.UUID
	CredentialID uuid.UUID
	Claims       []string
}

// affected are the block's live credentials whose own claims include one that
// changed — or all of them when the change is material, because a material
// change contradicts the identity the credential states rather than one field
// of it (§D.3).
//
// What a credential says is read from the credential, not from the block: the
// block has moved on, and the question is which signed statements the move has
// made untrue.
func (c *Changes) affected(ctx context.Context, ch Change) ([]Affected, error) {
	// A material change revokes the block's credentials as the version is
	// appended (§7.4's cascade), so the head of a lineage this change has just
	// revoked is exactly the credential a successor continues. One revoked for
	// any other reason is not: the issuer ended it, and a change does not
	// resurrect what an issuer ended.
	rows, err := c.db.Query(ctx, `
		SELECT c.lineage_id, c.credential_id, COALESCE(c.signed_bytes, j.signing_object)
		  FROM credentials c
		  -- In institution custody the credential's bytes are the issuer's; the
		  -- job kept what was signed, which states claim names and commitments,
		  -- never values.
		  JOIN issuance_jobs j ON j.issuance_job_id = c.issuance_job_id
		 WHERE c.block_id = $1 AND c.tenant_id = $2 AND c.block_version < $3
		   AND NOT EXISTS (SELECT 1 FROM credentials s WHERE s.supersedes = c.credential_id)
		   AND (c.state IN ('ACTIVE', 'SUSPENDED') OR (c.state = 'REVOKED' AND $4 AND (
		         SELECT e.reason_code FROM credential_status_events e
		          WHERE e.credential_id = c.credential_id AND e.status = 'REVOKED'
		          ORDER BY e.seq DESC LIMIT 1) = 'MATERIAL_CHANGE'))
		 ORDER BY c.lineage_id`, ch.BlockID, ch.TenantID, versionOrZero(ch.VersionNo), ch.Material)
	if err != nil {
		return nil, fmt.Errorf("kycchange: find the credentials a change touches: %w", err)
	}
	defer rows.Close()
	var out []Affected
	for rows.Next() {
		var (
			a      Affected
			signed []byte
		)
		if err := rows.Scan(&a.LineageID, &a.CredentialID, &signed); err != nil {
			return nil, fmt.Errorf("kycchange: read a live credential: %w", err)
		}
		claims, err := claimNames(signed)
		if err != nil {
			return nil, err
		}
		a.Claims = claims
		if ch.Material || intersects(claims, ch.ChangedClaims) {
			out = append(out, a)
		}
	}
	return out, rows.Err()
}

// claimNames are the claims a credential states, from its own signed bytes.
func claimNames(signed []byte) ([]string, error) {
	var obj signing.Object
	if err := portable.Strict(signed, &obj); err != nil {
		return nil, fmt.Errorf("kycchange: read a credential's signed bytes: %w", err)
	}
	p, err := portable.ParsePayload(obj.Payload)
	if err != nil {
		return nil, fmt.Errorf("kycchange: read a credential's payload: %w", err)
	}
	names := make([]string, 0, len(p.Assurance.Claims))
	for _, claim := range p.Assurance.Claims {
		names = append(names, claim.Name)
	}
	return names, nil
}

// versionOrZero is the version the change appended; a change that has not
// appended one has touched nothing.
func versionOrZero(n *int) int {
	if n == nil {
		return 0
	}
	return *n
}

func intersects(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

// eventOn is what happened, and to what.
func (c *Changes) eventOn(ctx context.Context, eventID uuid.UUID) (string, uuid.UUID, error) {
	var (
		eventType   string
		aggregateID uuid.UUID
	)
	err := c.db.QueryRow(ctx, `SELECT event_type, aggregate_id FROM domain_events WHERE event_id = $1`,
		eventID).Scan(&eventType, &aggregateID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", uuid.Nil, fsm.NotFound("event %s does not exist", eventID)
	}
	if err != nil {
		return "", uuid.Nil, fmt.Errorf("kycchange: read the event: %w", err)
	}
	return eventType, aggregateID, nil
}

// appended is the version an event announced, read from the version table
// rather than from the event's payload: what the block recorded is the record.
type appended struct {
	no        int
	sessionID uuid.UUID
	changed   []string
	material  bool
}

// versionOf is the version a session appended to a block, if it appended one.
func (c *Changes) versionOf(ctx context.Context, blockID, sessionID uuid.UUID) (appended, error) {
	v := appended{sessionID: sessionID}
	err := c.db.QueryRow(ctx, `
		SELECT version_no, changed_claim_names, material_change
		  FROM identity_block_versions WHERE block_id = $1 AND source_session_id = $2`, blockID, sessionID).
		Scan(&v.no, &v.changed, &v.material)
	if errors.Is(err, pgx.ErrNoRows) {
		return appended{}, nil
	}
	if err != nil {
		return v, fmt.Errorf("kycchange: read the version a session appended: %w", err)
	}
	return v, nil
}

func (c *Changes) versionFrom(ctx context.Context, eventID, blockID uuid.UUID) (appended, error) {
	var (
		v       appended
		payload map[string]any
	)
	if err := c.db.QueryRow(ctx, `SELECT payload FROM domain_events WHERE event_id = $1`, eventID).
		Scan(&payload); err != nil {
		return v, fmt.Errorf("kycchange: read the version event: %w", err)
	}
	no, ok := payload["version_no"].(float64)
	if !ok {
		return v, nil
	}
	v.no = int(no)
	err := c.db.QueryRow(ctx, `
		SELECT source_session_id, changed_claim_names, material_change
		  FROM identity_block_versions WHERE block_id = $1 AND version_no = $2`, blockID, v.no).
		Scan(&v.sessionID, &v.changed, &v.material)
	if errors.Is(err, pgx.ErrNoRows) {
		return appended{}, nil
	}
	if err != nil {
		return v, fmt.Errorf("kycchange: read the block's version: %w", err)
	}
	return v, nil
}
