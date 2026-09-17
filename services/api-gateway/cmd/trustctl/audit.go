package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/checkpoint"
)

// auditVerify recomputes a tenant's audit chain from the stored rows.
//
// It reads nothing but the rows: no HMAC key, no application state, no trust in
// the service that wrote them. That is the property the chain design is for —
// the institution that owns the records can check them itself, and a rewrite of
// history shows up as a hash that no longer matches (§32.3, §32.4).
func auditVerify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	tenant := fs.String("tenant", "", "tenant id whose chain to verify")
	fromSeq := fs.Int64("from-seq", 1, "sequence to start from; 1 verifies from genesis")
	dsn := fs.String("dsn", "", "connection string; defaults to AUDIT_DSN, APP_DSN, then POSTGRES_DSN")
	pin := fs.String("pin-key", "", "base64url registry_ops public key to verify checkpoints against")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *tenant == "" {
		return errors.New("--tenant is required")
	}
	tenantID, err := uuid.Parse(*tenant)
	if err != nil {
		return fmt.Errorf("--tenant is not a uuid: %w", err)
	}
	if *fromSeq < 1 {
		return errors.New("--from-seq must be at least 1")
	}

	conn, err := pgx.Connect(ctx, resolveDSN(*dsn))
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer func() { _ = conn.Close(ctx) }()

	// Verifying from anywhere but the beginning needs a hash to start from: the
	// record before the first one read. Taking it from the chain being checked
	// would beg the question, so this is only sound when that earlier hash came
	// from a checkpoint the institution already holds.
	startHash := audit.Genesis()
	if *fromSeq > 1 {
		if err := conn.QueryRow(ctx,
			`SELECT record_hash FROM audit_records WHERE tenant_id = $1 AND seq = $2`,
			tenantID, *fromSeq-1).Scan(&startHash); err != nil {
			return fmt.Errorf("read the record before seq %d: %w", *fromSeq, err)
		}
		fmt.Fprintf(os.Stderr,
			"starting from seq %d against the stored hash of seq %d;\n"+
				"this proves the chain is self-consistent from there, not that seq %d is genuine.\n"+
				"Compare that hash with a signed checkpoint to close the gap.\n\n",
			*fromSeq, *fromSeq-1, *fromSeq-1)
	}

	links, err := readChain(ctx, conn, tenantID, *fromSeq)
	if err != nil {
		return err
	}
	if len(links) == 0 {
		return fmt.Errorf("no audit records for tenant %s from seq %d", tenantID, *fromSeq)
	}

	if err := audit.VerifyChain(startHash, links); err != nil {
		fmt.Printf("FAILED  tenant %s, %d records from seq %d\n", tenantID, len(links), *fromSeq)
		return err
	}

	// The head must agree with the last record, or rows were removed from the
	// end — which recomputing the chain alone would not notice.
	var (
		headSeq  int64
		headHash []byte
	)
	if err := conn.QueryRow(ctx,
		`SELECT seq, head_hash FROM audit_chain_heads WHERE tenant_id = $1`, tenantID).
		Scan(&headSeq, &headHash); err != nil {
		return fmt.Errorf("read the chain head: %w", err)
	}

	last := links[len(links)-1]
	if headSeq != last.Seq {
		return fmt.Errorf("the chain head is at seq %d but the last record is seq %d: records were removed from the end",
			headSeq, last.Seq)
	}
	if string(headHash) != string(last.RecordHash) {
		return errors.New("the chain head does not match the last record's hash")
	}

	fmt.Printf("OK      tenant %s, %d records verified, seq %d to %d, head matches\n",
		tenantID, len(links), links[0].Seq, last.Seq)

	if *fromSeq != 1 {
		return nil
	}
	return verifyCheckpoints(ctx, conn, tenantID, links, *pin)
}

// verifyCheckpoints checks every signed checkpoint against the chain just
// recomputed. A checkpoint is only as trustworthy as the key it is checked
// against, so without a pinned key the result says so.
func verifyCheckpoints(ctx context.Context, conn *pgx.Conn, tenantID uuid.UUID, links []audit.Link, pin string) error {
	checkpoints, err := checkpoint.List(ctx, conn, tenantID)
	if err != nil {
		return err
	}
	if len(checkpoints) == 0 {
		fmt.Println("NOTE    no signed checkpoints yet")
		return nil
	}
	for _, cp := range checkpoints {
		key := cp.SignerPublicKey
		if pin != "" {
			pinned, err := base64.RawURLEncoding.DecodeString(pin)
			if err != nil || len(pinned) != ed25519.PublicKeySize {
				return errors.New("--pin-key is not a base64url Ed25519 public key")
			}
			key = pinned
		}
		if err := checkpoint.Verify(cp, key, links); err != nil {
			fmt.Printf("FAILED  checkpoint %d\n", cp.Seq)
			return err
		}
		ack := "not acknowledged"
		if cp.Acknowledged() {
			ack = "acknowledged by " + cp.AcknowledgedBy
		}
		fmt.Printf("OK      checkpoint %d covers seq %d, signed by %s, %s\n", cp.Seq, cp.LastSeq, cp.SignerKeyID, ack)
	}
	if pin == "" {
		fmt.Fprintln(os.Stderr, "\nWARNING: checkpoints were checked against the key stored beside them, which proves\n"+
			"consistency, not authenticity. Pass --pin-key with the key you obtained out of band.")
	}
	return nil
}

func resolveDSN(flagValue string) string {
	for _, candidate := range []string{flagValue, os.Getenv("AUDIT_DSN"), os.Getenv("APP_DSN"), os.Getenv("POSTGRES_DSN")} {
		if candidate != "" {
			return candidate
		}
	}
	return ""
}

func readChain(ctx context.Context, conn *pgx.Conn, tenantID uuid.UUID, fromSeq int64) ([]audit.Link, error) {
	const q = `
		SELECT seq, audit_id, event_id, audit_type, actor_type, actor_id,
		       target_type, target_id, outcome, reason_codes, policy_version,
		       model_versions, thresholds_version, request_id, correlation_id,
		       payload_hmac, audit_key_version, prev_hash, record_hash, occurred_at
		  FROM audit_records
		 WHERE tenant_id = $1 AND seq >= $2
		 ORDER BY seq`

	rows, err := conn.Query(ctx, q, tenantID, fromSeq)
	if err != nil {
		return nil, fmt.Errorf("read audit records: %w", err)
	}
	defer rows.Close()

	var links []audit.Link
	for rows.Next() {
		var (
			l                                 audit.Link
			auditID                           uuid.UUID
			eventID                           *uuid.UUID
			targetType, targetID              *string
			policyVersion, thresholdsVersion  *string
			requestID, correlationID          *string
			reasonCodes, modelVersions        []string
			outcome                           string
			occurredAt                        time.Time
			auditType, actorType, actorID     string
			payloadHMAC, prevHash, recordHash []byte
			auditKeyVersion                   int
		)
		if err := rows.Scan(&l.Seq, &auditID, &eventID, &auditType, &actorType, &actorID,
			&targetType, &targetID, &outcome, &reasonCodes, &policyVersion,
			&modelVersions, &thresholdsVersion, &requestID, &correlationID,
			&payloadHMAC, &auditKeyVersion, &prevHash, &recordHash, &occurredAt); err != nil {
			return nil, fmt.Errorf("scan audit record: %w", err)
		}

		l.PrevHash, l.RecordHash = prevHash, recordHash
		l.Record = audit.Record{
			TenantID:          tenantID.String(),
			AuditID:           auditID.String(),
			AuditType:         auditType,
			ActorType:         actorType,
			ActorID:           actorID,
			Outcome:           audit.Outcome(outcome),
			ReasonCodes:       reasonCodes,
			ModelVersions:     modelVersions,
			PayloadHMAC:       payloadHMAC,
			AuditKeyVersion:   auditKeyVersion,
			OccurredAt:        occurredAt,
			TargetType:        deref(targetType),
			TargetID:          deref(targetID),
			PolicyVersion:     deref(policyVersion),
			ThresholdsVersion: deref(thresholdsVersion),
			RequestID:         deref(requestID),
			CorrelationID:     deref(correlationID),
		}
		if eventID != nil {
			l.Record.EventID = eventID.String()
		}
		links = append(links, l)
	}
	return links, rows.Err()
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
