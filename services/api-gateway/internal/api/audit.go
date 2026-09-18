package api

import (
	"context"
	"encoding/base64"
	"fmt"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/kernel/checkpoint"
)

func checkpointView(cp checkpoint.Checkpoint) generated.AuditCheckpointView {
	return generated.AuditCheckpointView{
		CheckpointSeq: cp.Seq, LastSeq: cp.LastSeq, HeadHash: b64(cp.HeadHash), IssuedAt: cp.IssuedAt.UTC(),
		SignerKeyId: cp.SignerKeyID, SignerPublicKey: b64(cp.SignerPublicKey), SignedBytes: b64(cp.SignedBytes),
		Signature: b64(cp.Signature), Acknowledged: cp.Acknowledged(),
	}
}

// GetLatestAuditCheckpoint implements the generated interface.
func (h *Handlers) GetLatestAuditCheckpoint(ctx context.Context, _ generated.GetLatestAuditCheckpointRequestObject) (generated.GetLatestAuditCheckpointResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	cp, err := checkpoint.Latest(ctx, h.deps.DB, c.TenantID)
	if err != nil {
		return nil, err
	}
	return generated.GetLatestAuditCheckpoint200JSONResponse(checkpointView(cp)), nil
}

// AcknowledgeAuditCheckpoint implements the generated interface.
func (h *Handlers) AcknowledgeAuditCheckpoint(ctx context.Context, req generated.AcknowledgeAuditCheckpointRequestObject) (generated.AcknowledgeAuditCheckpointResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	head, err := base64.RawURLEncoding.DecodeString(req.Body.HeadHash)
	if err != nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "head_hash is not base64url").WithCause(err)
	}
	if err := h.deps.Checkpoints.Acknowledge(ctx, checkpoint.AcknowledgeRequest{
		TenantID: c.TenantID, CheckpointSeq: req.CheckpointSeq, HeadHash: head,
		Principal: c.AuditID(), RequestID: httpapi.RequestIDFrom(ctx),
	}); err != nil {
		return nil, err
	}
	cp, err := checkpoint.Load(ctx, h.deps.DB, c.TenantID, req.CheckpointSeq)
	if err != nil {
		return nil, err
	}
	return generated.AcknowledgeAuditCheckpoint200JSONResponse(checkpointView(cp)), nil
}

// ListAuditRecords implements the generated interface.
func (h *Handlers) ListAuditRecords(ctx context.Context, req generated.ListAuditRecordsRequestObject) (generated.ListAuditRecordsResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	after, limit := int64(0), 100
	if req.Params.AfterSeq != nil {
		after = *req.Params.AfterSeq
	}
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	if after < 0 || limit < 1 || limit > 100 {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "after_seq must be at least 0 and limit between 1 and 100")
	}
	rows, err := h.deps.DB.Query(ctx, `
		SELECT seq, audit_id, event_id, audit_type, actor_type, actor_id, target_type, target_id, outcome,
		       reason_codes, policy_version, model_versions, thresholds_version, request_id, correlation_id,
		       payload_hmac, audit_key_version, prev_hash, record_hash, occurred_at
		  FROM audit_records WHERE tenant_id = $1 AND seq > $2 ORDER BY seq LIMIT $3`, c.TenantID, after, limit)
	if err != nil {
		return nil, fmt.Errorf("api: list audit records: %w", err)
	}
	defer rows.Close()
	page := generated.AuditRecordPage{Records: []generated.AuditRecordView{}}
	for rows.Next() {
		var (
			v                                 generated.AuditRecordView
			payloadHMAC, prevHash, recordHash []byte
		)
		if err := rows.Scan(&v.Seq, &v.AuditId, &v.EventId, &v.AuditType, &v.ActorType, &v.ActorId, &v.TargetType,
			&v.TargetId, &v.Outcome, &v.ReasonCodes, &v.PolicyVersion, &v.ModelVersions, &v.ThresholdsVersion,
			&v.RequestId, &v.CorrelationId, &payloadHMAC, &v.AuditKeyVersion, &prevHash, &recordHash, &v.OccurredAt); err != nil {
			return nil, fmt.Errorf("api: scan audit record: %w", err)
		}
		v.PayloadHmac, v.PrevHash, v.RecordHash = b64(payloadHMAC), b64(prevHash), b64(recordHash)
		v.OccurredAt = v.OccurredAt.UTC()
		v.ReasonCodes, v.ModelVersions = nonNil(v.ReasonCodes), nonNil(v.ModelVersions)
		page.Records = append(page.Records, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(page.Records) == limit {
		page.NextAfterSeq = ptr(page.Records[len(page.Records)-1].Seq)
	}
	return generated.ListAuditRecords200JSONResponse(page), nil
}
