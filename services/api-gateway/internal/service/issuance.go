package service

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/agentclient"
	"ukyc/services/api-gateway/internal/domain/credential"
)

// issuanceActor is the issuance service's identity: on issuance jobs, in the
// agents' signing logs, and on the audit records of disclosure-key use.
const issuanceActor = "svc_issuance"

// agentSigners signs credentials through each institution's own agent, over
// mTLS, telling the issuer apart an agent that refused from one it could not
// reach: a refusal fails the job, and an unreachable agent is retried.
type agentSigners struct{ agents *agentclient.Directory }

func (a agentSigners) Sign(ctx context.Context, institutionID uuid.UUID, keyID string, signed []byte, jobID string) (credential.Signature, error) {
	c, err := a.agents.For(institutionID)
	if errors.Is(err, agentclient.ErrNoAgent) {
		return credential.Signature{}, &credential.AgentRefusal{Code: "NO_AGENT"}
	}
	if err != nil {
		return credential.Signature{}, err
	}
	signer, err := c.SignerFor(ctx, keyID)
	if errors.Is(err, agentclient.ErrKeyNotHeld) {
		return credential.Signature{}, &credential.AgentRefusal{Code: "KEY_NOT_HELD"}
	}
	if err != nil {
		return credential.Signature{}, err
	}
	sig, counter, err := signer.SignCounted(ctx, signed, agent.Authorization{JobID: jobID, RequestID: "req_" + uuid.NewString(),
		RequestedBy: issuanceActor})
	var refused *agentclient.ErrRefused
	if errors.As(err, &refused) {
		return credential.Signature{}, &credential.AgentRefusal{Code: refused.Code}
	}
	return credential.Signature{Bytes: sig, AgentCounter: counter}, err
}
