package credential

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// ConsentDependent carries the end of a holder's biometric enrollment consent
// to the credentials bound to the reference it permitted (§30.10): revoking
// the consent revokes the reference, and every ACTIVE or SUSPENDED credential
// bound to it is REVOKED(HOLDER_REFERENCE_REVOKED) in the same unit. A
// credential bound to a reference no one may match against can never be
// presented, and a relier should hear so from the list rather than at
// presentation.
//
// A block's revocation reaches its credentials through the block's own
// cascade (BLOCK_REVOKED); a consent's lapse expires the reference, which the
// credential's validity already does not outlive (§14.4).
func ConsentDependent(actorID string) consent.Dependent {
	return consentDependent{actor: applier.Actor{Kind: fsm.ActorService, ID: actorID}}
}

type consentDependent struct{ actor applier.Actor }

func (consentDependent) Name() string { return "credentials bound to a holder reference" }

// bound lists the live credentials bound to a reference the consent permits.
func bound(ctx context.Context, tx pgx.Tx, tenantID, consentID uuid.UUID) ([]credentialRow, error) {
	rows, err := tx.Query(ctx, `
		SELECT c.credential_id, c.state, c.status_list_id, c.valid_until <= now(), b.state, c.suspension_id
		  FROM credentials c
		  JOIN holder_biometric_references h ON h.reference_id = c.holder_reference_id
		  JOIN identity_blocks b ON b.block_id = c.block_id
		 WHERE c.tenant_id = $1 AND h.consent_id = $2 AND c.state IN ('ACTIVE', 'SUSPENDED')
		 ORDER BY c.credential_id`, tenantID, consentID)
	if err != nil {
		return nil, fmt.Errorf("credential: find the credentials bound to the consent's reference: %w", err)
	}
	defer rows.Close()
	var out []credentialRow
	for rows.Next() {
		c := credentialRow{tenant: tenantID}
		var state string
		if err := rows.Scan(&c.id, &state, &c.listID, &c.expired, &c.blockState, &c.suspensionID); err != nil {
			return nil, err
		}
		c.state = State(state)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (consentDependent) Locks(ctx context.Context, tx pgx.Tx, tenantID, consentID uuid.UUID) ([]applier.LockRef, error) {
	creds, err := bound(ctx, tx, tenantID, consentID)
	if err != nil {
		return nil, err
	}
	refs := make([]applier.LockRef, 0, len(creds))
	for _, c := range creds {
		refs = append(refs, credentialLock(tenantID, c.id))
	}
	return refs, nil
}

func (d consentDependent) Apply(ctx context.Context, u *applier.Unit, c consent.Change) error {
	if c.Type != consent.TypeBiometricReuseEnrollment || c.Trigger != consent.TriggerRevoke {
		return nil
	}
	creds, err := bound(ctx, u.Tx(), c.TenantID, c.ConsentID)
	if err != nil {
		return err
	}
	for _, cred := range creds {
		if err := changeIn(ctx, u, cred, TriggerRevoke, string(StateRevoked), ReasonHolderReferenceRevoked, d.actor,
			c.CommandID+":credential:"+cred.id.String(), map[string]any{"suspension_id": nil}); err != nil {
			return err
		}
	}
	return nil
}
