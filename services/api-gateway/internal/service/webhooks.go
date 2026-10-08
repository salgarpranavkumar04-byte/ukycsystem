package service

import (
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/webhook"
)

// webhooks builds the webhook side, or nil where this deployment sends none
// (P2.3).
//
// It needs a `webhook_signing` key: a notification an institution cannot
// authenticate is one it should ignore, so sending unsigned ones would be worse
// than not sending any. Without the key the endpoints store is still built —
// an institution can register where it *would* be told — and the send job is
// not scheduled.
func (s Settings) webhooks(app *applier.Applier, pool *pgxpool.Pool,
	signer signing.Signer) (*webhook.Endpoints, *webhook.Deliveries, error) {
	store, err := webhook.NewEndpoints(pool)
	if err != nil {
		return nil, nil, fmt.Errorf("service: webhooks: %w", err)
	}
	endpoints := store.WithApplier(app)
	if signer == nil || signer.Purpose() != signing.PurposeWebhookSigning {
		return endpoints, nil, nil
	}
	builder, err := webhook.NewBuilder(signer)
	if err != nil {
		return nil, nil, fmt.Errorf("service: webhooks: %w", err)
	}
	deliveries, err := webhook.NewDeliveries(pool, endpoints, builder, webhook.HTTPSender{})
	if err != nil {
		return nil, nil, fmt.Errorf("service: webhooks: %w", err)
	}
	return endpoints, deliveries, nil
}
