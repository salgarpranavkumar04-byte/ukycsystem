package transfer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/webhook"
)

// HPKE push delivery (P2.2): sending a relier the package instead of waiting
// for it to collect one.
//
// # What a push is not
//
// It is not a second way to authorize a disclosure, and not a replacement for
// pull. A push never moves the delivery's own state machine: the delivery stays
// AVAILABLE whether the push succeeds, fails or is dead-lettered, and the
// single-use authorization is consumed only when the relier actually retrieves.
// A 2xx from an endpoint says bytes were accepted by a web server; it is not
// evidence that an institution has taken custody, and burning an authorization
// on it would make a flaky endpoint look like a completed disclosure.
//
// So pull keeps working in every case, which is what "push is an optimisation,
// never the only path" has to mean if it is to mean anything.
//
// # Sealed once
//
// Sealing opens the claims, and opening them is an audited decryption. Sealing
// on every attempt would make one delivery look like six unwraps in the log
// that exists to make unwraps countable. The package is therefore built once
// and stored, and every retry sends those same bytes — the same discipline the
// webhook queue uses for the same reason.

// PushEventType is the endpoint an institution registers to be sent packages.
// It is a separate kind from delivery.available deliberately: that one carries
// a notice with no personal data in it, this one carries sealed claims, and an
// institution should be able to say yes to one without the other.
const PushEventType = webhook.EventDeliveryPush

// PushSender posts a sealed package. Implemented over HTTP in a deployment and
// scripted in tests, which is what makes the retry and dead-letter paths
// testable at all.
type PushSender interface {
	Send(ctx context.Context, url string, body []byte, headers map[string]string) (int, error)
}

// DefaultPushAttempts is how many times a push is tried before it is given up
// on. Giving up is a state, not silence: "we sent it" and "we tried and
// stopped" are different facts and an operator needs the second one.
const DefaultPushAttempts = 6

// Pushes is the push queue.
type Pushes struct {
	d          *Deliveries
	sender     PushSender
	registryID string
	attempts   int
	now        func() time.Time
}

// NewPushes builds the queue. registryID names the trust registry the relier's
// encryption key is read from.
func NewPushes(d *Deliveries, sender PushSender, registryID string) (*Pushes, error) {
	if d == nil || sender == nil || registryID == "" {
		return nil, errors.New("transfer: pushes need deliveries, a sender and a registry")
	}
	return &Pushes{d: d, sender: sender, registryID: registryID, attempts: DefaultPushAttempts, now: time.Now}, nil
}

// WithAttempts bounds the retries, for tests and for an operator who wants a
// shorter leash.
func (p *Pushes) WithAttempts(n int) *Pushes {
	if n > 0 {
		p.attempts = n
	}
	return p
}

// Queue records that a delivery should be pushed, if the relier has both an
// endpoint that wants packages and a registered encryption key to seal to.
//
// Missing either is not an error. An institution that has not asked to be
// pushed to, or has no encryption key, collects by pull as it always did.
func (p *Pushes) Queue(ctx context.Context, transferID uuid.UUID) (bool, error) {
	r, err := p.d.deliveryOf(ctx, transferID)
	if err != nil {
		return false, err
	}
	if r.state != DeliveryAvailable {
		return false, nil
	}
	var endpointID uuid.UUID
	err = p.d.svc.db.QueryRow(ctx, `
		SELECT endpoint_id FROM webhook_endpoints
		 WHERE institution_id = $1 AND state = 'ACTIVE' AND $2 = ANY(event_types)
		 ORDER BY created_at LIMIT 1`, r.audience, PushEventType).Scan(&endpointID)
	if err != nil {
		// No endpoint wants packages: nothing to queue, and nothing wrong.
		return false, nil
	}
	if _, _, err := p.recipientKey(ctx, r.audience); err != nil {
		return false, nil
	}
	tag, err := p.d.svc.db.Exec(ctx, `
		INSERT INTO delivery_pushes (push_id, tenant_id, delivery_id, institution_id, endpoint_id, state)
		VALUES ($1, $2, $3, $4, $5, 'PENDING')
		ON CONFLICT (delivery_id) DO NOTHING`,
		uuid.New(), p.d.svc.platform, r.deliveryID, r.audience, endpointID)
	if err != nil {
		return false, fmt.Errorf("transfer: queue the push: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// QueueDue finds deliveries whose relier has both an endpoint asking for
// packages and a registered encryption key, and queues a push for each.
//
// It is a scan rather than a call inside the transaction that makes a delivery
// available, for the same reason a webhook is sent from a job and not from the
// transaction that caused it: a relier's configuration must never be the reason
// a state change rolls back. It is also self-healing — an institution that
// registers an endpoint today gets pushes for deliveries that were already
// waiting.
func (p *Pushes) QueueDue(ctx context.Context, tenants []uuid.UUID, limit int) (int, error) {
	if limit <= 0 {
		limit = 50
	}
	var filter any
	if len(tenants) > 0 {
		filter = tenants
	}
	tag, err := p.d.svc.db.Exec(ctx, `
		INSERT INTO delivery_pushes (push_id, tenant_id, delivery_id, institution_id, endpoint_id, state)
		SELECT gen_random_uuid(), d.tenant_id, d.delivery_id, a.audience_institution_id, e.endpoint_id, 'PENDING'
		  FROM deliveries d
		  JOIN authorizations a ON a.authorization_id = d.authorization_id
		  JOIN webhook_endpoints e ON e.institution_id = a.audience_institution_id
		       AND e.state = 'ACTIVE' AND $1 = ANY (e.event_types)
		 WHERE d.state = 'AVAILABLE'
		   AND ($2::uuid[] IS NULL OR d.tenant_id = ANY ($2::uuid[]))
		   AND EXISTS (SELECT 1 FROM signing_keys k
		                WHERE k.institution_id = a.audience_institution_id
		                  AND k.registry_id = $3 AND k.purpose = 'hpke_encryption' AND k.state = 'ACTIVE')
		   AND NOT EXISTS (SELECT 1 FROM delivery_pushes x WHERE x.delivery_id = d.delivery_id)
		 LIMIT $4
		ON CONFLICT (delivery_id) DO NOTHING`,
		PushEventType, filter, p.registryID, limit)
	if err != nil {
		return 0, fmt.Errorf("transfer: queue due pushes: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

// recipientKey is the relier's ACTIVE encryption key, as the registry has it.
func (p *Pushes) recipientKey(ctx context.Context, institutionID uuid.UUID) (trust.KeyRow, string, error) {
	row, found, err := trust.ActiveKey(ctx, p.d.svc.db, p.registryID, institutionID, signing.PurposeHPKEEncryption)
	if err != nil {
		return trust.KeyRow{}, "", err
	}
	if !found {
		return trust.KeyRow{}, "", fmt.Errorf("transfer: institution %s has no active encryption key", institutionID)
	}
	return row, row.KeyID, nil
}

type duePush struct {
	pushID, deliveryID, transferID, institutionID uuid.UUID
	url                                           string
	pkg                                           []byte
	attempts                                      int
}

// PushDue seals what has not been sealed and sends what is due.
func (p *Pushes) PushDue(ctx context.Context, tenants []uuid.UUID, limit int) (int, error) {
	if limit <= 0 {
		limit = 50
	}
	var filter any
	if len(tenants) > 0 {
		filter = tenants
	}
	rows, err := p.d.svc.db.Query(ctx, `
		SELECT x.push_id, x.delivery_id, dl.transfer_session_id, x.institution_id, e.url,
		       x.package, x.attempts
		  FROM delivery_pushes x
		  JOIN deliveries dl ON dl.delivery_id = x.delivery_id
		  JOIN webhook_endpoints e ON e.endpoint_id = x.endpoint_id
		 WHERE x.state = 'PENDING' AND x.next_attempt_at <= now() AND e.state = 'ACTIVE'
		   AND dl.state = 'AVAILABLE'
		   AND ($2::uuid[] IS NULL OR x.tenant_id = ANY($2::uuid[]))
		 ORDER BY x.next_attempt_at
		 LIMIT $1`, limit, filter)
	if err != nil {
		return 0, fmt.Errorf("transfer: list due pushes: %w", err)
	}
	var batch []duePush
	for rows.Next() {
		var x duePush
		if err := rows.Scan(&x.pushID, &x.deliveryID, &x.transferID, &x.institutionID, &x.url,
			&x.pkg, &x.attempts); err != nil {
			rows.Close()
			return 0, fmt.Errorf("transfer: read a due push: %w", err)
		}
		batch = append(batch, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	sent := 0
	for _, x := range batch {
		body := x.pkg
		if len(body) == 0 {
			sealed, err := p.seal(ctx, x)
			if err != nil {
				// A delivery that is no longer releasable is not a transport
				// failure, but it is still something an operator must see, so
				// it backs off and eventually dead-letters like any other.
				if failErr := p.failed(ctx, x.pushID, x.attempts+1, 0, err); failErr != nil {
					return sent, failErr
				}
				continue
			}
			body = sealed
		}
		status, err := p.sender.Send(ctx, x.url, body, map[string]string{
			"content-type":     "application/json",
			"ukyc-delivery-id": x.deliveryID.String(),
		})
		switch {
		case err == nil && status >= 200 && status < 300:
			if err := p.delivered(ctx, x.pushID, status); err != nil {
				return sent, err
			}
			sent++
		default:
			if err := p.failed(ctx, x.pushID, x.attempts+1, status, err); err != nil {
				return sent, err
			}
		}
	}
	return sent, nil
}

// seal builds the package once and stores it.
func (p *Pushes) seal(ctx context.Context, x duePush) ([]byte, error) {
	r, err := p.d.deliveryOf(ctx, x.transferID)
	if err != nil {
		return nil, err
	}
	// The same release checks a pull runs. A package is not sealed for a
	// delivery that would be refused at the counter.
	if err := p.d.releasable(ctx, r); err != nil {
		return nil, err
	}
	key, keyID, err := p.recipientKey(ctx, x.institutionID)
	if err != nil {
		return nil, err
	}
	pub, err := key.Encryption()
	if err != nil {
		return nil, err
	}
	claims, err := p.d.open(ctx, opening{credential: r.credential, issuer: r.issuer,
		basis: r.authorizationID, claims: r.claims})
	if err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(claims)
	if err != nil {
		return nil, fmt.Errorf("transfer: encode the claims to push: %w", err)
	}
	pkg, err := hpke.Seal(x.institutionID.String(), keyID, pub, hpke.Binding{
		PresentationID:      r.transferID.String(),
		AuthorizationID:     r.authorizationID.String(),
		DisclosedClaimNames: r.claims,
	}, plaintext)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(pkg)
	if err != nil {
		return nil, fmt.Errorf("transfer: encode the sealed package: %w", err)
	}
	if _, err := p.d.svc.db.Exec(ctx, `
		UPDATE delivery_pushes
		   SET package = $2, recipient_key_id = $3, sealed_at = now(), version = version + 1
		 WHERE push_id = $1 AND package IS NULL`, x.pushID, body, keyID); err != nil {
		return nil, fmt.Errorf("transfer: store the sealed package: %w", err)
	}
	return body, nil
}

func (p *Pushes) delivered(ctx context.Context, pushID uuid.UUID, status int) error {
	if _, err := p.d.svc.db.Exec(ctx, `
		UPDATE delivery_pushes
		   SET state = 'DELIVERED', delivered_at = now(), attempts = attempts + 1,
		       last_status = $2, last_error = NULL, version = version + 1
		 WHERE push_id = $1 AND state = 'PENDING'`, pushID, status); err != nil {
		return fmt.Errorf("transfer: record the push: %w", err)
	}
	return nil
}

// failed records an attempt and schedules the next, or gives up. The delivery
// itself is untouched either way, so a relier whose endpoint is down collects
// by pull exactly as it would have done.
func (p *Pushes) failed(ctx context.Context, pushID uuid.UUID, attempts, status int, cause error) error {
	message := ""
	if cause != nil {
		message = truncatePush(cause.Error(), 500)
	}
	if attempts >= p.attempts {
		if _, err := p.d.svc.db.Exec(ctx, `
			UPDATE delivery_pushes
			   SET state = 'DEAD_LETTERED', attempts = $2, last_status = $3, last_error = $4,
			       version = version + 1
			 WHERE push_id = $1 AND state = 'PENDING'`,
			pushID, attempts, nullablePush(status), message); err != nil {
			return fmt.Errorf("transfer: dead-letter the push: %w", err)
		}
		return nil
	}
	backoff := time.Duration(1<<uint(attempts)) * time.Second
	if backoff > time.Hour {
		backoff = time.Hour
	}
	if _, err := p.d.svc.db.Exec(ctx, `
		UPDATE delivery_pushes
		   SET attempts = $2, last_status = $3, last_error = $4,
		       next_attempt_at = now() + make_interval(secs => $5), version = version + 1
		 WHERE push_id = $1 AND state = 'PENDING'`,
		pushID, attempts, nullablePush(status), message, backoff.Seconds()); err != nil {
		return fmt.Errorf("transfer: schedule the next push attempt: %w", err)
	}
	return nil
}

func nullablePush(status int) any {
	if status == 0 {
		return nil
	}
	return status
}

func truncatePush(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// HTTPPushSender posts a package over HTTP.
type HTTPPushSender struct{ Client *http.Client }

// Send posts the package and returns the status code.
func (h HTTPPushSender) Send(ctx context.Context, url string, body []byte, headers map[string]string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, nil
}
