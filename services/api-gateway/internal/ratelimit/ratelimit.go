// Package ratelimit counts requests against limits in Valkey (docs/phase-1/11
// §35: Valkey holds rate-limit counters and nothing with authority).
//
// A limiter that cannot count fails closed: the request is refused, never let
// through uncounted (I13, T-CA-03). Single-use state — codes, challenges,
// consent — never lives here; it is PostgreSQL's.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// ErrUnavailable is a limiter that could not count.
var ErrUnavailable = errors.New("ratelimit: the limiter is unavailable")

// Limiter decides whether one more request under a key fits a limit.
type Limiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, error)
}

// Valkey is a fixed-window counter per key.
type Valkey struct{ client redis.UniversalClient }

// NewValkey builds a limiter on a Valkey client.
func NewValkey(client redis.UniversalClient) *Valkey { return &Valkey{client: client} }

// Allow implements Limiter.
func (v *Valkey) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, error) {
	if v == nil || v.client == nil {
		return false, ErrUnavailable
	}
	bucket := fmt.Sprintf("ukyc:rl:%s:%d", key, time.Now().UnixNano()/int64(window))
	pipe := v.client.TxPipeline()
	count := pipe.Incr(ctx, bucket)
	pipe.Expire(ctx, bucket, window)
	if _, err := pipe.Exec(ctx); err != nil {
		return false, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return count.Val() <= int64(limit), nil
}

// Memory is an in-process fixed window, for tests and single-process tools.
type Memory struct {
	mu     sync.Mutex
	counts map[string]int
	// Down makes it fail as an unreachable Valkey would.
	Down bool
}

// NewMemory builds an in-process limiter.
func NewMemory() *Memory { return &Memory{counts: map[string]int{}} }

// Allow implements Limiter.
func (m *Memory) Allow(_ context.Context, key string, limit int, window time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Down {
		return false, ErrUnavailable
	}
	bucket := fmt.Sprintf("%s:%d", key, time.Now().UnixNano()/int64(window))
	m.counts[bucket]++
	return m.counts[bucket] <= limit, nil
}
