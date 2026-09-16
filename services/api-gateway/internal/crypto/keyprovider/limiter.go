package keyprovider

import (
	"sync"
	"time"
)

// TokenBucket bounds unwraps per principal and key purpose (§22.7).
//
// In-process and therefore per-replica: it is a brake on a compromised or
// buggy caller pulling biometric material in bulk, not a distributed quota.
// Phase 2 moves the ceiling to Valkey where it can be shared and alerted on.
type TokenBucket struct {
	capacity int
	window   time.Duration
	now      func() time.Time

	mu      sync.Mutex
	buckets map[string][]time.Time
}

// NewTokenBucket allows at most capacity unwraps per principal per window.
func NewTokenBucket(capacity int, window time.Duration) *TokenBucket {
	if capacity <= 0 {
		capacity = 60
	}
	if window <= 0 {
		window = time.Minute
	}
	return &TokenBucket{
		capacity: capacity,
		window:   window,
		now:      time.Now,
		buckets:  map[string][]time.Time{},
	}
}

// WithClock overrides the clock, for tests.
func (b *TokenBucket) WithClock(now func() time.Time) *TokenBucket {
	b.now = now
	return b
}

// Allow implements Limiter.
func (b *TokenBucket) Allow(principal string, purpose KEKPurpose) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	key := principal + "|" + string(purpose)
	now := b.now()
	cutoff := now.Add(-b.window)

	kept := b.buckets[key][:0]
	for _, t := range b.buckets[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}

	if len(kept) >= b.capacity {
		b.buckets[key] = kept
		return false
	}

	b.buckets[key] = append(kept, now)
	return true
}
