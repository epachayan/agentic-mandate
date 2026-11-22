// Package ratelimit limits how often one key (a workload or a user) may ask for certificates.
//
// Each key gets a token bucket refilled at PerMinute/60 tokens per second, with a burst of
// PerMinute/4 (at least 5). Buckets that have been idle longer than IdleTTL are dropped, so the
// memory used is bounded by the keys active in that window rather than by every key ever seen.
// The limit is per process: with several replicas the effective limit is PerMinute times the
// replica count.
package ratelimit

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// DefaultPerMinute is the limit used when PerMinute is zero or negative.
const DefaultPerMinute = 120

// DefaultIdleTTL is how long an unused bucket is kept when IdleTTL is zero.
const DefaultIdleTTL = 10 * time.Minute

// Limiter is a set of per-key token buckets. The zero value is not usable; use New.
type Limiter struct {
	perMinute int
	idleTTL   time.Duration
	now       func() time.Time

	mu        sync.Mutex
	buckets   map[string]*bucket
	lastSweep time.Time
}

type bucket struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// Option configures a Limiter.
type Option func(*Limiter)

// WithIdleTTL sets how long an unused bucket is kept.
func WithIdleTTL(d time.Duration) Option { return func(l *Limiter) { l.idleTTL = d } }

// WithClock sets the time source (tests).
func WithClock(now func() time.Time) Option { return func(l *Limiter) { l.now = now } }

// New returns a limiter allowing perMinute requests per key per minute.
func New(perMinute int, opts ...Option) *Limiter {
	if perMinute <= 0 {
		perMinute = DefaultPerMinute
	}
	l := &Limiter{perMinute: perMinute, idleTTL: DefaultIdleTTL, now: time.Now, buckets: map[string]*bucket{}}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

// Allow reports whether one more request for key is allowed now, and records it if so.
func (l *Limiter) Allow(key string) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep(now)
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{limiter: rate.NewLimiter(rate.Limit(float64(l.perMinute)/60), max(l.perMinute/4, 5))}
		l.buckets[key] = b
	}
	b.lastSeen = now
	return b.limiter.AllowN(now, 1)
}

// Len returns the number of buckets held (tests and metrics).
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// sweep drops buckets idle longer than idleTTL, at most once per idleTTL. A dropped bucket was full
// again anyway (it refills completely in under a minute), so dropping it changes no decision.
func (l *Limiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) < l.idleTTL {
		return
	}
	l.lastSweep = now
	for key, b := range l.buckets {
		if now.Sub(b.lastSeen) > l.idleTTL {
			delete(l.buckets, key)
		}
	}
}
