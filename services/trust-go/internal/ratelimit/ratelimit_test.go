package ratelimit

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func newClock() *clock { return &clock{t: time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)} }

func TestBurstThenRefill(t *testing.T) {
	c := newClock()
	l := New(120, WithClock(c.now)) // 2 per second, burst 30
	for i := 0; i < 30; i++ {
		if !l.Allow("w:orchestrator") {
			t.Fatalf("request %d within the burst refused", i+1)
		}
	}
	if l.Allow("w:orchestrator") {
		t.Fatal("request beyond the burst allowed")
	}
	c.add(time.Second) // two tokens back
	got := []bool{l.Allow("w:orchestrator"), l.Allow("w:orchestrator"), l.Allow("w:orchestrator")}
	if !got[0] || !got[1] || got[2] {
		t.Fatalf("after one second %v, want two allowed then a refusal (2 per second)", got)
	}
}

func TestKeysAreIndependent(t *testing.T) {
	c := newClock()
	l := New(20, WithClock(c.now)) // burst max(20/4, 5) = 5
	for i := 0; i < 5; i++ {
		l.Allow("s:user-a")
	}
	if l.Allow("s:user-a") {
		t.Fatal("user-a over its burst")
	}
	if !l.Allow("s:user-b") {
		t.Fatal("user-b limited by user-a")
	}
}

func TestDefaultsAndMinimumBurst(t *testing.T) {
	c := newClock()
	if l := New(0, WithClock(c.now)); l.perMinute != DefaultPerMinute {
		t.Fatalf("default per minute %d", l.perMinute)
	}
	l := New(4, WithClock(c.now)) // burst floor of 5
	n := 0
	for l.Allow("k") {
		n++
	}
	if n != 5 {
		t.Fatalf("burst %d, want 5", n)
	}
}

func TestIdleBucketsAreDropped(t *testing.T) {
	c := newClock()
	l := New(120, WithClock(c.now), WithIdleTTL(time.Minute))
	for i := 0; i < 100; i++ {
		l.Allow(fmt.Sprintf("s:user-%d", i))
	}
	if l.Len() != 100 {
		t.Fatalf("%d buckets", l.Len())
	}
	c.add(30 * time.Second)
	l.Allow("s:active")
	c.add(45 * time.Second) // the 100 are idle for 75 s, "active" for 45 s
	l.Allow("s:active")
	if l.Len() != 1 {
		t.Fatalf("idle buckets kept: %d", l.Len())
	}
}

func TestConcurrentUseRespectsTheLimit(t *testing.T) {
	c := newClock()
	l := New(120, WithClock(c.now)) // the clock does not move: only the burst of 30 may pass
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if l.Allow("w:orchestrator") {
					allowed.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 30 {
		t.Fatalf("%d allowed, want exactly the burst of 30", allowed.Load())
	}
}
