package store

import (
	"context"
	"sort"
	"sync"
	"testing"
)

// CXR-17: payment SAN numbers come from an atomic per-run allocator: 30 parallel allocations for
// one run get 1..30, each once; another workload's run with the same id has its own sequence.
func TestNextPaymentIsAtomic(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			var wg sync.WaitGroup
			var mu sync.Mutex
			var got []int
			for i := 0; i < 30; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					n, err := s.NextPayment(ctx, "w", "run_slots")
					if err != nil {
						t.Error(err)
						return
					}
					mu.Lock()
					got = append(got, n)
					mu.Unlock()
				}()
			}
			wg.Wait()
			sort.Ints(got)
			for i, n := range got {
				if n != i+1 {
					t.Fatalf("allocations %v", got)
				}
			}
			if n, _ := s.NextPayment(ctx, "w2", "run_slots"); n != 1 {
				t.Fatalf("another workload's run must start at 1, got %d", n)
			}
		})
	}
}
