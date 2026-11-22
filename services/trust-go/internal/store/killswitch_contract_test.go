package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/trust/internal/audit"
)

// CXR-01: the kill switch and issuance must be atomic with each other. A block committed before an
// issue reaches the store refuses it, and a revocation by selector revokes every matching
// certificate committed before it, even when the caller resolved its targets earlier.
func TestKillSwitchIsAtomicWithIssuance(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			until := t0.Add(time.Hour)
			sub := func(serial, who string) Certificate {
				c := cert(serial, "run", "run_"+serial, "")
				c.Subject = who
				c.IssuedAt = t0.Add(time.Minute)
				return c
			}

			// a) block by sub, then an issue that checked the block earlier
			rb := Revocation{ID: "rev_ks1", By: BySub, Value: "u5", At: t0, BlockUntil: &until, Since: t0.Add(-30 * time.Second)}
			if _, err := s.Revoke(ctx, rb, nil, idem("ks1", "fp"), entry(audit.ActionRevoke, ""), evt); err != nil {
				t.Fatal(err)
			}
			if err := s.Issue(ctx, sub("ks-a", "u5"), idem("ks2", "fp"), entry(audit.ActionIssue, "ks-a")); !errors.Is(err, ErrBlocked) {
				t.Fatalf("issue for a blocked sub: %v", err)
			}
			if _, err := s.Certificate(ctx, "ks-a"); !errors.Is(err, ErrNotFound) {
				t.Fatal("a blocked issue must not store the certificate")
			}

			// b) block by workload
			w := "spiffe://mandate.internal/ns/mandate/sa/runaway"
			rw := Revocation{ID: "rev_ks2", By: ByWorkload, Value: w, At: t0, BlockUntil: &until, Since: t0.Add(-30 * time.Second)}
			if _, err := s.Revoke(ctx, rw, nil, idem("ks3", "fp"), entry(audit.ActionRevoke, ""), evt); err != nil {
				t.Fatal(err)
			}
			cw := sub("ks-b", "u9")
			cw.Workload = w
			if err := s.Issue(ctx, cw, idem("ks4", "fp"), entry(audit.ActionIssue, "ks-b")); !errors.Is(err, ErrBlocked) {
				t.Fatalf("issue for a blocked workload: %v", err)
			}

			// c) issue first, then a revocation whose caller resolved its targets before that issue
			if err := s.Issue(ctx, sub("ks-c", "u6"), idem("ks5", "fp"), entry(audit.ActionIssue, "ks-c")); err != nil {
				t.Fatal(err)
			}
			kid := cert("ks-c1", "payment", "run_ks-c", "ks-c")
			kid.Subject = "u6"
			if err := s.Issue(ctx, kid, idem("ks6", "fp"), entry(audit.ActionIssue, "ks-c1")); err != nil {
				t.Fatal(err)
			}
			var listed []string
			rc := Revocation{ID: "rev_ks3", By: BySub, Value: "u6", At: t0.Add(2 * time.Minute), BlockUntil: &until,
				Since: t0.Add(90 * time.Second), Respond: func(all []string) ([]byte, error) { listed = all; return []byte("{}"), nil }}
			if _, err := s.Revoke(ctx, rc, nil, idem("ks7", "fp"), entry(audit.ActionRevoke, ""), evt); err != nil {
				t.Fatal(err)
			}
			for _, serial := range []string{"ks-c", "ks-c1"} {
				if ok, _ := s.IsRevoked(ctx, serial); !ok {
					t.Fatalf("%s was committed before the revocation by sub and must be revoked", serial)
				}
			}
			if fmt.Sprint(listed) != "[ks-c ks-c1]" {
				t.Fatalf("the response must list what was revoked: %v", listed)
			}

			// d) a payment certificate whose parent was revoked in the meantime
			if err := s.Issue(ctx, sub("ks-d", "u4"), idem("ks8", "fp"), entry(audit.ActionIssue, "ks-d")); err != nil {
				t.Fatal(err)
			}
			rd := Revocation{ID: "rev_ks4", By: BySerial, Value: "ks-d", At: t0, Since: t0.Add(-30 * time.Second)}
			if _, err := s.Revoke(ctx, rd, []string{"ks-d"}, idem("ks9", "fp"), entry(audit.ActionRevoke, "ks-d"), evt); err != nil {
				t.Fatal(err)
			}
			child := cert("ks-d1", "payment", "run_ks-d", "ks-d")
			child.Subject = "u4"
			if err := s.Issue(ctx, child, idem("ks10", "fp"), entry(audit.ActionIssue, "ks-d1")); !errors.Is(err, ErrParentRevoked) {
				t.Fatalf("issue under a revoked parent: %v", err)
			}
		})
	}
}

// TestKillSwitchUnderConcurrency: issues for one sub race a revocation by that sub whose targets
// were resolved before any of them. Afterwards no stored certificate for the sub is unrevoked.
func TestKillSwitchUnderConcurrency(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			for it := 0; it < 50; it++ {
				who := fmt.Sprintf("race-%d", it)
				var wg sync.WaitGroup
				for i := 0; i < 8; i++ {
					wg.Add(1)
					go func(i int) {
						defer wg.Done()
						c := cert(fmt.Sprintf("%s-%d", who, i), "run", fmt.Sprintf("run_%s_%d", who, i), "")
						c.Subject = who
						c.IssuedAt = t0.Add(time.Minute)
						err := s.Issue(ctx, c, idem(fmt.Sprintf("%s-i%d", who, i), "fp"), entry(audit.ActionIssue, c.Serial))
						if err != nil && !errors.Is(err, ErrBlocked) {
							t.Error(err)
						}
					}(i)
				}
				until := t0.Add(time.Hour)
				r := Revocation{ID: "rev_" + who, By: BySub, Value: who, At: t0.Add(time.Minute), BlockUntil: &until, Since: t0}
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, err := s.Revoke(ctx, r, nil, idem(who+"-r", "fp"), entry(audit.ActionRevoke, ""), evt); err != nil {
						t.Error(err)
					}
				}()
				wg.Wait()
				live, err := s.Certs(ctx, BySub, who, t0)
				if err != nil {
					t.Fatal(err)
				}
				for _, c := range live {
					if ok, _ := s.IsRevoked(ctx, c.Serial); !ok {
						t.Fatalf("iteration %d: %s issued for a blocked sub and not revoked", it, c.Serial)
					}
				}
			}
		})
	}
}
