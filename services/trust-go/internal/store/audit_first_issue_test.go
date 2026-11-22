package store

import (
	"context"
	"testing"

	"github.com/epachayan/agentic-mandate/trust/internal/audit"
)

// TestAuditFirstIssueCountsRenewals: a renewal issues a new run certificate, so for a payment
// made under a renewed run the proof must start at the renewal entry (contracts/evidence.md).
func TestAuditFirstIssueCountsRenewals(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if err := s.Issue(ctx, cert("r1", "run", "run_1", ""), idem("k1", "fp"), entry(audit.ActionIssue, "r1")); err != nil {
				t.Fatal(err)
			}
			if err := s.Issue(ctx, cert("r2", "run", "run_1", ""), idem("k2", "fp"), entry(audit.ActionRenew, "r2")); err != nil {
				t.Fatal(err)
			}
			if err := s.Issue(ctx, cert("p1", "payment", "run_1", "r2"), idem("k3", "fp"), entry(audit.ActionIssue, "p1")); err != nil {
				t.Fatal(err)
			}
			refused := entry(audit.ActionRenew, "r9")
			refused.Outcome = audit.OutcomeDeny
			if err := s.Deny(ctx, refused); err != nil {
				t.Fatal(err)
			}
			if got, err := s.AuditFirstIssue(ctx, []string{"p1", "r2"}); err != nil || got != 2 {
				t.Fatalf("payment under the renewed run: from seq %d (%v), want 2 (the renewal)", got, err)
			}
			if got, err := s.AuditFirstIssue(ctx, []string{"r9"}); err != nil || got != 0 {
				t.Fatalf("a refused renewal issued nothing: seq %d (%v), want 0", got, err)
			}
			if got, err := s.AuditFirstIssue(ctx, []string{"p1", "r1"}); err != nil || got != 1 {
				t.Fatalf("original run: seq %d (%v), want 1", got, err)
			}
		})
	}
}
