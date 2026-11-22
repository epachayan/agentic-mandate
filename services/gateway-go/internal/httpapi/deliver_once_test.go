package httpapi

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/gateway/internal/store"
)

type failingClaims struct{ *store.Memory }

func (failingClaims) ClaimNotification(context.Context, string, string, time.Time, time.Duration) (bool, error) {
	return false, errors.New("database down")
}

// deliverOnce sends at most once per (subject, key), records failures so a retry may send again,
// and reports a claim failure as errStoreUnavailable without sending.
func TestDeliverOnce(t *testing.T) {
	ctx := context.Background()
	s := &Server{Store: store.NewMemory(), Now: time.Now}
	sends := 0
	ok := func(context.Context) error { sends++; return nil }
	fail := func(context.Context) error { sends++; return errors.New("upstream down") }

	if got, err := s.deliverOnce(ctx, "u1", "k1", ok); err != nil || got != resultSent {
		t.Fatalf("first send: %q %v", got, err)
	}
	if got, _ := s.deliverOnce(ctx, "u1", "k1", ok); got != resultDuplicate || sends != 1 {
		t.Fatalf("replay: %q after %d sends", got, sends)
	}
	if got, _ := s.deliverOnce(ctx, "u2", "k1", ok); got != resultSent {
		t.Fatalf("another subject with the same key: %q", got)
	}
	if got, _ := s.deliverOnce(ctx, "u1", "k2", fail); got != resultFailed {
		t.Fatalf("failed send: %q", got)
	}
	if got, _ := s.deliverOnce(ctx, "u1", "k2", ok); got != resultSent {
		t.Fatalf("retry after a failure: %q", got)
	}
	s.Store = failingClaims{store.NewMemory()}
	before := sends
	if _, err := s.deliverOnce(ctx, "u1", "k3", ok); !errors.Is(err, errStoreUnavailable) || sends != before {
		t.Fatalf("claim failure: %v, sends %d -> %d", err, before, sends)
	}
}
