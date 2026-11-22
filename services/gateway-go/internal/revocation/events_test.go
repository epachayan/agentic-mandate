package revocation

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/epachayan/agentic-mandate/libs/go/revocationlist"
	"os"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/epachayan/agentic-mandate/gateway/internal/events"
)

// TestEventsPublishedWhileNotListeningAreApplied (CXR-20, as in the bank): an event published
// before the consumer starts is applied, because the ordered consumer starts from a point in time
// rather than from "now" like a core subscription. Needs a real nats-server -js.
func TestEventsPublishedWhileNotListeningAreApplied(t *testing.T) {
	url := os.Getenv("MANDATE_TEST_NATS_URL")
	if url == "" {
		t.Skip("MANDATE_TEST_NATS_URL not set")
	}
	nc, err := nats.Connect(url)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := events.EnsureStream(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	publish := func(serial string) {
		body, _ := json.Marshal(map[string]any{"specversion": "1.0", "type": revocationlist.EventType, "id": serial, "source": "//trust-authority.mandate.internal",
			"data": map[string]any{"revocation_id": "rev_" + serial, "by": "serial", "value": serial, "serials": []string{serial}, "list_number": 1 << 40,
				"revoked_at": time.Now().UTC().Format(time.RFC3339)}})
		if _, err := js.Publish(ctx, revocationlist.Subject, body); err != nil {
			t.Fatal(err)
		}
	}
	before := fmt.Sprintf("gw-before-%d", time.Now().UnixNano())
	publish(before) // nobody is listening yet
	c := New(nil, "", "", "", iss)
	cctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { Consume(cctx, js, c, time.Now().Add(-2*time.Minute)); close(done) }()
	after := fmt.Sprintf("gw-after-%d", time.Now().UnixNano())
	publish(after)
	deadline := time.Now().Add(10 * time.Second)
	for {
		s := c.Snapshot().Serials
		if s[before] && s[after] {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("events not applied: before %v, after %v", s[before], s[after])
		}
		time.Sleep(50 * time.Millisecond)
	}
	stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Consume did not stop on cancel")
	}
}
