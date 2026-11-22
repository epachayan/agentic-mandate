package events

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/epachayan/agentic-mandate/gateway/internal/model"
	"github.com/epachayan/agentic-mandate/gateway/internal/store"
)

type flakyPublisher struct {
	failFirst int
	got       []string
}

func (f *flakyPublisher) Publish(_ context.Context, rec model.OutboxRecord) error {
	if f.failFirst > 0 {
		f.failFirst--
		return errors.New("broker down")
	}
	f.got = append(f.got, rec.MsgID)
	return nil
}

func TestRelayRetriesAfterLeaseAndKeepsOrder(t *testing.T) {
	st := store.NewMemory()
	now := time.Date(2026, 11, 7, 10, 0, 0, 0, time.UTC)
	for i, id := range []string{"a", "b", "c"} {
		_ = st.RecordInbound(context.Background(), id, "1", now.Add(time.Duration(i)*time.Second), &model.OutboxRecord{Subject: "s", MsgID: id, Payload: []byte("{}")})
	}
	pub := &flakyPublisher{failFirst: 1}
	clock := now
	r := &Relay{Store: st, Publisher: pub, Batch: 10, Lease: time.Minute, Now: func() time.Time { return clock }}
	if n, err := r.Once(context.Background()); err == nil || n != 0 {
		t.Fatalf("first pass should fail: %d %v", n, err)
	}
	if n, _ := r.Once(context.Background()); n != 0 {
		t.Fatalf("rows re-claimed inside lease: %d", n)
	}
	clock = clock.Add(2 * time.Minute)
	if n, err := r.Once(context.Background()); err != nil || n != 3 {
		t.Fatalf("after lease: %d %v", n, err)
	}
	if len(pub.got) != 3 || pub.got[0] != "a" || pub.got[2] != "c" {
		t.Fatalf("order %v", pub.got)
	}
}

func TestBuildCarriesTraceparent(t *testing.T) {
	rec, err := Build(context.Background(), SubjectInbound, TypeMessageReceived, "m", "", time.Now(), MessageReceived{Channel: "whatsapp"})
	if err != nil {
		t.Fatal(err)
	}
	var env Envelope
	_ = json.Unmarshal(rec.Payload, &env)
	if env.SpecVersion != "1.0" || len(env.TraceParent) != 55 || env.ID != rec.MsgID {
		t.Fatalf("%+v", env)
	}
}

// Runs against a real nats-server when MANDATE_TEST_NATS_URL is set (CI starts one with -js).
func TestJetStreamDedupesRepublish(t *testing.T) {
	url := os.Getenv("MANDATE_TEST_NATS_URL")
	if url == "" {
		t.Skip("MANDATE_TEST_NATS_URL not set")
	}
	nc, err := nats.Connect(url)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	js, _ := jetstream.New(nc)
	ctx := context.Background()
	if err := EnsureStream(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	if err := EnsureStream(ctx, js, 1); err != nil { // idempotent
		t.Fatal(err)
	}
	rec, _ := Build(ctx, "mandate.test.dedupe", "io.mandate.test.thing.v1", "", "", time.Now(), map[string]string{"x": "y"})
	p := JetStreamPublisher{JS: js}
	before, _ := js.Stream(ctx, "MANDATE")
	info, _ := before.Info(ctx)
	n0 := info.State.Msgs
	for i := 0; i < 3; i++ { // a relay that crashed after publish but before MarkPublished
		if err := p.Publish(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	info, _ = before.Info(ctx)
	if info.State.Msgs != n0+1 {
		t.Fatalf("stream grew by %d, want 1", info.State.Msgs-n0)
	}
}
