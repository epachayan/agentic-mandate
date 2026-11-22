// Package events builds CloudEvents (structured JSON mode) and relays the transactional outbox to
// NATS JetStream, following services/gateway-go/internal/events (Nats-Msg-Id = CloudEvent id).
package events

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/epachayan/agentic-mandate/trust/internal/store"
)

// Source is the CloudEvent source of every trust authority event (contracts/delegation.md section 10).
const Source = "//trust-authority.mandate.internal"

// Envelope is a CloudEvent 1.0 in structured mode with the distributed-tracing extension.
type Envelope struct {
	SpecVersion     string          `json:"specversion"`
	ID              string          `json:"id"`
	Source          string          `json:"source"`
	Type            string          `json:"type"`
	Subject         string          `json:"subject,omitempty"`
	Time            string          `json:"time"`
	DataContentType string          `json:"datacontenttype"`
	TraceParent     string          `json:"traceparent"`
	TraceState      string          `json:"tracestate,omitempty"`
	CorrelationID   string          `json:"correlationid,omitempty"`
	Data            json.RawMessage `json:"data"`
}

// Revoked is the data of io.mandate.trust.revoked.v1.
type Revoked struct {
	RevocationID string   `json:"revocation_id"`
	By           string   `json:"by"`
	Value        string   `json:"value"`
	Serials      []string `json:"serials"`
	ListNumber   int64    `json:"list_number"`
	RevokedAt    string   `json:"revoked_at"`
	BlockUntil   string   `json:"block_until,omitempty"`
}

// NewID returns a 128-bit random id, base64url encoded, with prefix.
func NewID(prefix string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b[:])
}

// Build wraps data as a CloudEvent and returns the outbox record.
func Build(ctx context.Context, natsSubject, eventType, subject, correlationID string, at time.Time, data any) (store.Outbox, error) {
	payload, err := json.Marshal(data)
	if err != nil {
		return store.Outbox{}, err
	}
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, carrier)
	tp := carrier.Get("traceparent")
	if tp == "" {
		var tid trace.TraceID
		var sid trace.SpanID
		_, _ = rand.Read(tid[:])
		_, _ = rand.Read(sid[:])
		tp = fmt.Sprintf("00-%s-%s-00", tid, sid)
	}
	env := Envelope{SpecVersion: "1.0", ID: NewID("evt_"), Source: Source, Type: eventType, Subject: subject,
		Time: at.UTC().Format(time.RFC3339Nano), DataContentType: "application/json", TraceParent: tp,
		TraceState: carrier.Get("tracestate"), CorrelationID: correlationID, Data: payload}
	raw, err := json.Marshal(env)
	if err != nil {
		return store.Outbox{}, err
	}
	return store.Outbox{Subject: natsSubject, MsgID: env.ID, Payload: raw}, nil
}

// Publisher publishes one record and returns once the stream has persisted it.
type Publisher interface {
	Publish(ctx context.Context, rec store.Outbox) error
}

// JetStreamPublisher sets Nats-Msg-Id so the stream drops duplicates within its window.
type JetStreamPublisher struct{ JS jetstream.JetStream }

// Publish sends rec to JetStream with its MsgID, so the broker drops a redelivered duplicate.
func (p JetStreamPublisher) Publish(ctx context.Context, rec store.Outbox) error {
	msg := &nats.Msg{Subject: rec.Subject, Data: rec.Payload, Header: nats.Header{}}
	msg.Header.Set(jetstream.MsgIDHeader, rec.MsgID)
	msg.Header.Set("Content-Type", "application/cloudevents+json")
	_, err := p.JS.PublishMsg(ctx, msg)
	return err
}

// EnsureStream creates or updates the shared stream with the gateway's exact configuration.
func EnsureStream(ctx context.Context, js jetstream.JetStream, replicas int) error {
	_, err := js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name: "MANDATE", Subjects: []string{"mandate.>"}, Storage: jetstream.FileStorage, Retention: jetstream.LimitsPolicy,
		MaxAge: 7 * 24 * time.Hour, Duplicates: 2 * time.Hour, Replicas: replicas, Discard: jetstream.DiscardOld,
	})
	return err
}

// Relay moves committed outbox rows to the broker. Several replicas may run it concurrently.
type Relay struct {
	Store     store.OutboxQueue
	Publisher Publisher
	Batch     int
	Lease     time.Duration
	Idle      time.Duration
	Published metric.Int64Counter
	Failed    metric.Int64Counter
	Now       func() time.Time
}

// Run relays until ctx is cancelled.
func (r *Relay) Run(ctx context.Context) {
	if r.Idle == 0 {
		r.Idle = 250 * time.Millisecond
	}
	backoff := r.Idle
	for {
		n, err := r.Once(ctx)
		if ctx.Err() != nil {
			return
		}
		switch {
		case err != nil:
			slog.WarnContext(ctx, "outbox relay error", "err", err)
			backoff = min(backoff*2, 10*time.Second)
		case n == r.batch():
			backoff = 0
		default:
			backoff = r.Idle
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
	}
}

func (r *Relay) batch() int {
	if r.Batch == 0 {
		return 100
	}
	return r.Batch
}

// Once relays one batch and reports how many rows it published.
func (r *Relay) Once(ctx context.Context) (int, error) {
	now, lease := time.Now, r.Lease
	if r.Now != nil {
		now = r.Now
	}
	if lease == 0 {
		lease = 30 * time.Second
	}
	recs, err := r.Store.ClaimOutbox(ctx, r.batch(), lease, now())
	if err != nil {
		return 0, err
	}
	var done []int64
	var firstErr error
	for _, rec := range recs {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := r.Publisher.Publish(pctx, rec)
		cancel()
		if err != nil {
			if r.Failed != nil {
				r.Failed.Add(ctx, 1)
			}
			firstErr = errors.Join(firstErr, fmt.Errorf("publish %s: %w", rec.MsgID, err))
			break
		}
		done = append(done, rec.ID)
	}
	if len(done) > 0 {
		if err := r.Store.MarkPublished(ctx, done); err != nil {
			return 0, err
		}
		if r.Published != nil {
			r.Published.Add(ctx, int64(len(done)))
		}
	}
	return len(done), firstErr
}
