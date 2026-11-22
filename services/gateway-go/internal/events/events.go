// Package events builds CloudEvents (structured JSON mode) and relays the transactional outbox
// to NATS JetStream.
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

	"github.com/epachayan/agentic-mandate/gateway/internal/model"
)

// CloudEvent source, subjects and types the gateway emits (contracts/events).
const (
	Source = "//gateway.mandate.internal"

	SubjectInbound  = "mandate.channel.inbound"
	SubjectApproval = "mandate.approval.decided"

	TypeMessageReceived = "io.mandate.channel.message_received.v1"
	TypeApprovalDecided = "io.mandate.approval.decided.v1"
)

// Envelope is a CloudEvent 1.0 in structured mode, with the distributed-tracing extension.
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

// NewID returns a 128-bit random id, base64url encoded with the given prefix.
func NewID(prefix string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand failing is not recoverable
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b[:])
}

// MessageReceived is the data of io.mandate.channel.message_received.v1.
type MessageReceived struct {
	Channel    string `json:"channel"`
	MessageID  string `json:"message_id"`
	WaID       string `json:"wa_id"`
	Kind       string `json:"kind"`
	Text       string `json:"text,omitempty"`
	ReceivedAt string `json:"received_at"`
}

// ApprovalDecided is the data of io.mandate.approval.decided.v1.
type ApprovalDecided struct {
	ApprovalID    string `json:"approval_id"`
	CorrelationID string `json:"correlation_id"`
	Subject       string `json:"subject"`
	IntentHash    string `json:"intent_hash"`
	Decision      string `json:"decision"`
	DecidedAt     string `json:"decided_at"`
	Assertion     string `json:"assertion,omitempty"`
}

// Build wraps data as a CloudEvent addressed to a NATS subject and returns the outbox record.
// The current span's context becomes the traceparent; if there is no span a fresh root id is
// minted so that consumers always have something to join.
func Build(ctx context.Context, natsSubject, eventType, subject, correlationID string, at time.Time, data any) (model.OutboxRecord, error) {
	payload, err := json.Marshal(data)
	if err != nil {
		return model.OutboxRecord{}, err
	}
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, carrier)
	tp := carrier.Get("traceparent")
	if tp == "" {
		tp = syntheticTraceParent()
	}
	env := Envelope{
		SpecVersion: "1.0", ID: NewID("evt_"), Source: Source, Type: eventType, Subject: subject,
		Time: at.UTC().Format(time.RFC3339Nano), DataContentType: "application/json",
		TraceParent: tp, TraceState: carrier.Get("tracestate"), CorrelationID: correlationID, Data: payload,
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return model.OutboxRecord{}, err
	}
	return model.OutboxRecord{Subject: natsSubject, MsgID: env.ID, Payload: raw}, nil
}

func syntheticTraceParent() string {
	var tid trace.TraceID
	var sid trace.SpanID
	_, _ = rand.Read(tid[:])
	_, _ = rand.Read(sid[:])
	return fmt.Sprintf("00-%s-%s-00", tid, sid)
}

// Publisher publishes one record and returns once the stream has persisted it.
type Publisher interface {
	Publish(ctx context.Context, rec model.OutboxRecord) error
}

// JetStreamPublisher publishes with Nats-Msg-Id so the stream drops duplicates within its window.
type JetStreamPublisher struct{ JS jetstream.JetStream }

// Publish sends rec to JetStream with its MsgID, so the broker drops a redelivered duplicate.
func (p JetStreamPublisher) Publish(ctx context.Context, rec model.OutboxRecord) error {
	msg := &nats.Msg{Subject: rec.Subject, Data: rec.Payload, Header: nats.Header{}}
	msg.Header.Set(jetstream.MsgIDHeader, rec.MsgID)
	msg.Header.Set("Content-Type", "application/cloudevents+json")
	_, err := p.JS.PublishMsg(ctx, msg)
	return err
}

// EnsureStream creates or updates the shared stream. Idempotent; safe on every start.
func EnsureStream(ctx context.Context, js jetstream.JetStream, replicas int) error {
	_, err := js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:       "MANDATE",
		Subjects:   []string{"mandate.>"},
		Storage:    jetstream.FileStorage,
		Retention:  jetstream.LimitsPolicy,
		MaxAge:     7 * 24 * time.Hour,
		Duplicates: 2 * time.Hour,
		Replicas:   replicas,
		Discard:    jetstream.DiscardOld,
	})
	return err
}

// Relay moves committed outbox rows to the broker. Several replicas may run it concurrently.
type Relay struct {
	Store     model.OutboxQueue
	Publisher Publisher
	Batch     int
	Lease     time.Duration
	Idle      time.Duration
	Published metric.Int64Counter
	Failed    metric.Int64Counter
	Now       func() time.Time
}

// Run relays until ctx is cancelled. Publishing failures leave rows leased; they are retried
// after the lease expires.
func (r *Relay) Run(ctx context.Context) {
	if r.Batch == 0 {
		r.Batch = 100
	}
	if r.Lease == 0 {
		r.Lease = 30 * time.Second
	}
	if r.Idle == 0 {
		r.Idle = 250 * time.Millisecond
	}
	if r.Now == nil {
		r.Now = time.Now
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
		case n == r.Batch:
			backoff = 0 // more waiting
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

// Once relays one batch and reports how many rows it published.
func (r *Relay) Once(ctx context.Context) (int, error) {
	recs, err := r.Store.ClaimOutbox(ctx, r.Batch, r.Lease, r.Now())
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
			break // keep order per relay; the rest stay leased and come back after the lease
		}
		done = append(done, rec.ID)
	}
	if len(done) > 0 {
		if err := r.Store.MarkPublished(ctx, done); err != nil {
			return 0, err // republished later; JetStream dedupes on Nats-Msg-Id
		}
		if r.Published != nil {
			r.Published.Add(ctx, int64(len(done)))
		}
	}
	return len(done), firstErr
}
