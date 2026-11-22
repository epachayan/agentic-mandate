package revocation

import (
	"context"
	"github.com/epachayan/agentic-mandate/libs/go/revocationlist"
	"log/slog"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

// Stream is the JetStream stream that carries io.mandate.trust.revoked.v1 (contracts/delegation.md
// section 10); the subject is revocationlist.Subject.
const Stream = "MANDATE"

// Consume reads revocation events with a JetStream ordered consumer from since, so events
// published while the gateway was disconnected are still applied (CXR-20). After a failure the
// consumer is recreated from the timestamp of the last event delivered. Events only add
// revocations; the signed list stays authoritative and bounds staleness either way.
func Consume(ctx context.Context, js jetstream.JetStream, c *Cache, since time.Time) {
	for ctx.Err() == nil {
		start := since
		cons, err := js.OrderedConsumer(ctx, Stream, jetstream.OrderedConsumerConfig{
			FilterSubjects: []string{revocationlist.Subject},
			DeliverPolicy:  jetstream.DeliverByStartTimePolicy,
			OptStartTime:   &start,
		})
		if err == nil {
			var it jetstream.MessagesContext
			if it, err = cons.Messages(); err == nil {
				stop := context.AfterFunc(ctx, it.Stop)
				for {
					msg, nerr := it.Next()
					if nerr != nil {
						err = nerr
						break
					}
					c.OnEvent(msg.Data())
					if meta, merr := msg.Metadata(); merr == nil {
						since = meta.Timestamp // a recreated consumer starts where this one stopped
					}
				}
				stop()
			}
		}
		if ctx.Err() != nil {
			return
		}
		slog.WarnContext(ctx, "trust.revoked consumer failed; retrying (the signed list still applies)", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}
