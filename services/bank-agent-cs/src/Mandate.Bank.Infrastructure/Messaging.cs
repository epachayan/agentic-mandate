using Mandate.Bank.Application;
using Microsoft.Extensions.Logging;
using NATS.Client.Core;
using NATS.Client.JetStream;

namespace Mandate.Bank.Infrastructure;

public interface IEventPublisher
{
    Task PublishAsync(OutboxMessage message, CancellationToken ct);
}

/// <summary>Publishes to JetStream with Nats-Msg-Id so the stream drops a republished duplicate.</summary>
public sealed class JetStreamPublisher(INatsJSContext js) : IEventPublisher
{
    public async Task PublishAsync(OutboxMessage message, CancellationToken ct)
    {
        var headers = new NatsHeaders { ["Nats-Msg-Id"] = message.MsgId, ["Content-Type"] = "application/cloudevents+json" };
        var ack = await js.PublishAsync(message.Subject, message.Payload, headers: headers, cancellationToken: ct);
        ack.EnsureSuccess();
    }
}

/// <summary>Moves committed outbox rows to the broker; safe to run on every replica.</summary>
public sealed class OutboxRelay(IPaymentStore store, IEventPublisher publisher, TimeProvider clock, ILogger<OutboxRelay> log)
{
    public async Task<int> RunOnceAsync(int batch, CancellationToken ct)
    {
        var messages = await store.ClaimOutboxAsync(batch, TimeSpan.FromSeconds(30), clock.GetUtcNow(), ct);
        var done = new List<long>(messages.Count);
        foreach (var m in messages)
        {
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromSeconds(5));
                await publisher.PublishAsync(m, timeout.Token);
                done.Add(m.Id);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                log.LogWarning(ex, "publish of {MsgId} failed; will retry after lease", m.MsgId);
                break; // keep per-relay order; the rest come back after the lease
            }
        }
        if (done.Count > 0)
        {
            await store.MarkPublishedAsync(done, ct);
        }
        return done.Count;
    }
}
