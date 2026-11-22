using Microsoft.Extensions.Logging;
using NATS.Client.JetStream;
using NATS.Client.JetStream.Models;

namespace Mandate.Bank.Infrastructure;

/// <summary>
/// Reads io.mandate.trust.revoked.v1 events from the MANDATE JetStream stream with an ordered consumer
/// (CXR-20). Unlike a core subscription it starts from a point in time and, after a disconnect, resumes
/// from the last stream sequence it delivered, so events published meanwhile are not lost. Events only
/// add revocations; the signed list stays authoritative and bounds staleness either way.
/// </summary>
public static class RevocationEvents
{
    public const string Stream = "MANDATE";
    public const string Subject = "mandate.trust.revoked";

    /// <summary>Consume until cancelled; recreate the consumer after any failure.</summary>
    public static async Task RunAsync(INatsJSContext js, RevocationCache cache, DateTimeOffset since, ILogger log, CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            try
            {
                var consumer = await js.CreateOrderedConsumerAsync(Stream, new NatsJSOrderedConsumerOpts
                {
                    FilterSubjects = [Subject],
                    DeliverPolicy = ConsumerConfigDeliverPolicy.ByStartTime,
                    OptStartTime = since,
                }, stop);
                await foreach (var msg in consumer.ConsumeAsync<byte[]>(cancellationToken: stop))
                {
                    if (msg.Data is { } data)
                    {
                        cache.OnEvent(data);
                    }
                    if (msg.Metadata is { } meta)
                    {
                        since = meta.Timestamp; // a recreated consumer starts where this one stopped
                    }
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                log.LogWarning(ex, "trust.revoked consumer failed; retrying (the signed list still applies)");
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(2), stop);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }
        }
    }
}
