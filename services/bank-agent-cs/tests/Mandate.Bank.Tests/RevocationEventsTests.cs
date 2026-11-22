using System.Text;
using Mandate.Bank.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using NATS.Client.Core;
using NATS.Client.JetStream;
using NATS.Client.JetStream.Models;

namespace Mandate.Bank.Tests;

/// <summary>CXR-20: revocation events published while the bank was not listening are still applied.</summary>
public sealed class RevocationEventsTests
{
    [Test, RequiresEnv("MANDATE_TEST_NATS_URL")]
    public async Task Events_published_while_not_listening_are_applied()
    {
        await using var nats = new NatsConnection(new NatsOpts { Url = Environment.GetEnvironmentVariable("MANDATE_TEST_NATS_URL")! });
        var js = new NatsJSContext(nats);
        try
        {
            await js.CreateStreamAsync(new StreamConfig(RevocationEvents.Stream, ["mandate.>"]));
        }
        catch (NatsJSApiException e) when (e.Error.ErrCode == 10058) // stream name already in use
        {
        }
        var serial = "e" + Guid.NewGuid().ToString("N")[..15];
        var since = DateTimeOffset.UtcNow.AddSeconds(-1);
        var evt = """{"specversion":"1.0","type":"io.mandate.trust.revoked.v1","id":"SERIAL","source":"//trust-authority.mandate.internal","data":{"revocation_id":"rev_x","by":"serial","value":"SERIAL","serials":["SERIAL"],"list_number":1,"revoked_at":"2026-11-20T00:00:00Z"}}""".Replace("SERIAL", serial, StringComparison.Ordinal);
        await js.PublishAsync(RevocationEvents.Subject, Encoding.UTF8.GetBytes(evt)); // the bank is not listening yet

        // control: a core subscription started now never sees it (the defect)
        var core = new RevocationCache(new HttpClient(), new Uri("https://t/r"), new Uri("https://t/j"), TimeProvider.System, NullLogger<RevocationCache>.Instance);
        using var coreStop = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        try
        {
            await foreach (var m in nats.SubscribeAsync<byte[]>(RevocationEvents.Subject, cancellationToken: coreStop.Token))
            {
                core.OnEvent(m.Data!);
            }
        }
        catch (OperationCanceledException)
        {
        }
        Assert.True(!core.Snapshot().Serials.Contains(serial), "a core subscription misses an event published before it started");

        var cache = new RevocationCache(new HttpClient(), new Uri("https://t/r"), new Uri("https://t/j"), TimeProvider.System, NullLogger<RevocationCache>.Instance);
        using var stop = new CancellationTokenSource();
        var run = RevocationEvents.RunAsync(js, cache, since, NullLogger.Instance, stop.Token);
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (!cache.Snapshot().Serials.Contains(serial) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(100);
        }
        stop.Cancel();
        await run;
        Assert.True(cache.Snapshot().Serials.Contains(serial), "the ordered consumer applies the event published before it started");
    }
}
