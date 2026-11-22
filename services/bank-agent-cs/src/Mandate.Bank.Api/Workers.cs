using Mandate.Bank.Application;
using Mandate.Bank.Infrastructure;

namespace Mandate.Bank.Api;

/// <summary>Drives accepted payments to settlement. Runs on every replica.</summary>
internal sealed class SettlementWorker(IServiceProvider sp, BankOptions opts, ILogger<SettlementWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (sp.GetService<IBankAdapter>() is null || sp.GetService<IReceiptSigner>() is null || sp.GetService<IPaymentStore>() is null)
        {
            log.LogWarning("settlement worker disabled: bank adapter, receipt signer or store not configured");
            return;
        }
        var processor = sp.GetRequiredService<SettlementProcessor>();
        await Loop(ct => processor.RunOnceAsync(opts.WorkerBatch, ct), log, stoppingToken);
    }

    internal static async Task Loop(Func<CancellationToken, Task<int>> once, ILogger log, CancellationToken stop)
    {
        var idle = TimeSpan.FromMilliseconds(500);
        var backoff = idle;
        while (!stop.IsCancellationRequested)
        {
            try
            {
                var n = await once(stop);
                backoff = n > 0 ? TimeSpan.Zero : idle;
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                log.LogError(ex, "worker iteration failed");
                backoff = TimeSpan.FromMilliseconds(Math.Min(10_000, Math.Max(1000, backoff.TotalMilliseconds * 2)));
            }
            try
            {
                await Task.Delay(backoff, stop);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }
}

/// <summary>Relays the transactional outbox to NATS JetStream.</summary>
internal sealed class OutboxWorker(IServiceProvider sp, ILogger<OutboxWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (sp.GetService<IPaymentStore>() is null)
        {
            log.LogWarning("outbox worker disabled: no store configured");
            return;
        }
        var relay = sp.GetRequiredService<OutboxRelay>();
        await SettlementWorker.Loop(ct => relay.RunOnceAsync(100, ct), log, stoppingToken);
    }
}

/// <summary>Refreshes the signed revocation list and applies trust.revoked.v1 events as they arrive.</summary>
internal sealed class RevocationWorker(IServiceProvider sp, DelegationOptions d, RevocationCache cache, ILogger<RevocationWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _ = Task.Run(() => SubscribeAsync(stoppingToken), stoppingToken);
        while (!stoppingToken.IsCancellationRequested)
        {
            await cache.RefreshAsync(stoppingToken);
            try
            {
                await Task.Delay(d.Refresh, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    /// <summary>JetStream ordered consumer from two minutes before start-up (events only add, so the overlap
    /// is harmless); it resumes after a disconnect instead of losing events (CXR-20).</summary>
    private async Task SubscribeAsync(CancellationToken stop)
    {
        if (sp.GetService<NATS.Client.JetStream.INatsJSContext>() is not { } js)
        {
            return;
        }
        await RevocationEvents.RunAsync(js, cache, DateTimeOffset.UtcNow.AddMinutes(-2), log, stop);
    }
}
