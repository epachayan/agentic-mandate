using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging;

namespace Mandate.Bank.Application;

public sealed record SettlementOptions
{
    /// <summary>Attempts before a payment that never reached the bank is failed.</summary>
    public int MaxTransientAttempts { get; init; } = 8;

    /// <summary>Attempts while the outcome is unknown. Retries reuse the idempotency key, so they are
    /// safe while the bank's idempotency window (24 h for Open Banking) lasts; this cap keeps us
    /// well inside it. Exhaustion fails the payment as outcome_unknown and raises an alert.</summary>
    public int MaxUnknownOutcomeAttempts { get; init; } = 40;

    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan MaxPendingAge { get; init; } = TimeSpan.FromHours(6);
    public TimeSpan Lease { get; init; } = TimeSpan.FromMinutes(2);
}

/// <summary>
/// Moves accepted payments through the bank to a terminal state. Run by a background worker on
/// every replica: claims are leased with SKIP LOCKED and updates are version-checked, so a payment
/// is processed by one worker at a time and a crashed worker's lease simply expires.
/// </summary>
public sealed class SettlementProcessor(
    IPaymentStore store,
    IRegistry registry,
    IBankAdapter bank,
    IReceiptSigner receipts,
    TimeProvider clock,
    SettlementOptions options,
    ILogger<SettlementProcessor> log)
{
    public async Task<int> RunOnceAsync(int batch, CancellationToken ct)
    {
        var due = await store.ClaimDueAsync(batch, options.Lease, clock.GetUtcNow(), ct);
        foreach (var p in due)
        {
            try
            {
                await ProcessAsync(p, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                log.LogError(ex, "settlement of {PaymentId} failed unexpectedly", p.Id);
                await HandleUnexpectedAsync(p, ex, ct);
            }
        }
        return due.Count;
    }

    internal async Task ProcessAsync(Payment p, CancellationToken ct)
    {
        using var activity = BankTelemetry.Source.StartActivity("payments.settle");
        activity?.SetTag("payment.id", p.Id);
        var now = clock.GetUtcNow();
        switch (p.Status)
        {
            case PaymentStatus.Accepted:
                await SubmitAsync(p, now, ct);
                break;
            case PaymentStatus.Submitted when p.BankPaymentId is null:
                await SubmitAsync(p, now, ct); // outcome was unknown; resubmit with the same key
                break;
            case PaymentStatus.Submitted:
                await PollAsync(p, now, ct);
                break;
            default:
                log.LogWarning("claimed terminal payment {PaymentId} ({Status})", p.Id, p.Status);
                break;
        }
    }

    private async Task SubmitAsync(Payment p, DateTimeOffset now, CancellationToken ct)
    {
        var instruction = await InstructionAsync(p, now, ct);
        if (instruction is null)
        {
            return;
        }
        BankResult result;
        try
        {
            result = await bank.SubmitAsync(instruction, ct);
        }
        catch (BankTransientException ex)
        {
            await RetryOrFailAsync(p, now, "bank_unavailable", options.MaxTransientAttempts, ex, ct);
            return;
        }
        catch (BankOutcomeUnknownException ex)
        {
            // It may have reached the bank. Record that, and resubmit later with the same key.
            var next = p.Status == PaymentStatus.Accepted ? p.TransitionTo(PaymentStatus.Submitted, now, "outcome_unknown") : p;
            await RetryOrFailAsync(next, now, "outcome_unknown", options.MaxUnknownOutcomeAttempts, ex, ct, emit: p.Status == PaymentStatus.Accepted);
            return;
        }
        await ApplyAsync(p, result, now, ct);
    }

    private async Task<BankInstruction?> InstructionAsync(Payment p, DateTimeOffset now, CancellationToken ct)
    {
        if (p.Creditor is not null && p.InitiationJson is not null)
        {
            if (p.Status == PaymentStatus.Accepted)
            {
                var payee = await registry.GetPayeeAsync(p.Subject, p.Intent.PayeeId, ct);
                if (payee is null || payee.Status != "active")
                {
                    await FinishAsync(p, PaymentStatus.Failed, now, "payee_unavailable", null, ct);
                    return null;
                }
                var mandate = await registry.GetMandateAsync(p.Subject, p.Intent.MandateId, ct);
                if (mandate is null || mandate.Status != "authorised" || mandate.ValidTo is { } validTo && now >= validTo)
                {
                    await FinishAsync(p, PaymentStatus.Failed, now, "mandate_unavailable", null, ct);
                    return null;
                }
            }
            return new BankInstruction(p.Id, p.Creditor, p.InitiationJson, p.Intent, p.EndToEndId);
        }

        var legacyMandate = await registry.GetMandateAsync(p.Subject, p.Intent.MandateId, ct);
        var legacyPayee = await registry.GetPayeeAsync(p.Subject, p.Intent.PayeeId, ct);
        if (legacyMandate is null || legacyPayee is null)
        {
            if (p.Status == PaymentStatus.Accepted)
            {
                await FinishAsync(p, PaymentStatus.Failed, now, "registry_entry_removed", null, ct);
            }
            else
            {
                log.LogError("legacy payment {PaymentId} has an unknown outcome and missing registry data; reconciliation required", p.Id);
                await SaveAsync(p, p.ScheduleRetry(now, "registry_entry_removed"), null, ct);
            }
            return null;
        }
        return new BankInstruction(p.Id,
            new CreditorSnapshot(legacyPayee.SchemeName, legacyPayee.Identification, legacyPayee.DisplayName),
            legacyMandate.InitiationJson, p.Intent, p.EndToEndId);
    }

    private async Task PollAsync(Payment p, DateTimeOffset now, CancellationToken ct)
    {
        BankResult result;
        try
        {
            result = await bank.GetStatusAsync(p.BankPaymentId!, ct);
        }
        catch (Exception ex) when (ex is BankTransientException or BankOutcomeUnknownException)
        {
            await SaveAsync(p, p with { NextAttemptAt = now + options.PollInterval, UpdatedAt = now }, null, ct);
            log.LogInformation(ex, "status poll for {PaymentId} failed; will poll again", p.Id);
            return;
        }
        await ApplyAsync(p, result, now, ct);
    }

    private async Task ApplyAsync(Payment p, BankResult result, DateTimeOffset now, CancellationToken ct)
    {
        switch (result.Outcome)
        {
            case BankOutcome.Settled:
                await FinishAsync(p, PaymentStatus.Settled, now, null, result.BankPaymentId, ct);
                break;
            case BankOutcome.Rejected:
                await FinishAsync(p, PaymentStatus.Rejected, now, Truncate(result.Reason ?? "rejected_by_bank"), result.BankPaymentId, ct);
                break;
            case BankOutcome.Pending when now - p.CreatedAt > options.MaxPendingAge:
                log.LogError("payment {PaymentId} pending at the bank for over {Age}; needs reconciliation", p.Id, options.MaxPendingAge);
                await SaveAsync(p, p with { NextAttemptAt = now + TimeSpan.FromMinutes(5), UpdatedAt = now }, null, ct);
                break;
            case BankOutcome.Pending:
                var submitted = p.Status == PaymentStatus.Accepted || p.BankPaymentId is null
                    ? (p.Status == PaymentStatus.Accepted ? p.TransitionTo(PaymentStatus.Submitted, now, bankPaymentId: result.BankPaymentId) : p with { BankPaymentId = result.BankPaymentId })
                    : p;
                var emit = p.Status == PaymentStatus.Accepted;
                await SaveAsync(p, submitted with { NextAttemptAt = now + options.PollInterval, Reason = null, UpdatedAt = now },
                    emit ? PaymentEvents.StatusChanged(submitted, PaymentStatus.Accepted, now) : null, ct);
                break;
        }
    }

    private async Task RetryOrFailAsync(Payment p, DateTimeOffset now, string reason, int maxAttempts, Exception ex, CancellationToken ct, bool emit = false)
    {
        if (p.Attempts + 1 >= maxAttempts)
        {
            log.LogError(ex, "payment {PaymentId} failed after {Attempts} attempts ({Reason})", p.Id, p.Attempts + 1, reason);
            await FinishAsync(p, PaymentStatus.Failed, now, reason, null, ct);
            return;
        }
        var next = p.ScheduleRetry(now, reason);
        log.LogWarning(ex, "payment {PaymentId} attempt {Attempt} failed ({Reason}); retry at {Next}", p.Id, next.Attempts, reason, next.NextAttemptAt);
        await SaveAsync(p, next, emit ? PaymentEvents.StatusChanged(next, PaymentStatus.Accepted, now) : null, ct);
    }

    private async Task HandleUnexpectedAsync(Payment p, Exception ex, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        if (p.Attempts + 1 >= options.MaxTransientAttempts)
        {
            if (p.Status == PaymentStatus.Accepted)
            {
                await FinishAsync(p, PaymentStatus.Failed, now, "internal_error", null, ct);
            }
            else
            {
                log.LogError(ex, "submitted payment {PaymentId} needs reconciliation after repeated internal errors", p.Id);
                await SaveAsync(p, p.ScheduleRetry(now, "internal_error") with { NextAttemptAt = DateTimeOffset.MaxValue }, null, ct);
            }
            return;
        }
        await SaveAsync(p, p.ScheduleRetry(now, "internal_error"), null, ct);
    }

    private async Task FinishAsync(Payment p, PaymentStatus terminal, DateTimeOffset now, string? reason, string? bankPaymentId, CancellationToken ct)
    {
        var done = p.TransitionTo(terminal, now, reason, bankPaymentId);
        var receipt = receipts.Sign(new ReceiptClaims(done.Subject, done.Id, done.IntentHash, terminal.Wire(), done.BankPaymentId,
            done.EndToEndId, done.ApprovalJti, terminal == PaymentStatus.Settled ? null : done.Reason, now)
        {
            AcceptedAt = done.CreatedAt,
            DelegationSerial = done.DelegationSerial,
        });
        done = done with { Receipt = receipt };
        if (await SaveAsync(p, done, PaymentEvents.StatusChanged(done, p.Status, now), ct))
        {
            BankTelemetry.Transitions.Add(1, new KeyValuePair<string, object?>("to", terminal.Wire()));
            log.LogInformation("payment {PaymentId} {Status}", p.Id, terminal.Wire());
        }
    }

    private async Task<bool> SaveAsync(Payment before, Payment after, OutboxMessage? evt, CancellationToken ct)
    {
        var ok = await store.UpdateAsync(after, before.Version, evt, ct);
        if (!ok)
        {
            log.LogWarning("payment {PaymentId} changed concurrently; skipping", before.Id);
        }
        return ok;
    }

    private static string Truncate(string s) => s.Length <= 64 ? s : s[..64];
}
