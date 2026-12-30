using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging;

namespace Mandate.Bank.Application;

public sealed record SettlementOptions
{
    /// <summary>How long the bank remembers an idempotency key (24 h for Open Banking).</summary>
    public static readonly TimeSpan BankIdempotencyWindow = TimeSpan.FromHours(24);

    /// <summary>The longest <see cref="ResubmitWindow"/>: the bank's window less a margin for clocks and a slow request.</summary>
    public static readonly TimeSpan MaxResubmitWindow = TimeSpan.FromHours(23);

    /// <summary>Attempts before a payment that provably never reached the bank is failed.</summary>
    public int MaxTransientAttempts { get; init; } = 8;

    /// <summary>Attempts once an attempt may have reached the bank. Exhaustion makes the payment
    /// unresolved, never failed (ADR D35).</summary>
    public int MaxUnknownOutcomeAttempts { get; init; } = 40;

    /// <summary>No request is sent later than this after the first one that may have reached the bank:
    /// past the bank's window the same key would create a second payment. Configurable downwards only.</summary>
    public TimeSpan ResubmitWindow
    {
        get;
        init => field = value > TimeSpan.Zero && value <= MaxResubmitWindow
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "must be positive and at most 23 h");
    } = MaxResubmitWindow;

    /// <summary>How often an unresolved payment with a bank payment id is polled.</summary>
    public TimeSpan UnresolvedPollInterval { get; init; } = TimeSpan.FromMinutes(5);

    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan MaxPendingAge { get; init; } = TimeSpan.FromHours(6);
    public TimeSpan Lease { get; init; } = TimeSpan.FromMinutes(2);
}

/// <summary>
/// Moves accepted payments through the bank to a terminal state. Run by a background worker on
/// every replica: claims are leased with SKIP LOCKED and updates are version-checked, so a payment
/// is processed by one worker at a time and a crashed worker's lease simply expires. Every send is
/// recorded before it happens; from then on only the bank's answer ends the payment (ADR D35).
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
            case PaymentStatus.Unresolved when p.BankPaymentId is not null:
                await PollAsync(p, now, ct);
                break;
            default:
                log.LogWarning("claimed terminal payment {PaymentId} ({Status})", p.Id, p.Status);
                break;
        }
    }

    private async Task SubmitAsync(Payment p, DateTimeOffset now, CancellationToken ct)
    {
        if (p.FirstSentAt is { } first && now >= first + options.ResubmitWindow)
        {
            log.LogError("payment {PaymentId} has no answer {Window} after it was first sent; not sending again", p.Id, options.ResubmitWindow);
            await UnresolveAsync(p, now, "outcome_unknown", ct);
            return;
        }
        var instruction = await InstructionAsync(p, now, ct);
        if (instruction is null)
        {
            return;
        }
        // Record the send before it happens. A crash after this line leaves a payment that is known to be
        // possibly sent; a worker whose lease was taken over fails the version check and does not send.
        var mayHaveBeenSent = p.FirstSentAt is not null;
        var marked = p with { FirstSentAt = p.FirstSentAt ?? now, NextAttemptAt = now + options.Lease, UpdatedAt = now };
        if (!await SaveAsync(p, marked, null, ct))
        {
            return;
        }
        p = marked with { Version = p.Version + 1 };
        try
        {
            var result = await bank.SubmitAsync(instruction with { SendBefore = p.FirstSentAt!.Value + options.ResubmitWindow }, ct);
            if (result.RequestRefused && mayHaveBeenSent)
            {
                throw new BankOutcomeUnknownException($"resubmission refused ({result.Reason}); the earlier attempt is still unanswered");
            }
            await ApplyAsync(p, result, now, ct);
        }
        catch (BankTransientException ex) when (!mayHaveBeenSent)
        {
            await RetryOrFailAsync(p with { FirstSentAt = null }, now, "bank_unavailable", ex, ct);
        }
        catch (Exception ex) when (ex is BankTransientException or BankOutcomeUnknownException)
        {
            await RetryOrUnresolveAsync(p, now, ex, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogError(ex, "settlement of {PaymentId} failed unexpectedly after sending", p.Id);
            await HandleUnexpectedAsync(p, ex, ct);
        }
    }

    private async Task<BankInstruction?> InstructionAsync(Payment p, DateTimeOffset now, CancellationToken ct)
    {
        if (p.Creditor is not null && p.InitiationJson is not null)
        {
            if (p.FirstSentAt is null)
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
            if (p.FirstSentAt is null)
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
        // As accepted, not as the registry says now. Only a legacy payment has no snapshot.
        var creditor = p.Creditor;
        if (creditor is null && await registry.GetPayeeAsync(p.Subject, p.Intent.PayeeId, ct) is { } payee)
        {
            creditor = new CreditorSnapshot(payee.SchemeName, payee.Identification, payee.DisplayName);
        }
        BankResult result;
        try
        {
            result = await bank.GetStatusAsync(p.BankPaymentId!, new ExpectedPayment(p.EndToEndId, p.Intent, creditor), ct);
        }
        catch (Exception ex) when (ex is BankTransientException or BankOutcomeUnknownException)
        {
            if (p.Status == PaymentStatus.Submitted && now - p.CreatedAt > options.MaxPendingAge)
            {
                log.LogError(ex, "status of payment {PaymentId} unavailable for over {Age}", p.Id, options.MaxPendingAge);
                await UnresolveAsync(p, now, "status_unavailable", ct);
                return;
            }
            await SaveAsync(p, p with { NextAttemptAt = now + PollDelay(p), UpdatedAt = now }, null, ct);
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
                await FinishAsync(p, PaymentStatus.Settled, now, null, result.BankPaymentId, ct, result.Response);
                break;
            case BankOutcome.Rejected:
                await FinishAsync(p, PaymentStatus.Rejected, now, Truncate(result.Reason ?? "rejected_by_bank"), result.BankPaymentId, ct, result.Response);
                break;
            case BankOutcome.Pending when p.Status == PaymentStatus.Unresolved:
                await SaveAsync(p, p with { NextAttemptAt = now + options.UnresolvedPollInterval, UpdatedAt = now }, null, ct);
                break;
            case BankOutcome.Pending when p.BankPaymentId is not null && now - p.CreatedAt > options.MaxPendingAge:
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

    private TimeSpan PollDelay(Payment p) => p.Status == PaymentStatus.Unresolved ? options.UnresolvedPollInterval : options.PollInterval;

    /// <summary>For a payment no attempt of which can have reached the bank.</summary>
    private async Task RetryOrFailAsync(Payment p, DateTimeOffset now, string reason, Exception ex, CancellationToken ct)
    {
        if (p.Attempts + 1 >= options.MaxTransientAttempts)
        {
            log.LogError(ex, "payment {PaymentId} failed after {Attempts} attempts ({Reason})", p.Id, p.Attempts + 1, reason);
            await FinishAsync(p, PaymentStatus.Failed, now, reason, null, ct);
            return;
        }
        var next = p.ScheduleRetry(now, reason);
        log.LogWarning(ex, "payment {PaymentId} attempt {Attempt} failed ({Reason}); retry at {Next}", p.Id, next.Attempts, reason, next.NextAttemptAt);
        await SaveAsync(p, next, null, ct);
    }

    /// <summary>For a payment that may have reached the bank: resubmit later with the same key, or give up asking.</summary>
    private async Task RetryOrUnresolveAsync(Payment p, DateTimeOffset now, Exception ex, CancellationToken ct)
    {
        const string reason = "outcome_unknown";
        if (p.Attempts + 1 >= options.MaxUnknownOutcomeAttempts)
        {
            log.LogError(ex, "payment {PaymentId} unresolved after {Attempts} attempts; needs reconciliation", p.Id, p.Attempts + 1);
            await UnresolveAsync(p with { Attempts = p.Attempts + 1 }, now, reason, ct);
            return;
        }
        var first = p.Status == PaymentStatus.Accepted;
        var next = (first ? p.TransitionTo(PaymentStatus.Submitted, now, reason) : p).ScheduleRetry(now, reason);
        log.LogWarning(ex, "payment {PaymentId} attempt {Attempt} has no known outcome; retry at {Next}", p.Id, next.Attempts, next.NextAttemptAt);
        await SaveAsync(p, next, first ? PaymentEvents.StatusChanged(next, PaymentStatus.Accepted, now) : null, ct);
    }

    private async Task HandleUnexpectedAsync(Payment p, Exception ex, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        if (p.Status == PaymentStatus.Unresolved)
        {
            await SaveAsync(p, p with { NextAttemptAt = now + options.UnresolvedPollInterval, UpdatedAt = now }, null, ct);
        }
        else if (p.Attempts + 1 < options.MaxTransientAttempts)
        {
            await SaveAsync(p, p.ScheduleRetry(now, "internal_error"), null, ct);
        }
        else if (p.FirstSentAt is null)
        {
            await FinishAsync(p, PaymentStatus.Failed, now, "internal_error", null, ct);
        }
        else
        {
            log.LogError(ex, "payment {PaymentId} needs reconciliation after repeated internal errors", p.Id);
            await UnresolveAsync(p, now, "internal_error", ct);
        }
    }

    /// <summary>Stops sending and says so: an interim receipt, an event, and the spend stays reserved.</summary>
    private Task UnresolveAsync(Payment p, DateTimeOffset now, string reason, CancellationToken ct) =>
        SignAndSaveAsync(p, p.TransitionTo(PaymentStatus.Unresolved, now, reason) with { NextAttemptAt = now + options.UnresolvedPollInterval }, now, ct);

    private Task FinishAsync(Payment p, PaymentStatus terminal, DateTimeOffset now, string? reason, string? bankPaymentId, CancellationToken ct,
        SignedBankResponse? response = null)
    {
        if (terminal == PaymentStatus.Failed && p.FirstSentAt is not null)
        {
            throw new InvalidOperationException($"payment {p.Id} may have reached the bank and cannot be failed here");
        }
        return SignAndSaveAsync(p, p.TransitionTo(terminal, now, reason, bankPaymentId) with { Reason = reason, BankResponse = response }, now, ct);
    }

    private async Task SignAndSaveAsync(Payment before, Payment after, DateTimeOffset now, CancellationToken ct)
    {
        after = after with { Receipt = receipts.Sign(ReceiptClaims.For(after, now)) };
        if (await SaveAsync(before, after, PaymentEvents.StatusChanged(after, before.Status, now), ct))
        {
            BankTelemetry.Transitions.Add(1, new KeyValuePair<string, object?>("to", after.Status.Wire()));
            log.LogInformation("payment {PaymentId} {Status}", after.Id, after.Status.Wire());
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
