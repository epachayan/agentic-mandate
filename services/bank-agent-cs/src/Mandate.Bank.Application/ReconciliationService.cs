using System.Text.RegularExpressions;
using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging;

namespace Mandate.Bank.Application;

/// <summary>What the bank told the operator about an unresolved payment.</summary>
public enum ReconciliationOutcome
{
    Settled,
    Rejected,
    /// <summary>The bank confirms it holds no such payment.</summary>
    NotFound,
}

/// <summary>An operator's record of the bank's answer. BankReference is the bank's own case or payment reference.</summary>
public sealed record ReconciliationRequest(
    string Operator, string Subject, string PaymentId, string IdempotencyKey, ReconciliationOutcome Outcome, string BankReference);

public enum ReconciliationStatus
{
    Recorded,
    /// <summary>Same key, same answer: the payment as first recorded.</summary>
    Replayed,
    Invalid,
    NotFound,
    /// <summary>Same key, different answer.</summary>
    KeyConflict,
    /// <summary>The payment is not unresolved, or it changed while the answer was being recorded.</summary>
    NotUnresolved,
    /// <summary>"Not found" is not proof yet: the bank acknowledged the payment, or its idempotency window is still open.</summary>
    NotProven,
}

public sealed record ReconciliationResult(ReconciliationStatus Status, Payment? Payment = null, string? Detail = null);

/// <summary>
/// Closes an unresolved payment with the bank's answer (ADR D35). It records an outcome; it holds no
/// bank adapter, so it cannot send a payment. Who may call it is decided by the endpoint.
/// </summary>
public sealed partial class ReconciliationService(
    IPaymentStore store, IReceiptSigner receipts, TimeProvider clock, ILogger<ReconciliationService> log)
{
    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9 ._:/\-]{0,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex BankReferencePattern();

    /// <summary>Records the answer and signs the final receipt, once per payment.</summary>
    public async Task<ReconciliationResult> RecordAsync(ReconciliationRequest r, CancellationToken ct)
    {
        if (!PaymentService.IsValidIdempotencyKey(r.IdempotencyKey))
        {
            return new(ReconciliationStatus.Invalid, Detail: "Idempotency-Key header: 8-255 of [A-Za-z0-9_-:.]");
        }
        if (string.IsNullOrEmpty(r.Operator) || !BankReferencePattern().IsMatch(r.BankReference))
        {
            return new(ReconciliationStatus.Invalid, Detail: "bank_reference is required: 1-128 of [A-Za-z0-9 ._:/-]");
        }
        var p = await store.GetAsync(r.Subject, r.PaymentId, ct);
        if (p is null)
        {
            return new(ReconciliationStatus.NotFound);
        }
        var terminal = r.Outcome switch
        {
            ReconciliationOutcome.Settled => PaymentStatus.Settled,
            ReconciliationOutcome.Rejected => PaymentStatus.Rejected,
            _ => PaymentStatus.Failed,
        };
        if (p.ResolutionKey == r.IdempotencyKey)
        {
            return p.Status == terminal && p.BankReference == r.BankReference
                ? new(ReconciliationStatus.Replayed, p)
                : new(ReconciliationStatus.KeyConflict, Detail: "Idempotency-Key was used for a different answer");
        }
        if (p.Status != PaymentStatus.Unresolved)
        {
            return new(ReconciliationStatus.NotUnresolved, p, $"the payment is {p.Status.Wire()}");
        }
        var now = clock.GetUtcNow();
        if (r.Outcome == ReconciliationOutcome.NotFound && NotProven(p, now) is { } why)
        {
            return new(ReconciliationStatus.NotProven, p, why);
        }
        var reason = r.Outcome switch
        {
            ReconciliationOutcome.Settled => null,
            ReconciliationOutcome.Rejected => "rejected_by_bank",
            _ => "not_found_at_bank",
        };
        var done = p.TransitionTo(terminal, now) with
        {
            Reason = reason,
            ResolvedBy = r.Operator,
            BankReference = r.BankReference,
            ResolutionKey = r.IdempotencyKey,
        };
        done = done with { Receipt = receipts.Sign(ReceiptClaims.For(done, now)) };
        if (!await store.UpdateAsync(done, p.Version, PaymentEvents.StatusChanged(done, p.Status, now), ct))
        {
            return new(ReconciliationStatus.NotUnresolved, Detail: "the payment changed while the answer was being recorded; read it again");
        }
        BankTelemetry.Transitions.Add(1, new KeyValuePair<string, object?>("to", terminal.Wire()));
        log.LogWarning("payment {PaymentId} reconciled as {Status} by operator {Operator}, bank reference {BankReference}",
            p.Id, terminal.Wire(), r.Operator, r.BankReference);
        return new(ReconciliationStatus.Recorded, done);
    }

    /// <summary>Why "the bank has no such payment" cannot be accepted yet, or null when it can.</summary>
    private static string? NotProven(Payment p, DateTimeOffset now)
    {
        if (p.BankPaymentId is not null)
        {
            return "the bank acknowledged this payment as " + p.BankPaymentId;
        }
        return p.FirstSentAt is { } sent && now < sent + SettlementOptions.BankIdempotencyWindow
            ? "the bank's idempotency window is still open; ask again after " + (sent + SettlementOptions.BankIdempotencyWindow).ToString("u")
            : null;
    }
}
