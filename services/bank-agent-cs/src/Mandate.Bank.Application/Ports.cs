using Mandate.Bank.Domain;

namespace Mandate.Bank.Application;

/// <summary>The authenticated caller, from a validated access token.</summary>
public sealed record CallerIdentity(string Subject, string ClientId, IReadOnlyList<string> Scopes);

public sealed record OutboxMessage(long Id, string Subject, string MsgId, byte[] Payload);

public sealed record IdempotencyRecord(string RequestHash, string PaymentId);

public sealed record NewPayment(
    Payment Payment,
    string IdempotencyKey,
    string RequestHash,
    OutboxMessage Event,
    DateTimeOffset PeriodStart);

public enum CreateStatus
{
    Created,
    /// <summary>Same key, same request: the original payment is returned.</summary>
    Replay,
    /// <summary>Same key, different request.</summary>
    KeyConflict,
    /// <summary>The approval assertion's jti was already used by another payment.</summary>
    ApprovalReplayed,
    /// <summary>A concurrent payment used up the period limit between evaluation and commit.</summary>
    PeriodLimitExceeded,
    /// <summary>The mandate changed after policy evaluation and cannot accept this payment.</summary>
    MandateUnavailable,
}

public sealed record CreateOutcome(CreateStatus Status, Payment? Payment);

/// <summary>
/// Persistence. Every method that changes state and emits an event does both in one transaction.
/// </summary>
public interface IPaymentStore
{
    Task<IdempotencyRecord?> FindIdempotencyAsync(string subject, string key, CancellationToken ct);

    /// <summary>
    /// Atomically: records the idempotency key, consumes the approval jti, re-checks the period
    /// limit under a per-mandate lock, inserts the payment and enqueues its event.
    /// </summary>
    Task<CreateOutcome> CreateAcceptedAsync(NewPayment req, CancellationToken ct);

    Task<Payment?> GetAsync(string subject, string paymentId, CancellationToken ct);

    /// <summary>The subject's latest payments, newest first.</summary>
    Task<IReadOnlyList<Payment>> ListRecentAsync(string subject, int limit, CancellationToken ct);

    /// <summary>Sum of accepted, submitted, unresolved and settled amounts on the mandate since periodStart.</summary>
    Task<long> PeriodSpentAsync(string subject, string mandateId, DateTimeOffset periodStart, CancellationToken ct);

    Task<int> PriorSettledPaymentsAsync(string subject, string payeeId, CancellationToken ct);

    /// <summary>Leases due, non-terminal payments (SKIP LOCKED) by pushing next_attempt_at out by lease. An
    /// unresolved payment is due only when it has a bank payment id to poll.</summary>
    Task<IReadOnlyList<Payment>> ClaimDueAsync(int limit, TimeSpan lease, DateTimeOffset now, CancellationToken ct);

    /// <summary>Optimistic update; false if the version moved. Enqueues evt in the same transaction.</summary>
    Task<bool> UpdateAsync(Payment p, long expectedVersion, OutboxMessage? evt, CancellationToken ct);

    Task<IReadOnlyList<OutboxMessage>> ClaimOutboxAsync(int limit, TimeSpan lease, DateTimeOffset now, CancellationToken ct);

    Task MarkPublishedAsync(IReadOnlyList<long> ids, CancellationToken ct);
}

public interface IRegistry
{
    Task<Payee?> GetPayeeAsync(string subject, string payeeId, CancellationToken ct);
    Task<IReadOnlyList<Payee>> ListPayeesAsync(string subject, CancellationToken ct);
    Task<MandateConsent?> GetMandateAsync(string subject, string mandateId, CancellationToken ct);
    Task<IReadOnlyList<MandateConsent>> ListMandatesAsync(string subject, CancellationToken ct);
}

public interface IPolicyEngine
{
    /// <summary>Must not throw for policy outcomes; must fail closed on infrastructure errors.</summary>
    Task<PolicyDecision> EvaluateAsync(PolicyInput input, CancellationToken ct);
}

public sealed record ApprovalCheck(bool Valid, string? Jti, string? Reason)
{
    /// <summary>The payee text the user saw, from the assertion's display claim (ADR D30). A valid
    /// check always carries it; the payment service compares it with the registry payee.</summary>
    public ApprovalDisplay? Display { get; init; }

    public static ApprovalCheck Invalid(string reason) => new(false, null, reason);
}

public interface IApprovalVerifier
{
    Task<ApprovalCheck> VerifyAsync(string assertion, string subject, string intentHash, CancellationToken ct);
}

public sealed record ReceiptClaims(
    string Subject, string PaymentId, string IntentHash, string Status, string? BankPaymentId,
    string EndToEndId, string? ApprovalJti, string? Reason, DateTimeOffset IssuedAt)
{
    /// <summary>When the payment was accepted (contracts/tokens.md section 3, evidence.md).</summary>
    public DateTimeOffset? AcceptedAt { get; init; }

    /// <summary>The payment certificate the bank verified, when a delegation was presented.</summary>
    public string? DelegationSerial { get; init; }

    /// <summary>Set when an operator recorded the bank's answer (ADR D35), with the bank's reference.</summary>
    public string? BankReference { get; init; }
    /// <summary>The immutable D36 acceptance record bound into every receipt for this payment.</summary>
    public int? DecisionEvidenceVersion { get; init; }
    public string? DecisionEvidenceHash { get; init; }

    /// <summary>The claims for a payment in a state that carries a receipt.</summary>
    public static ReceiptClaims For(Payment p, DateTimeOffset now) => new(p.Subject, p.Id, p.IntentHash, p.Status.Wire(), p.BankPaymentId,
        p.EndToEndId, p.ApprovalJti, p.Status == PaymentStatus.Settled ? null : p.Reason, now)
    {
        AcceptedAt = p.CreatedAt,
        DelegationSerial = p.DelegationSerial,
        BankReference = p.ResolvedBy is null ? null : p.BankReference,
        DecisionEvidenceVersion = p.DecisionEvidenceVersion,
        DecisionEvidenceHash = p.DecisionEvidenceHash,
    };
}

/// <summary>The verified delegation of an accepted payment, kept as dispute evidence.</summary>
public sealed record AcceptedDelegation(string Header, string? Peer, string Serial, string? ParentSerial);

public interface IReceiptSigner
{
    string Sign(ReceiptClaims c);
}

public sealed record BankInstruction(
    string IdempotencyKey, CreditorSnapshot Creditor, string InitiationJson, PaymentIntent Intent, string EndToEndId)
{
    /// <summary>The adapter must not start the request at or after this time: the bank may have forgotten
    /// the idempotency key by the time it arrives (ADR D35). Checked last, after any wait for a token.</summary>
    public DateTimeOffset SendBefore { get; init; } = DateTimeOffset.MaxValue;

    /// <summary>Builds an instruction from live registry data for legacy callers.</summary>
    public BankInstruction(string idempotencyKey, MandateConsent mandate, Payee payee, PaymentIntent intent, string endToEndId)
        : this(idempotencyKey, new CreditorSnapshot(payee.SchemeName, payee.Identification, payee.DisplayName),
            mandate.InitiationJson, intent, endToEndId)
    {
    }
}

/// <summary>The payment that a signed answer from the bank must describe (ADR D40).</summary>
/// <param name="Creditor">The account as accepted. Null only for a legacy payment that saved none; no signed answer can then be matched.</param>
public sealed record ExpectedPayment(string EndToEndId, PaymentIntent Intent, CreditorSnapshot? Creditor);

public enum BankOutcome
{
    Settled,
    Pending,
    Rejected,
}

public sealed record BankResult(BankOutcome Outcome, string? BankPaymentId, string? Reason)
{
    /// <summary>The bank refused the request (a 4xx) instead of reporting a rejected payment. After an
    /// earlier attempt that may have been processed, this says nothing about that attempt.</summary>
    public bool RequestRefused { get; init; }

    /// <summary>The bank's own signed statement of a final outcome, when it signed one (ADR D40).</summary>
    public SignedBankResponse? Response { get; init; }
}

/// <summary>This request was not processed: it never left, or the bank said "try again".</summary>
public sealed class BankTransientException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>The request may have reached the bank (timeout after send). Retry with the same idempotency key.</summary>
public sealed class BankOutcomeUnknownException(string message, Exception? inner = null) : Exception(message, inner);

public interface IBankAdapter
{
    Task<BankResult> SubmitAsync(BankInstruction i, CancellationToken ct);
    Task<BankResult> GetStatusAsync(string bankPaymentId, ExpectedPayment expected, CancellationToken ct);
}
