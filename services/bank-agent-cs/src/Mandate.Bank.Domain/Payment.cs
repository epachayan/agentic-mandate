using System.Security.Cryptography;

namespace Mandate.Bank.Domain;

public enum PaymentStatus
{
    /// <summary>Authorised by policy, spend reserved, waiting for the settlement worker.</summary>
    Accepted,
    /// <summary>Sent to the bank; outcome pending.</summary>
    Submitted,
    /// <summary>It may have reached the bank and nobody knows the outcome yet (ADR D35). Not terminal: only
    /// the bank's answer, polled or recorded by an operator, closes it.</summary>
    Unresolved,
    Settled,
    /// <summary>It provably never reached the bank, or the bank confirmed it holds no such payment.</summary>
    Failed,
    /// <summary>The bank refused the instruction.</summary>
    Rejected,
}

public static class PaymentStatusExtensions
{
    public static bool IsTerminal(this PaymentStatus s) => s is PaymentStatus.Settled or PaymentStatus.Failed or PaymentStatus.Rejected;

    /// <summary>States that carry a signed receipt: final ones, and the interim one of an unresolved payment.</summary>
    public static bool HasReceipt(this PaymentStatus s) => s == PaymentStatus.Unresolved || s.IsTerminal();

    public static string Wire(this PaymentStatus s) => s switch
    {
        PaymentStatus.Accepted => "accepted",
        PaymentStatus.Submitted => "submitted",
        PaymentStatus.Unresolved => "unresolved",
        PaymentStatus.Settled => "settled",
        PaymentStatus.Failed => "failed",
        PaymentStatus.Rejected => "rejected",
        _ => throw new ArgumentOutOfRangeException(nameof(s)),
    };

    public static PaymentStatus ParseWire(string s) => s switch
    {
        "accepted" => PaymentStatus.Accepted,
        "submitted" => PaymentStatus.Submitted,
        "unresolved" => PaymentStatus.Unresolved,
        "settled" => PaymentStatus.Settled,
        "failed" => PaymentStatus.Failed,
        "rejected" => PaymentStatus.Rejected,
        _ => throw new ArgumentOutOfRangeException(nameof(s), s, "unknown status"),
    };
}

/// <summary>
/// Payment aggregate. State changes go through <see cref="TransitionTo"/>, which enforces the
/// lifecycle; persistence applies them with optimistic concurrency on <see cref="Version"/>.
/// </summary>
public sealed record Payment
{
    public required string Id { get; init; }
    public required string Subject { get; init; }
    public required string ClientReference { get; init; }
    public required PaymentIntent Intent { get; init; }
    public required string IntentHash { get; init; }
    public required string EndToEndId { get; init; }
    public CreditorSnapshot? Creditor { get; init; }
    public string? InitiationJson { get; init; }
    public string? ApprovalJti { get; init; }
    public PaymentStatus Status { get; init; }
    public string? BankPaymentId { get; init; }
    public string? Reason { get; init; }
    public int Attempts { get; init; }
    public DateTimeOffset NextAttemptAt { get; init; }
    public DateTimeOffset CreatedAt { get; init; }
    public DateTimeOffset UpdatedAt { get; init; }
    public string? Receipt { get; init; }
    public long Version { get; init; }

    /// <summary>Acceptance evidence is immutable across every later payment transition.</summary>
    public string? DecisionEvidenceJson { get; init; }
    public string? DecisionEvidenceHash { get; init; }
    public int? DecisionEvidenceVersion { get; init; }
    /// <summary>Transient submit decision consumed by the locked store create transaction.</summary>
    public PolicyDecision? AcceptanceDecision { get; init; }
    /// <summary>Diagnostic orchestrator assertion, excluded from policy and idempotency.</summary>
    public string? ExtractionClaimJson { get; init; }

    /// <summary>The first attempt that may have reached the bank, saved before the request is sent. Null
    /// means the bank provably has nothing (ADR D35).</summary>
    public DateTimeOffset? FirstSentAt { get; init; }
    /// <summary>The operator who recorded the bank's answer, its reference and the call's idempotency key.</summary>
    public string? ResolvedBy { get; init; }
    public string? BankReference { get; init; }
    public string? ResolutionKey { get; init; }

    /// <summary>The external bank's signed final answer, when it signed one (ADR D40).</summary>
    public SignedBankResponse? BankResponse { get; init; }

    // Dispute evidence (contracts/evidence.md), recorded when the payment is accepted.
    /// <summary>Serial of the payment certificate the bank verified; signed into the receipt.</summary>
    public string? DelegationSerial { get; init; }
    public string? ParentSerial { get; init; }
    /// <summary>The Mandate-Delegation value and the mTLS peer it was verified against.</summary>
    public string? DelegationHeader { get; init; }
    public string? DelegationPeer { get; init; }
    /// <summary>The approval assertion that unlocked the payment, when one was required.</summary>
    public string? ApprovalAssertion { get; init; }

    private static readonly Dictionary<PaymentStatus, PaymentStatus[]> Allowed = new()
    {
        [PaymentStatus.Accepted] = [PaymentStatus.Submitted, PaymentStatus.Unresolved, PaymentStatus.Settled, PaymentStatus.Rejected, PaymentStatus.Failed],
        [PaymentStatus.Submitted] = [PaymentStatus.Unresolved, PaymentStatus.Settled, PaymentStatus.Rejected],
        [PaymentStatus.Unresolved] = [PaymentStatus.Settled, PaymentStatus.Rejected, PaymentStatus.Failed],
    };

    public static Payment NewAccepted(string subject, string clientReference, PaymentIntent intent, string? approvalJti,
        Payee payee, MandateConsent mandate, DateTimeOffset now) => new()
    {
        Id = Ids.New("pay_"),
        Subject = subject,
        ClientReference = clientReference,
        Intent = intent,
        IntentHash = intent.Hash(),
        EndToEndId = Ids.EndToEnd(),
        Creditor = new CreditorSnapshot(payee.SchemeName, payee.Identification, payee.DisplayName),
        InitiationJson = mandate.InitiationJson,
        ApprovalJti = approvalJti,
        Status = PaymentStatus.Accepted,
        NextAttemptAt = now,
        CreatedAt = now,
        UpdatedAt = now,
    };

    /// <summary>Creates a legacy payment without an instruction snapshot.</summary>
    public static Payment NewAccepted(string subject, string clientReference, PaymentIntent intent, string? approvalJti,
        DateTimeOffset now) => new()
    {
        Id = Ids.New("pay_"),
        Subject = subject,
        ClientReference = clientReference,
        Intent = intent,
        IntentHash = intent.Hash(),
        EndToEndId = Ids.EndToEnd(),
        ApprovalJti = approvalJti,
        Status = PaymentStatus.Accepted,
        NextAttemptAt = now,
        CreatedAt = now,
        UpdatedAt = now,
    };

    public Payment TransitionTo(PaymentStatus next, DateTimeOffset now, string? reason = null, string? bankPaymentId = null)
    {
        if (!Allowed.TryGetValue(Status, out var targets) || Array.IndexOf(targets, next) < 0)
        {
            throw new InvalidOperationException($"payment {Id}: {Status} -> {next} is not allowed");
        }
        return this with
        {
            Status = next,
            Reason = reason ?? Reason,
            BankPaymentId = bankPaymentId ?? BankPaymentId,
            UpdatedAt = now,
        };
    }

    /// <summary>Schedules another attempt with capped exponential backoff and jitter.</summary>
    public Payment ScheduleRetry(DateTimeOffset now, string reason)
    {
        var attempts = Attempts + 1;
        var baseDelay = TimeSpan.FromSeconds(Math.Min(300, 5 * Math.Pow(2, attempts - 1)));
        var jitter = TimeSpan.FromMilliseconds(RandomNumberGenerator.GetInt32(0, (int)(baseDelay.TotalMilliseconds / 5) + 1));
        return this with { Attempts = attempts, NextAttemptAt = now + baseDelay + jitter, Reason = reason, UpdatedAt = now };
    }
}

public static class Ids
{
    public static string New(string prefix)
    {
        Span<byte> b = stackalloc byte[16];
        RandomNumberGenerator.Fill(b);
        return prefix + Base64Url.Encode(b);
    }

    /// <summary>End-to-end id sent to the bank: 32 chars, alphanumeric (ISO 20022 Max35Text-safe).</summary>
    public static string EndToEnd()
    {
        Span<byte> b = stackalloc byte[16];
        RandomNumberGenerator.Fill(b);
        return Convert.ToHexString(b);
    }
}
