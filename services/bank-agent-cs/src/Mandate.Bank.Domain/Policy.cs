namespace Mandate.Bank.Domain;

/// <summary>Input document for policy/payments.rego. Property names are the Rego field names.</summary>
public sealed record PolicyInput(
    string Now,
    PolicyActor Actor,
    string Subject,
    IReadOnlyList<string> Scopes,
    PolicyIntent Intent,
    PolicyPayee Payee,
    PolicyMandate Mandate,
    PolicyApproval Approval)
{
    /// <summary>The verified delegation, or null when the bank runs with DELEGATION_MODE=off. Null is
    /// omitted from the JSON, so OPA sees exactly the pre-delegation input.</summary>
    public PolicyDelegation? Delegation { get; init; }
}

public sealed record PolicyActor(string ClientId);

public sealed record PolicyIntent(long AmountMinor, string Currency, string PayeeId);

public sealed record PolicyPayee(bool Registered, string Status, int PriorPayments);

public sealed record PolicyMandate(
    string Status, string Currency, long MaxIndividualMinor, long PeriodLimitMinor, long PeriodSpentMinor, string? ValidTo);

public sealed record PolicyApproval(bool Present, bool Valid);

public sealed record PolicyDecision(bool Allow, bool RequireApproval, IReadOnlyList<string> Reasons)
{
    /// <summary>The exact input and same-response OPA provenance, when this decision came from a pinned release.</summary>
    public PolicyTrace? Trace { get; init; }

    public static PolicyDecision FailClosed(string reason) => new(false, false, [reason]);
}
