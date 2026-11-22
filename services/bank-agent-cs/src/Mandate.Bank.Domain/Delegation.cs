namespace Mandate.Bank.Domain;

/// <summary>Claims of an agent certificate (contracts/delegation.md section 4).</summary>
public sealed record DelegationClaims(
    string Kind,
    string Sub,
    string Workload,
    string RunId,
    IReadOnlyList<string> Scopes,
    string? Currency,
    long MaxAmountMinor,
    string? PayeeId,
    string? ParentSerial,
    string Jti);

/// <summary>What the delegation is used for (rule R11).</summary>
public sealed record DelegationRequest(string Scope, string? PayeeId = null, string? Currency = null, long? AmountMinor = null)
{
    public bool IsPayment => PayeeId is not null;
}

/// <summary>Result of verifying a Mandate-Delegation header. Reason is "accept" or a contract reason.</summary>
public sealed record DelegationResult(bool Ok, string Reason, string Rule, DelegationClaims? Leaf, IReadOnlyList<string> Serials)
{
    public static DelegationResult Fail(string rule, string reason) => new(false, reason, rule, null, []);

    /// <summary>Set when verification ran every rule past an expiry (tolerateExpiry) and all of them passed.</summary>
    public bool CheckedPastExpiry { get; init; }

    /// <summary>True when the only failure is the validity window and every other rule was checked and passed:
    /// used for idempotent replays (CXR-03). A plain first-failure "expired" is not enough.</summary>
    public bool OnlyExpired => !Ok && Reason == "expired" && CheckedPastExpiry;
}

/// <summary>Delegation part of the OPA input. Mode is the bank's DELEGATION_MODE (ADR D22).</summary>
public sealed record PolicyDelegation(
    string Mode,
    bool Present,
    bool Valid,
    bool Revoked,
    string? Reason,
    string? Kind,
    IReadOnlyList<string> Scopes,
    string? PayeeId,
    string? Currency,
    long MaxAmountMinor);
