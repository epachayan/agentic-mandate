namespace Mandate.Bank.Domain;

/// <summary>
/// A beneficiary the user registered with their bank. The agent can pay only these; an account
/// number found in an email is never used.
/// </summary>
public sealed record Payee(
    string PayeeId,
    string Subject,
    string DisplayName,
    string SchemeName,      // e.g. "IN.IFSC.ACCOUNT" or "UK.OBIE.SortCodeAccountNumber"
    string Identification,  // account identifier at the bank (never shown in full)
    string Status,          // active | suspended
    IReadOnlyList<string> Aliases,
    string? Category)
{
    public string MaskedAccount => Identification.Length <= 4
        ? new string('X', Identification.Length)
        : new string('X', Math.Min(8, Identification.Length - 4)) + Identification[^4..];
}

/// <summary>
/// A variable recurring payment consent (mandate) the user authorised at their bank, with the
/// limits the bank will enforce. The agent enforces the same limits before submitting.
/// </summary>
public sealed record MandateConsent(
    string MandateId,
    string Subject,
    string Status,                 // authorised | revoked | expired
    string Currency,
    long MaxIndividualMinor,
    long PeriodLimitMinor,
    string PeriodType,             // Day | Week | Month
    DateTimeOffset? ValidTo,
    string DebtorAccountRef)       // opaque reference the bank adapter maps to the debtor account
{
    /// <summary>The consent's Initiation object as returned by the bank; echoed on every payment.</summary>
    public string InitiationJson { get; init; } = "{}";

    /// <summary>Start of the period containing <paramref name="now"/>, in UTC (calendar-aligned).</summary>
    public DateTimeOffset PeriodStart(DateTimeOffset now)
    {
        var u = now.ToUniversalTime();
        return PeriodType switch
        {
            "Day" => new DateTimeOffset(u.Year, u.Month, u.Day, 0, 0, 0, TimeSpan.Zero),
            "Week" => new DateTimeOffset(u.Year, u.Month, u.Day, 0, 0, 0, TimeSpan.Zero).AddDays(-(((int)u.DayOfWeek + 6) % 7)),
            "Month" => new DateTimeOffset(u.Year, u.Month, 1, 0, 0, 0, TimeSpan.Zero),
            _ => throw new InvalidOperationException($"unknown period type {PeriodType}"),
        };
    }
}
