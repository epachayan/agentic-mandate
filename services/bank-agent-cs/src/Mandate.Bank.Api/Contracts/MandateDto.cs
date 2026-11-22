namespace Mandate.Bank.Api;

/// <summary>A mandate with what was spent in its current period.</summary>
internal sealed record MandateDto(string MandateId, string Status, string Currency, long MaxIndividualMinor, long PeriodLimitMinor,
    string PeriodType, long PeriodSpentMinor, DateTimeOffset? ValidTo);
