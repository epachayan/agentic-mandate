namespace Mandate.Bank.Infrastructure;

/// <summary>Revocation state handed to the verifier: the revoked serials and when the list was issued.</summary>
public sealed record RevocationSnapshot(IReadOnlySet<string> Serials, DateTimeOffset IssuedAt);
