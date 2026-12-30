namespace Mandate.Bank.Domain;

/// <summary>The external bank's final answer about a payment, exactly as received, with its detached JWS
/// (<c>header..signature</c>). Kept only after the signature verified (ADR D40, contracts/evidence.md version 4).</summary>
public sealed record SignedBankResponse(string Body, string Signature);
