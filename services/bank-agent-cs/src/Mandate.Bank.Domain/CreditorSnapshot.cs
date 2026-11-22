namespace Mandate.Bank.Domain;

/// <summary>The creditor details captured when the payment is accepted.</summary>
public sealed record CreditorSnapshot(string SchemeName, string Identification, string Name);
