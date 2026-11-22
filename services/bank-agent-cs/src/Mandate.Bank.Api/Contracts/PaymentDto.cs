using Mandate.Bank.Domain;

namespace Mandate.Bank.Api;

/// <summary>A payment as the API returns it.</summary>
internal sealed record PaymentDto(string PaymentId, string Status, string IntentHash, string ClientReference, string? Reason,
    string? BankPaymentId, string? Receipt, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt)
{
    /// <summary>The wire form of a payment.</summary>
    public static PaymentDto From(Payment p) => new(p.Id, p.Status.Wire(), p.IntentHash, p.ClientReference, p.Reason,
        p.BankPaymentId, p.Receipt, p.CreatedAt, p.UpdatedAt);
}
