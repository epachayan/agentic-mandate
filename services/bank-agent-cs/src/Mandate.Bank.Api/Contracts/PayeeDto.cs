using Mandate.Bank.Domain;

namespace Mandate.Bank.Api;

/// <summary>A registry payee as the API returns it.</summary>
internal sealed record PayeeDto(string PayeeId, string DisplayName, string MaskedAccount, string? Category, IReadOnlyList<string> Aliases)
{
    /// <summary>The wire form of a payee.</summary>
    public static PayeeDto From(Payee p) => new(p.PayeeId, p.DisplayName, p.MaskedAccount, p.Category, p.Aliases);
}
