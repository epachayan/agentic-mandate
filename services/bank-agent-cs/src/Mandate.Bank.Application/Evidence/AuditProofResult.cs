using System.Text.Json;

namespace Mandate.Bank.Application;

/// <summary>The audit proof the trust authority returned, or why there is none.</summary>
public sealed record AuditProofResult(JsonElement? Proof, string? Failure)
{
    /// <summary>A proof was returned.</summary>
    public static AuditProofResult Of(JsonElement proof) => new(proof, null);

    /// <summary>No proof: the trust authority failed, refused or answered something unreadable.</summary>
    public static AuditProofResult Failed(string why) => new(null, why);
}
