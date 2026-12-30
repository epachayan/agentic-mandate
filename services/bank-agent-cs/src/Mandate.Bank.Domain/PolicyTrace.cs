using System.Text.Json;

namespace Mandate.Bank.Domain;

/// <summary>The exact policy input and same-response policy identity evaluated beside the money.</summary>
public sealed record PolicyTrace(string InputJson, string InputHash, string PolicyHash, string InventoryJson, string ProvenanceJson,
    string? DecisionId = null)
{
    /// <summary>The fixed decision endpoint, excluding the diagnostic query parameter.</summary>
    public const string QueryPath = "v1/data/mandate/payments/decision";

    /// <summary>The canonical input timestamp sent to OPA.</summary>
    public string EvaluatedAt => JsonSerializer.Deserialize<JsonElement>(InputJson).GetProperty("now").GetString()!;
}
