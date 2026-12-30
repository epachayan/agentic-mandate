using System.Text.Json;
using System.Text.RegularExpressions;

namespace Mandate.Bank.Domain;

/// <summary>Bounded orchestrator assertions retained as evidence, never used for authorization.</summary>
public static partial class ExtractionClaim
{
    [GeneratedRegex("\\A[A-Za-z0-9_-]{43}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex HashPattern();

    /// <summary>An explicit diagnostic limitation, rather than invented current model metadata.</summary>
    public const string NotSupplied = "{\"availability\":\"unavailable\",\"reason\":\"not_supplied\",\"source\":\"orchestrator_claim\"}";

    /// <summary>Validates and canonicalizes a claim. Invalid claims are malformed requests.</summary>
    public static string Parse(JsonElement value)
    {
        var canonical = CanonicalJson.Encode(value);
        if (value.ValueKind != JsonValueKind.Object || Text(value, "source") != "orchestrator_claim")
            throw new JsonException("extraction claim source must be orchestrator_claim");
        var availability = Text(value, "availability");
        if (availability == "unavailable")
        {
            if (value.EnumerateObject().Count() != 3 || Text(value, "reason") is not ("not_supplied" or "legacy_checkpoint"))
                throw new JsonException("unavailable extraction claim needs an explicit reason");
        }
        else if (availability == "supplied")
        {
            string[] members = ["source", "availability", "configured_model", "reported_model", "provider_request_id", "prompt_hash"];
            if (value.EnumerateObject().Count() != members.Length || value.EnumerateObject().Any(p => !members.Contains(p.Name, StringComparer.Ordinal)) ||
                Text(value, "configured_model") is not { Length: > 0 and <= 200 } ||
                Text(value, "prompt_hash") is not { } hash || !HashPattern().IsMatch(hash) ||
                !Optional(value, "reported_model") || !Optional(value, "provider_request_id"))
                throw new JsonException("supplied extraction claim is incomplete or malformed");
        }
        else throw new JsonException("unknown extraction availability");
        return canonical;
    }

    private static string? Text(JsonElement value, string member) =>
        value.TryGetProperty(member, out var field) && field.ValueKind == JsonValueKind.String ? field.GetString() : null;

    private static bool Optional(JsonElement value, string member) => value.TryGetProperty(member, out var field) &&
        (field.ValueKind == JsonValueKind.Null || field.ValueKind == JsonValueKind.String && field.GetString() is { Length: > 0 and <= 200 });
}
