using System.Text.Json;
using Mandate.Bank.Domain;

namespace Mandate.Bank.Infrastructure;

/// <summary>The pinned, build-checked policy inventory deployed beside OPA.</summary>
public sealed record PolicyRelease(string Hash, string Version, string InventoryJson)
{
    /// <summary>Loads the release pins and refuses a mismatched or incomplete inventory.</summary>
    public static PolicyRelease Load(string hash, string version, string inventoryFile)
    {
        if (version != "1.10.1" || string.IsNullOrWhiteSpace(inventoryFile) || !File.Exists(inventoryFile))
            throw new InvalidOperationException("policy release pin or inventory is missing");
        var json = CanonicalJson.Encode(File.ReadAllText(inventoryFile));
        using var doc = JsonDocument.Parse(json);
        var items = doc.RootElement;
        if (items.ValueKind != JsonValueKind.Array || items.GetArrayLength() != 2)
            throw new InvalidOperationException("policy inventory must contain payments.rego and data.json");
        var paths = new[] { "data.json", "payments.rego" };
        for (var i = 0; i < paths.Length; i++)
        {
            var item = items[i];
            if (item.ValueKind != JsonValueKind.Object || item.EnumerateObject().Count() != 2 ||
                !item.TryGetProperty("path", out var path) || path.ValueKind != JsonValueKind.String || path.GetString() != paths[i] ||
                !item.TryGetProperty("sha256", out var digest) || digest.ValueKind != JsonValueKind.String ||
                digest.GetString() is not { Length: 43 })
                throw new InvalidOperationException("policy inventory member is invalid");
        }
        if (hash != CanonicalJson.Hash(json))
            throw new InvalidOperationException("policy inventory does not match the configured hash");
        return new PolicyRelease(hash, version, json);
    }
}
