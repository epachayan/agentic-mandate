using System.Text.Json;

namespace Mandate.Bank.Infrastructure;

/// <summary>Header decoding: a JSON array of base64url DER strings (contracts/delegation.md section 5).</summary>
public sealed partial class DelegationVerifier
{
    /// <summary>The header is a JSON array of base64url DER strings with no outer encoding (OVERRIDES 9c).</summary>
    internal static List<string>? ParseHeader(string header)
    {
        try
        {
            using var doc = JsonDocument.Parse(header, new JsonDocumentOptions { MaxDepth = 2 });
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
            {
                return null;
            }
            var list = new List<string>();
            foreach (var e in doc.RootElement.EnumerateArray())
            {
                if (e.ValueKind != JsonValueKind.String)
                {
                    return null;
                }
                list.Add(e.GetString()!);
            }
            return list;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
