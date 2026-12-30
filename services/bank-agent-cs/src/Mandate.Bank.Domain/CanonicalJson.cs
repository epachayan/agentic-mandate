using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Mandate.Bank.Domain;

/// <summary>RFC 8785 canonical JSON for the integer-only decision-evidence profile (D36).</summary>
public static class CanonicalJson
{
    /// <summary>The largest integer exactly representable by IEEE 754 binary64.</summary>
    public const long MaxInteger = 9_007_199_254_740_991;

    /// <summary>Canonicalizes JSON, rejecting duplicate names, invalid Unicode and non-profile numbers.</summary>
    public static string Encode(string json)
    {
        using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 64 });
        return Encode(document.RootElement);
    }

    /// <summary>Canonicalizes an element without retaining its document.</summary>
    public static string Encode(JsonElement element)
    {
        var output = new StringBuilder();
        try { Write(element, output); }
        catch (InvalidOperationException ex) { throw new JsonException("invalid JSON scalar", ex); }
        return output.ToString();
    }

    /// <summary>Returns base64url SHA-256 of exact UTF-8 bytes.</summary>
    public static string Hash(string canonical) => Base64Url.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));

    private static void Write(JsonElement element, StringBuilder output)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                var members = new SortedDictionary<string, JsonElement>(StringComparer.Ordinal);
                foreach (var property in element.EnumerateObject())
                {
                    if (!members.TryAdd(property.Name, property.Value))
                    {
                        throw new JsonException("duplicate JSON member");
                    }
                }
                output.Append('{');
                var first = true;
                foreach (var member in members)
                {
                    if (!first) output.Append(',');
                    first = false;
                    String(member.Key, output);
                    output.Append(':');
                    Write(member.Value, output);
                }
                output.Append('}');
                break;
            case JsonValueKind.Array:
                output.Append('[');
                var index = 0;
                foreach (var item in element.EnumerateArray())
                {
                    if (index++ > 0) output.Append(',');
                    Write(item, output);
                }
                output.Append(']');
                break;
            case JsonValueKind.String:
                String(element.GetString()!, output);
                break;
            case JsonValueKind.Number:
                if (!element.TryGetInt64(out var integer) || integer < -MaxInteger || integer > MaxInteger)
                    throw new JsonException("decision evidence requires exactly representable integer numbers");
                output.Append(integer.ToString(CultureInfo.InvariantCulture));
                break;
            case JsonValueKind.True: output.Append("true"); break;
            case JsonValueKind.False: output.Append("false"); break;
            case JsonValueKind.Null: output.Append("null"); break;
            default: throw new JsonException("undefined JSON");
        }
    }

    private static void String(string value, StringBuilder output)
    {
        output.Append('"');
        for (var index = 0; index < value.Length; index++)
        {
            var character = value[index];
            if (char.IsSurrogate(character))
            {
                if (!char.IsHighSurrogate(character) || index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                    throw new JsonException("invalid Unicode scalar");
                output.Append(character).Append(value[++index]);
                continue;
            }
            output.Append(character switch
            {
                '"' => "\\\"", '\\' => "\\\\", '\b' => "\\b", '\t' => "\\t", '\n' => "\\n",
                '\f' => "\\f", '\r' => "\\r", < ' ' => "\\u" + ((int)character).ToString("x4", CultureInfo.InvariantCulture),
                _ => character.ToString(),
            });
        }
        output.Append('"');
    }
}
