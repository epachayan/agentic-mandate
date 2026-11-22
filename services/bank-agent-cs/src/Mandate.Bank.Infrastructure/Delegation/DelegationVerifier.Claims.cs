using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Mandate.Bank.Domain;

namespace Mandate.Bank.Infrastructure;

/// <summary>Strict parsing of the claims extension and its canonical JSON form (contracts/delegation.md section 4).</summary>
public sealed partial class DelegationVerifier
{
    internal static DelegationClaims? ParseClaims(byte[] raw, string ownSerial)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(raw, new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 4 });
        }
        catch (JsonException)
        {
            return null;
        }
        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !Canonical(root).AsSpan().SequenceEqual(raw))
            {
                return null;
            }
            var props = root.EnumerateObject().ToDictionary(p => p.Name, p => p.Value, StringComparer.Ordinal);
            if (!Int(props, "v", out var v) || v != 1 || !Str(props, "kind", out var kind) || kind is not ("run" or "payment"))
            {
                return null;
            }
            if (!props.TryGetValue("scopes", out var scEl) || scEl.ValueKind != JsonValueKind.Array)
            {
                return null;
            }
            var scopes = new List<string>();
            foreach (var s in scEl.EnumerateArray())
            {
                if (s.ValueKind != JsonValueKind.String || !Vocabulary.Contains(s.GetString()))
                {
                    return null;
                }
                scopes.Add(s.GetString()!);
            }
            if (scopes.Count == 0 || !scopes.SequenceEqual(scopes.Distinct().Order(StringComparer.Ordinal)))
            {
                return null;
            }
            var money = scopes.Contains("payments:initiate");
            var want = new List<string> { "v", "kind", "sub", "workload", "run_id", "scopes", "jti" };
            if (kind == "payment")
            {
                if (scopes is not ["payments:initiate"])
                {
                    return null;
                }
                want.AddRange(["currency", "max_amount_minor", "payee_id", "parent_serial"]);
            }
            else if (money)
            {
                want.AddRange(["currency", "max_amount_minor"]);
            }
            if (props.Count != want.Count || want.Any(k => !props.ContainsKey(k)))
            {
                return null;
            }
            if (!Str(props, "sub", out var sub) || !Str(props, "workload", out var workload) || !ValidSpiffe(workload) ||
                !Str(props, "run_id", out var runId) || !RunId().IsMatch(runId) || !Str(props, "jti", out var jti) || jti != ownSerial)
            {
                return null;
            }
            string? currency = null, payee = null, parentSerial = null;
            long ceiling = 0;
            if (props.ContainsKey("currency"))
            {
                if (!Str(props, "currency", out currency) || !Currency().IsMatch(currency) ||
                    !Int(props, "max_amount_minor", out ceiling) || ceiling < 1 || ceiling > 1_000_000_000_000_000)
                {
                    return null;
                }
            }
            if (kind == "payment" && (!Str(props, "payee_id", out payee) || !Str(props, "parent_serial", out parentSerial) || !Serial().IsMatch(parentSerial)))
            {
                return null;
            }
            return new DelegationClaims(kind, sub, workload, runId, scopes, currency, ceiling, payee, parentSerial, jti);
        }
    }

    private static bool Str(Dictionary<string, JsonElement> p, string k, out string value)
    {
        value = "";
        if (!p.TryGetValue(k, out var el) || el.ValueKind != JsonValueKind.String)
        {
            return false;
        }
        value = el.GetString()!;
        return value.Length is > 0 and <= 2048 && value.All(ch => ch is >= ' ' and <= '~');
    }

    private static bool Int(Dictionary<string, JsonElement> p, string k, out long value)
    {
        value = 0;
        return p.TryGetValue(k, out var el) && el.ValueKind == JsonValueKind.Number &&
               el.GetRawText().All(char.IsAsciiDigit) && el.TryGetInt64(out value);
    }

    /// <summary>Python's json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True) for claims shapes.</summary>
    private static byte[] Canonical(JsonElement root)
    {
        var sb = new StringBuilder();
        Write(sb, root);
        return Encoding.ASCII.GetBytes(sb.ToString());
    }

    private static void Write(StringBuilder sb, JsonElement e)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                sb.Append('{');
                var first = true;
                foreach (var p in e.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    if (!first)
                    {
                        sb.Append(',');
                    }
                    first = false;
                    WriteString(sb, p.Name);
                    sb.Append(':');
                    Write(sb, p.Value);
                }
                sb.Append('}');
                break;
            case JsonValueKind.Array:
                sb.Append('[');
                var i = 0;
                foreach (var x in e.EnumerateArray())
                {
                    if (i++ > 0)
                    {
                        sb.Append(',');
                    }
                    Write(sb, x);
                }
                sb.Append(']');
                break;
            case JsonValueKind.String:
                WriteString(sb, e.GetString()!);
                break;
            case JsonValueKind.Number:
                sb.Append(e.GetRawText());
                break;
            default:
                sb.Append('\u0000'); // never canonical claims
                break;
        }
    }

    private static void WriteString(StringBuilder sb, string s)
    {
        sb.Append('"');
        foreach (var ch in s)
        {
            switch (ch)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (ch < ' ' || ch > '~')
                    {
                        sb.Append("\\u").Append(((int)ch).ToString("x4", System.Globalization.CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        sb.Append(ch);
                    }
                    break;
            }
        }
        sb.Append('"');
    }
}
