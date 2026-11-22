using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Mandate.Bank.Domain;

/// <summary>
/// The canonical payment intent (contracts/canonical-intent.md). Its hash is the identity shared
/// with the gateway's approval assertion and the orchestrator; this type is held to the same golden
/// vectors as the Go and Python implementations.
/// </summary>
public sealed partial record PaymentIntent(
    string Amount, string Currency, string MandateId, string PayeeId, string Reference, string Subject)
{
    private static readonly string[] Members = ["amount", "currency", "mandate_id", "payee_id", "reference", "subject"];

    [GeneratedRegex(@"^(0|[1-9][0-9]{0,11})\.[0-9]{2}$", RegexOptions.CultureInvariant)]
    private static partial Regex AmountPattern();

    [GeneratedRegex("^[A-Z]{3}$", RegexOptions.CultureInvariant)]
    private static partial Regex CurrencyPattern();

    /// <summary>Strict parse: exactly the six members, all strings, then validation.</summary>
    public static PaymentIntent Parse(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidIntentException("intent must be a JSON object");
        }
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
        {
            if (Array.IndexOf(Members, property.Name) < 0)
            {
                throw new InvalidIntentException($"unknown member \"{property.Name}\"");
            }
            if (property.Value.ValueKind != JsonValueKind.String)
            {
                throw new InvalidIntentException($"member \"{property.Name}\" must be a string");
            }
            if (!values.TryAdd(property.Name, property.Value.GetString()!))
            {
                throw new InvalidIntentException($"duplicate member \"{property.Name}\"");
            }
        }
        foreach (var m in Members)
        {
            if (!values.ContainsKey(m))
            {
                throw new InvalidIntentException($"missing member \"{m}\"");
            }
        }
        var intent = new PaymentIntent(values["amount"], values["currency"], values["mandate_id"],
            values["payee_id"], values["reference"], values["subject"]);
        intent.Validate();
        return intent;
    }

    /// <summary>Throws <see cref="InvalidIntentException"/> if a rule is broken.</summary>
    public void Validate()
    {
        if (!AmountPattern().IsMatch(Amount) || Amount == "0.00")
        {
            throw new InvalidIntentException("amount must be a positive decimal with two fraction digits");
        }
        if (!CurrencyPattern().IsMatch(Currency))
        {
            throw new InvalidIntentException("currency must be an ISO 4217 code");
        }
        RequireLength("mandate_id", MandateId, 1, 128);
        RequireLength("payee_id", PayeeId, 1, 128);
        RequireLength("subject", Subject, 1, 255);
        RequireLength("reference", Reference, 1, 35);
        foreach (var rune in Reference.EnumerateRunes())
        {
            if (rune.Value < 0x20 || rune.Value == 0x7f)
            {
                throw new InvalidIntentException("reference contains a control character");
            }
        }
    }

    private static void RequireLength(string name, string value, int min, int max)
    {
        // Code points, not UTF-16 units: "ബ" is one, an emoji is one.
        var count = 0;
        foreach (var _ in value.EnumerateRunes())
        {
            count++;
        }
        if (count < min || count > max)
        {
            throw new InvalidIntentException($"{name} must be {min}-{max} characters");
        }
    }

    public IReadOnlyDictionary<string, string> ToMap() => new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["amount"] = Amount, ["currency"] = Currency, ["mandate_id"] = MandateId,
        ["payee_id"] = PayeeId, ["reference"] = Reference, ["subject"] = Subject,
    };

    /// <summary>base64url_nopad(SHA-256(JCS(intent))).</summary>
    public string Hash() => HashMap(ToMap());

    public long AmountMinor
    {
        get
        {
            var parts = Amount.Split('.');
            return long.Parse(parts[0] + parts[1], NumberStyles.None, CultureInfo.InvariantCulture);
        }
    }

    public static string HashMap(IReadOnlyDictionary<string, string> map)
    {
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(Canonicalize(map)));
        return Base64Url.Encode(digest);
    }

    /// <summary>RFC 8785 JCS restricted to a flat object of strings with ASCII keys.</summary>
    public static string Canonicalize(IReadOnlyDictionary<string, string> map)
    {
        var keys = map.Keys.ToArray();
        Array.Sort(keys, StringComparer.Ordinal); // ordinal == UTF-16 code unit order
        var sb = new StringBuilder(256).Append('{');
        for (var i = 0; i < keys.Length; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }
            WriteString(sb, keys[i]);
            sb.Append(':');
            WriteString(sb, map[keys[i]]);
        }
        return sb.Append('}').ToString();
    }

    private static void WriteString(StringBuilder sb, string s)
    {
        sb.Append('"');
        foreach (var c in s)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\b': sb.Append("\\b"); break;
                case '\f': sb.Append("\\f"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20)
                    {
                        sb.Append("\\u00").Append(((int)c).ToString("x2", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        sb.Append(c); // surrogate pairs pass through unchanged and encode to UTF-8 correctly
                    }
                    break;
            }
        }
        sb.Append('"');
    }
}

public sealed class InvalidIntentException(string message) : Exception(message);

public static class Base64Url
{
    public static string Encode(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
