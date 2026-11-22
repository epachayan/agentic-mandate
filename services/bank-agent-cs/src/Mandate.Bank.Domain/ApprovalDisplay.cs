using System.Text;

namespace Mandate.Bank.Domain;

/// <summary>
/// The payee text a user saw in the WhatsApp approval prompt, as signed by the gateway in the
/// approval assertion's <c>display</c> claim (contracts/tokens.md section 2, ADR D30). The bank
/// holds the registry, so it checks that what the user approved names the payee being paid.
/// </summary>
public sealed record ApprovalDisplay(string PayeeName, string MaskedAccount)
{
    /// <summary>Maximum shown lengths in Unicode code points; the gateway truncates to the same.</summary>
    public const int PayeeNameMax = 60, MaskedAccountMax = 24;

    /// <summary>The display a prompt for <paramref name="payee"/> must have shown.</summary>
    public static ApprovalDisplay For(Payee payee) =>
        new(Sanitize(payee.DisplayName, PayeeNameMax), Sanitize(payee.MaskedAccount, MaskedAccountMax));

    /// <summary>True when the signed display names exactly this registry payee.</summary>
    public bool Matches(Payee payee) => Equals(For(payee));

    /// <summary>
    /// The gateway's prompt sanitising (services/gateway-go/internal/approval sanitizeDisplay):
    /// control characters (below U+0020 and U+007F) become spaces, white space is trimmed at both
    /// ends with Go's unicode.IsSpace set, then the text is cut to <paramref name="max"/> code
    /// points. Shared vectors: contracts/testdata/approval-display-vectors.json.
    /// </summary>
    public static string Sanitize(string s, int max)
    {
        var runes = new List<Rune>(s.Length);
        foreach (var r in s.EnumerateRunes())
        {
            runes.Add(r.Value < 0x20 || r.Value == 0x7f ? new Rune(' ') : r);
        }
        var start = 0;
        var end = runes.Count;
        while (start < end && IsGoSpace(runes[start].Value))
        {
            start++;
        }
        while (end > start && IsGoSpace(runes[end - 1].Value))
        {
            end--;
        }
        var sb = new StringBuilder();
        for (var i = start; i < end && i - start < max; i++)
        {
            sb.Append(runes[i].ToString());
        }
        return sb.ToString();
    }

    // Go's unicode.IsSpace: the Latin-1 spaces plus the Unicode White_Space property.
    private static bool IsGoSpace(int c) => c switch
    {
        '\t' or '\n' or '\v' or '\f' or '\r' or ' ' or 0x85 or 0xA0 => true,
        0x1680 or (>= 0x2000 and <= 0x200A) or 0x2028 or 0x2029 or 0x202F or 0x205F or 0x3000 => true,
        _ => false,
    };
}
