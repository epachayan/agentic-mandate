using System.Text.RegularExpressions;

namespace Mandate.Bank.Infrastructure;

/// <summary>The fixed syntaxes the rules check, compiled once.</summary>
public sealed partial class DelegationVerifier
{
    [GeneratedRegex(@"^[A-Za-z0-9_\-]+$")]
    private static partial Regex B64Url();

    [GeneratedRegex(@"^spiffe://[a-z0-9.\-]+(/[A-Za-z0-9._\-]+)+$")]
    private static partial Regex Spiffe();

    [GeneratedRegex(@"^/pay/[1-9][0-9]{0,2}$")]
    private static partial Regex PaySuffix();

    [GeneratedRegex(@"^[A-Za-z0-9_\-]{1,128}$")]
    private static partial Regex RunId();

    [GeneratedRegex(@"^[A-Z]{3}$")]
    private static partial Regex Currency();

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9+.-]*$")]
    private static partial Regex UriScheme();

    [GeneratedRegex(@"^[1-9a-f][0-9a-f]{0,31}$")]
    private static partial Regex Serial();

    [GeneratedRegex(@"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----")]
    private static partial Regex PemBlock();
}
