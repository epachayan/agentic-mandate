using Mandate.Bank.Infrastructure;

namespace Mandate.Bank.Api;

/// <summary>Delegation settings (contracts/delegation.md section 11). Read from the DELEGATION_* keys
/// so every service uses the same names; DELEGATION_MODE is the only source of the mode (ADR D22).</summary>
public sealed record DelegationOptions(
    DelegationMode Mode,
    string? TrustBundleFile,
    string? RevocationUrl,
    string? JwksUrl,
    TimeSpan Refresh,
    TimeSpan MaxStaleness,
    string[] TrustAuthorityIds)
{
    public static DelegationOptions From(IConfiguration c) => new(
        DelegationGate.ParseMode(c["DELEGATION_MODE"]),
        Empty(c["DELEGATION_TRUST_BUNDLE_FILE"]),
        Empty(c["DELEGATION_REVOCATION_URL"]),
        Empty(c["DELEGATION_JWKS_URL"]),
        TimeSpan.FromSeconds(int.TryParse(c["DELEGATION_REFRESH_SECONDS"], out var r) ? r : 10),
        TimeSpan.FromSeconds(int.TryParse(c["DELEGATION_MAX_STALENESS_SECONDS"], out var m) ? m : 30),
        (Empty(c["DELEGATION_TRUST_AUTHORITY_IDS"]) ?? "spiffe://mandate.internal/ns/mandate/sa/trust-authority").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
    {
        TrustIssuer = Empty(c["DELEGATION_TRUST_ISSUER"]) ?? DefaultTrustIssuer,
        JwksFile = Empty(c["DELEGATION_JWKS_FILE"]),
        ModeSet = Empty(c["DELEGATION_MODE"]) is not null,
    };

    /// <summary>False when DELEGATION_MODE was not set; production refuses that (CXR-21).</summary>
    public bool ModeSet { get; init; } = true;

    public const string DefaultTrustIssuer = "https://trust-authority.mandate.internal";

    /// <summary>DELEGATION_JWKS_FILE (contract section 11); preferred over DELEGATION_JWKS_URL.</summary>
    public string? JwksFile { get; init; }

    /// <summary>The iss every revocation list must carry (CXR-05).</summary>
    public string TrustIssuer { get; init; } = DefaultTrustIssuer;

    private static string? Empty(string? v) => string.IsNullOrWhiteSpace(v) ? null : v;

    /// <summary>Production start-up refuses insecure delegation settings (AGENTS.md invariant 6).</summary>
    public void Validate(IHostEnvironment env)
    {
        var relaxed = env.IsDevelopment() || env.IsEnvironment("Test");
        if (!ModeSet && !relaxed)
        {
            throw new InvalidOperationException("DELEGATION_MODE must be set (observe or enforce) outside Development"); // CXR-21
        }
        if (Mode == DelegationMode.Off && !relaxed)
        {
            throw new InvalidOperationException("DELEGATION_MODE=off is refused outside Development");
        }
        if (Mode != DelegationMode.Off && !relaxed && (TrustBundleFile is null || RevocationUrl is null))
        {
            throw new InvalidOperationException("DELEGATION_TRUST_BUNDLE_FILE and DELEGATION_REVOCATION_URL are required when DELEGATION_MODE is observe or enforce");
        }
        if (Mode != DelegationMode.Off && !relaxed && !RevocationUrl!.StartsWith("https://", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("DELEGATION_REVOCATION_URL must be https");
        }
        if (Mode != DelegationMode.Off && !relaxed && JwksUrl is not null && !JwksUrl.StartsWith("https://", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("DELEGATION_JWKS_URL must be https"); // CXR-11: the list keys must not travel in plaintext
        }
    }
}
