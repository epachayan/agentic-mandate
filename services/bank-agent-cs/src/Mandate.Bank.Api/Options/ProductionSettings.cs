using Npgsql;

namespace Mandate.Bank.Api;

/// <summary>Start-up refusals for the bank agent (AGENTS.md invariant 6, ADR D33). Outside Development and Test
/// the internal listener must be mTLS from SVID files, Postgres must verify the server certificate, NATS must be
/// TLS with credentials, identity and bank endpoints must be https, and settlement must have everything it needs,
/// so a misconfigured replica fails at start-up instead of serving in plaintext or silently not settling.</summary>
public static class ProductionSettings
{
    /// <summary>The ASP.NET environment names the bank agent accepts (rule R1).</summary>
    public static readonly string[] Environments = ["Production", "Staging", "Development", "Test"];

    /// <summary>True when <paramref name="environmentName"/> gets the production refusals: every accepted
    /// environment but Development and Test.</summary>
    public static bool IsStrict(string environmentName) =>
        !string.Equals(environmentName, "Development", StringComparison.OrdinalIgnoreCase)
        && !string.Equals(environmentName, "Test", StringComparison.OrdinalIgnoreCase);

    /// <summary>Throws <see cref="InvalidOperationException"/> listing every refused setting for serving.</summary>
    public static void Validate(BankOptions opts, IConfiguration config, IHostEnvironment env) =>
        Throw(Errors(opts, config.GetConnectionString("Bank"), env.EnvironmentName));

    /// <summary>Throws unless the migration command may run: it needs only the connection string, which must still
    /// verify the server outside Development and Test.</summary>
    public static void ValidateMigration(string? connectionString, string environmentName)
    {
        var errors = new List<string>();
        if (KnownEnvironment(errors, environmentName) && IsStrict(environmentName))
        {
            Postgres(errors, connectionString, environmentName);
        }
        else if (string.IsNullOrWhiteSpace(connectionString))
        {
            errors.Add("ConnectionStrings:Bank is required");
        }
        Throw(errors);
    }

    /// <summary>The refused settings for <paramref name="environmentName"/>; empty when start-up may continue.</summary>
    public static List<string> Errors(BankOptions opts, string? connectionString, string environmentName)
    {
        var errors = new List<string>();
        if (!KnownEnvironment(errors, environmentName))
        {
            return errors;
        }
        if (opts.SvidMode is not ("files" or "insecure-dev"))
        {
            errors.Add($"Bank:SvidMode must be files or insecure-dev, not '{opts.SvidMode}'");
        }
        if (string.IsNullOrWhiteSpace(opts.VrpResponseJwksFile) != string.IsNullOrWhiteSpace(opts.VrpResponseIssuer))
        {
            errors.Add("Bank:VrpResponseJwksFile and Bank:VrpResponseIssuer must be set together");
        }
        if (opts.VrpRequireSignedResponses && string.IsNullOrWhiteSpace(opts.VrpResponseJwksFile))
        {
            errors.Add("Bank:VrpRequireSignedResponses needs Bank:VrpResponseJwksFile");
        }
        if (opts.StatusReaderIds.Intersect([.. opts.AllowedCallerIds, .. opts.EvidenceOperatorIds], StringComparer.Ordinal).Any() ||
            opts.StatusReaderAgents.Intersect([.. opts.AllowedAgents, .. opts.EvidenceAgents], StringComparer.Ordinal).Any())
        {
            errors.Add("Bank:StatusReaderIds and Bank:StatusReaderAgents may not name an agent or an operator (ADR D39)");
        }
        if (!IsStrict(environmentName))
        {
            return errors;
        }
        var where = environmentName;
        if (opts.SvidMode != "files")
        {
            errors.Add($"Bank:SvidMode must be files in {where} (mTLS on the internal listener)");
        }
        Https(errors, "Bank:InternalUrl", opts.InternalUrl, where);
        Https(errors, "Bank:Issuer", opts.Issuer, where);
        Https(errors, "Bank:GatewayJwksUrl", opts.GatewayJwksUrl, where);
        if (opts.MetadataAddress is not null)
        {
            Https(errors, "Bank:MetadataAddress", opts.MetadataAddress, where);
        }
        Postgres(errors, connectionString, where);
        Nats(errors, opts, where);
        Settlement(errors, opts, where);
        if (string.IsNullOrWhiteSpace(opts.ExpectedPolicyHash) || opts.ExpectedOpaVersion != "1.10.1" ||
            string.IsNullOrWhiteSpace(opts.PolicyInventoryFile))
            errors.Add($"Bank:ExpectedPolicyHash, ExpectedOpaVersion=1.10.1 and PolicyInventoryFile are required in {where}");
        return errors;
    }

    private static void Throw(List<string> errors)
    {
        if (errors.Count > 0)
        {
            throw new InvalidOperationException("refused start-up settings: " + string.Join("; ", errors));
        }
    }

    private static bool KnownEnvironment(List<string> errors, string environmentName)
    {
        if (Environments.Contains(environmentName, StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }
        errors.Add($"ASPNETCORE_ENVIRONMENT must be Production, Staging, Development or Test, not '{environmentName}'");
        return false;
    }

    private static void Https(List<string> errors, string name, string? value, string where)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || uri.Host.Length == 0)
        {
            errors.Add($"{name} must be an https:// URL in {where}, not '{value}'");
        }
    }

    private static void Postgres(List<string> errors, string? connectionString, string where)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            errors.Add($"ConnectionStrings:Bank is required in {where}");
            return;
        }
        SslMode mode;
        try
        {
            mode = new NpgsqlConnectionStringBuilder(connectionString).SslMode;
        }
        catch (ArgumentException)
        {
            errors.Add("ConnectionStrings:Bank is not a valid connection string");
            return;
        }
        if (mode is not (SslMode.VerifyFull or SslMode.VerifyCA))
        {
            errors.Add($"ConnectionStrings:Bank must set SSL Mode=VerifyFull (or VerifyCA) in {where}, not {mode}");
        }
    }

    private static void Nats(List<string> errors, BankOptions opts, string where)
    {
        var servers = opts.NatsUrl.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (servers.Length == 0)
        {
            errors.Add("Bank:NatsUrl is required");
        }
        foreach (var server in servers)
        {
            if (!Uri.TryCreate(server, UriKind.Absolute, out var uri) || uri.Scheme != "tls" || uri.Host.Length == 0)
            {
                errors.Add($"Bank:NatsUrl must use tls:// for every server in {where}, not '{server}'");
            }
        }
        if (string.IsNullOrWhiteSpace(opts.NatsCredsFile))
        {
            errors.Add($"Bank:NatsCredsFile is required in {where}");
        }
    }

    private static void Settlement(List<string> errors, BankOptions opts, string where)
    {
        if (string.IsNullOrWhiteSpace(opts.ReceiptSigningKeyFile))
        {
            errors.Add($"Bank:ReceiptSigningKeyFile is required in {where} (settlement signs receipts)");
        }
        if (opts.BankAdapter != "openbanking-vrp")
        {
            errors.Add($"Bank:BankAdapter must be openbanking-vrp in {where}, not '{opts.BankAdapter}'");
            return;
        }
        Https(errors, "Bank:VrpApiBase", opts.VrpApiBase, where);
        Https(errors, "Bank:VrpTokenEndpoint", opts.VrpTokenEndpoint, where);
        foreach (var (name, value) in new[]
        {
            ("Bank:VrpClientId", opts.VrpClientId), ("Bank:VrpTokenAudience", opts.VrpTokenAudience),
            ("Bank:VrpSigningKeyFile", opts.VrpSigningKeyFile), ("Bank:VrpSigningKeyId", opts.VrpSigningKeyId),
            ("Bank:VrpJwsIssuer", opts.VrpJwsIssuer),
        })
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                errors.Add($"{name} is required in {where} (settlement)");
            }
        }
    }
}
