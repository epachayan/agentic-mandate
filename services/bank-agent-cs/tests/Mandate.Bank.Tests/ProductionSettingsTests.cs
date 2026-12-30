using Mandate.Bank.Api;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;

namespace Mandate.Bank.Tests;

/// <summary>Production start-up refusals for transport and settlement (AGENTS.md invariant 6, ADR D33).</summary>
public sealed class ProductionSettingsTests
{
    private const string SecureDb = "Host=db;Database=bank;Username=bank;SSL Mode=VerifyFull";

    private static BankOptions Secure() => new() {
        Issuer = "https://id/realms/mandate",
        GatewayJwksUrl = "https://gateway:8443/.well-known/jwks.json",
        ReceiptSigningKeyFile = "/secrets/receipt/key.pem",
        NatsUrl = "tls://nats:4222",
        NatsCredsFile = "/secrets/nats/bank.creds",
        VrpApiBase = "https://ob.bank.example/pisp/",
        VrpTokenEndpoint = "https://as.bank.example/token",
        VrpClientId = "client",
        VrpTokenAudience = "https://as.bank.example",
        VrpSigningKeyFile = "/secrets/obseal/key.pem",
        VrpSigningKeyId = "kid",
        VrpJwsIssuer = "org/software",
        ExpectedPolicyHash = "test-release-hash",
        ExpectedOpaVersion = "1.10.1",
        PolicyInventoryFile = "policy/release/inventory.json",
    };

    private static readonly (string Name, Action<BankOptions> Change, string? Db, string Want)[] Refusals =
    [
        ("workload-api SVIDs", o => o.SvidMode = "workload-api", SecureDb, "Bank:SvidMode must be files or insecure-dev"),
        ("insecure-dev SVIDs", o => o.SvidMode = "insecure-dev", SecureDb, "Bank:SvidMode must be files in"),
        ("plaintext internal listener", o => o.InternalUrl = "http://0.0.0.0:8443", SecureDb, "Bank:InternalUrl must be an https:// URL"),
        ("http issuer", o => o.Issuer = "http://id/realms/mandate", SecureDb, "Bank:Issuer must be an https:// URL"),
        ("http gateway jwks", o => o.GatewayJwksUrl = "http://gateway/.well-known/jwks.json", SecureDb, "Bank:GatewayJwksUrl must be an https:// URL"),
        ("http metadata", o => o.MetadataAddress = "http://id/.well-known/openid-configuration", SecureDb, "Bank:MetadataAddress must be an https:// URL"),
        ("no connection string", _ => { }, null, "ConnectionStrings:Bank is required"),
        ("ssl mode unset", _ => { }, "Host=db;Database=bank", "ConnectionStrings:Bank must set SSL Mode=VerifyFull"),
        ("ssl mode require", _ => { }, "Host=db;Database=bank;SSL Mode=Require", "ConnectionStrings:Bank must set SSL Mode=VerifyFull"),
        ("ssl mode disable", _ => { }, "Host=db;SslMode=Disable", "ConnectionStrings:Bank must set SSL Mode=VerifyFull"),
        ("bad connection string", _ => { }, "Host=db;NoSuchKeyword=1", "ConnectionStrings:Bank is not a valid connection string"),
        ("plaintext nats", o => o.NatsUrl = "nats://nats:4222", SecureDb, "Bank:NatsUrl must use tls://"),
        ("one plaintext nats", o => o.NatsUrl = "tls://a:4222,nats://b:4222", SecureDb, "Bank:NatsUrl must use tls://"),
        ("no nats creds", o => o.NatsCredsFile = null, SecureDb, "Bank:NatsCredsFile is required"),
        ("no receipt key", o => o.ReceiptSigningKeyFile = "", SecureDb, "Bank:ReceiptSigningKeyFile is required"),
        ("other adapter", o => o.BankAdapter = "none", SecureDb, "Bank:BankAdapter must be openbanking-vrp"),
        ("no vrp base", o => o.VrpApiBase = null, SecureDb, "Bank:VrpApiBase must be an https:// URL"),
        ("http vrp token", o => o.VrpTokenEndpoint = "http://as/token", SecureDb, "Bank:VrpTokenEndpoint must be an https:// URL"),
        ("no vrp signing key", o => o.VrpSigningKeyFile = " ", SecureDb, "Bank:VrpSigningKeyFile is required"),
        ("no policy hash", o => o.ExpectedPolicyHash = "", SecureDb, "Bank:ExpectedPolicyHash"),
        ("wrong OPA version", o => o.ExpectedOpaVersion = "0.1.0", SecureDb, "Bank:ExpectedPolicyHash"),
        ("no inventory", o => o.PolicyInventoryFile = "", SecureDb, "Bank:ExpectedPolicyHash"),
    ];

    [Test]
    public void Production_and_staging_refuse_each_insecure_setting()
    {
        foreach (var env in new[] { "Production", "Staging" })
        {
            Assert.Equal(0, ProductionSettings.Errors(Secure(), SecureDb, env).Count, $"{env}: secure settings load");
            foreach (var (name, change, db, want) in Refusals)
            {
                var opts = Secure();
                change(opts);
                var errors = ProductionSettings.Errors(opts, db, env);
                Assert.True(errors.Any(e => e.Contains(want, StringComparison.Ordinal)),
                    $"{env}/{name}: want an error containing '{want}', got [{string.Join("; ", errors)}]");
            }
        }
    }

    [Test]
    public void Development_and_test_allow_plaintext_transport()
    {
        foreach (var env in new[] { "Development", "Test" })
        {
            var opts = new BankOptions { SvidMode = "insecure-dev", NatsUrl = "nats://127.0.0.1:4222", InternalUrl = "http://127.0.0.1:8443" };
            Assert.Equal(0, ProductionSettings.Errors(opts, null, env).Count, $"{env}: dev settings load");
        }
        Assert.True(ProductionSettings.Errors(new BankOptions { SvidMode = "workload" }, null, "Development").Count == 1,
            "an unknown SvidMode is refused in every environment (it would serve plain HTTP)");
    }

    [Test]
    public void Unknown_environment_is_refused()
    {
        foreach (var env in new[] { "Prod", "", "Local", "Dev" })
        {
            var errors = ProductionSettings.Errors(Secure(), SecureDb, env);
            Assert.True(errors.Count == 1 && errors[0].StartsWith("ASPNETCORE_ENVIRONMENT must be", StringComparison.Ordinal), $"'{env}' refused");
        }
        Assert.Equal(0, ProductionSettings.Errors(Secure(), SecureDb, "production").Count, "environment names are case-insensitive, as in ASP.NET");
    }

    [Test]
    public void Validate_throws_with_every_refusal()
    {
        var opts = Secure();
        opts.NatsUrl = "nats://nats:4222";
        opts.ReceiptSigningKeyFile = "";
        var config = new ConfigurationBuilder().AddInMemoryCollection(
            [new KeyValuePair<string, string?>("ConnectionStrings:Bank", SecureDb)]).Build();
        var ex = Assert.Throws<InvalidOperationException>(() => ProductionSettings.Validate(opts, config, new HostEnv("Production")), "refused");
        Assert.True(ex.Message.Contains("Bank:NatsUrl", StringComparison.Ordinal) && ex.Message.Contains("Bank:ReceiptSigningKeyFile", StringComparison.Ordinal), ex.Message);
        ProductionSettings.Validate(opts, config, new HostEnv("Development"));
    }

    [Test]
    public void Migration_needs_only_a_verified_connection_string()
    {
        ProductionSettings.ValidateMigration(SecureDb, "Production");
        ProductionSettings.ValidateMigration("Host=db", "Development");
        Assert.Throws<InvalidOperationException>(() => ProductionSettings.ValidateMigration("Host=db;SSL Mode=Prefer", "Production"), "plaintext migration");
        Assert.Throws<InvalidOperationException>(() => ProductionSettings.ValidateMigration(null, "Staging"), "no connection string");
        Assert.Throws<InvalidOperationException>(() => ProductionSettings.ValidateMigration(null, "Development"), "no connection string in dev");
        Assert.Throws<InvalidOperationException>(() => ProductionSettings.ValidateMigration(SecureDb, "Prod"), "unknown environment");
    }

    [Test]
    public async Task V1_is_served_only_on_the_internal_port()
    {
        Assert.True(InternalPortOnly.Allows("/v1/payments", 8443, 8443), "internal port");
        Assert.True(!InternalPortOnly.Allows("/v1/payments", 8080, 8443), "health port");
        Assert.True(!InternalPortOnly.Allows("/V1/payments:evaluate", 8080, 8443), "case-insensitive, like routing");
        Assert.True(InternalPortOnly.Allows("/readyz", 8080, 8443), "health stays on the health port");
        Assert.True(InternalPortOnly.Allows("/v10", 8080, 8443), "a path segment, not a prefix");

        var middleware = InternalPortOnly.Middleware(8443);
        foreach (var (port, want, reached) in new[] { (8080, 404, false), (8443, 200, true) })
        {
            var ctx = new DefaultHttpContext();
            ctx.Request.Path = "/v1/payments";
            ctx.Request.Headers.Host = "bank-agent:8443"; // the Host header does not matter, only the local port
            ctx.Connection.LocalPort = port;
            var called = false;
            await middleware(ctx, _ =>
            {
                called = true;
                return Task.CompletedTask;
            });
            Assert.Equal(want, ctx.Response.StatusCode, $"port {port} status");
            Assert.Equal(reached, called, $"port {port} reaches the endpoint");
        }
    }

    private sealed class HostEnv(string name) : Microsoft.Extensions.Hosting.IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "bank";
        public string ContentRootPath { get; set; } = ".";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = new Microsoft.Extensions.FileProviders.NullFileProvider();
    }
}
