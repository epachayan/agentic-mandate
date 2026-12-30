using System.Security.Cryptography;
using System.Text.Json;
using Mandate.Bank.Application;
using Mandate.Bank.Infrastructure;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.IdentityModel.Tokens;
using Npgsql;
using NATS.Client.Core;
using NATS.Client.JetStream;
#if OTEL_SDK
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
#endif

namespace Mandate.Bank.Api;

/// <summary>Builds the bank-agent host. Tests call <see cref="Build"/> with replacement services.</summary>
public static class BankApp
{
    internal static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    public static WebApplication Build(string[] args, Action<WebApplicationBuilder>? overrides = null)
    {
        var builder = WebApplication.CreateSlimBuilder(args);
        builder.Configuration.AddEnvironmentVariables();
        var opts = builder.Configuration.GetSection("Bank").Get<BankOptions>() ?? new BankOptions();
        builder.Services.AddSingleton(opts);
        ProductionSettings.Validate(opts, builder.Configuration, builder.Environment);
        if (ProductionSettings.IsStrict(builder.Environment.EnvironmentName))
            PolicyRelease.Load(opts.ExpectedPolicyHash, opts.ExpectedOpaVersion, opts.PolicyInventoryFile);
        var delegation = DelegationOptions.From(builder.Configuration);
        delegation.Validate(builder.Environment);
        builder.Services.AddSingleton(delegation);
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.ConfigureHttpJsonOptions(o =>
        {
            o.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower;
            o.SerializerOptions.DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull;
        });
        builder.Services.AddProblemDetails();
        builder.Logging.AddJsonConsole(o => o.IncludeScopes = true);

        ConfigureKestrel(builder, opts);
        ConfigureAuth(builder, opts);
        ConfigureServices(builder, opts, delegation);
        ConfigureTelemetry(builder);
        overrides?.Invoke(builder);

        var app = builder.Build();
        app.UseExceptionHandler();
        if (!app.Environment.IsEnvironment("Test"))
        {
            app.Use(InternalPortOnly.Middleware(new Uri(opts.InternalUrl).Port)); // tests bind one URL of their own
        }
        app.Use(StatusReaderOnly.Middleware(opts));
        app.UseAuthentication();
        app.UseAuthorization();
        Endpoints.Map(app);
        return app;
    }

    private static void ConfigureKestrel(WebApplicationBuilder builder, BankOptions opts)
    {
        if (builder.Environment.IsEnvironment("Test"))
        {
            return; // tests bind their own URLs
        }
        if (opts.SvidMode == "insecure-dev" && !builder.Environment.IsDevelopment())
        {
            throw new InvalidOperationException("Bank:SvidMode=insecure-dev is only allowed in Development");
        }
        SvidFiles? svid = null;
        if (opts.SvidMode == "files")
        {
            using var lf = LoggerFactory.Create(b => b.AddJsonConsole());
            svid = new SvidFiles(opts.SvidCertFile, opts.SvidKeyFile, opts.SvidBundleFile, lf.CreateLogger<SvidFiles>());
            builder.Services.AddSingleton(svid);
        }
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            k.Limits.MaxRequestBodySize = 64 * 1024;
            var health = new Uri(opts.HealthUrl);
            k.Listen(System.Net.IPAddress.Any, health.Port);
            var internalUri = new Uri(opts.InternalUrl);
            k.Listen(System.Net.IPAddress.Any, internalUri.Port, listen =>
            {
                if (svid is null)
                {
                    return; // insecure-dev: plain HTTP
                }
                listen.UseHttps(new HttpsConnectionAdapterOptions
                {
                    ServerCertificateSelector = (_, _) => svid.Current,
                    ClientCertificateMode = ClientCertificateMode.RequireCertificate,
                    ClientCertificateValidation = (cert, _, _) => svid.ValidatePeer(cert, [.. opts.AllowedCallerIds, .. opts.EvidenceOperatorIds, .. opts.StatusReaderIds], out _),
                    SslProtocols = System.Security.Authentication.SslProtocols.Tls13,
                });
            });
        });
    }

    private static void ConfigureAuth(WebApplicationBuilder builder, BankOptions opts)
    {
        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
        {
            o.Authority = opts.Issuer;
            if (opts.MetadataAddress is not null)
            {
                o.MetadataAddress = opts.MetadataAddress;
            }
            o.RequireHttpsMetadata = !builder.Environment.IsDevelopment() && !builder.Environment.IsEnvironment("Test");
            o.MapInboundClaims = false;
            o.TokenValidationParameters = new TokenValidationParameters
            {
                ValidIssuer = opts.Issuer,
                ValidAudience = opts.Audience,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256, SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.EcdsaSha256],
                ValidTypes = ["JWT", "at+jwt"],
                RequireExpirationTime = true,
                RequireSignedTokens = true,
                ClockSkew = TimeSpan.FromSeconds(30),
                NameClaimType = "sub",
            };
        });
        builder.Services.AddAuthorizationBuilder()
            .AddPolicy("payments", p => p.RequireAuthenticatedUser().RequireAssertion(c => HasScope(c.User, "payments:initiate")))
            .AddPolicy("payees", p => p.RequireAuthenticatedUser().RequireAssertion(c => HasScope(c.User, "payees:read")));
    }

    private static bool HasScope(System.Security.Claims.ClaimsPrincipal user, string scope) =>
        (user.FindFirst("scope")?.Value ?? "").Split(' ').Contains(scope, StringComparer.Ordinal);

    private static void ConfigureServices(WebApplicationBuilder builder, BankOptions opts, DelegationOptions delegation)
    {
        var s = builder.Services;
        AddPaymentStore(s, builder.Configuration);
        AddPolicy(s, opts);
        AddApprovals(s, opts);
        AddReceipts(s, opts);
        AddBankAdapter(s, opts);
        AddMessaging(s, opts);
        AddDelegation(s, delegation);
        AddPaymentServices(s);
    }

    /// <summary>Postgres for payments and the registry, when a connection string is set (tests supply their own).</summary>
    private static void AddPaymentStore(IServiceCollection s, IConfiguration config)
    {
        var cs = config.GetConnectionString("Bank");
        if (cs is not null)
        {
            s.AddSingleton(_ => new NpgsqlDataSourceBuilder(cs).Build());
            s.AddSingleton<PostgresStore>();
            s.AddSingleton<IPaymentStore>(sp => sp.GetRequiredService<PostgresStore>());
            s.AddSingleton<IRegistry>(sp => sp.GetRequiredService<PostgresStore>());
        }
    }

    /// <summary>The OPA policy engine beside the money (AGENTS.md invariant 3).</summary>
    private static void AddPolicy(IServiceCollection s, BankOptions opts)
    {
        s.AddHttpClient("opa", c => c.BaseAddress = new Uri(opts.OpaUrl));
        s.AddSingleton<IPolicyEngine>(sp => new OpaPolicyEngine(sp.GetRequiredService<IHttpClientFactory>().CreateClient("opa"),
            sp.GetRequiredService<ILogger<OpaPolicyEngine>>(),
            PolicyRelease.Load(opts.ExpectedPolicyHash, opts.ExpectedOpaVersion, opts.PolicyInventoryFile)));
    }

    /// <summary>Verification of gateway-signed approval assertions, with the gateway's JWKS over mTLS.</summary>
    private static void AddApprovals(IServiceCollection s, BankOptions opts)
    {
        s.AddHttpClient("gateway-jwks").ConfigurePrimaryHttpMessageHandler(sp =>
        {
            var svid = sp.GetService<SvidFiles>();
            return svid is null
                ? new SocketsHttpHandler()
                : new SocketsHttpHandler { SslOptions = svid.ClientOptions(opts.GatewayServerIds) };
        });
        s.AddSingleton(sp => new JwksCache(sp.GetRequiredService<IHttpClientFactory>().CreateClient("gateway-jwks"),
            new Uri(opts.GatewayJwksUrl), sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<ILogger<JwksCache>>()));
        s.AddSingleton<IApprovalVerifier>(sp => new JwtApprovalVerifier(sp.GetRequiredService<JwksCache>(), opts.ApprovalIssuer,
            opts.Audience, sp.GetRequiredService<TimeProvider>()));
    }

    /// <summary>The receipt signer, when a key file is configured.</summary>
    private static void AddReceipts(IServiceCollection s, BankOptions opts)
    {
        if (!string.IsNullOrEmpty(opts.ReceiptSigningKeyFile))
        {
            s.AddSingleton(_ => new JwsReceiptSigner(File.ReadAllText(opts.ReceiptSigningKeyFile), opts.ReceiptIssuer));
            s.AddSingleton<IReceiptSigner>(sp => sp.GetRequiredService<JwsReceiptSigner>());
        }
    }

    /// <summary>The Open Banking VRP adapter, when configured.</summary>
    private static void AddBankAdapter(IServiceCollection s, BankOptions opts)
    {
        if (opts.BankAdapter == "openbanking-vrp" && opts.VrpApiBase is not null)
        {
            s.AddHttpClient("vrp").ConfigurePrimaryHttpMessageHandler(() =>
            {
                var handler = new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) };
                if (opts.VrpTransportCertFile is not null)
                {
                    var pem = System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPemFile(opts.VrpTransportCertFile, opts.VrpTransportKeyFile);
                    handler.SslOptions.ClientCertificates = [System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(
                        pem.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pkcs12), null)];
                }
                return handler;
            }).ConfigureHttpClient(c => c.Timeout = TimeSpan.FromSeconds(20));
            // Read here, so that unusable keys stop start-up instead of the first settlement.
            var responses = string.IsNullOrWhiteSpace(opts.VrpResponseJwksFile)
                ? null
                : new BankResponseVerifier(File.ReadAllText(opts.VrpResponseJwksFile), opts.VrpResponseIssuer ?? "", VrpOptions.DefaultTrustAnchor);
            s.AddSingleton<IBankAdapter>(sp =>
            {
                var rsa = RSA.Create();
                rsa.ImportFromPem(File.ReadAllText(opts.VrpSigningKeyFile!));
                return new OpenBankingVrpAdapter(sp.GetRequiredService<IHttpClientFactory>().CreateClient("vrp"), new VrpOptions
                {
                    ApiBase = new Uri(opts.VrpApiBase.EndsWith('/') ? opts.VrpApiBase : opts.VrpApiBase + "/"),
                    TokenEndpoint = new Uri(opts.VrpTokenEndpoint!),
                    ClientId = opts.VrpClientId!,
                    TokenAudience = opts.VrpTokenAudience!,
                    SigningKeyId = opts.VrpSigningKeyId!,
                    JwsIssuer = opts.VrpJwsIssuer!,
                    FinancialId = opts.VrpFinancialId,
                    Responses = responses,
                    RequireSignedResponses = opts.VrpRequireSignedResponses,
                }, rsa, sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<ILogger<OpenBankingVrpAdapter>>());
            });
        }
    }

    /// <summary>NATS JetStream for payment events.</summary>
    private static void AddMessaging(IServiceCollection s, BankOptions opts)
    {
        s.AddSingleton(_ =>
        {
            var natsOpts = NatsOpts.Default with { Url = opts.NatsUrl, Name = "bank-agent" };
            if (opts.NatsCredsFile is not null)
            {
                natsOpts = natsOpts with { AuthOpts = NatsAuthOpts.Default with { CredsFile = opts.NatsCredsFile } };
            }
            return new NatsConnection(natsOpts);
        });
        s.AddSingleton<INatsJSContext>(sp => new NatsJSContext(sp.GetRequiredService<NatsConnection>()));
        s.AddSingleton<IEventPublisher, JetStreamPublisher>();
    }

    /// <summary>The delegation verifier, revocation cache and gate (contracts/delegation.md section 11), and the trust
    /// authority client the evidence export uses.</summary>
    private static void AddDelegation(IServiceCollection s, DelegationOptions d)
    {
        if (d.Mode != DelegationMode.Off && d.TrustBundleFile is not null && d.RevocationUrl is not null)
        {
            s.AddSingleton(_ => new DelegationVerifier(File.ReadAllText(d.TrustBundleFile)));
            s.AddHttpClient("trust-authority").ConfigurePrimaryHttpMessageHandler(sp =>
            {
                var svid = sp.GetService<SvidFiles>();
                return svid is null ? new SocketsHttpHandler() : new SocketsHttpHandler { SslOptions = svid.ClientOptions(d.TrustAuthorityIds) };
            }).ConfigureHttpClient(c => c.Timeout = TimeSpan.FromSeconds(5));
            s.AddSingleton(sp =>
            {
                var list = new Uri(d.RevocationUrl);
                var jwks = d.JwksUrl is not null ? new Uri(d.JwksUrl) : new Uri(list, "/.well-known/jwks.json");
                return new RevocationCache(sp.GetRequiredService<IHttpClientFactory>().CreateClient("trust-authority"), list, jwks,
                    sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<ILogger<RevocationCache>>()) { ExpectedIssuer = d.TrustIssuer, JwksFile = d.JwksFile };
            });
            s.AddHostedService<RevocationWorker>();
        }
        s.AddSingleton(sp => new DelegationGate(d.Mode, sp.GetService<DelegationVerifier>(), sp.GetService<RevocationCache>(), d.MaxStaleness,
            sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<ILogger<DelegationGate>>()));
        if (d.RevocationUrl is not null)
        {
            s.AddSingleton<ITrustAuthorityClient>(sp => new TrustAuthorityClient(
                sp.GetRequiredService<IHttpClientFactory>().CreateClient("trust-authority"), new Uri(d.RevocationUrl)));
        }
        s.AddSingleton(sp => new EvidenceService(sp.GetRequiredService<IPaymentStore>(), sp.GetService<ITrustAuthorityClient>()));
    }

    /// <summary>The payment and settlement use cases and their background workers.</summary>
    private static void AddPaymentServices(IServiceCollection s)
    {
        s.AddSingleton<PaymentService>();
        s.AddSingleton(new SettlementOptions());
        s.AddSingleton<SettlementProcessor>();
        s.AddSingleton<ReconciliationService>();
        s.AddSingleton<OutboxRelay>();
        s.AddHostedService<SettlementWorker>();
        s.AddHostedService<OutboxWorker>();
    }

    private static void ConfigureTelemetry(WebApplicationBuilder builder)
    {
#if OTEL_SDK
        if (!string.IsNullOrEmpty(builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]))
        {
            builder.Services.AddOpenTelemetry()
                .ConfigureResource(r => r.AddService("bank-agent"))
                .WithTracing(t => t.AddSource(BankTelemetry.Source.Name).AddAspNetCoreInstrumentation().AddHttpClientInstrumentation().AddOtlpExporter())
                .WithMetrics(m => m.AddMeter(BankTelemetry.Meter.Name).AddAspNetCoreInstrumentation().AddHttpClientInstrumentation().AddOtlpExporter());
        }
#else
        _ = builder; // offline build: System.Diagnostics instrumentation only, no exporter
#endif
    }
}
