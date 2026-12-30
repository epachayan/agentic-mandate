using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Mandate.Bank.Api;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Mandate.Bank.Tests;

/// <summary>ADR D39: the MCP server reads payment status with its own identity, client and scope, and can do nothing else.</summary>
public sealed class StatusReaderTests
{
    private const string Reader = "spiffe://mandate.internal/ns/mandate/sa/mcp-server";
    private const string Orchestrator = "spiffe://mandate.internal/ns/mandate/sa/orchestrator";
    private const string Operator = "spiffe://mandate.internal/ns/mandate/sa/trust-operator";
    private const string PeerHeader = "X-Test-Peer";

    /// <summary>Plain HTTP has no client certificate; this gives the connection the one the test names.</summary>
    private sealed class PeerFromHeader : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((ctx, go) =>
            {
                ctx.Connection.ClientCertificate = ctx.Request.Headers[PeerHeader].ToString() is { Length: > 0 } id ? Svid(id) : null;
                return go(ctx);
            });
            next(app);
        };
    }

    private static X509Certificate2 Svid(string id)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("O=SPIRE", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri(id));
        req.CertificateExtensions.Add(san.Build());
        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
    }

    private sealed class Bank : IAsyncDisposable
    {
        private readonly RSA _idp = RSA.Create(2048);
        private readonly WebApplication _app;
        private readonly HttpClient _http;
        public CountingStore Store { get; }

        private Bank(InMemoryStore inner)
        {
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Test");
            Environment.SetEnvironmentVariable("Bank__Issuer", "https://idp.test/realms/mandate");
            Environment.SetEnvironmentVariable("Bank__GatewayJwksUrl", "https://gateway.test/.well-known/jwks.json");
            Store = new CountingStore(inner);
            _app = BankApp.Build(["--Bank:StatusReaderIds:0=" + Reader], b =>
            {
                b.WebHost.UseUrls("http://127.0.0.1:0");
                b.Services.AddSingleton<IStartupFilter, PeerFromHeader>();
                b.Services.AddSingleton<IPaymentStore>(Store);
                b.Services.AddSingleton<IRegistry>(Store);
                b.Services.AddSingleton<IPolicyEngine>(new RegoMirrorPolicy());
                b.Services.AddSingleton<IApprovalVerifier>(new FakeApprovals());
                b.Services.AddSingleton<IEventPublisher>(new DiscardPublisher());
                b.Services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o =>
                {
                    o.ConfigurationManager = null;
                    o.TokenValidationParameters.IssuerSigningKey = new RsaSecurityKey(_idp) { KeyId = "idp" };
                });
            });
            _http = new HttpClient();
        }

        public static async Task<Bank> Start(InMemoryStore inner)
        {
            var bank = new Bank(inner);
            await bank._app.StartAsync();
            bank._http.BaseAddress = new Uri(bank._app.Urls.First());
            return bank;
        }

        public string Token(string azp = "mandate-mcp", string scope = "payments:read", string aud = "bank-agent", string sub = Fixtures.Subject) =>
            new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor {
                Issuer = "https://idp.test/realms/mandate",
                Audience = aud,
                Expires = DateTime.UtcNow.AddMinutes(5),
                Claims = new Dictionary<string, object> { ["sub"] = sub, ["azp"] = azp, ["scope"] = scope },
                TokenType = "JWT",
                SigningCredentials = new SigningCredentials(new RsaSecurityKey(_idp) { KeyId = "idp" }, SecurityAlgorithms.RsaSha256),
            });

        public async Task<(HttpStatusCode Status, string Body)> Call(string path, string token, string? peer = Reader, string method = "GET")
        {
            using var req = new HttpRequestMessage(new HttpMethod(method), path);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (peer is not null)
            {
                req.Headers.Add(PeerHeader, peer);
            }
            if (method == "POST")
            {
                req.Content = new StringContent("{}", System.Text.Encoding.UTF8, "application/json");
            }
            using var resp = await _http.SendAsync(req);
            return (resp.StatusCode, await resp.Content.ReadAsStringAsync());
        }

        public async ValueTask DisposeAsync()
        {
            _http.Dispose();
            await _app.StopAsync();
            await _app.DisposeAsync();
            _idp.Dispose();
        }
    }

    private static async Task<Payment> Pay(IPaymentStore store, IRegistry registry, ManualClock clock, string run, string subject = Fixtures.Subject)
    {
        var intent = Fixtures.Intent("10.00") with { Subject = subject };
        var svc = new PaymentService(store, registry, new RegoMirrorPolicy(), new FakeApprovals(), clock,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<PaymentService>.Instance);
        var caller = Fixtures.Caller with { Subject = subject };
        var result = await svc.SubmitAsync(caller, run + ":pay", run, intent, FakeApprovals.Make(subject, intent.Hash(), run), CancellationToken.None);
        Assert.Equal(SubmitStatus.Accepted, result.Status, "accepted: " + result.Detail);
        return result.Payment!;
    }

    private const string Neighbour = "9b0d3c7e-0000-4f1e-8a55-0c2d9e4b7a10";

    private static InMemoryStore TwoUsers()
    {
        var store = Fixtures.SeededStore();
        store.Payees[(Neighbour, "payee-bescom")] = store.Payees[(Fixtures.Subject, "payee-bescom")] with { Subject = Neighbour };
        store.Mandates[(Neighbour, "vrp-1")] = store.Mandates[(Fixtures.Subject, "vrp-1")] with { Subject = Neighbour };
        return store;
    }

    [Test]
    public async Task A_reader_sees_the_users_own_payments_and_no_sensitive_field()
    {
        var store = TwoUsers();
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        var mine = await Pay(store, store, clock, "run-mine");
        var theirs = await Pay(store, store, clock, "run-theirs", Neighbour);
        await using var bank = await Bank.Start(store);

        var one = await bank.Call("/v1/payment-status/" + mine.Id, bank.Token());
        Assert.Equal(HttpStatusCode.OK, one.Status, one.Body);
        var fields = JsonElement.Parse(one.Body);
        Assert.Equal("amount created_at currency payee_name payment_id status updated_at",
            string.Join(' ', fields.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal)), "exactly these fields");
        Assert.True(fields.GetProperty("payee_name").GetString() == "BESCOM" && fields.GetProperty("amount").GetString() == "10.00", one.Body);

        Assert.Equal(HttpStatusCode.NotFound, (await bank.Call("/v1/payment-status/" + theirs.Id, bank.Token())).Status, "another user's payment");
        var list = JsonElement.Parse((await bank.Call("/v1/payment-status", bank.Token())).Body).GetProperty("payments");
        Assert.True(list.GetArrayLength() == 1 && list[0].GetProperty("payment_id").GetString() == mine.Id, "own payments only");
    }

    [Test]
    public async Task Peer_client_scope_and_audience_are_each_required()
    {
        await using var bank = await Bank.Start(Fixtures.SeededStore());
        foreach (var path in new[] { "/v1/payment-status", "/v1/payment-status/pay_x" })
        {
            foreach (var (token, peer, why) in new[]
            {
                (bank.Token(), null, "no mTLS peer"),
                (bank.Token(), Orchestrator, "another workload"),
                (bank.Token(), Operator, "the operator"),
                (bank.Token(azp: "some-mcp-client"), Reader, "a token issued to another client"),
                (bank.Token(azp: "mandate-agent"), Reader, "the agent's token"),
                (bank.Token(scope: "payees:read"), Reader, "no payments:read"),
                (bank.Token(scope: "payments:readx"), Reader, "scope compared whole"),
                (bank.Token(sub: ""), Reader, "no user"),
            })
            {
                var r = await bank.Call(path, token, peer);
                Assert.True(r.Status == HttpStatusCode.Forbidden && r.Body.Contains("status_reader_only"), $"{path}, {why}: {r.Status} {r.Body}");
            }
            Assert.Equal(HttpStatusCode.Unauthorized, (await bank.Call(path, bank.Token(aud: "mandate-mcp"))).Status, "a client's token passed through");
        }
        Assert.Equal(0, bank.Store.Touches, "the store is not touched by refused reads");
    }

    [Test]
    public async Task The_reader_identity_opens_no_other_route_even_with_a_stolen_token()
    {
        await using var bank = await Bank.Start(Fixtures.SeededStore());
        var agent = bank.Token("mandate-agent", "payments:initiate payees:read payments:read");
        var op = bank.Token("mandate-operator", "evidence:read payments:reconcile");
        foreach (var (method, path, token) in new[]
        {
            ("POST", "/v1/payments", agent), ("POST", "/v1/payments:evaluate", agent), ("GET", "/v1/payments/pay_x", agent),
            ("GET", "/v1/payees", agent), ("GET", "/v1/mandates", agent), ("GET", "/v1/payment-statusx", agent),
            ("GET", "/v1/payments/pay_x/evidence?sub=u", op), ("POST", "/v1/payments/pay_x/reconciliation", op),
        })
        {
            var r = await bank.Call(path, token, Reader, method);
            Assert.True(r.Status == HttpStatusCode.Forbidden && r.Body.Contains("status_reader_only"), $"{method} {path}: {r.Status} {r.Body}");
        }
        Assert.Equal(0, bank.Store.Touches, "the store is not touched");
        Assert.Equal(HttpStatusCode.OK, (await bank.Call("/v1/payees", agent, Orchestrator)).Status, "other callers are not affected");
        // the read scope opens nothing for the agent either
        Assert.Equal(HttpStatusCode.Forbidden, (await bank.Call("/v1/payees", bank.Token("mandate-agent", "payments:read"), Orchestrator)).Status, "payments:read is not payees:read");
        Assert.Equal(HttpStatusCode.Forbidden, (await bank.Call("/v1/payments/pay_x", bank.Token("mandate-agent", "payments:read"), Orchestrator)).Status, "nor payments:initiate");
    }

    [Test]
    public void A_reader_may_not_also_be_an_agent_or_an_operator()
    {
        foreach (var (name, set) in new (string, Action<BankOptions>)[]
        {
            ("the orchestrator's identity", o => o.StatusReaderIds = [Orchestrator]),
            ("the operator's identity", o => o.StatusReaderIds = [Operator]),
            ("the agent client", o => o.StatusReaderAgents = ["mandate-agent"]),
            ("the operator client", o => o.StatusReaderAgents = ["mandate-operator"]),
        })
        {
            var opts = new BankOptions();
            set(opts);
            Assert.True(ProductionSettings.Errors(opts, null, "Development").Any(e => e.Contains("Bank:StatusReaderIds")), name);
        }
        Assert.Equal(0, ProductionSettings.Errors(new BankOptions { StatusReaderIds = [Reader] }, null, "Development").Count, "its own identity is fine");
    }

    private static async Task NewestFirst(IPaymentStore store, IRegistry registry)
    {
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        var ids = new List<string>();
        for (var i = 0; i < 4; i++)
        {
            clock.Now = clock.Now.AddSeconds(1);
            ids.Insert(0, (await Pay(store, registry, clock, "run-list-" + i)).Id);
        }
        var list = await store.ListRecentAsync(Fixtures.Subject, 3, CancellationToken.None);
        Assert.Equal(string.Join(' ', ids.Take(3)), string.Join(' ', list.Select(p => p.Id)), "the latest, newest first, up to the limit");
        Assert.Equal(0, (await store.ListRecentAsync(Neighbour, 3, CancellationToken.None)).Count, "another user's list");
    }

    [Test]
    public Task The_list_is_newest_first_and_bounded()
    {
        var store = Fixtures.SeededStore();
        return NewestFirst(store, store);
    }

    [Test, RequiresEnv("MANDATE_TEST_PG")]
    public async Task The_list_is_newest_first_and_bounded_in_postgres()
    {
        var (store, db, _) = await StoreContractTests.Fresh();
        await using var _db = db;
        await NewestFirst(store, store);
    }
}
