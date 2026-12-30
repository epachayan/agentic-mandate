using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Mandate.Bank.Api;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Mandate.Bank.Tests;

/// <summary>Rollout modes, revocation cache, replay rule and start-up checks, on real golden-vector certificates.</summary>
public sealed class DelegationGateTests
{
    private sealed record Fixture(string Bundle, DateTimeOffset Now, string Peer, string Sub, Dictionary<string, JsonElement> Vectors);

    private static Fixture Load()
    {
        var doc = JsonElement.Parse(File.ReadAllText(Path.Combine(Paths.Contracts, "testdata", "delegation-vectors.json")));
        var vectors = doc.GetProperty("vectors").EnumerateArray().ToDictionary(v => v.GetProperty("id").GetString()!, v => v);
        var ok = vectors["accept_payment"];
        return new Fixture(doc.GetProperty("trust_bundle_pem").GetString()!, DateTimeOffset.FromUnixTimeSeconds(ok.GetProperty("now").GetInt64()),
            ok.GetProperty("peer_spiffe_id").GetString()!, ok.GetProperty("token_sub").GetString()!, vectors);
    }

    private static string Header(Fixture f, string id) => f.Vectors[id].GetProperty("header").GetString()!;

    private static DelegationRequest PayReq(Fixture f, string id = "accept_payment")
    {
        var p = f.Vectors[id].GetProperty("request").GetProperty("payment");
        return new DelegationRequest("payments:initiate", p.GetProperty("payee_id").GetString(), p.GetProperty("currency").GetString(), p.GetProperty("amount_minor").GetInt64());
    }

    /// <summary>A revocation cache loaded with a list signed by a key the test controls.</summary>
    private sealed class SignedLists
    {
        public readonly ECDsa Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public readonly RevocationCache Cache;

        public SignedLists(DateTimeOffset now)
        {
            Cache = new RevocationCache(new HttpClient(), new Uri("https://trust.test/v1/revocations"), new Uri("https://trust.test/jwks"),
                new ManualClock(now), NullLogger<RevocationCache>.Instance);
            var p = Key.ExportParameters(false);
            Cache.SetKeys(JsonSerializer.Serialize(new { keys = new[] { new { kty = "EC", crv = "P-256", kid = "t1", x = Base64Url.Encode(p.Q.X), y = Base64Url.Encode(p.Q.Y) } } }));
        }

        public string Sign(long number, DateTimeOffset issuedAt, string[]? serials = null, string kid = "t1", ECDsa? with = null)
        {
            var head = Base64Url.Encode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { alg = "ES256", typ = RevocationCache.Typ, kid })));
            var body = Base64Url.Encode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { iss = "t", number, issued_at = issuedAt.ToUnixTimeSeconds(), serials = serials ?? [] })));
            var sig = (with ?? Key).SignData(Encoding.ASCII.GetBytes(head + "." + body), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            return head + "." + body + "." + Base64Url.Encode(sig);
        }
    }

    private static DelegationGate Gate(Fixture f, DelegationMode mode, RevocationCache cache) =>
        new(mode, new DelegationVerifier(f.Bundle), cache, TimeSpan.FromSeconds(30), new ManualClock(f.Now), NullLogger<DelegationGate>.Instance);

    private static string RunSerial(Fixture f) => f.Vectors["r9_revoked_leaf"].GetProperty("revocation").GetProperty("serials")[0].GetString()!;

    [Test]
    public void Enforce_rejects_and_passes_the_right_things()
    {
        var f = Load();
        var lists = new SignedLists(f.Now);
        Assert.True(lists.Cache.Accept(lists.Sign(1, f.Now.AddSeconds(-5)), out var why), "fresh list: " + why);
        var g = Gate(f, DelegationMode.Enforce, lists.Cache);

        var ok = g.Check(Header(f, "accept_payment"), f.Peer, f.Sub, PayReq(f), authorize: false, allowExpiredForReplay: false);
        Assert.True(!ok.Reject && ok.Policy is { Mode: "enforce", Valid: true, Kind: "payment" } && ok.Policy.PayeeId == PayReq(f).PayeeId, "valid payment delegation");
        Assert.Equal("delegation_missing", g.Check(null, f.Peer, f.Sub, PayReq(f), false, false).RejectType, "missing");
        Assert.Equal("delegation_invalid", g.Check(Header(f, "accept_payment"), "spiffe://mandate.internal/ns/mandate/sa/gateway", f.Sub, PayReq(f), false, false).RejectType, "wrong peer");
        Assert.Equal("delegation_invalid", g.Check(Header(f, "accept_payment"), f.Peer, "someone-else", PayReq(f), false, false).RejectType, "wrong sub");
        Assert.Equal("delegation_invalid", g.Check(Header(f, "r4_tampered_claims"), f.Peer, f.Sub, new DelegationRequest("mail:read"), false, false).RejectType, "tampered");

        // R11 is left to policy on payment endpoints: a payee mismatch passes the gate as a valid delegation ...
        var other = g.Check(Header(f, "accept_payment"), f.Peer, f.Sub, PayReq(f, "r11_other_payee"), authorize: false, allowExpiredForReplay: false);
        Assert.True(!other.Reject && other.Policy!.Valid, "R11 deferred to OPA");
        // ... but read endpoints decide it in code.
        Assert.Equal("delegation_invalid", g.Check(Header(f, "r11_scope_missing"), f.Peer, f.Sub, new DelegationRequest("mail:read"), authorize: true, allowExpiredForReplay: false).RejectType, "scope on reads");

        // Expired: rejected, except where a replay may still return its payment.
        Assert.Equal("delegation_invalid", g.Check(Header(f, "r3_expired_leaf"), f.Peer, f.Sub, new DelegationRequest("mail:read"), true, false).RejectType, "expired");
        var replay = g.Check(Header(f, "r3_expired_leaf"), f.Peer, f.Sub, new DelegationRequest("mail:read"), true, allowExpiredForReplay: true);
        Assert.True(!replay.Reject && replay.Policy is { Valid: false, Reason: "expired" }, "expired allowed for replay only, marked invalid for policy");
    }

    [Test]
    public void Revocation_list_and_events()
    {
        var f = Load();
        var lists = new SignedLists(f.Now);
        var g = Gate(f, DelegationMode.Enforce, lists.Cache);
        Assert.Equal("delegation_revoked", g.Check(Header(f, "accept_run"), f.Peer, f.Sub, new DelegationRequest("mail:read"), true, false).RejectType,
            "no list yet: fail closed (revocation_stale)");

        Assert.True(lists.Cache.Accept(lists.Sign(3, f.Now.AddSeconds(-5)), out _), "list 3");
        Assert.True(!g.Check(Header(f, "accept_run"), f.Peer, f.Sub, new DelegationRequest("mail:read"), true, false).Reject, "fresh, not revoked");

        lists.Cache.AddFromEvent([RunSerial(f)], 4); // event arrives before the next list
        Assert.Equal("delegation_revoked", g.Check(Header(f, "accept_payment"), f.Peer, f.Sub, PayReq(f), false, false).RejectType, "event revokes the parent at once");
        Assert.True(lists.Cache.Accept(lists.Sign(4, f.Now.AddSeconds(-2), [RunSerial(f)]), out _), "list 4");
        Assert.True(lists.Cache.Snapshot().Serials.Contains(RunSerial(f)), "list now carries it");

        Assert.True(!lists.Cache.Accept(lists.Sign(2, f.Now), out var older) && older.Contains("older"), "older list number ignored");
        using var forger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.True(!lists.Cache.Accept(lists.Sign(9, f.Now, [], with: forger), out var bad) && bad == "bad signature", "forged list");
        Assert.True(!lists.Cache.Accept(lists.Sign(9, f.Now, [], kid: "nope"), out var kid) && kid == "unknown kid", "unknown key");
        Assert.True(lists.Cache.Number == 4, "number unchanged by rejected lists");

        var stale = new SignedLists(f.Now);
        Assert.True(stale.Cache.Accept(stale.Sign(1, f.Now.AddSeconds(-31)), out _), "old list");
        Assert.Equal("delegation_revoked", Gate(f, DelegationMode.Enforce, stale.Cache).Check(Header(f, "accept_run"), f.Peer, f.Sub, new DelegationRequest("mail:read"), true, false).RejectType,
            "list older than the staleness bound fails closed");
    }

    [Test]
    public void Observe_never_rejects_and_off_does_nothing()
    {
        var f = Load();
        var lists = new SignedLists(f.Now);
        var observe = Gate(f, DelegationMode.Observe, lists.Cache); // no list at all: stale
        foreach (var (header, peer) in new[] { ((string?)null, f.Peer), (Header(f, "accept_payment"), "spiffe://x/y"), (Header(f, "r4_tampered_claims"), f.Peer) })
        {
            var o = observe.Check(header, peer, f.Sub, PayReq(f), false, false);
            Assert.True(!o.Reject && o.Policy!.Mode == "observe", "observe never rejects");
        }
        var off = Gate(f, DelegationMode.Off, lists.Cache).Check(null, null, f.Sub, PayReq(f), false, false);
        Assert.True(!off.Reject && off.Policy is null, "off: no delegation in the policy input");
        Assert.Throws<InvalidOperationException>(() => DelegationGate.ParseMode("maybe"), "unknown mode");
    }

    [Test]
    public async Task Replay_after_expiry_returns_the_payment_and_new_requests_are_denied()
    {
        var store = Fixtures.SeededStore(priorPayments: 3);
        var svc = new PaymentService(store, store, new RegoMirrorPolicy(), new FakeApprovals(), new ManualClock(DateTimeOffset.UtcNow), NullLogger<PaymentService>.Instance);
        var intent = Fixtures.Intent();
        var valid = new PolicyDelegation("enforce", true, true, false, null, "payment", ["payments:initiate"], intent.PayeeId, intent.Currency, intent.AmountMinor);
        var first = await svc.SubmitAsync(Fixtures.Caller, "run-x:payment", "run-x", intent, FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "apv-1"), CancellationToken.None, valid);
        Assert.Equal(SubmitStatus.Accepted, first.Status, "first submit");
        var expired = valid with { Valid = false, Reason = "expired", Kind = null, Scopes = [], PayeeId = null, Currency = null, MaxAmountMinor = 0 };
        var again = await svc.SubmitAsync(Fixtures.Caller, "run-x:payment", "run-x", intent, FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "apv-2"), CancellationToken.None, expired);
        Assert.True(again.Status == SubmitStatus.Replayed && again.Payment!.Id == first.Payment!.Id, "replay with an expired delegation returns the same payment");
        var fresh = await svc.SubmitAsync(Fixtures.Caller, "run-y:payment", "run-y", intent, FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "apv-3"), CancellationToken.None, expired);
        Assert.True(fresh.Status == SubmitStatus.Denied && fresh.Decision!.Reasons.Contains("delegation_invalid"), "a new payment with it is denied");
        var otherPayee = await svc.SubmitAsync(Fixtures.Caller, "run-z:payment", "run-z", intent, FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "apv-4"), CancellationToken.None, valid with { PayeeId = "payee-other" });
        Assert.True(otherPayee.Status == SubmitStatus.Denied && otherPayee.Decision!.Reasons.Contains("payee_mismatch_delegation") && !otherPayee.Decision.RequireApproval,
            "payee mismatch is a hard deny");
        var observed = await svc.SubmitAsync(Fixtures.Caller, "run-o:payment", "run-o", intent, FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "apv-5"), CancellationToken.None,
            valid with { Mode = "observe", PayeeId = "payee-other" });
        Assert.Equal(SubmitStatus.Accepted, observed.Status, "observe: the same mismatch changes nothing");
    }

    [Test]
    public void Production_refuses_off_and_missing_settings()
    {
        var prod = new FakeEnv("Production");
        var none = new DelegationOptions(DelegationMode.Off, null, null, null, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30), []);
        Assert.Throws<InvalidOperationException>(() => none.Validate(prod), "off in production");
        Assert.Throws<InvalidOperationException>(() => (none with { Mode = DelegationMode.Enforce }).Validate(prod), "enforce without bundle and list");
        Assert.Throws<InvalidOperationException>(() => (none with { Mode = DelegationMode.Enforce, TrustBundleFile = "b.pem", RevocationUrl = "http://trust/v1/revocations" }).Validate(prod), "plaintext list URL");
        (none with { Mode = DelegationMode.Enforce, TrustBundleFile = "b.pem", RevocationUrl = "https://trust/v1/revocations" }).Validate(prod);
        none.Validate(new FakeEnv("Development"));
    }

    /// <summary>The real policy agrees with the mirror on delegation inputs (boundary cases).</summary>
    [Test]
    [RequiresEnv("MANDATE_TEST_OPA_URL")]
    public async Task Real_policy_agrees_with_mirror_on_delegation()
    {
        using var http = new HttpClient { BaseAddress = new Uri(Environment.GetEnvironmentVariable("MANDATE_TEST_OPA_URL")!) };
        var opa = new OpaPolicyEngine(http, NullLogger<OpaPolicyEngine>.Instance, TestPolicyRelease.Current());
        var mirror = new RegoMirrorPolicy();
        var good = new PolicyDelegation("enforce", true, true, false, null, "payment", ["payments:initiate"], "p", "INR", 145000);
        var cases = new (string Name, PolicyDelegation? D)[]
        {
            ("none", null), ("valid", good), ("at ceiling", good with { MaxAmountMinor = 145000 }), ("one below", good with { MaxAmountMinor = 144999 }),
            ("payee", good with { PayeeId = "q" }), ("currency", good with { Currency = "USD" }), ("run kind", good with { Kind = "run" }),
            ("no scope", good with { Scopes = ["payees:read"] }), ("missing", good with { Present = false, Valid = false }),
            ("invalid", good with { Valid = false }), ("revoked", good with { Valid = false, Revoked = true }), ("observe bad", good with { Mode = "observe", PayeeId = "q" }),
        };
        foreach (var (name, d) in cases)
        {
            var input = new PolicyInput("2026-11-07T10:00:00Z", new("mandate-agent"), Fixtures.Subject, ["payments:initiate"], new(145000, "INR", "p"),
                new(true, "active", 4), new("authorised", "INR", 1_000_000, 5_000_000, 0, null), new(false, false)) { Delegation = d };
            var real = await opa.EvaluateAsync(input, CancellationToken.None);
            var fake = await mirror.EvaluateAsync(input, CancellationToken.None);
            Assert.True(real.Allow == fake.Allow && real.RequireApproval == fake.RequireApproval && real.Reasons.SequenceEqual(fake.Reasons),
                $"mirror drift on {name}: opa={string.Join(',', real.Reasons)} mirror={string.Join(',', fake.Reasons)}");
        }
    }

    /// <summary>Enforce mode over HTTP: no header, no payment; the store is not consulted.</summary>
    [Test]
    public async Task Enforce_over_http_rejects_before_the_store()
    {
        var f = Load();
        using var idp = RSA.Create(2048);
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Test");
        Environment.SetEnvironmentVariable("Bank__Issuer", "https://idp.test/realms/mandate");
        Environment.SetEnvironmentVariable("Bank__GatewayJwksUrl", "https://gateway.test/.well-known/jwks.json");
        var store = new CountingStore(Fixtures.SeededStore());
        var lists = new SignedLists(DateTimeOffset.UtcNow);
        var key = new RsaSecurityKey(idp) { KeyId = "idp" };
        await using var app = BankApp.Build([], b =>
        {
            b.WebHost.UseUrls("http://127.0.0.1:0");
            b.Services.AddSingleton<IPaymentStore>(store);
            b.Services.AddSingleton<IRegistry>(store);
            b.Services.AddSingleton<IPolicyEngine>(new RegoMirrorPolicy());
            b.Services.AddSingleton<IApprovalVerifier>(new FakeApprovals());
            b.Services.AddSingleton<IEventPublisher>(new DiscardPublisher());
            b.Services.AddSingleton(new DelegationGate(DelegationMode.Enforce, new DelegationVerifier(f.Bundle), lists.Cache, TimeSpan.FromSeconds(30),
                TimeProvider.System, NullLogger<DelegationGate>.Instance));
            b.Services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o =>
            {
                o.ConfigurationManager = null;
                o.TokenValidationParameters.IssuerSigningKey = key;
            });
        });
        await app.StartAsync();
        using var http = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
        var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor {
            Issuer = "https://idp.test/realms/mandate",
            Audience = "bank-agent",
            Expires = DateTime.UtcNow.AddMinutes(5),
            Claims = new Dictionary<string, object> { ["sub"] = Fixtures.Subject, ["azp"] = "mandate-agent", ["scope"] = "payments:initiate payees:read" },
            TokenType = "JWT",
            SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.RsaSha256),
        });
        using var req = new HttpRequestMessage(HttpMethod.Post, "/v1/payments") { Content = JsonContent.Create(new { intent = Fixtures.Intent().ToMap(), client_reference = "run-1" }) };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        req.Headers.Add("Idempotency-Key", "run-1:payment");
        var resp = await http.SendAsync(req);
        var body = JsonElement.Parse(await resp.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode, "no delegation in enforce");
        Assert.True(body.GetProperty("reasons")[0].GetString() == "delegation_missing", "reason");
        using var payees = new HttpRequestMessage(HttpMethod.Get, "/v1/payees");
        payees.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        payees.Headers.Add(DelegationVerifier.HeaderName, Header(f, "accept_run")); // valid chain, but no mTLS peer here
        Assert.Equal(HttpStatusCode.Forbidden, (await http.SendAsync(payees)).StatusCode, "a delegation without its mTLS peer is refused");
        Assert.Equal(0, store.Touches, "the store is not touched by rejected requests");
        await app.StopAsync();
    }

    private sealed class FakeEnv(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "test";
        public string ContentRootPath { get; set; } = ".";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }
}

/// <summary>Counts every store call, to prove rejected requests never reach it.</summary>
public sealed class CountingStore(InMemoryStore inner) : IPaymentStore, IRegistry
{
    public int Touches { get; private set; }

    private T Touch<T>(T value)
    {
        Touches++;
        return value;
    }

    public Task<IdempotencyRecord?> FindIdempotencyAsync(string subject, string key, CancellationToken ct) => Touch(inner.FindIdempotencyAsync(subject, key, ct));
    public Task<CreateOutcome> CreateAcceptedAsync(NewPayment req, CancellationToken ct) => Touch(inner.CreateAcceptedAsync(req, ct));
    public Task<Payment?> GetAsync(string subject, string paymentId, CancellationToken ct) => Touch(inner.GetAsync(subject, paymentId, ct));
    public Task<IReadOnlyList<Payment>> ListRecentAsync(string subject, int limit, CancellationToken ct) => Touch(inner.ListRecentAsync(subject, limit, ct));
    public Task<long> PeriodSpentAsync(string subject, string mandateId, DateTimeOffset periodStart, CancellationToken ct) => Touch(inner.PeriodSpentAsync(subject, mandateId, periodStart, ct));
    public Task<int> PriorSettledPaymentsAsync(string subject, string payeeId, CancellationToken ct) => Touch(inner.PriorSettledPaymentsAsync(subject, payeeId, ct));
    public Task<Payee?> GetPayeeAsync(string subject, string payeeId, CancellationToken ct) => Touch(inner.GetPayeeAsync(subject, payeeId, ct));
    public Task<IReadOnlyList<Payee>> ListPayeesAsync(string subject, CancellationToken ct) => Touch(inner.ListPayeesAsync(subject, ct));
    public Task<MandateConsent?> GetMandateAsync(string subject, string mandateId, CancellationToken ct) => Touch(inner.GetMandateAsync(subject, mandateId, ct));
    public Task<IReadOnlyList<MandateConsent>> ListMandatesAsync(string subject, CancellationToken ct) => Touch(inner.ListMandatesAsync(subject, ct));
    public Task<IReadOnlyList<Payment>> ClaimDueAsync(int limit, TimeSpan lease, DateTimeOffset now, CancellationToken ct) => inner.ClaimDueAsync(limit, lease, now, ct);
    public Task<bool> UpdateAsync(Payment p, long expectedVersion, OutboxMessage? evt, CancellationToken ct) => inner.UpdateAsync(p, expectedVersion, evt, ct);
    public Task<IReadOnlyList<OutboxMessage>> ClaimOutboxAsync(int limit, TimeSpan lease, DateTimeOffset now, CancellationToken ct) => inner.ClaimOutboxAsync(limit, lease, now, ct);
    public Task MarkPublishedAsync(IReadOnlyList<long> ids, CancellationToken ct) => inner.MarkPublishedAsync(ids, ct);
}
