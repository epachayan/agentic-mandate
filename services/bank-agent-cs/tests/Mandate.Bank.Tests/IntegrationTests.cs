using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Mandate.Bank.Api;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Npgsql;

namespace Mandate.Bank.Tests;

/// <summary>PostgresStore under the same scenarios as InMemoryStore. Needs MANDATE_TEST_PG (empty database).</summary>
public sealed class StoreContractTests
{
    internal static async Task<(PostgresStore Store, NpgsqlDataSource Db, string Schema)> Fresh()
    {
        var baseCs = Environment.GetEnvironmentVariable("MANDATE_TEST_PG")!;
        var schema = "t" + Guid.NewGuid().ToString("N")[..12];
        await using (var admin = NpgsqlDataSource.Create(baseCs))
        {
            await using var cmd = admin.CreateCommand($"CREATE SCHEMA {schema}");
            await cmd.ExecuteNonQueryAsync();
        }
        var db = new NpgsqlDataSourceBuilder(baseCs + ";Search Path=" + schema).Build();
        var store = new PostgresStore(db);
        await store.MigrateAsync(CancellationToken.None);
        await store.MigrateAsync(CancellationToken.None); // idempotent
        var seed = Fixtures.SeededStore();
        await store.UpsertAsync(seed.Payees.Values, seed.Mandates.Values, CancellationToken.None);
        return (store, db, schema);
    }

    [Test, RequiresEnv("MANDATE_TEST_PG")]
    public async Task Postgres_end_to_end_with_service_and_settlement()
    {
        var (store, db, _) = await Fresh();
        await using var _db = db;
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        var svc = new PaymentService(store, store, new RegoMirrorPolicy(), new FakeApprovals(), clock, NullLogger<PaymentService>.Instance);
        var intent = Fixtures.Intent();
        var approval = FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "pg1");

        var first = await svc.SubmitAsync(Fixtures.Caller, "run-pg:pay", "run-pg", intent, approval, CancellationToken.None);
        Assert.Equal(SubmitStatus.Accepted, first.Status, "accepted");
        var stored = await store.GetAsync(Fixtures.Subject, first.Payment!.Id, CancellationToken.None);
        Assert.Equal(first.Payment.DecisionEvidenceHash, stored!.DecisionEvidenceHash, "canonical acceptance record round-trip");
        Assert.Equal(first.Payment.DecisionEvidenceJson, stored.DecisionEvidenceJson, "exact record bytes round-trip");
        Assert.True(stored!.Creditor is not null && stored.InitiationJson is not null, "instruction snapshot round-trip");
        var seeded = Fixtures.SeededStore().Payees[(Fixtures.Subject, intent.PayeeId)];
        Assert.Equal(seeded.Identification, stored.Creditor!.Identification, "stored creditor is the payee accepted");
        var replay = await svc.SubmitAsync(Fixtures.Caller, "run-pg:pay", "run-pg", intent, approval, CancellationToken.None);
        Assert.True(replay.Status == SubmitStatus.Replayed && replay.Payment!.Id == first.Payment!.Id, "replay returns same payment");
        var conflict = await svc.SubmitAsync(Fixtures.Caller, "run-pg:pay", "run-pg", Fixtures.Intent("9.99"), approval, CancellationToken.None);
        Assert.Equal(SubmitStatus.Conflict, conflict.Status, "key reuse");
        var reused = await svc.SubmitAsync(Fixtures.Caller, "run-pg:pay2", "run-pg2", intent, approval, CancellationToken.None);
        Assert.True(reused.Decision!.Reasons.Contains("approval_already_used"), "approval jti unique in Postgres");

        var bank = new ScriptedBank();
        bank.Submits.Enqueue(_ => new BankResult(BankOutcome.Settled, "vrp-1", null));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var signer = new JwsReceiptSigner(key.ExportPkcs8PrivateKeyPem(), "https://bank-agent.mandate.internal");
        var proc = new SettlementProcessor(store, store, bank, signer, clock, new SettlementOptions(), NullLogger<SettlementProcessor>.Instance);
        var claims = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => proc.RunOnceAsync(10, CancellationToken.None)));
        Assert.Equal(1, claims.Sum(), "SKIP LOCKED: one worker claims it");
        var settled = await store.GetAsync(Fixtures.Subject, first.Payment!.Id, CancellationToken.None);
        Assert.True(settled!.Status == PaymentStatus.Settled && settled.Receipt is not null, "settled with receipt");
        Assert.Equal(stored.DecisionEvidenceHash, settled.DecisionEvidenceHash, "settlement did not replace acceptance evidence");
        Assert.Equal(1, await store.PriorSettledPaymentsAsync(Fixtures.Subject, "payee-bescom", CancellationToken.None), "prior payments");

        var outbox = await store.ClaimOutboxAsync(10, TimeSpan.FromSeconds(30), DateTimeOffset.UtcNow, CancellationToken.None);
        Assert.Equal(2, outbox.Count, "accepted + settled events");
        Assert.Equal(0, (await store.ClaimOutboxAsync(10, TimeSpan.FromSeconds(30), DateTimeOffset.UtcNow, CancellationToken.None)).Count, "leased");
        await store.MarkPublishedAsync(outbox.Select(o => o.Id).ToList(), CancellationToken.None);
        Assert.Equal(0, (await store.ClaimOutboxAsync(10, TimeSpan.FromSeconds(30), DateTimeOffset.UtcNow.AddMinutes(5), CancellationToken.None)).Count, "published stay published");
    }

    [Test, RequiresEnv("MANDATE_TEST_PG")]
    public async Task Postgres_rejects_a_late_old_writer_without_decision_evidence()
    {
        var (_, db, _) = await Fresh();
        await using var _db = db;
        await using var cmd = db.CreateCommand("""
            INSERT INTO payments (id, subject, client_reference, intent, intent_hash, amount_minor, currency, mandate_id, payee_id,
                end_to_end_id, status, next_attempt_at, created_at, updated_at, version)
            SELECT 'late-old-writer', m.subject, 'run', '{}', 'hash', 1, 'INR', m.mandate_id, 'payee-bescom',
                'e2e', 'accepted', now(), now(), now(), 0 FROM mandates m LIMIT 1
            """);
        var failure = await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteNonQueryAsync(), "new acceptance needs D36 evidence");
        Assert.Equal("payments_decision_evidence_required", failure.ConstraintName, "late writer blocked by migration 0005");
    }

    [Test, RequiresEnv("MANDATE_TEST_PG")]
    public async Task Postgres_keeps_an_unresolved_payment_until_the_bank_answers()
    {
        var (store, db, _) = await Fresh();
        await using var _db = db;
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        var svc = new PaymentService(store, store, new RegoMirrorPolicy(), new FakeApprovals(), clock, NullLogger<PaymentService>.Instance);
        var intent = Fixtures.Intent();
        var p = (await svc.SubmitAsync(Fixtures.Caller, "run-u:pay", "run-u", intent, FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "u1"), CancellationToken.None)).Payment!;
        async Task<Payment> Current() => (await store.GetAsync(p.Subject, p.Id, CancellationToken.None))!;
        async Task<string?> Violation(string sql)
        {
            await using var cmd = db.CreateCommand(sql);
            return (await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteNonQueryAsync(), sql)).ConstraintName;
        }

        var bank = new LossyBank(clock) { Reply = _ => new BankOutcomeUnknownException("reply lost") };
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var signer = new JwsReceiptSigner(key.ExportPkcs8PrivateKeyPem(), "https://bank-agent.mandate.internal");
        var proc = new SettlementProcessor(store, store, bank, signer, clock, new SettlementOptions { MaxUnknownOutcomeAttempts = 2 }, NullLogger<SettlementProcessor>.Instance);
        await proc.RunOnceAsync(10, CancellationToken.None);
        Assert.True((await Current()).FirstSentAt is not null, "first_sent_at stored");
        Assert.Equal("payments_failed_needs_proof", await Violation("UPDATE payments SET status = 'failed', receipt = 'x'"), "the database refuses an unproven failure");
        clock.Now = (await Current()).NextAttemptAt.AddSeconds(1);
        await proc.RunOnceAsync(10, CancellationToken.None);
        var open = await Current();
        Assert.True(open.Status == PaymentStatus.Unresolved && open.Receipt is not null, "unresolved with an interim receipt");
        Assert.Equal("payments_receipt_check", await Violation("UPDATE payments SET receipt = NULL"), "never without one");
        Assert.Equal(145_000L, await store.PeriodSpentAsync(p.Subject, "vrp-1", DateTimeOffset.MinValue, CancellationToken.None), "still reserved");
        clock.Now = open.FirstSentAt!.Value.AddHours(25);
        Assert.Equal(0, await proc.RunOnceAsync(10, CancellationToken.None), "not claimed without a bank payment id");

        var recon = new ReconciliationService(store, signer, clock, NullLogger<ReconciliationService>.Instance);
        var answers = await Task.WhenAll(Enumerable.Range(0, 4).Select(i => recon.RecordAsync(
            new ReconciliationRequest("svc-operator", p.Subject, p.Id, $"recon-pg-{i}", ReconciliationOutcome.NotFound, "CASE-1"), CancellationToken.None)));
        Assert.Equal(1, answers.Count(a => a.Status == ReconciliationStatus.Recorded), "one answer wins");
        var end = await Current();
        Assert.True(end.Status == PaymentStatus.Failed && end.ResolvedBy == "svc-operator" && end.BankReference == "CASE-1" && end.ResolutionKey is not null, "round trip");
    }

    [Test, RequiresEnv("MANDATE_TEST_PG")]
    public async Task Postgres_migration_treats_claimed_payments_as_possibly_sent()
    {
        var (store, db, _) = await Fresh();
        await using var _db = db;
        async Task Sql(string sql)
        {
            await using var cmd = db.CreateCommand(sql);
            await cmd.ExecuteNonQueryAsync();
        }
        // Back to the schema before 0004, with one payment of each kind.
        await Sql("""
            DROP TRIGGER payments_decision_evidence_required ON payments;
            DROP FUNCTION require_decision_evidence();
            ALTER TABLE payments DROP CONSTRAINT payments_decision_evidence_set;
            ALTER TABLE payments DROP COLUMN decision_evidence_version, DROP COLUMN decision_evidence_hash, DROP COLUMN decision_evidence_json;
            DELETE FROM schema_migrations WHERE version = '0005_decision_evidence';
            DELETE FROM schema_migrations WHERE version = '0004_payment_outcome';
            ALTER TABLE payments DROP CONSTRAINT payments_failed_needs_proof, DROP CONSTRAINT payments_receipt_check, DROP CONSTRAINT payments_status_check;
            ALTER TABLE payments DROP COLUMN first_sent_at, DROP COLUMN resolved_by, DROP COLUMN bank_reference, DROP COLUMN resolution_key;
            ALTER TABLE payments ADD CONSTRAINT payments_status_check CHECK (status IN ('accepted', 'submitted', 'settled', 'failed', 'rejected'));
            ALTER TABLE payments ADD CONSTRAINT payments_check CHECK ((status IN ('settled', 'failed', 'rejected')) = (receipt IS NOT NULL));
            INSERT INTO payments (id, subject, client_reference, intent, intent_hash, amount_minor, currency, mandate_id, payee_id, end_to_end_id,
                status, next_attempt_at, created_at, updated_at, receipt, version)
            SELECT v.id, m.subject, 'r', '{}', 'h', 1, 'INR', m.mandate_id, 'p', v.id, v.status, now(), now(), now(), v.receipt, v.version
            FROM mandates m, (VALUES ('fresh', 'accepted', NULL, 0), ('claimed', 'accepted', NULL, 1), ('sent', 'submitted', NULL, 2), ('old', 'failed', 'x', 9))
                AS v (id, status, receipt, version);
            """);
        await store.MigrateAsync(CancellationToken.None);
        await using var read = db.CreateCommand("SELECT string_agg(id, ',' ORDER BY id) FROM payments WHERE first_sent_at = created_at");
        Assert.Equal("claimed,sent", (string?)await read.ExecuteScalarAsync(), "only payments a worker has touched");
    }

    [Test, RequiresEnv("MANDATE_TEST_PG")]
    public async Task Postgres_mandate_change_between_evaluation_and_commit_is_not_accepted()
    {
        var (store, db, _) = await Fresh();
        await using var _db = db;
        var mirror = new RegoMirrorPolicy();
        var policy = new CallbackPolicy(async (input, ct) =>
        {
            var decision = await mirror.EvaluateAsync(input, ct);
            await store.UpsertAsync([], [Fixtures.SeededStore().Mandates.Values.Single() with { Status = "revoked" }], ct);
            return decision;
        });
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        var service = new PaymentService(store, store, policy, new FakeApprovals(), clock, NullLogger<PaymentService>.Instance);
        var intent = Fixtures.Intent();
        var result = await service.SubmitAsync(Fixtures.Caller, "run-pg-race:pay", "run-pg-race", intent,
            FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "pg-race"), CancellationToken.None);
        Assert.Equal(SubmitStatus.MandateUnavailable, result.Status, "commit-time mandate recheck");
    }

    [Test, RequiresEnv("MANDATE_TEST_PG")]
    public async Task Postgres_period_limit_holds_under_concurrency()
    {
        var (store, db, _) = await Fresh();
        await using var _db = db;
        var tight = Fixtures.SeededStore().Mandates.Values.First() with { PeriodLimitMinor = 1_000_000 };
        await store.UpsertAsync([], [tight], CancellationToken.None);
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        var svc = new PaymentService(store, store, new RegoMirrorPolicy(), new FakeApprovals(), clock, NullLogger<PaymentService>.Instance);
        var results = await Task.WhenAll(Enumerable.Range(0, 12).Select(i =>
        {
            var intent = Fixtures.Intent("3000.00") with { Reference = $"c{i}" };
            return svc.SubmitAsync(Fixtures.Caller, $"run-c{i}:pay", $"run-c{i}", intent, FakeApprovals.Make(Fixtures.Subject, intent.Hash(), $"c{i}"), CancellationToken.None);
        }));
        Assert.Equal(3, results.Count(r => r.Status == SubmitStatus.Accepted), "only 3 x 3000 fit in 10000");
        var spent = await store.PeriodSpentAsync(Fixtures.Subject, "vrp-1", DateTimeOffset.MinValue, CancellationToken.None);
        Assert.Equal(900_000L, spent, "spend");
    }
}

/// <summary>The real Rego policy through the real OPA server. Needs MANDATE_TEST_OPA_URL.</summary>
public sealed class OpaIntegrationTests
{
    [Test, RequiresEnv("MANDATE_TEST_OPA_URL")]
    public async Task Real_policy_agrees_with_service_expectations()
    {
        using var http = new HttpClient { BaseAddress = new Uri(Environment.GetEnvironmentVariable("MANDATE_TEST_OPA_URL")!) };
        var opa = new OpaPolicyEngine(http, NullLogger<OpaPolicyEngine>.Instance, TestPolicyRelease.Current());
        var store = Fixtures.SeededStore();
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        var svc = new PaymentService(store, store, opa, new FakeApprovals(), clock, NullLogger<PaymentService>.Instance);
        var intent = Fixtures.Intent();
        var e = await svc.EvaluateAsync(Fixtures.Caller, intent, null, CancellationToken.None);
        Assert.True(!e.Decision.Allow && e.Decision.RequireApproval && e.Decision.Reasons.SequenceEqual(["first_payment_to_payee"]), "first payment: " + string.Join(',', e.Decision.Reasons));
        e = await svc.EvaluateAsync(Fixtures.Caller, intent, FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "o1"), CancellationToken.None);
        Assert.True(e.Decision.Allow, "approved");
        e = await svc.EvaluateAsync(Fixtures.Caller, Fixtures.Intent(payee: "nope"), null, CancellationToken.None);
        Assert.True(!e.Decision.Allow && !e.Decision.RequireApproval && e.Decision.Reasons.Contains("payee_not_registered"), "hard deny");

        var mirror = new RegoMirrorPolicy();
        foreach (var amount in new[] { "0.01", "1999.99", "2000.00", "2000.01", "9999.99", "10000.00", "10000.01" })
        {
            foreach (var prior in new[] { 0, 3 })
            {
                foreach (var spent in new[] { 0L, 3_900_000L, 4_999_999L })
                {
                    var input = new PolicyInput(DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"), new("mandate-agent"), Fixtures.Subject, ["payments:initiate"],
                        new(Fixtures.Intent(amount).AmountMinor, "INR", "p"), new(true, "active", prior),
                        new("authorised", "INR", 1_000_000, 5_000_000, spent, null), new(false, false));
                    var real = await opa.EvaluateAsync(input, CancellationToken.None);
                    var fake = await mirror.EvaluateAsync(input, CancellationToken.None);
                    Assert.True(real.Allow == fake.Allow && real.RequireApproval == fake.RequireApproval && real.Reasons.SequenceEqual(fake.Reasons),
                        $"mirror drift at {amount}/{prior}/{spent}: opa={string.Join(',', real.Reasons)} mirror={string.Join(',', fake.Reasons)}");
                }
            }
        }
    }

    [Test, RequiresEnv("MANDATE_TEST_OPA_URL")]
    public async Task Policy_provenance_must_match_the_activated_bundle()
    {
        using var http = new HttpClient { BaseAddress = new Uri(Environment.GetEnvironmentVariable("MANDATE_TEST_OPA_URL")!) };
        var release = TestPolicyRelease.Current();
        var input = new PolicyInput("2026-11-07T10:00:00Z", new("mandate-agent"), Fixtures.Subject, ["payments:initiate"],
            new(100, "INR", "payee-bescom"), new(true, "active", 1), new("authorised", "INR", 1_000_000, 5_000_000, 0, null), new(false, false));
        async Task<PolicyDecision> Ask(PolicyRelease? pin) =>
            await new OpaPolicyEngine(http, NullLogger<OpaPolicyEngine>.Instance, pin).EvaluateAsync(input, CancellationToken.None);

        var pinned = await Ask(release);
        Assert.True(pinned.Allow && pinned.Trace!.PolicyHash == release.Hash, "the running OPA serves the committed release: " + string.Join(',', pinned.Reasons));
        var reported = JsonElement.Parse(pinned.Trace!.ProvenanceJson);
        Assert.Equal(release.Hash, reported.GetProperty("bundles").GetProperty("mandate").GetProperty("revision").GetString(), "OPA's own revision");
        Assert.Equal("1.10.1", reported.GetProperty("version").GetString(), "OPA's own version");
        foreach (var (pin, why) in new (PolicyRelease?, string)[] {
            (release with { Hash = "A" + release.Hash[1..] }, "another policy is pinned"),
            (release with { Version = "1.10.0" }, "another engine is pinned"), (null, "nothing is pinned") })
        {
            var refused = await Ask(pin);
            Assert.True(!refused.Allow && refused.Trace is null && refused.Reasons.SequenceEqual(["policy_provenance_invalid"]), why);
        }
    }

    [Test]
    public async Task Fails_closed_when_opa_is_down()
    {
        using var http = new HttpClient { BaseAddress = new Uri("http://127.0.0.1:1/") };
        var d = await new OpaPolicyEngine(http, NullLogger<OpaPolicyEngine>.Instance).EvaluateAsync(
            new PolicyInput("2026-01-01T00:00:00Z", new("mandate-agent"), "s", [], new(1, "INR", "p"), new(true, "active", 1),
                new("authorised", "INR", 1, 1, 0, null), new(false, false)), CancellationToken.None);
        Assert.True(!d.Allow && !d.RequireApproval && d.Reasons.SequenceEqual(["policy_unavailable"]), "fail closed");
    }
}

/// <summary>The HTTP surface, in process: real JwtBearer validation, real endpoints, in-memory store.</summary>
public sealed class ApiTests : IAsyncDisposable
{
    private readonly RSA _idp = RSA.Create(2048);
    private WebApplication? _app;
    private HttpClient? _http;
    private readonly InMemoryStore _store = Fixtures.SeededStore();

    private async Task<HttpClient> Start()
    {
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Test");
        Environment.SetEnvironmentVariable("Bank__Issuer", "https://idp.test/realms/mandate");
        Environment.SetEnvironmentVariable("Bank__GatewayJwksUrl", "https://gateway.test/.well-known/jwks.json");
        var key = new RsaSecurityKey(_idp) { KeyId = "idp" };
        _app = BankApp.Build([], b =>
        {
            b.WebHost.UseUrls("http://127.0.0.1:0");
            b.Services.AddSingleton<IPaymentStore>(_store);
            b.Services.AddSingleton<IRegistry>(_store);
            b.Services.AddSingleton<IPolicyEngine>(new RegoMirrorPolicy());
            b.Services.AddSingleton<IApprovalVerifier>(new FakeApprovals());
            b.Services.AddSingleton<IEventPublisher>(new DiscardPublisher());
            b.Services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o =>
            {
                o.ConfigurationManager = null; // no discovery fetch: validate against the test key only
                o.TokenValidationParameters.IssuerSigningKey = key;
            });
        });
        await _app.StartAsync();
        var addr = _app.Urls.First();
        _http = new HttpClient { BaseAddress = new Uri(addr) };
        return _http;
    }

    private string Token(string scope, string azp = "mandate-agent", string aud = "bank-agent") => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor {
        Issuer = "https://idp.test/realms/mandate",
        Audience = aud,
        Expires = DateTime.UtcNow.AddMinutes(5),
        Claims = new Dictionary<string, object> { ["sub"] = Fixtures.Subject, ["azp"] = azp, ["scope"] = scope },
        TokenType = "JWT",
        SigningCredentials = new SigningCredentials(new RsaSecurityKey(_idp) { KeyId = "idp" }, SecurityAlgorithms.RsaSha256),
    });

    private async Task<HttpResponseMessage> Post(HttpClient http, string path, string token, object body, string? key = null)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, path) { Content = JsonContent.Create(body) };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (key is not null)
        {
            req.Headers.Add("Idempotency-Key", key);
        }
        return await http.SendAsync(req);
    }

    [Test]
    public async Task Http_contract()
    {
        var http = await Start();
        var intent = Fixtures.Intent().ToMap();
        var pay = Token("payments:initiate");

        var noAuth = await http.PostAsJsonAsync("/v1/payments", new { intent });
        Assert.Equal(HttpStatusCode.Unauthorized, noAuth.StatusCode, "no token");
        Assert.Equal(HttpStatusCode.Forbidden, (await Post(http, "/v1/payments", Token("payees:read"), new { intent, client_reference = "run-1" }, "run-1:pay")).StatusCode, "wrong scope");
        Assert.Equal(HttpStatusCode.Unauthorized, (await Post(http, "/v1/payments", Token("payments:initiate", aud: "gateway"), new { intent, client_reference = "run-1" }, "run-1:pay")).StatusCode, "wrong audience");
        Assert.Equal(HttpStatusCode.Forbidden, (await Post(http, "/v1/payments", Token("payments:initiate", azp: "some-spa"), new { intent, client_reference = "run-1" }, "run-1:pay")).StatusCode, "non-agent client");

        var eval = await Post(http, "/v1/payments:evaluate", pay, new { intent });
        var ej = JsonElement.Parse(await eval.Content.ReadAsStringAsync());
        Assert.True(ej.GetProperty("require_approval").GetBoolean() && ej.GetProperty("payee").GetProperty("masked_account").GetString() == "XXXXXXXX1234", "evaluate");

        var needs = await Post(http, "/v1/payments", pay, new { intent, client_reference = "run-1" }, "run-1:pay");
        Assert.Equal(HttpStatusCode.Forbidden, needs.StatusCode, "approval required");
        var problem = JsonElement.Parse(await needs.Content.ReadAsStringAsync());
        Assert.Equal("https://errors.mandate.internal/approval_required", problem.GetProperty("type").GetString(), "problem type");
        Assert.True(problem.GetProperty("reasons").EnumerateArray().Any(r => r.GetString() == "first_payment_to_payee"), "reasons extension");

        var hash = Fixtures.Intent().Hash();
        var accepted = await Post(http, "/v1/payments", pay, new { intent, client_reference = "run-1", approval_assertion = FakeApprovals.Make(Fixtures.Subject, hash, "a1") }, "run-1:pay");
        Assert.Equal(HttpStatusCode.Accepted, accepted.StatusCode, "accepted");
        var pj = JsonElement.Parse(await accepted.Content.ReadAsStringAsync());
        Assert.Equal(hash, pj.GetProperty("intent_hash").GetString(), "intent hash echoed");
        var replay = await Post(http, "/v1/payments", pay, new { intent, client_reference = "run-1", approval_assertion = FakeApprovals.Make(Fixtures.Subject, hash, "a1") }, "run-1:pay");
        Assert.Equal(HttpStatusCode.OK, replay.StatusCode, "replay is 200");

        using var get = new HttpRequestMessage(HttpMethod.Get, "/v1/payments/" + pj.GetProperty("payment_id").GetString());
        get.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pay);
        Assert.Equal(HttpStatusCode.OK, (await http.SendAsync(get)).StatusCode, "get");

        var bad = await Post(http, "/v1/payments", pay, new { intent = new Dictionary<string, string>(intent) { ["account"] = "123" }, client_reference = "r" }, "run-9:pay");
        Assert.Equal(HttpStatusCode.UnprocessableEntity, bad.StatusCode, "extra intent member");
        var noKey = await Post(http, "/v1/payments", pay, new { intent, client_reference = "run-1" });
        Assert.Equal(HttpStatusCode.BadRequest, noKey.StatusCode, "missing idempotency key");

        using var payees = new HttpRequestMessage(HttpMethod.Get, "/v1/payees");
        payees.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token("payees:read"));
        var pl = JsonElement.Parse(await (await http.SendAsync(payees)).Content.ReadAsStringAsync()).GetProperty("payees");
        Assert.True(pl.GetArrayLength() == 1 && !pl[0].GetRawText().Contains("50100012341234"), "only active payees, never full account");
    }

    public async ValueTask DisposeAsync()
    {
        _http?.Dispose();
        if (_app is not null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }
        _idp.Dispose();
    }
}

public sealed class DiscardPublisher : IEventPublisher
{
    public Task PublishAsync(OutboxMessage message, CancellationToken ct) => Task.CompletedTask;
}
