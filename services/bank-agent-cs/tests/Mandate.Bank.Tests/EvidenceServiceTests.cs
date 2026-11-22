using System.Net;
using System.Text.Json;
using Mandate.Bank.Application;
using Mandate.Bank.Infrastructure;

namespace Mandate.Bank.Tests;

/// <summary>The evidence export use case (contracts/evidence.md) and the trust authority client it uses.</summary>
public sealed class EvidenceServiceTests
{
    private static readonly DateTimeOffset Start = new(2026, 11, 22, 10, 0, 0, TimeSpan.Zero);
    private static readonly JsonElement ProofWithInclusion = JsonDocument.Parse("""{"entries":[],"checkpoint":"x","inclusion":{"leaf_index":0}}""").RootElement;

    /// <summary>Answers with a scripted result and records what it was asked for.</summary>
    private sealed class FakeTrustAuthority(Func<AuditProofResult> answer) : ITrustAuthorityClient
    {
        public List<(IReadOnlyList<string> Serials, long Until)> Calls { get; } = [];

        public Task<AuditProofResult> GetAuditProofAsync(IReadOnlyList<string> serials, long until, CancellationToken ct)
        {
            Calls.Add((serials, until));
            return Task.FromResult(answer());
        }
    }

    private static async Task<(InMemoryStore Store, Mandate.Bank.Domain.Payment Payment)> Settled(AcceptedDelegation? verified = null)
    {
        var store = Fixtures.SeededStore();
        var (p, _) = await EvidenceTests.PayAndSettle(store, store, new ManualClock(Start), verified);
        return (store, p);
    }

    [Test]
    public async Task Ready_bundle_asks_for_the_payment_and_parent_serials_up_to_acceptance()
    {
        var (store, p) = await Settled();
        var trust = new FakeTrustAuthority(() => AuditProofResult.Of(ProofWithInclusion));
        var export = await new EvidenceService(store, trust).ExportAsync(Fixtures.Subject, p.Id, CancellationToken.None);
        Assert.Equal(EvidenceStatus.Ready, export.Status, "status");
        Assert.True(export.Payment!.Id == p.Id && export.Audit is { } a && a.TryGetProperty("inclusion", out _), "payment and proof");
        Assert.Equal(1, trust.Calls.Count, "one proof request");
        Assert.Equal("1f3a,2b4c", string.Join(",", trust.Calls[0].Serials), "payment serial, then its parent");
        Assert.Equal(p.CreatedAt.ToUnixTimeSeconds(), trust.Calls[0].Until, "complete up to acceptance");
        Assert.Equal(p.CreatedAt.ToUnixTimeSeconds(), export.AcceptedAt, "accepted_at");
    }

    [Test]
    public async Task Without_a_parent_only_the_payment_serial_is_asked_for()
    {
        var (store, p) = await Settled(new AcceptedDelegation("[\"leaf\",\"inter\"]", "spiffe://mandate.internal/ns/mandate/sa/orchestrator", "9c1d", null));
        var trust = new FakeTrustAuthority(() => AuditProofResult.Of(ProofWithInclusion));
        await new EvidenceService(store, trust).ExportAsync(Fixtures.Subject, p.Id, CancellationToken.None);
        Assert.Equal("9c1d", string.Join(",", trust.Calls[0].Serials), "one serial");
    }

    [Test]
    public async Task Unknown_payment_or_another_users_is_not_found()
    {
        var (store, p) = await Settled();
        var svc = new EvidenceService(store, new FakeTrustAuthority(() => AuditProofResult.Of(ProofWithInclusion)));
        Assert.Equal(EvidenceStatus.NotFound, (await svc.ExportAsync(Fixtures.Subject, "pay_missing", CancellationToken.None)).Status, "unknown id");
        Assert.Equal(EvidenceStatus.NotFound, (await svc.ExportAsync("someone-else", p.Id, CancellationToken.None)).Status, "another user");
    }

    [Test]
    public async Task A_payment_made_without_a_delegation_has_no_evidence()
    {
        var store = Fixtures.SeededStore();
        var clock = new ManualClock(Start);
        var payments = new PaymentService(store, store, new RegoMirrorPolicy(), new FakeApprovals(), clock,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<PaymentService>.Instance);
        var intent = Fixtures.Intent("10.00");
        var r = await payments.SubmitAsync(Fixtures.Caller, "run-nd:pay", "run-nd", intent, FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "nd1"),
            CancellationToken.None);
        var trust = new FakeTrustAuthority(() => AuditProofResult.Of(ProofWithInclusion));
        var export = await new EvidenceService(store, trust).ExportAsync(Fixtures.Subject, r.Payment!.Id, CancellationToken.None);
        Assert.Equal(EvidenceStatus.Unavailable, export.Status, "no delegation, not terminal");
        Assert.Equal(0, trust.Calls.Count, "the trust authority is not asked");
    }

    [Test]
    public async Task Without_a_trust_authority_the_export_is_unconfigured()
    {
        var (store, p) = await Settled();
        var export = await new EvidenceService(store, null).ExportAsync(Fixtures.Subject, p.Id, CancellationToken.None);
        Assert.Equal(EvidenceStatus.TrustAuthorityUnconfigured, export.Status, "status");
    }

    [Test]
    public async Task A_failed_or_incomplete_proof_is_unavailable()
    {
        var (store, p) = await Settled();
        var down = await new EvidenceService(store, new FakeTrustAuthority(() => AuditProofResult.Failed("trust authority answered 503")))
            .ExportAsync(Fixtures.Subject, p.Id, CancellationToken.None);
        Assert.True(down.Status == EvidenceStatus.AuditProofUnavailable && down.Detail == "trust authority answered 503", "trust authority down");
        var noInclusion = JsonDocument.Parse("""{"entries":[],"checkpoint":"x"}""").RootElement;
        var v1 = await new EvidenceService(store, new FakeTrustAuthority(() => AuditProofResult.Of(noInclusion)))
            .ExportAsync(Fixtures.Subject, p.Id, CancellationToken.None);
        Assert.True(v1.Status == EvidenceStatus.AuditProofUnavailable && v1.Detail == "the trust authority returned no inclusion proof",
            "a version 1 proof without inclusion");
    }

    /// <summary>Records the request and answers with a fixed status and body.</summary>
    private sealed class ScriptedHandler(HttpStatusCode status, string body) : HttpMessageHandler
    {
        public Uri? Requested { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requested = request.RequestUri;
            return Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body) });
        }
    }

    [Test]
    public async Task Client_asks_the_proof_route_and_maps_failures()
    {
        var ok = new ScriptedHandler(HttpStatusCode.OK, """{"inclusion":{}}""");
        var result = await new TrustAuthorityClient(new HttpClient(ok), new Uri("https://trust.example:8443/v1/revocations"))
            .GetAuditProofAsync(["1f3a", "2b4c"], 1795000000, CancellationToken.None);
        Assert.Equal("https://trust.example:8443/v1/audit/proof?serial=1f3a&serial=2b4c&until=1795000000", ok.Requested!.ToString(), "query");
        Assert.True(result.Proof is { } proof && proof.TryGetProperty("inclusion", out _), "proof returned");

        var refused = await new TrustAuthorityClient(new HttpClient(new ScriptedHandler(HttpStatusCode.NotFound, "{}")), new Uri("https://trust.example/"))
            .GetAuditProofAsync(["1f3a"], 1, CancellationToken.None);
        Assert.Equal("trust authority answered 404", refused.Failure, "non-success status");

        var garbled = await new TrustAuthorityClient(new HttpClient(new ScriptedHandler(HttpStatusCode.OK, "not json")), new Uri("https://trust.example/"))
            .GetAuditProofAsync(["1f3a"], 1, CancellationToken.None);
        Assert.True(garbled.Proof is null && garbled.Failure is { Length: > 0 }, "unreadable body");
    }
}
