using System.Net;
using System.Text;
using System.Text.Json;
using Mandate.Bank.Api;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;

namespace Mandate.Bank.Tests;

/// <summary>Exact policy input, pinned provenance and acceptance evidence refusals (D36).</summary>
public sealed class DecisionEvidenceTests
{
    private static PolicyInput Input() => new("2026-11-07T10:00:00Z", new("mandate-agent"), Fixtures.Subject,
        ["payments:initiate"], new(100, "INR", "payee-bescom"), new(true, "active", 1),
        new("authorised", "INR", 1_000_000, 5_000_000, 0, null), new(false, false));

    [Test]
    public async Task Extraction_claim_is_only_on_submit_and_is_bounded()
    {
        var intent = PaymentIntentJson.Serialize(Fixtures.Intent());
        var claim = "{\"source\":\"orchestrator_claim\",\"availability\":\"unavailable\",\"reason\":\"not_supplied\"}";
        async Task<PaymentRequestBody> Read(string body, bool submit)
        {
            var ctx = new DefaultHttpContext();
            ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
            return await PaymentRequestReader.ReadAsync(ctx, submit, CancellationToken.None);
        }
        var body = "{\"intent\":" + intent + ",\"client_reference\":\"run-1\",\"extraction_claim\":" + claim + "}";
        var accepted = await Read(body, true);
        Assert.True(accepted.Error is null && accepted.ExtractionClaimJson == ExtractionClaim.NotSupplied, "submit accepts bounded claim");
        Assert.True((await Read(body, false)).Error is not null, "evaluate refuses claim");
        Assert.True((await Read(body.Replace("not_supplied", "invented", StringComparison.Ordinal), true)).Error is not null, "unknown reason refused");
        Assert.True((await Read(body[..^1] + ",\"extraction_claim\":" + claim + "}", true)).Error is not null, "duplicate refused");
    }

    [Test]
    public void Nested_canonical_json_rejects_duplicates_unsafe_numbers_and_invalid_unicode()
    {
        Assert.Equal("{\"a\":{\"b\":[true,2,null]},\"z\":1}", CanonicalJson.Encode("{\"z\":1,\"a\":{\"b\":[true,2,null]}}"), "nested sort");
        foreach (var input in new[] { "{\"x\":1,\"x\":2}", "{\"n\":1.5}", "{\"n\":9007199254740992}", "{\"s\":\"\\ud800\"}" })
        {
            Assert.Throws<JsonException>(() => CanonicalJson.Encode(input), input);
        }
    }

    [Test]
    public async Task Decision_input_canonical_bytes_are_the_sent_bytes()
    {
        // The offline verifier runs the same vectors (tools/test_build_policy_bundle.py).
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(Paths.Contracts, "testdata", "decision-canonical-vectors.json")));
        foreach (var v in doc.RootElement.GetProperty("valid").EnumerateArray())
        {
            var canonical = CanonicalJson.Encode(v.GetProperty("json").GetString()!);
            Assert.Equal(v.GetProperty("canonical").GetString(), canonical, v.GetProperty("name").GetString()!);
            Assert.Equal(v.GetProperty("sha256").GetString(), CanonicalJson.Hash(canonical), v.GetProperty("name").GetString()!);
        }
        foreach (var v in doc.RootElement.GetProperty("invalid").EnumerateArray())
        {
            Assert.Throws<JsonException>(() => CanonicalJson.Encode(v.GetProperty("json").GetString()!), v.GetProperty("name").GetString()!);
        }

        var sent = new List<string>();
        using var client = new HttpClient(new StubHandler(async request =>
        {
            sent.Add(Encoding.UTF8.GetString(await request.Content!.ReadAsByteArrayAsync()));
            return StubHandler.Json(HttpStatusCode.OK, Answer(TestPolicyRelease.Current()));
        })) { BaseAddress = new Uri("http://opa/") };
        var opa = new OpaPolicyEngine(client, NullLogger<OpaPolicyEngine>.Instance, TestPolicyRelease.Current());
        var decision = await opa.EvaluateAsync(Input() with { Subject = "\u0c95 <a>&\"+\"" }, CancellationToken.None);
        Assert.Equal("{\"input\":" + decision.Trace!.InputJson + "}", sent.Single(), "one request, and its input is the recorded text byte for byte");
        Assert.True(sent[0].Contains("\u0c95 <a>&\\\"+\\\"", StringComparison.Ordinal), "text is sent unescaped, as RFC 8785 writes it");
        Assert.True(!sent[0].Contains("valid_to", StringComparison.Ordinal), "an absent optional field is left out");

        var refused = await opa.EvaluateAsync(Input() with { Intent = new(CanonicalJson.MaxInteger + 1, "INR", "payee-bescom") }, CancellationToken.None);
        Assert.True(!refused.Allow && refused.Reasons.SequenceEqual(["policy_input_invalid"]) && sent.Count == 1, "an inexact number is refused, not sent");
    }

    private static string Answer(PolicyRelease release) =>
        "{\"result\":{\"allow\":true,\"require_approval\":false,\"reasons\":[]}," +
        "\"provenance\":{\"version\":\"1.10.1\",\"bundles\":{\"mandate\":{\"revision\":\"" + release.Hash + "\"}}}}";

    [Test]
    public async Task Pinned_response_keeps_exact_sent_input_and_bad_provenance_fails_closed()
    {
        var release = TestPolicyRelease.Current();
        var valid = "{\"result\":{\"allow\":true,\"require_approval\":false,\"reasons\":[]}," +
            "\"decision_id\":\"d1\",\"provenance\":{\"version\":\"1.10.1\",\"bundles\":{\"mandate\":{\"revision\":\"" + release.Hash + "\"}}}}";
        var seen = "";
        async Task<PolicyDecision> Ask(string response)
        {
            using var client = new HttpClient(new StubHandler(async request =>
            {
                seen = await request.Content!.ReadAsStringAsync();
                Assert.True(request.RequestUri!.PathAndQuery.EndsWith("/v1/data/mandate/payments/decision?provenance=true", StringComparison.Ordinal),
                    "same-response provenance query");
                return StubHandler.Json(HttpStatusCode.OK, response);
            })) { BaseAddress = new Uri("http://opa/") };
            return await new OpaPolicyEngine(client, NullLogger<OpaPolicyEngine>.Instance, release).EvaluateAsync(Input(), CancellationToken.None);
        }
        var accepted = await Ask(valid);
        Assert.True(accepted.Allow && accepted.Trace is not null, "valid pinned result");
        var sentInput = JsonDocument.Parse(seen).RootElement.GetProperty("input");
        Assert.Equal(accepted.Trace!.InputJson, CanonicalJson.Encode(sentInput), "stored input is the exact value sent");
        Assert.Equal(CanonicalJson.Hash(accepted.Trace.InputJson), accepted.Trace.InputHash, "input digest");
        Assert.Equal("d1", accepted.Trace.DecisionId, "returned decision id");
        foreach (var bad in new[] { valid.Replace("1.10.1", "1.10.0", StringComparison.Ordinal),
                                   valid.Replace(release.Hash, "A" + release.Hash[1..], StringComparison.Ordinal),
                                   valid.Replace("\"mandate\":", "\"extra\":{},\"mandate\":", StringComparison.Ordinal),
                                   valid.Replace("\"provenance\"", "\"missing\"", StringComparison.Ordinal) })
        {
            var refused = await Ask(bad);
            Assert.True(!refused.Allow && refused.Trace is null && refused.Reasons.SequenceEqual(["policy_provenance_invalid"]),
                "changed or missing provenance fails closed");
        }
    }

    [Test]
    public async Task Submit_refuses_an_allow_without_trace_before_reservation()
    {
        var store = Fixtures.SeededStore();
        var policy = new CallbackPolicy((_, _) => Task.FromResult(new PolicyDecision(true, false, [])));
        var svc = new PaymentService(store, store, policy, new FakeApprovals(),
            new ManualClock(new DateTimeOffset(2026, 11, 7, 10, 0, 0, TimeSpan.Zero)), NullLogger<PaymentService>.Instance);
        var intent = Fixtures.Intent();
        var result = await svc.SubmitAsync(Fixtures.Caller, "no-trace:pay", "no-trace", intent,
            FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "no-trace"), CancellationToken.None);
        Assert.Equal(SubmitStatus.ProvenanceInvalid, result.Status, "no trace means no accepted payment");
        Assert.Equal(0, store.Outbox.Count, "nothing sent");
    }
}
