using System.Text.Json;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging.Abstractions;

namespace Mandate.Bank.Tests;

public sealed class ServiceTests
{
    private readonly InMemoryStore _store = Fixtures.SeededStore();
    private readonly RegoMirrorPolicy _policy = new();
    private readonly ManualClock _clock = new(new DateTimeOffset(2026, 11, 7, 10, 0, 0, TimeSpan.Zero));

    private PaymentService Service() => new(_store, _store, _policy, new FakeApprovals(), _clock, NullLogger<PaymentService>.Instance);

    private Task<SubmitResult> Submit(PaymentIntent intent, string key, string? assertion = null, string reference = "run-1") =>
        Service().SubmitAsync(Fixtures.Caller, key, reference, intent, assertion, CancellationToken.None);

    [Test]
    public async Task Extraction_claim_is_absent_from_policy_input_and_replay_cannot_replace_it()
    {
        var intent = Fixtures.Intent();
        var assertion = FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "claim-1");
        var claim = ExtractionClaim.Parse(JsonDocument.Parse("""
            {"source":"orchestrator_claim","availability":"unavailable","reason":"not_supplied"}
            """).RootElement);
        var first = await Service().SubmitAsync(Fixtures.Caller, "claim-1:pay", "claim-1", intent, assertion,
            CancellationToken.None, extractionClaimJson: claim);
        Assert.Equal(SubmitStatus.Accepted, first.Status, "accepted");
        var input = _policy.Inputs.Single();
        var json = CanonicalJson.Encode(JsonSerializer.Serialize(input, new JsonSerializerOptions {
            PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
        }));
        Assert.True(!json.Contains("extraction_claim", StringComparison.Ordinal), "claim is not sent to OPA");
        Assert.True(JsonDocument.Parse(json).RootElement.EnumerateObject().Select(p => p.Name)
            .Order(StringComparer.Ordinal).SequenceEqual(new[] { "actor", "approval", "intent", "mandate", "now", "payee", "scopes", "subject" }),
            "exact policy input fields");
        var changed = ExtractionClaim.Parse(JsonDocument.Parse("""
            {"source":"orchestrator_claim","availability":"unavailable","reason":"legacy_checkpoint"}
            """).RootElement);
        var otherStore = Fixtures.SeededStore();
        var otherPolicy = new RegoMirrorPolicy();
        var otherService = new PaymentService(otherStore, otherStore, otherPolicy, new FakeApprovals(), _clock,
            NullLogger<PaymentService>.Instance);
        var other = await otherService.SubmitAsync(Fixtures.Caller, "claim-2:pay", "claim-1", intent, assertion,
            CancellationToken.None, extractionClaimJson: changed);
        Assert.Equal(SubmitStatus.Accepted, other.Status, "metadata variant accepted identically");
        Assert.Equal(CanonicalJson.Encode(JsonSerializer.Serialize(_policy.Inputs.Single())),
            CanonicalJson.Encode(JsonSerializer.Serialize(otherPolicy.Inputs.Single())), "complete policy input unchanged");
        Assert.Equal(first.Decision!.Allow, other.Decision!.Allow, "same authorization decision");
        var replay = await Service().SubmitAsync(Fixtures.Caller, "claim-1:pay", "claim-1", intent, assertion,
            CancellationToken.None, extractionClaimJson: changed);
        Assert.Equal(SubmitStatus.Replayed, replay.Status, "same authority and idempotency despite metadata change");
        Assert.Equal(first.Payment!.DecisionEvidenceHash, replay.Payment!.DecisionEvidenceHash, "immutable first claim");
        Assert.Equal(1, _policy.Calls, "replay did not evaluate policy");
    }

    [Test]
    public async Task First_payment_to_payee_needs_approval_then_succeeds_with_it()
    {
        var intent = Fixtures.Intent();
        var r = await Submit(intent, "run-1:pay");
        Assert.Equal(SubmitStatus.ApprovalRequired, r.Status, "without approval");
        Assert.True(r.Decision!.Reasons.Contains("first_payment_to_payee"), "reason");
        Assert.Equal(0, _store.Outbox.Count, "nothing committed");

        r = await Submit(intent, "run-1:pay", FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "j1"));
        Assert.Equal(SubmitStatus.Accepted, r.Status, "with approval (same key)");
        Assert.Equal("apv_j1", r.Payment!.ApprovalJti, "jti recorded");
        Assert.Equal(1, _store.Outbox.Count, "accepted event");
    }

    [Test]
    public async Task Replay_and_key_reuse()
    {
        var intent = Fixtures.Intent();
        var a = FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "j1");
        var first = await Submit(intent, "run-1:pay", a);
        var replay = await Submit(intent, "run-1:pay", a);
        Assert.Equal(SubmitStatus.Replayed, replay.Status, "replay");
        Assert.Equal(first.Payment!.Id, replay.Payment!.Id, "same payment");
        var other = await Submit(Fixtures.Intent("1500.00"), "run-1:pay", a);
        Assert.Equal(SubmitStatus.Conflict, other.Status, "different body under same key");
        Assert.Equal(1, _store.Outbox.Count, "one event");
    }

    [Test]
    public async Task Approval_for_another_intent_does_not_unlock()
    {
        var intent = Fixtures.Intent("2500.00");
        var forOther = FakeApprovals.Make(Fixtures.Subject, Fixtures.Intent("25.00").Hash(), "j1");
        var r = await Submit(intent, "run-2:pay", forOther);
        Assert.Equal(SubmitStatus.ApprovalRequired, r.Status, "mismatched approval");
    }

    [Test]
    public async Task One_approval_pays_once()
    {
        var intent = Fixtures.Intent();
        var a = FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "j1");
        Assert.Equal(SubmitStatus.Accepted, (await Submit(intent, "run-1:pay", a)).Status, "first");
        var second = await Submit(intent, "run-1:pay-again", a, reference: "run-1b");
        Assert.Equal(SubmitStatus.Denied, second.Status, "same approval, new key");
        Assert.True(second.Decision!.Reasons.Contains("approval_already_used"), "reason");
    }

    [Test]
    public async Task Hard_denials_cannot_be_approved_away()
    {
        var unknown = Fixtures.Intent(payee: "payee-from-an-email");
        var r = await Submit(unknown, "run-3:pay", FakeApprovals.Make(Fixtures.Subject, unknown.Hash(), "j3"));
        Assert.Equal(SubmitStatus.Denied, r.Status, "unregistered payee");
        Assert.True(r.Decision!.Reasons.Contains("payee_not_registered"), "reason");

        var huge = Fixtures.Intent("10000.01");
        r = await Submit(huge, "run-4:pay", FakeApprovals.Make(Fixtures.Subject, huge.Hash(), "j4"));
        Assert.True(r.Decision!.Reasons.Contains("exceeds_individual_limit"), "individual limit");

        var suspended = Fixtures.Intent(payee: "payee-suspended");
        r = await Submit(suspended, "run-5:pay", FakeApprovals.Make(Fixtures.Subject, suspended.Hash(), "j5"));
        Assert.True(r.Decision!.Reasons.Contains("payee_inactive"), "suspended payee");
    }

    [Test]
    public async Task Subject_must_match_token()
    {
        var other = Fixtures.Intent() with { Subject = "someone-else" };
        Assert.Equal(SubmitStatus.Forbidden, (await Submit(other, "run-6:pay")).Status, "submit");
        var e = await Service().EvaluateAsync(Fixtures.Caller, other, null, CancellationToken.None);
        Assert.True(!e.Decision.Allow && e.Decision.Reasons.Contains("subject_mismatch"), "evaluate");
    }

    [Test]
    public async Task Concurrent_submissions_cannot_exceed_period_limit()
    {
        _store.Mandates[(Fixtures.Subject, "vrp-1")] = _store.Mandates[(Fixtures.Subject, "vrp-1")] with { PeriodLimitMinor = 1_000_000 };
        var tasks = Enumerable.Range(0, 10).Select(i =>
        {
            var intent = Fixtures.Intent("3000.00") with { Reference = $"ref {i}" };
            return Submit(intent, $"run-c{i}:pay", FakeApprovals.Make(Fixtures.Subject, intent.Hash(), $"jc{i}"), reference: $"run-c{i}");
        }).ToList();
        var results = await Task.WhenAll(tasks);
        var accepted = results.Count(r => r.Status == SubmitStatus.Accepted);
        var spent = await _store.PeriodSpentAsync(Fixtures.Subject, "vrp-1", DateTimeOffset.MinValue, CancellationToken.None);
        Assert.True(accepted == 3, $"3 x 3000 fit under 10000, got {accepted}");
        Assert.True(spent <= 1_000_000, "limit held");
    }

    [Test]
    public async Task Mandate_revoked_between_evaluation_and_commit_is_not_accepted()
    {
        var mirror = new RegoMirrorPolicy();
        var policy = new CallbackPolicy(async (input, ct) =>
        {
            var decision = await mirror.EvaluateAsync(input, ct);
            var key = (Fixtures.Subject, "vrp-1");
            _store.Mandates[key] = _store.Mandates[key] with { Status = "revoked" };
            return decision;
        });
        var intent = Fixtures.Intent();
        var service = new PaymentService(_store, _store, policy, new FakeApprovals(), _clock, NullLogger<PaymentService>.Instance);
        var result = await service.SubmitAsync(Fixtures.Caller, "run-revoked:pay", "run-revoked", intent,
            FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "revoked"), CancellationToken.None);
        Assert.Equal(SubmitStatus.MandateUnavailable, result.Status, "revocation won the commit race");
    }

    [Test]
    public async Task Mandate_limit_lowered_between_evaluation_and_commit_is_not_accepted()
    {
        var mirror = new RegoMirrorPolicy();
        var policy = new CallbackPolicy(async (input, ct) =>
        {
            var decision = await mirror.EvaluateAsync(input, ct);
            var key = (Fixtures.Subject, "vrp-1");
            _store.Mandates[key] = _store.Mandates[key] with { MaxIndividualMinor = 1 };
            return decision;
        });
        var intent = Fixtures.Intent();
        var service = new PaymentService(_store, _store, policy, new FakeApprovals(), _clock, NullLogger<PaymentService>.Instance);
        var result = await service.SubmitAsync(Fixtures.Caller, "run-limit:pay", "run-limit", intent,
            FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "limit"), CancellationToken.None);
        Assert.Equal(SubmitStatus.MandateUnavailable, result.Status, "lowered limit won the commit race");
    }

    [Test]
    public async Task Accepted_event_matches_contract_shape()
    {
        var intent = Fixtures.Intent();
        await Submit(intent, "run-1:pay", FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "j1"));
        using var doc = JsonDocument.Parse(_store.Outbox[0].Payload);
        var root = doc.RootElement;
        Assert.Equal("io.mandate.payment.status_changed.v1", root.GetProperty("type").GetString(), "type");
        Assert.Equal("accepted", root.GetProperty("data").GetProperty("status").GetString(), "status");
        Assert.Equal("run-1", root.GetProperty("correlationid").GetString(), "correlation");
        Assert.True(!root.GetProperty("data").TryGetProperty("receipt", out _), "no receipt before terminal");
        Samples.Write("bank-payment_accepted", _store.Outbox[0].Payload);
    }
}

public static class Samples
{
    /// <summary>Writes an emitted event for contracts/tools/validate_samples.py.</summary>
    public static void Write(string name, byte[] payload)
    {
        var dir = Path.Combine(Paths.Contracts, "testdata", "generated");
        Directory.CreateDirectory(dir);
        using var doc = JsonDocument.Parse(payload);
        File.WriteAllText(Path.Combine(dir, name + ".json"), JsonSerializer.Serialize(doc.RootElement, new JsonSerializerOptions { WriteIndented = true }));
    }
}
