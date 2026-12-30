using System.Text.Json;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;

namespace Mandate.Bank.Tests;

/// <summary>ADR D36: the stored record is the decision that accepted the payment, on both stores.</summary>
public sealed class AcceptanceEvidenceTests
{
    private readonly ManualClock _clock = new(new DateTimeOffset(2026, 11, 7, 10, 0, 0, TimeSpan.Zero));

    /// <summary>The usual rules under another policy hash; <paramref name="during"/> runs while the decision is being made.</summary>
    private static CallbackPolicy Policy(char id, Func<Task>? during = null) => new(async (input, ct) =>
    {
        var decision = await new RegoMirrorPolicy().EvaluateAsync(input, ct);
        if (during is not null)
        {
            await during();
        }
        return decision with { Trace = decision.Trace! with { PolicyHash = new string(id, 43) } };
    });

    private PaymentService Service(IPaymentStore store, IRegistry registry, IPolicyEngine policy) =>
        new(store, registry, policy, new FakeApprovals(), _clock, NullLogger<PaymentService>.Instance);

    private static Task<SubmitResult> Submit(PaymentService service, string run, string amount = "1450.00")
    {
        var intent = Fixtures.Intent(amount) with { Reference = run };
        return service.SubmitAsync(Fixtures.Caller, run + ":pay-1", run, intent, FakeApprovals.Make(Fixtures.Subject, intent.Hash(), run), CancellationToken.None);
    }

    private static JsonElement Record(Payment p)
    {
        Assert.Equal(CanonicalJson.Hash(p.DecisionEvidenceJson!), p.DecisionEvidenceHash, "digest of the stored record");
        return JsonElement.Parse(p.DecisionEvidenceJson!);
    }

    private static long Spent(JsonElement mandate) => mandate.GetProperty("period_spent_minor").GetInt64();

    [Test]
    public Task Submit_saves_only_the_winning_acceptance_decision()
    {
        var store = Fixtures.SeededStore();
        return WinningDecision(store, store, m =>
        {
            store.Mandates[(m.Subject, m.MandateId)] = m;
            return Task.CompletedTask;
        });
    }

    [Test, RequiresEnv("MANDATE_TEST_PG")]
    public async Task Submit_saves_only_the_winning_acceptance_decision_in_postgres()
    {
        var (store, db, _) = await StoreContractTests.Fresh();
        await using var _db = db;
        await WinningDecision(store, store, m => store.UpsertAsync([], [m], CancellationToken.None));
    }

    private async Task WinningDecision(IPaymentStore store, IRegistry registry, Func<MandateConsent, Task> setMandate)
    {
        async Task<Payment?> Stored(string run) =>
            await store.FindIdempotencyAsync(Fixtures.Subject, run + ":pay-1", CancellationToken.None) is { } key
                ? await store.GetAsync(Fixtures.Subject, key.PaymentId, CancellationToken.None) : null;
        var mandate = (await registry.GetMandateAsync(Fixtures.Subject, "vrp-1", CancellationToken.None))!;

        // A dry run under one policy, then a submit under another: only the submit is evidence.
        var dry = await Service(store, registry, Policy('A')).EvaluateAsync(Fixtures.Caller, Fixtures.Intent() with { Reference = "dry" }, null, CancellationToken.None);
        Assert.True(!dry.Decision.Allow && await Stored("dry") is null, "a dry run stores nothing");
        var first = await Submit(Service(store, registry, Policy('B')), "dry");
        Assert.Equal(SubmitStatus.Accepted, first.Status, "accepted");
        var record = Record((await Stored("dry"))!);
        Assert.Equal(new string('B', 43), record.GetProperty("policy_hash").GetString(), "the submit's policy");
        Assert.True(record.GetProperty("input").GetProperty("approval").GetProperty("valid").GetBoolean(), "the submit's input");
        Assert.Equal(first.Payment!.DecisionEvidenceJson, (await Stored("dry"))!.DecisionEvidenceJson, "the caller sees the stored record");

        // The mandate changes and another payment is accepted while the policy decides.
        SubmitResult? between = null;
        var second = await Submit(Service(store, registry, Policy('C', async () =>
        {
            await setMandate(mandate with { PeriodLimitMinor = 6_000_000 });
            between = await Submit(Service(store, registry, Policy('D')), "between");
        })), "changed");
        Assert.True(second.Status == SubmitStatus.Accepted && between!.Status == SubmitStatus.Accepted, "both fit");
        record = Record((await Stored("changed"))!);
        var seen = record.GetProperty("input").GetProperty("mandate");
        var locked = record.GetProperty("commit_checks").GetProperty("mandate");
        Assert.True(seen.GetProperty("period_limit_minor").GetInt64() == 5_000_000 && Spent(seen) == 145_000, "what the policy was sent");
        Assert.True(locked.GetProperty("period_limit_minor").GetInt64() == 6_000_000 && Spent(locked) == 290_000, "what was true under the lock");

        // The limit is used up while the policy decides: refused at commit, so there is no record.
        var late = await Submit(Service(store, registry, Policy('E', () => setMandate(mandate with { PeriodLimitMinor = 500_000 }))), "late");
        Assert.True(late.Status == SubmitStatus.Denied && late.Decision!.Reasons.SequenceEqual(["exceeds_period_limit"]), "refused at commit");
        Assert.True(await Stored("late") is null, "nothing stored for a refusal");
        await setMandate(mandate);

        // Two requests race on one key: the loser gets the winner's payment and record.
        SubmitResult? winner = null;
        var loser = await Submit(Service(store, registry, Policy('F', async () => winner = await Submit(Service(store, registry, Policy('G')), "race"))), "race");
        Assert.True(winner!.Status == SubmitStatus.Accepted && loser.Status == SubmitStatus.Replayed, "one winner");
        Assert.Equal(winner.Payment!.DecisionEvidenceJson, loser.Payment!.DecisionEvidenceJson, "the winner's record");
        Assert.Equal(new string('G', 43), Record((await Stored("race"))!).GetProperty("policy_hash").GetString(), "the winner's policy");

        // A replay after a policy change decides nothing again, and later updates cannot replace the record.
        var asked = false;
        var replay = await Submit(Service(store, registry, Policy('H', () => { asked = true; return Task.CompletedTask; })), "race");
        Assert.True(replay.Status == SubmitStatus.Replayed && !asked, "no new decision");
        Assert.Equal(winner.Payment.DecisionEvidenceJson, replay.Payment!.DecisionEvidenceJson, "same record");
        var current = (await Stored("race"))!;
        await store.UpdateAsync(current with { DecisionEvidenceJson = "{}", DecisionEvidenceHash = "x" }, current.Version, null, CancellationToken.None);
        Assert.Equal(winner.Payment.DecisionEvidenceJson, (await Stored("race"))!.DecisionEvidenceJson, "an update leaves the record alone");
    }

    [Test, RequiresEnv("MANDATE_TEST_PG")]
    public async Task Postgres_stores_the_record_with_the_payment_or_not_at_all()
    {
        var (store, db, _) = await StoreContractTests.Fresh();
        await using var _db = db;
        async Task<object?> Sql(string sql)
        {
            await using var cmd = db.CreateCommand(sql);
            return await cmd.ExecuteScalarAsync();
        }
        async Task<long> Rows() => (long)(await Sql("SELECT (SELECT count(*) FROM payments) + (SELECT count(*) FROM idempotency_keys) + (SELECT count(*) FROM outbox)"))!;

        // The last write of the transaction fails: nothing stays, and the same request then succeeds.
        await Sql("""
            CREATE FUNCTION refuse_event() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'no event'; END; $$ LANGUAGE plpgsql;
            CREATE TRIGGER refuse_event BEFORE INSERT ON outbox FOR EACH ROW EXECUTE FUNCTION refuse_event();
            """);
        await Assert.ThrowsAsync<PostgresException>(() => Submit(Service(store, store, Policy('A')), "commit"), "the event cannot be stored");
        Assert.Equal(0L, await Rows(), "no payment, key or event");
        await Sql("DROP TRIGGER refuse_event ON outbox");
        var accepted = await Submit(Service(store, store, Policy('B')), "commit");
        Assert.Equal(SubmitStatus.Accepted, accepted.Status, "the approval was not used up");

        // A new process under a new policy still answers with the first record.
        var replay = await Submit(Service(new PostgresStore(db), new PostgresStore(db), Policy('C')), "commit");
        Assert.True(replay.Status == SubmitStatus.Replayed && replay.Payment!.DecisionEvidenceJson == accepted.Payment!.DecisionEvidenceJson, "after a restart");
        Assert.Equal(new string('B', 43), Record(replay.Payment!).GetProperty("policy_hash").GetString(), "the accepting policy");

        // The three columns are set together or not at all.
        foreach (var part in new[] { "decision_evidence_version = NULL", "decision_evidence_hash = NULL", "decision_evidence_json = NULL", "decision_evidence_version = 2" })
        {
            var refused = await Assert.ThrowsAsync<PostgresException>(() => Sql("UPDATE payments SET " + part), part);
            Assert.Equal("payments_decision_evidence_set", refused.ConstraintName, part);
        }
        await Sql("UPDATE payments SET decision_evidence_version = NULL, decision_evidence_hash = NULL, decision_evidence_json = NULL");
        var legacy = await store.GetAsync(Fixtures.Subject, accepted.Payment!.Id, CancellationToken.None);
        Assert.True(legacy is { DecisionEvidenceVersion: null, DecisionEvidenceHash: null, DecisionEvidenceJson: null }, "a payment from before D36 still reads");
    }
}
