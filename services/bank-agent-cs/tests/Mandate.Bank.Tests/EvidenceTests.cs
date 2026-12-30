using System.Security.Cryptography;
using System.Text.Json;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;

namespace Mandate.Bank.Tests;

/// <summary>Dispute evidence (contracts/evidence.md): the verified delegation and the approval are kept with
/// the payment, and the receipt signs when the payment was accepted and with which payment certificate.</summary>
public sealed class EvidenceTests
{
    private static readonly AcceptedDelegation Verified = new("[\"leaf\",\"parent\",\"inter\"]", "spiffe://mandate.internal/ns/mandate/sa/orchestrator",
        "1f3a", "2b4c");

    internal static async Task<(Payment Settled, JsonElement Receipt)> PayAndSettle(IPaymentStore store, IRegistry registry, ManualClock clock,
        AcceptedDelegation? verified = null)
    {
        verified ??= Verified;
        var svc = new PaymentService(store, registry, new RegoMirrorPolicy(), new FakeApprovals(), clock, NullLogger<PaymentService>.Instance);
        var intent = Fixtures.Intent();
        var assertion = FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "ev1");
        var r = await svc.SubmitAsync(Fixtures.Caller, "run-ev:pay", "run-ev", intent, assertion, CancellationToken.None, verified: verified);
        Assert.Equal(SubmitStatus.Accepted, r.Status, "accepted");
        var bank = new ScriptedBank();
        bank.Submits.Enqueue(_ => new BankResult(BankOutcome.Settled, "vrp-ev", null));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var signer = new JwsReceiptSigner(key.ExportPkcs8PrivateKeyPem(), "https://bank-agent.mandate.internal");
        clock.Now += TimeSpan.FromSeconds(7);
        await new SettlementProcessor(store, registry, bank, signer, clock, new SettlementOptions(), NullLogger<SettlementProcessor>.Instance)
            .RunOnceAsync(10, CancellationToken.None);
        var done = (await store.GetAsync(Fixtures.Subject, r.Payment!.Id, CancellationToken.None))!;
        Assert.True(done.Receipt is not null, "settled with a receipt");
        var payload = JsonElement.Parse(System.Buffers.Text.Base64Url.DecodeFromChars(done.Receipt!.Split('.')[1]));
        Assert.Equal(assertion, done.ApprovalAssertion, "the approval assertion is kept");
        return (done, payload);
    }

    private static void AssertEvidence(Payment p, JsonElement receipt)
    {
        Assert.True(p.DelegationHeader == Verified.Header && p.DelegationPeer == Verified.Peer && p.DelegationSerial == "1f3a" && p.ParentSerial == "2b4c",
            "the verified delegation is kept with the payment");
        Assert.Equal("1f3a", receipt.GetProperty("delegation_serial").GetString(), "receipt delegation_serial");
        Assert.Equal(p.CreatedAt.ToUnixTimeSeconds(), receipt.GetProperty("accepted_at").GetInt64(), "receipt accepted_at");
        Assert.True(receipt.GetProperty("iat").GetInt64() > receipt.GetProperty("accepted_at").GetInt64(), "accepted before the receipt was issued");
        Assert.Equal(1, receipt.GetProperty("decision_evidence_version").GetInt32(), "D36 claim version");
        Assert.Equal(p.DecisionEvidenceHash, receipt.GetProperty("decision_evidence_hash").GetString(), "receipt binds immutable decision");
        Assert.Equal(p.DecisionEvidenceHash, CanonicalJson.Hash(p.DecisionEvidenceJson!), "stored canonical record");
    }

    [Test]
    public async Task Receipt_signs_acceptance_time_and_delegation_serial()
    {
        var store = Fixtures.SeededStore();
        var (p, receipt) = await PayAndSettle(store, store, new ManualClock(new DateTimeOffset(2026, 11, 7, 10, 0, 0, TimeSpan.Zero)));
        AssertEvidence(p, receipt);
    }

    [Test]
    public async Task Without_a_delegation_none_is_recorded()
    {
        var store = Fixtures.SeededStore();
        var clock = new ManualClock(new DateTimeOffset(2026, 11, 7, 10, 0, 0, TimeSpan.Zero));
        var svc = new PaymentService(store, store, new RegoMirrorPolicy(), new FakeApprovals(), clock, NullLogger<PaymentService>.Instance);
        var intent = Fixtures.Intent("10.00");
        var r = await svc.SubmitAsync(Fixtures.Caller, "run-nd:pay", "run-nd", intent, FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "nd1"),
            CancellationToken.None); // delegation mode off: no verified delegation
        Assert.Equal(SubmitStatus.Accepted, r.Status, "accepted");
        Assert.True(r.Payment!.DelegationSerial is null && r.Payment.DelegationHeader is null && r.Payment.DelegationPeer is null, "nothing invented");
    }

    [Test, RequiresEnv("MANDATE_TEST_PG")]
    public async Task Postgres_keeps_the_evidence()
    {
        var baseCs = Environment.GetEnvironmentVariable("MANDATE_TEST_PG")!;
        var schema = "t" + Guid.NewGuid().ToString("N")[..12];
        await using (var admin = NpgsqlDataSource.Create(baseCs))
        {
            await using var cmd = admin.CreateCommand($"CREATE SCHEMA {schema}");
            await cmd.ExecuteNonQueryAsync();
        }
        await using var db = new NpgsqlDataSourceBuilder(baseCs + ";Search Path=" + schema).Build();
        var store = new PostgresStore(db);
        await store.MigrateAsync(CancellationToken.None);
        var seed = Fixtures.SeededStore();
        await store.UpsertAsync(seed.Payees.Values, seed.Mandates.Values, CancellationToken.None);
        var (p, receipt) = await PayAndSettle(store, store, new ManualClock(DateTimeOffset.UtcNow));
        AssertEvidence(p, receipt);
    }
}
