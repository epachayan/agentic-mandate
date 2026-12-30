using System.Security.Cryptography;
using System.Text.Json;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;

namespace Mandate.Bank.Tests;

/// <summary>A bank that takes the money and may lose the reply. It honours an idempotency key for 24 hours
/// and then forgets it, so a late resubmission is a second payment.</summary>
public sealed class LossyBank(ManualClock clock) : IBankAdapter
{
    private readonly Dictionary<string, (string Id, DateTimeOffset At)> _keys = new();
    public int PaymentsMade { get; private set; }
    public int Requests { get; private set; }
    /// <summary>What happens to the reply of request n (from 1), after the bank has acted.</summary>
    public Func<int, Exception?> Reply { get; set; } = _ => null;
    /// <summary>What happens to request n before the bank sees it.</summary>
    public Func<int, Exception?> Send { get; set; } = _ => null;
    public Func<BankResult>? Poll { get; set; }

    public Task<BankResult> SubmitAsync(BankInstruction i, CancellationToken ct)
    {
        Requests++;
        if (Send(Requests) is { } lost)
        {
            throw lost;
        }
        if (!_keys.TryGetValue(i.IdempotencyKey, out var known) || clock.Now - known.At > TimeSpan.FromHours(24))
        {
            known = ($"vrp-{++PaymentsMade}", clock.Now);
            _keys[i.IdempotencyKey] = known;
        }
        return Reply(Requests) is { } ex ? throw ex : Task.FromResult(new BankResult(BankOutcome.Settled, known.Id, null));
    }

    public Task<BankResult> GetStatusAsync(string bankPaymentId, ExpectedPayment expected, CancellationToken ct) => Task.FromResult(Poll!());
}

/// <summary>ADR D35: a payment that may have reached the bank is never failed or rejected without the bank's word.</summary>
public sealed class PaymentOutcomeTests : IDisposable
{
    private const string Key = "recon-0001";
    private readonly InMemoryStore _store = Fixtures.SeededStore();
    private readonly ManualClock _clock = new(new DateTimeOffset(2026, 11, 7, 10, 0, 0, TimeSpan.Zero));
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly JwsReceiptSigner _signer;
    private readonly LossyBank _bank;

    public PaymentOutcomeTests()
    {
        _signer = new JwsReceiptSigner(_key.ExportPkcs8PrivateKeyPem(), "https://bank-agent.mandate.internal");
        _bank = new LossyBank(_clock);
    }

    public void Dispose()
    {
        _signer.Dispose();
        _key.Dispose();
    }

    private static BankOutcomeUnknownException Lost() => new BankOutcomeUnknownException("reply lost");

    private Task<int> Run(SettlementOptions? o = null) =>
        new SettlementProcessor(_store, _store, _bank, _signer, _clock, o ?? new SettlementOptions(), NullLogger<SettlementProcessor>.Instance)
            .RunOnceAsync(10, CancellationToken.None);

    private async Task<Payment> Accepted(string jti = "j1")
    {
        var intent = Fixtures.Intent();
        var svc = new PaymentService(_store, _store, new RegoMirrorPolicy(), new FakeApprovals(), _clock, NullLogger<PaymentService>.Instance);
        var r = await svc.SubmitAsync(Fixtures.Caller, $"run-{jti}:pay", $"run-{jti}", intent, FakeApprovals.Make(Fixtures.Subject, intent.Hash(), jti), CancellationToken.None);
        return r.Payment!;
    }

    private async Task<Payment> Current(Payment p) => (await _store.GetAsync(p.Subject, p.Id, CancellationToken.None))!;

    /// <summary>Runs the worker each time the payment is due, until it stops being claimed.</summary>
    private async Task<Payment> RunUntilQuiet(Payment p, int max = 100)
    {
        for (var i = 0; i < max && await Run() > 0; i++)
        {
            _clock.Now = (await Current(p)).NextAttemptAt;
        }
        return await Current(p);
    }

    private async Task<Payment> Unresolved()
    {
        var p = await Accepted();
        _bank.Reply = _ => Lost();
        p = await RunUntilQuiet(p);
        Assert.Equal(PaymentStatus.Unresolved, p.Status, "setup");
        return p;
    }

    private Task<ReconciliationResult> Reconcile(Payment p, ReconciliationOutcome outcome, string key = Key, string reference = "CASE 42/7") =>
        new ReconciliationService(_store, _signer, _clock, NullLogger<ReconciliationService>.Instance).RecordAsync(
            new ReconciliationRequest("svc-operator", p.Subject, p.Id, key, outcome, reference), CancellationToken.None);

    private static JsonWebToken Receipt(Payment p) => new(p.Receipt!);

    private JsonElement LastEvent() => JsonElement.Parse(_store.Outbox.Last().Payload).GetProperty("data");

    [Test]
    public async Task A_bank_that_loses_every_reply_never_yields_failed()
    {
        var p = await Accepted();
        _bank.Reply = _ => Lost();
        var end = await RunUntilQuiet(p);
        Assert.Equal(PaymentStatus.Unresolved, end.Status, "unresolved, not failed");
        Assert.Equal(1, _bank.PaymentsMade, "one payment at the bank");
        Assert.Equal(40, _bank.Requests, "bounded attempts");
        Assert.Equal("unresolved", Receipt(end).GetPayloadValue<string>("status"), "interim receipt says so");
        Assert.True(LastEvent().GetProperty("status").GetString() == "unresolved" && LastEvent().TryGetProperty("receipt", out _), "event with receipt");
        Assert.Equal(145_000L, await _store.PeriodSpentAsync(p.Subject, "vrp-1", DateTimeOffset.MinValue, CancellationToken.None), "the spend stays reserved");
        _clock.Now += TimeSpan.FromDays(30);
        Assert.Equal(0, await Run(), "without a bank payment id no worker touches it again");
        Samples.Write("bank-payment_unresolved", _store.Outbox.Last().Payload);
    }

    [Test]
    public async Task A_bank_outage_after_lost_replies_is_not_a_failure()
    {
        var p = await Accepted();
        _bank.Reply = n => n <= 6 ? Lost() : null;
        _bank.Send = n => n > 6 ? new BankTransientException("unreachable") : null;
        for (var i = 0; i < 8; i++)
        {
            await Run();
            _clock.Now = (await Current(p)).NextAttemptAt;
        }
        var open = await Current(p);
        Assert.Equal(PaymentStatus.Submitted, open.Status, "past the transient cap, still not failed");
        Assert.True(open.FirstSentAt == p.CreatedAt && open.Attempts == 8, "an outage does not erase the earlier sends");
        _bank.Send = _ => null;
        Assert.Equal(PaymentStatus.Settled, (await RunUntilQuiet(p)).Status, "settles once the bank answers");
        Assert.Equal(1, _bank.PaymentsMade, "paid once");
    }

    [Test]
    public async Task A_crash_after_sending_is_remembered()
    {
        var p = await Accepted();
        _bank.Reply = _ => new OperationCanceledException("the process dies");
        await Assert.ThrowsAsync<OperationCanceledException>(() => Run(), "crash");
        var after = await Current(p);
        Assert.True(after.FirstSentAt is not null, "the send was recorded before it happened");
        var payee = (Fixtures.Subject, p.Intent.PayeeId);
        _store.Payees[payee] = _store.Payees[payee] with { Status = "suspended" };
        _bank.Reply = _ => null;
        _clock.Now = after.NextAttemptAt;
        Assert.Equal(PaymentStatus.Settled, (await RunUntilQuiet(p)).Status, "the registry cannot fail a payment that may be at the bank");
        Assert.Equal(1, _bank.PaymentsMade, "paid once");
    }

    [Test]
    public async Task Repeated_internal_errors_after_a_send_are_unresolved()
    {
        var p = await Accepted();
        _bank.Reply = _ => new ArgumentException("bug while reading the reply");
        var end = await RunUntilQuiet(p);
        Assert.True(end.Status == PaymentStatus.Unresolved && end.Reason == "internal_error", $"got {end.Status} {end.Reason}");
    }

    [Test]
    public async Task A_refused_resubmission_does_not_reject_the_earlier_attempt()
    {
        var p = await Accepted();
        var bank = new ScriptedBank();
        bank.Submits.Enqueue(_ => throw new BankOutcomeUnknownException("reply lost"));
        bank.Submits.Enqueue(_ => new BankResult(BankOutcome.Rejected, null, "http_403") { RequestRefused = true });
        var proc = new SettlementProcessor(_store, _store, bank, _signer, _clock, new SettlementOptions(), NullLogger<SettlementProcessor>.Instance);
        await proc.RunOnceAsync(10, CancellationToken.None);
        _clock.Now = (await Current(p)).NextAttemptAt;
        await proc.RunOnceAsync(10, CancellationToken.None);
        Assert.Equal(PaymentStatus.Submitted, (await Current(p)).Status, "a 4xx on a resubmission is not an outcome");
    }

    [Test]
    public async Task Nothing_is_sent_after_the_resubmission_window()
    {
        var p = await Accepted();
        _bank.Reply = n => n == 1 ? Lost() : null;
        await Run();
        _clock.Now = (await Current(p)).FirstSentAt!.Value + TimeSpan.FromHours(23) - TimeSpan.FromSeconds(1);
        _bank.Reply = _ => Lost();
        await Run();
        Assert.Equal(2, _bank.Requests, "just inside the window it still asks");
        _bank.Reply = _ => null;
        _clock.Now += TimeSpan.FromHours(25);
        await Run();
        var end = await Current(p);
        Assert.Equal(1, _bank.PaymentsMade, "a late resubmission would be a second payment");
        Assert.True(_bank.Requests == 2 && end.Status == PaymentStatus.Unresolved, "not sent, unresolved");
        Assert.Throws<ArgumentOutOfRangeException>(() => _ = new SettlementOptions { ResubmitWindow = TimeSpan.FromHours(24) }, "only downwards");
    }

    [Test]
    public async Task Every_send_carries_the_deadline_of_the_first()
    {
        var p = await Accepted();
        var bank = new ScriptedBank();
        bank.Submits.Enqueue(_ => throw Lost());
        bank.Submits.Enqueue(_ => throw Lost());
        var proc = new SettlementProcessor(_store, _store, bank, _signer, _clock, new SettlementOptions(), NullLogger<SettlementProcessor>.Instance);
        var first = _clock.Now;
        await proc.RunOnceAsync(10, CancellationToken.None);
        _clock.Now = (await Current(p)).NextAttemptAt;
        await proc.RunOnceAsync(10, CancellationToken.None);
        Assert.True(bank.Instructions.Count == 2 && bank.Instructions.All(i => i.SendBefore == first + TimeSpan.FromHours(23)),
            "a resubmission does not extend the deadline");
    }

    [Test]
    public async Task A_late_refusal_does_not_erase_another_workers_send()
    {
        var p = await Accepted();
        _bank.Reply = _ => Lost();
        _bank.Send = n =>
        {
            if (n != 1)
            {
                return null;
            }
            _clock.Now += TimeSpan.FromMinutes(3); // the first request outlives its lease; another worker sends
            Run().GetAwaiter().GetResult();
            return new BankTransientException("bank throttled (429)");
        };
        await Run();
        var after = await Current(p);
        Assert.Equal(1, _bank.PaymentsMade, "the second worker's request was executed");
        Assert.True(after.FirstSentAt is not null && after.Status == PaymentStatus.Submitted, "the refusal of the first request proves nothing about the second");
    }

    [Test]
    public async Task A_worker_that_lost_its_lease_does_not_send()
    {
        var p = await Accepted();
        var stale = (await _store.ClaimDueAsync(10, TimeSpan.FromMinutes(2), _clock.Now, CancellationToken.None)).Single();
        _clock.Now += TimeSpan.FromMinutes(3);
        await Run(); // another worker takes it over and settles it
        await new SettlementProcessor(_store, _store, _bank, _signer, _clock, new SettlementOptions(), NullLogger<SettlementProcessor>.Instance)
            .ProcessAsync(stale, CancellationToken.None);
        Assert.Equal(1, _bank.Requests, "the stale worker fails the version check before sending");
        Assert.Equal(PaymentStatus.Settled, (await Current(p)).Status, "settled by the other worker");
    }

    [Test]
    public async Task A_payment_that_never_left_can_still_fail()
    {
        var p = await Accepted();
        _bank.Send = _ => new BankTransientException("connection refused");
        var end = await RunUntilQuiet(p);
        Assert.True(end.Status == PaymentStatus.Failed && end.FirstSentAt is null && _bank.PaymentsMade == 0, "failed with proof");
    }

    [Test]
    public async Task Unanswered_status_polls_become_unresolved_and_polling_can_settle_it()
    {
        var p = await Accepted();
        _bank.Reply = _ => new BankOutcomeUnknownException("unused");
        var bank = new ScriptedBank();
        bank.Submits.Enqueue(_ => new BankResult(BankOutcome.Pending, "vrp-1", null));
        var proc = new SettlementProcessor(_store, _store, bank, _signer, _clock, new SettlementOptions(), NullLogger<SettlementProcessor>.Instance);
        await proc.RunOnceAsync(10, CancellationToken.None);
        _clock.Now += TimeSpan.FromHours(7);
        bank.Polls.Enqueue(_ => throw new BankTransientException("status query refused (403)"));
        await proc.RunOnceAsync(10, CancellationToken.None);
        Assert.Equal(PaymentStatus.Unresolved, (await Current(p)).Status, "no answer for over 6 h");
        _clock.Now += TimeSpan.FromHours(24);
        Assert.Equal(ReconciliationStatus.NotProven, (await Reconcile(p, ReconciliationOutcome.NotFound)).Status, "the bank has acknowledged it, whatever the time");
        bank.Polls.Enqueue(id => new BankResult(BankOutcome.Settled, id, null));
        await proc.RunOnceAsync(10, CancellationToken.None);
        var end = await Current(p);
        Assert.True(end.Status == PaymentStatus.Settled && end.Reason is null, "still polled, and settled by the bank's answer");
        Assert.Equal("settled", Receipt(end).GetPayloadValue<string>("status"), "the final receipt replaces the interim one");
    }

    [Test]
    public async Task Operator_records_settled_or_rejected_once()
    {
        var p = await Unresolved();
        var done = await Reconcile(p, ReconciliationOutcome.Settled);
        Assert.Equal(ReconciliationStatus.Recorded, done.Status, "recorded");
        var end = await Current(p);
        var receipt = Receipt(end);
        Assert.Equal(p.DecisionEvidenceHash, Receipt(p).GetPayloadValue<string>("decision_evidence_hash"), "interim digest");
        Assert.Equal(p.DecisionEvidenceHash, receipt.GetPayloadValue<string>("decision_evidence_hash"), "final digest remains the same");
        Assert.True(end.Status == PaymentStatus.Settled && end.ResolvedBy == "svc-operator", "settled by the operator");
        Assert.True(receipt.GetPayloadValue<string>("resolved_by") == "operator" && receipt.GetPayloadValue<string>("bank_reference") == "CASE 42/7",
            "the receipt says whose statement it is");
        Assert.Equal("unresolved", LastEvent().GetProperty("previous_status").GetString(), "event");
        Assert.Equal(ReconciliationStatus.Replayed, (await Reconcile(p, ReconciliationOutcome.Settled)).Status, "same key, same answer");
        Assert.Equal(ReconciliationStatus.KeyConflict, (await Reconcile(p, ReconciliationOutcome.Rejected)).Status, "same key, other answer");
        Assert.Equal(ReconciliationStatus.NotUnresolved, (await Reconcile(p, ReconciliationOutcome.Rejected, "recon-0002")).Status, "final stays final");
        Assert.Equal(1, _bank.PaymentsMade, "reconciliation sends nothing");
    }

    [Test]
    public async Task Receipt_preserves_decision_digest_through_resolution()
    {
        var accepted = await Accepted();
        Assert.True(accepted.DecisionEvidenceHash is not null, "recorded at acceptance");
        _bank.Reply = _ => Lost();
        var interim = await RunUntilQuiet(accepted);
        Assert.Equal(PaymentStatus.Unresolved, interim.Status, "setup");
        await Reconcile(interim, ReconciliationOutcome.Rejected);
        var final = await Current(accepted);
        Assert.True(final.Status == PaymentStatus.Rejected && final.Receipt != interim.Receipt, "the final receipt replaces the interim one");
        foreach (var p in new[] { interim, final })
        {
            Assert.Equal(1, Receipt(p).GetPayloadValue<int>("decision_evidence_version"), $"{p.Status} receipt, version");
            Assert.Equal(accepted.DecisionEvidenceHash, Receipt(p).GetPayloadValue<string>("decision_evidence_hash"), $"{p.Status} receipt, digest");
            Assert.Equal(accepted.DecisionEvidenceJson, p.DecisionEvidenceJson, $"{p.Status} payment, record");
        }

        // A payment accepted before D36 has no record, and its receipt must not claim one.
        var legacy = final with { DecisionEvidenceJson = null, DecisionEvidenceHash = null, DecisionEvidenceVersion = null };
        var receipt = new JsonWebToken(_signer.Sign(ReceiptClaims.For(legacy, _clock.Now)));
        Assert.True(!receipt.Claims.Any(c => c.Type.StartsWith("decision_evidence", StringComparison.Ordinal)), "legacy receipt");
    }

    [Test]
    public async Task Not_found_needs_the_window_to_have_passed()
    {
        var p = await Unresolved(); // about 3 h after the first send
        Assert.Equal(ReconciliationStatus.NotProven, (await Reconcile(p, ReconciliationOutcome.NotFound)).Status, "window still open");
        Assert.Equal(PaymentStatus.Unresolved, (await Current(p)).Status, "unchanged");
        _clock.Now = p.FirstSentAt!.Value + TimeSpan.FromHours(24);
        Assert.Equal(ReconciliationStatus.Recorded, (await Reconcile(p, ReconciliationOutcome.NotFound)).Status, "bank confirms no payment");
        var end = await Current(p);
        Assert.True(end.Status == PaymentStatus.Failed && end.Reason == "not_found_at_bank", "failed on the bank's word");
        Assert.Equal(0L, await _store.PeriodSpentAsync(p.Subject, "vrp-1", DateTimeOffset.MinValue, CancellationToken.None), "reservation released");
    }

    [Test]
    public async Task Reconciliation_refuses_open_payments_and_bad_input()
    {
        var p = await Accepted();
        Assert.Equal(ReconciliationStatus.NotUnresolved, (await Reconcile(p, ReconciliationOutcome.Settled)).Status, "an accepted payment is the worker's");
        Assert.Equal(ReconciliationStatus.Invalid, (await Reconcile(p, ReconciliationOutcome.Settled, key: "")).Status, "Idempotency-Key required");
        Assert.Equal(ReconciliationStatus.Invalid, (await Reconcile(p, ReconciliationOutcome.Settled, reference: "")).Status, "bank reference required");
        Assert.Equal(ReconciliationStatus.Invalid, (await Reconcile(p, ReconciliationOutcome.Settled, reference: "x\n")).Status, "no control characters");
        Assert.Equal(ReconciliationStatus.NotFound, (await Reconcile(p with { Subject = "someone-else" }, ReconciliationOutcome.Settled)).Status, "the named user's payment only");
    }
}
