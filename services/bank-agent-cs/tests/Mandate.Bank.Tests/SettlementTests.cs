using System.Security.Cryptography;
using System.Text.Json;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Mandate.Bank.Tests;

public sealed class SettlementTests : IDisposable
{
    private readonly InMemoryStore _store = Fixtures.SeededStore();
    private readonly ManualClock _clock = new(new DateTimeOffset(2026, 11, 7, 10, 0, 0, TimeSpan.Zero));
    private readonly ScriptedBank _bank = new();
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly JwsReceiptSigner _signer;

    public SettlementTests() => _signer = new JwsReceiptSigner(_key.ExportPkcs8PrivateKeyPem(), "https://bank-agent.mandate.internal");

    public void Dispose()
    {
        _signer.Dispose();
        _key.Dispose();
    }

    private SettlementProcessor Processor(SettlementOptions? o = null) =>
        new(_store, _store, _bank, _signer, _clock, o ?? new SettlementOptions(), NullLogger<SettlementProcessor>.Instance);

    private async Task<Payment> Accepted(string amount = "1450.00")
    {
        var intent = Fixtures.Intent(amount);
        var svc = new PaymentService(_store, _store, new RegoMirrorPolicy(), new FakeApprovals(), _clock, NullLogger<PaymentService>.Instance);
        var r = await svc.SubmitAsync(Fixtures.Caller, "run-1:pay", "run-1", intent, FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "j1"), CancellationToken.None);
        return r.Payment!;
    }

    private async Task<Payment> Current(Payment p) => (await _store.GetAsync(p.Subject, p.Id, CancellationToken.None))!;

    private List<JsonElement> Events() => _store.Outbox.Select(m => JsonElement.Parse(m.Payload).GetProperty("data")).ToList();

    [Test]
    public async Task Immediate_settlement_emits_signed_receipt()
    {
        var p = await Accepted();
        _bank.Submits.Enqueue(_ => new BankResult(BankOutcome.Settled, "vrp-777", null));
        Assert.Equal(1, await Processor().RunOnceAsync(10, CancellationToken.None), "claimed");
        var done = await Current(p);
        Assert.Equal(PaymentStatus.Settled, done.Status, "settled");
        Assert.Equal(p.Id, _bank.IdempotencyKeys[0], "payment id is the bank idempotency key");

        var evt = Events().Last();
        Assert.Equal("settled", evt.GetProperty("status").GetString(), "event status");
        Assert.Equal("accepted", evt.GetProperty("previous_status").GetString(), "previous");
        var receipt = evt.GetProperty("receipt").GetString()!;
        var v = await new JsonWebTokenHandler().ValidateTokenAsync(receipt, new TokenValidationParameters {
            ValidIssuer = "https://bank-agent.mandate.internal",
            ValidateAudience = false,
            ValidateLifetime = false,
            ValidTypes = [JwsReceiptSigner.TokenType],
            IssuerSigningKey = new ECDsaSecurityKey(_key),
        });
        Assert.True(v.IsValid, "receipt verifies: " + v.Exception?.Message);
        var jwt = (JsonWebToken)v.SecurityToken;
        Assert.Equal(p.IntentHash, jwt.GetPayloadValue<string>("intent_hash"), "receipt binds intent");
        Assert.Equal("apv_j1", jwt.GetPayloadValue<string>("approval_jti"), "receipt names approval");
        Assert.True(!jwt.TryGetPayloadValue<long>("exp", out _), "receipts do not expire");
        Samples.Write("bank-payment_settled", _store.Outbox.Last().Payload);
        File.WriteAllText(Path.Combine(Paths.Contracts, "testdata", "generated", "bank-jwks.json"), _signer.JwksJson());
    }

    [Test]
    public async Task Pending_then_poll_to_settled()
    {
        var p = await Accepted();
        _bank.Submits.Enqueue(_ => new BankResult(BankOutcome.Pending, "vrp-1", null));
        await Processor().RunOnceAsync(10, CancellationToken.None);
        Assert.Equal(PaymentStatus.Submitted, (await Current(p)).Status, "submitted");
        Assert.Equal(0, await Processor().RunOnceAsync(10, CancellationToken.None), "not due before poll interval");
        _clock.Now += TimeSpan.FromSeconds(11);
        _bank.Polls.Enqueue(id => new BankResult(BankOutcome.Settled, id, null));
        await Processor().RunOnceAsync(10, CancellationToken.None);
        Assert.Equal(PaymentStatus.Settled, (await Current(p)).Status, "settled after poll");
        Assert.Equal("accepted,submitted,settled", string.Join(',', Events().Select(e => e.GetProperty("status").GetString())), "event sequence");
    }

    [Test]
    public async Task Unknown_outcome_resubmits_with_same_key()
    {
        var p = await Accepted();
        _bank.Submits.Enqueue(_ => throw new BankOutcomeUnknownException("timeout"));
        await Processor().RunOnceAsync(10, CancellationToken.None);
        var after = await Current(p);
        Assert.Equal(PaymentStatus.Submitted, after.Status, "treated as possibly sent");
        Assert.True(after.BankPaymentId is null, "no bank id yet");
        _clock.Now = after.NextAttemptAt;
        _bank.Submits.Enqueue(_ => new BankResult(BankOutcome.Settled, "vrp-9", null)); // bank dedupes on the key
        await Processor().RunOnceAsync(10, CancellationToken.None);
        Assert.Equal(PaymentStatus.Settled, (await Current(p)).Status, "settled");
        Assert.True(_bank.IdempotencyKeys.All(k => k == p.Id) && _bank.IdempotencyKeys.Count == 2, "same idempotency key both times");
    }

    [Test]
    public async Task Registry_edit_after_accept_does_not_change_creditor()
    {
        var p = await Accepted();
        var original = p.Creditor!.Identification;
        var key = (Fixtures.Subject, p.Intent.PayeeId);
        _store.Payees[key] = _store.Payees[key] with { Identification = "ATTACKER-ACCOUNT" };
        _bank.Submits.Enqueue(_ => new BankResult(BankOutcome.Settled, "vrp-1", null));
        await Processor().RunOnceAsync(10, CancellationToken.None);
        Assert.Equal(original, _bank.Instructions.Single().Creditor.Identification, "captured creditor");
    }

    [Test]
    public async Task Unknown_outcome_then_payee_removed_still_resubmits_same_key()
    {
        var p = await Accepted();
        _bank.Submits.Enqueue(_ => throw new BankOutcomeUnknownException("timeout"));
        await Processor().RunOnceAsync(10, CancellationToken.None);
        var after = await Current(p);
        _store.Payees.Remove((Fixtures.Subject, p.Intent.PayeeId));
        _clock.Now = after.NextAttemptAt;
        _bank.Submits.Enqueue(_ => new BankResult(BankOutcome.Pending, "vrp-1", null));
        await Processor().RunOnceAsync(10, CancellationToken.None);
        Assert.Equal(PaymentStatus.Submitted, (await Current(p)).Status, "not failed after registry removal");
        Assert.True(_bank.IdempotencyKeys.Count == 2 && _bank.IdempotencyKeys.All(k => k == p.Id), "same key resubmitted");
    }

    [Test]
    public async Task Suspended_payee_before_first_send_fails_safely()
    {
        var p = await Accepted();
        var key = (Fixtures.Subject, p.Intent.PayeeId);
        _store.Payees[key] = _store.Payees[key] with { Status = "suspended" };
        await Processor().RunOnceAsync(10, CancellationToken.None);
        var done = await Current(p);
        Assert.True(done.Status == PaymentStatus.Failed && done.Reason == "payee_unavailable", "safe failure");
        Assert.Equal(0, _bank.Instructions.Count, "bank not called");
    }

    [Test]
    public async Task Unparseable_201_body_counts_attempts()
    {
        var p = await Accepted();
        var options = new SettlementOptions { MaxUnknownOutcomeAttempts = 2 };
        for (var i = 0; i < 2; i++)
        {
            _bank.Submits.Enqueue(_ => throw new BankOutcomeUnknownException("unparseable 201"));
            await Processor(options).RunOnceAsync(10, CancellationToken.None);
            var current = await Current(p);
            _clock.Now = current.NextAttemptAt;
        }
        var done = await Current(p);
        Assert.True(done.Status == PaymentStatus.Unresolved && done.Reason == "outcome_unknown", "bounded parse failures; the bank may have paid (ADR D35)");
    }

    [Test]
    public async Task Unexpected_exception_counts_an_attempt()
    {
        var p = await Accepted();
        _bank.Submits.Enqueue(_ => throw new InvalidOperationException("bug"));
        await Processor().RunOnceAsync(10, CancellationToken.None);
        var after = await Current(p);
        Assert.True(after.Status == PaymentStatus.Accepted && after.Attempts == 1 && after.Reason == "internal_error", "attempt counted");
    }

    [Test]
    public async Task Transient_failures_retry_then_fail_with_receipt()
    {
        var p = await Accepted();
        var o = new SettlementOptions { MaxTransientAttempts = 3 };
        for (var i = 0; i < 3; i++)
        {
            _bank.Submits.Enqueue(_ => throw new BankTransientException("503"));
            await Processor(o).RunOnceAsync(10, CancellationToken.None);
            _clock.Now = (await Current(p)).NextAttemptAt + TimeSpan.FromSeconds(1);
        }
        var done = await Current(p);
        Assert.Equal(PaymentStatus.Failed, done.Status, "failed after max attempts");
        Assert.Equal("bank_unavailable", done.Reason, "reason");
        Assert.True(done.Receipt is not null, "failed payments get receipts too");
        var spent = await _store.PeriodSpentAsync(Fixtures.Subject, "vrp-1", DateTimeOffset.MinValue, CancellationToken.None);
        Assert.Equal(0L, spent, "failed payment releases its reservation");
    }

    [Test]
    public async Task Bank_rejection_is_terminal()
    {
        var p = await Accepted();
        _bank.Submits.Enqueue(_ => new BankResult(BankOutcome.Rejected, null, "UK.OBIE.Rules.FailsControlParameters"));
        await Processor().RunOnceAsync(10, CancellationToken.None);
        var done = await Current(p);
        Assert.Equal(PaymentStatus.Rejected, done.Status, "rejected");
        Assert.Equal("UK.OBIE.Rules.FailsControlParameters", done.Reason, "bank reason kept");
        Samples.Write("bank-payment_rejected", _store.Outbox.Last().Payload);
    }

    [Test]
    public async Task Concurrent_workers_process_once()
    {
        var p = await Accepted();
        _bank.Submits.Enqueue(_ => new BankResult(BankOutcome.Settled, "vrp-1", null));
        var runs = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Processor().RunOnceAsync(10, CancellationToken.None)));
        Assert.Equal(1, runs.Sum(), "claimed by exactly one worker");
        Assert.Equal(1, _bank.IdempotencyKeys.Count, "bank called once");
        Assert.Equal(PaymentStatus.Settled, (await Current(p)).Status, "settled");
    }
}
