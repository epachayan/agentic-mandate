using System.Text.Json;
using System.Text.Json.Serialization;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;

namespace Mandate.Bank.Tests;

/// <summary>In-memory store with the same semantics as PostgresStore (see StoreContractTests).</summary>
public sealed class InMemoryStore : IPaymentStore, IRegistry
{
    private readonly object _lock = new();
    private readonly Dictionary<string, Payment> _payments = new();
    private readonly Dictionary<(string, string), IdempotencyRecord> _keys = new();
    private readonly HashSet<string> _jtis = new();
    private readonly List<(OutboxMessage Msg, DateTimeOffset? LockedUntil, bool Published)> _outbox = new();
    private long _nextOutbox;
    public Dictionary<(string, string), Payee> Payees { get; } = new();
    public Dictionary<(string, string), MandateConsent> Mandates { get; } = new();

    public IReadOnlyList<OutboxMessage> Outbox
    {
        get
        {
            lock (_lock)
            {
                return _outbox.Select(o => o.Msg).ToList();
            }
        }
    }

    public Task<IdempotencyRecord?> FindIdempotencyAsync(string subject, string key, CancellationToken ct)
    {
        lock (_lock)
        {
            return Task.FromResult(_keys.GetValueOrDefault((subject, key)));
        }
    }

    public Task<CreateOutcome> CreateAcceptedAsync(NewPayment req, CancellationToken ct)
    {
        lock (_lock)
        {
            var p = req.Payment;
            if (_keys.TryGetValue((p.Subject, req.IdempotencyKey), out var existing))
            {
                return Task.FromResult(existing.RequestHash == req.RequestHash
                    ? new CreateOutcome(CreateStatus.Replay, _payments[existing.PaymentId])
                    : new CreateOutcome(CreateStatus.KeyConflict, null));
            }
            if (!Mandates.TryGetValue((p.Subject, p.Intent.MandateId), out var mandate) ||
                mandate.Status != "authorised" || mandate.Currency != p.Intent.Currency ||
                p.Intent.AmountMinor > mandate.MaxIndividualMinor || mandate.ValidTo is { } validTo && p.CreatedAt >= validTo)
            {
                return Task.FromResult(new CreateOutcome(CreateStatus.MandateUnavailable, null));
            }
            var spent = Spent(p.Subject, p.Intent.MandateId, req.PeriodStart);
            if (spent + p.Intent.AmountMinor > mandate.PeriodLimitMinor)
            {
                return Task.FromResult(new CreateOutcome(CreateStatus.PeriodLimitExceeded, null));
            }
            if (p.ApprovalJti is not null && !_jtis.Add(p.ApprovalJti))
            {
                return Task.FromResult(new CreateOutcome(CreateStatus.ApprovalReplayed, null));
            }
            p = DecisionEvidence.Accept(p, new PolicyMandate(mandate.Status, mandate.Currency, mandate.MaxIndividualMinor,
                mandate.PeriodLimitMinor, spent, mandate.ValidTo?.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ")))
                with { AcceptanceDecision = null, ExtractionClaimJson = null };
            _keys[(p.Subject, req.IdempotencyKey)] = new IdempotencyRecord(req.RequestHash, p.Id);
            _payments[p.Id] = p;
            Enqueue(req.Event);
            return Task.FromResult(new CreateOutcome(CreateStatus.Created, p));
        }
    }

    private void Enqueue(OutboxMessage m) => _outbox.Add((m with { Id = ++_nextOutbox }, null, false));

    private long Spent(string subject, string mandateId, DateTimeOffset since) => _payments.Values
        .Where(x => x.Subject == subject && x.Intent.MandateId == mandateId && x.CreatedAt >= since &&
                    x.Status is PaymentStatus.Accepted or PaymentStatus.Submitted or PaymentStatus.Unresolved or PaymentStatus.Settled)
        .Sum(x => x.Intent.AmountMinor);

    public Task<Payment?> GetAsync(string subject, string paymentId, CancellationToken ct)
    {
        lock (_lock)
        {
            return Task.FromResult(_payments.TryGetValue(paymentId, out var p) && p.Subject == subject ? p : null);
        }
    }

    public Task<IReadOnlyList<Payment>> ListRecentAsync(string subject, int limit, CancellationToken ct)
    {
        lock (_lock)
        {
            return Task.FromResult<IReadOnlyList<Payment>>(_payments.Values.Where(x => x.Subject == subject)
                .OrderByDescending(x => x.CreatedAt).ThenBy(x => x.Id, StringComparer.Ordinal).Take(limit).ToList());
        }
    }

    public Task<long> PeriodSpentAsync(string subject, string mandateId, DateTimeOffset periodStart, CancellationToken ct)
    {
        lock (_lock)
        {
            return Task.FromResult(Spent(subject, mandateId, periodStart));
        }
    }

    public Task<int> PriorSettledPaymentsAsync(string subject, string payeeId, CancellationToken ct)
    {
        lock (_lock)
        {
            return Task.FromResult(_payments.Values.Count(x => x.Subject == subject && x.Intent.PayeeId == payeeId && x.Status == PaymentStatus.Settled));
        }
    }

    public Task<IReadOnlyList<Payment>> ClaimDueAsync(int limit, TimeSpan lease, DateTimeOffset now, CancellationToken ct)
    {
        lock (_lock)
        {
            var due = _payments.Values.Where(x => (x.Status is PaymentStatus.Accepted or PaymentStatus.Submitted ||
                    (x.Status == PaymentStatus.Unresolved && x.BankPaymentId is not null)) && x.NextAttemptAt <= now)
                .OrderBy(x => x.NextAttemptAt).Take(limit).ToList();
            var claimed = new List<Payment>();
            foreach (var p in due)
            {
                var c = p with { NextAttemptAt = now + lease, Version = p.Version + 1 };
                _payments[p.Id] = c;
                claimed.Add(c);
            }
            return Task.FromResult<IReadOnlyList<Payment>>(claimed);
        }
    }

    public Task<bool> UpdateAsync(Payment p, long expectedVersion, OutboxMessage? evt, CancellationToken ct)
    {
        lock (_lock)
        {
            if (!_payments.TryGetValue(p.Id, out var current) || current.Version != expectedVersion)
            {
                return Task.FromResult(false);
            }
            _payments[p.Id] = p with {
                Version = expectedVersion + 1,
                DecisionEvidenceJson = current.DecisionEvidenceJson,
                DecisionEvidenceHash = current.DecisionEvidenceHash,
                DecisionEvidenceVersion = current.DecisionEvidenceVersion,
            };
            if (evt is not null)
            {
                Enqueue(evt);
            }
            return Task.FromResult(true);
        }
    }

    public Task<IReadOnlyList<OutboxMessage>> ClaimOutboxAsync(int limit, TimeSpan lease, DateTimeOffset now, CancellationToken ct)
    {
        lock (_lock)
        {
            var list = new List<OutboxMessage>();
            for (var i = 0; i < _outbox.Count && list.Count < limit; i++)
            {
                var o = _outbox[i];
                if (o.Published || o.LockedUntil > now)
                {
                    continue;
                }
                _outbox[i] = (o.Msg, now + lease, false);
                list.Add(o.Msg);
            }
            return Task.FromResult<IReadOnlyList<OutboxMessage>>(list);
        }
    }

    public Task MarkPublishedAsync(IReadOnlyList<long> ids, CancellationToken ct)
    {
        lock (_lock)
        {
            for (var i = 0; i < _outbox.Count; i++)
            {
                if (ids.Contains(_outbox[i].Msg.Id))
                {
                    _outbox[i] = (_outbox[i].Msg, null, true);
                }
            }
            return Task.CompletedTask;
        }
    }

    public Task<Payee?> GetPayeeAsync(string subject, string payeeId, CancellationToken ct) => Task.FromResult(Payees.GetValueOrDefault((subject, payeeId)));

    public Task<IReadOnlyList<Payee>> ListPayeesAsync(string subject, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<Payee>>(Payees.Values.Where(p => p.Subject == subject).ToList());

    public Task<MandateConsent?> GetMandateAsync(string subject, string mandateId, CancellationToken ct) => Task.FromResult(Mandates.GetValueOrDefault((subject, mandateId)));

    public Task<IReadOnlyList<MandateConsent>> ListMandatesAsync(string subject, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<MandateConsent>>(Mandates.Values.Where(m => m.Subject == subject).ToList());
}

/// <summary>Same rules as policy/payments.rego, for unit tests. The real policy is exercised by
/// OpaIntegrationTests against an OPA server.</summary>
public sealed class RegoMirrorPolicy : IPolicyEngine
{
    public int Calls { get; private set; }
    public List<PolicyInput> Inputs { get; } = [];

    private static readonly JsonSerializerOptions InputJson = new() {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private static PolicyTrace TestTrace(PolicyInput input)
    {
        // Test-only stand-in. The production engine must obtain provenance from OPA's response.
        var sent = CanonicalJson.Encode(JsonSerializer.Serialize(input, InputJson));
        var inventory = CanonicalJson.Encode("[{\"path\":\"data.json\",\"sha256\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}," +
            "{\"path\":\"payments.rego\",\"sha256\":\"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\"}]");
        var hash = CanonicalJson.Hash(inventory);
        var provenance = "{\"bundles\":{\"mandate\":{\"revision\":\"" + hash + "\"}},\"version\":\"1.10.1\"}";
        return new PolicyTrace(sent, CanonicalJson.Hash(sent), hash, inventory, provenance);
    }

    public Task<PolicyDecision> EvaluateAsync(PolicyInput i, CancellationToken ct)
    {
        Calls++;
        Inputs.Add(i);
        var deny = new List<string>();
        if (i.Actor.ClientId != "mandate-agent")
        {
            deny.Add("agent_not_allowed");
        }

        if (!i.Scopes.Contains("payments:initiate"))
        {
            deny.Add("missing_scope");
        }

        if (i.Intent.Currency != "INR")
        {
            deny.Add("currency_not_allowed");
        }

        if (!i.Payee.Registered)
        {
            deny.Add("payee_not_registered");
        }
        else if (i.Payee.Status != "active")
        {
            deny.Add("payee_inactive");
        }

        if (i.Mandate.Status != "authorised")
        {
            deny.Add("mandate_inactive");
        }

        if (i.Intent.AmountMinor > i.Mandate.MaxIndividualMinor)
        {
            deny.Add("exceeds_individual_limit");
        }

        if (i.Mandate.PeriodSpentMinor + i.Intent.AmountMinor > i.Mandate.PeriodLimitMinor)
        {
            deny.Add("exceeds_period_limit");
        }

        if (i.Delegation is { Mode: "enforce" } d)
        {
            if (!d.Present)
            {
                deny.Add("delegation_missing");
            }
            else if (d.Revoked)
            {
                deny.Add("delegation_revoked");
            }
            else if (!d.Valid)
            {
                deny.Add("delegation_invalid");
            }
            else
            {
                if (!d.Scopes.Contains("payments:initiate") || d.Kind != "payment")
                {
                    deny.Add("scope_exceeds_delegation");
                }

                if (i.Intent.AmountMinor > d.MaxAmountMinor)
                {
                    deny.Add("amount_exceeds_delegation");
                }

                if (i.Intent.PayeeId != d.PayeeId)
                {
                    deny.Add("payee_mismatch_delegation");
                }

                if (i.Intent.Currency != d.Currency)
                {
                    deny.Add("currency_mismatch_delegation");
                }
            }
        }
        if (deny.Count > 0)
        {
            return Task.FromResult(new PolicyDecision(false, false, deny.Order().ToList()) { Trace = TestTrace(i) });
        }

        var need = new List<string>();
        if (i.Intent.AmountMinor > 200000)
        {
            need.Add("above_auto_approve_limit");
        }

        if (i.Payee.PriorPayments == 0)
        {
            need.Add("first_payment_to_payee");
        }

        if ((double)(i.Mandate.PeriodSpentMinor + i.Intent.AmountMinor) / i.Mandate.PeriodLimitMinor > 0.8)
        {
            need.Add("high_period_usage");
        }

        var ok = need.Count == 0 || (i.Approval.Present && i.Approval.Valid);
        return Task.FromResult(new PolicyDecision(ok, need.Count > 0, need.Order().ToList()) { Trace = TestTrace(i) });
    }
}

public sealed class CallbackPolicy(Func<PolicyInput, CancellationToken, Task<PolicyDecision>> evaluate) : IPolicyEngine
{
    public Task<PolicyDecision> EvaluateAsync(PolicyInput input, CancellationToken ct) => evaluate(input, ct);
}

public sealed class FakeApprovals : IApprovalVerifier
{
    /// <summary>What the fake prompt showed: the seeded BESCOM payee (ADR D30).</summary>
    public static readonly ApprovalDisplay BescomDisplay = new("BESCOM", "XXXXXXXX1234");

    public Task<ApprovalCheck> VerifyAsync(string assertion, string subject, string intentHash, CancellationToken ct) =>
        Task.FromResult(assertion.StartsWith("valid:", StringComparison.Ordinal) && assertion == $"valid:{subject}:{intentHash}:{assertion.Split(':')[^1]}"
            ? new ApprovalCheck(true, "apv_" + assertion.Split(':')[^1], null) { Display = BescomDisplay }
            : ApprovalCheck.Invalid("bad"));

    public static string Make(string subject, string hash, string jti) => $"valid:{subject}:{hash}:{jti}";
}

public sealed class ScriptedBank : IBankAdapter
{
    public Queue<Func<BankInstruction, BankResult>> Submits { get; } = new();
    public Queue<Func<string, BankResult>> Polls { get; } = new();
    public List<string> IdempotencyKeys { get; } = new();
    public List<BankInstruction> Instructions { get; } = new();

    public Task<BankResult> SubmitAsync(BankInstruction i, CancellationToken ct)
    {
        IdempotencyKeys.Add(i.IdempotencyKey);
        Instructions.Add(i);
        return Task.FromResult(Submits.Dequeue()(i));
    }

    public List<ExpectedPayment> Expected { get; } = new();

    public Task<BankResult> GetStatusAsync(string bankPaymentId, ExpectedPayment expected, CancellationToken ct)
    {
        Expected.Add(expected);
        return Task.FromResult(Polls.Dequeue()(bankPaymentId));
    }
}

public sealed class ManualClock(DateTimeOffset start) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = start;

    public override DateTimeOffset GetUtcNow() => Now;
}

public static class Fixtures
{
    public const string Subject = "3f6c1a2e-9b7d-4f1e-8a55-0c2d9e4b7a10";
    public static readonly CallerIdentity Caller = new(Subject, "mandate-agent", ["payments:initiate", "payees:read"]);

    public static PaymentIntent Intent(string amount = "1450.00", string payee = "payee-bescom") =>
        new(amount, "INR", "vrp-1", payee, "BESCOM Oct 2026", Subject);

    public static InMemoryStore SeededStore(int priorPayments = 0)
    {
        var s = new InMemoryStore();
        s.Payees[(Subject, "payee-bescom")] = new Payee("payee-bescom", Subject, "BESCOM", "IN.IFSC.ACCOUNT", "HDFC0000001:50100012341234", "active", ["bescom", "electricity"], "utility");
        s.Payees[(Subject, "payee-suspended")] = new Payee("payee-suspended", Subject, "Old ISP", "IN.IFSC.ACCOUNT", "X:1", "suspended", [], null);
        s.Mandates[(Subject, "vrp-1")] = new MandateConsent("vrp-1", Subject, "authorised", "INR", 1_000_000, 5_000_000, "Month", null, "debtor-1");
        return s;
    }
}
