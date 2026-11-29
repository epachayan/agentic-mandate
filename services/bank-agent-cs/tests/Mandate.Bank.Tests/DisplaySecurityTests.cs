using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging.Abstractions;

namespace Mandate.Bank.Tests;

/// <summary>Characterises display ambiguity and the independent single-use approval control.</summary>
public sealed class DisplaySecurityTests
{
    /// <summary>Shows that equal display strings can name distinct registry identities and accounts.</summary>
    [Test]
    public void Distinct_registry_payees_can_have_the_same_truncated_display()
    {
        var original = Fixtures.SeededStore().Payees[(Fixtures.Subject, "payee-bescom")];
        var prefix = new string('A', 60);
        var first = original with { PayeeId = "first", DisplayName = prefix + "One" };
        var second = original with { PayeeId = "second", DisplayName = prefix + "Two", Identification = "OTHER:999999991234" };
        Assert.True(first.PayeeId != second.PayeeId, "distinct registry identities");
        Assert.True(first.Identification != second.Identification, "different creditor accounts share the masked suffix");
        Assert.Equal(ApprovalDisplay.For(first), ApprovalDisplay.For(second), "truncation collision with the same masked account");
        Assert.True(ApprovalDisplay.For(first).Matches(second), "display equality does not prove registry identity");
        Assert.Equal(ApprovalDisplay.Sanitize("A\nB", 60), ApprovalDisplay.Sanitize("A B", 60), "control replacement also loses identity");
    }

    /// <summary>Records Unicode rendering limitations without adopting a new sanitising policy.</summary>
    [Test]
    public void Confusables_invisibles_and_combining_sequences_are_not_normalised()
    {
        Assert.True(ApprovalDisplay.Sanitize("BESCOM", 60) != ApprovalDisplay.Sanitize("B\u0415SCOM", 60), "Cyrillic E remains distinct under exact comparison");
        foreach (var mark in new[] { "\u0085", "\u200b", "\u200d", "\u2028", "\u2029", "\u202e", "\u2066", "\ufeff" })
        {
            var text = "BES" + mark + "COM";
            Assert.Equal(text, ApprovalDisplay.Sanitize(text, 60), "format character is preserved");
            Assert.True(text != ApprovalDisplay.Sanitize("BESCOM", 60), "hidden character is not equal to absence");
        }
        Assert.True(ApprovalDisplay.Sanitize("\u00e9", 60) != ApprovalDisplay.Sanitize("e\u0301", 60), "no canonical normalisation");
        Assert.Equal(new string('A', 59) + "e", ApprovalDisplay.Sanitize(new string('A', 59) + "e\u0301", 60), "code point limit can split a grapheme");
    }

    /// <summary>Separates single-use approval consumption from intent and idempotency equality.</summary>
    [Test]
    public async Task Approval_consumption_is_independent_of_equal_intent_hashes()
    {
        var store = Fixtures.SeededStore();
        var clock = new ManualClock(new DateTimeOffset(2026, 11, 7, 10, 0, 0, TimeSpan.Zero));
        var service = new PaymentService(store, store, new RegoMirrorPolicy(), new FakeApprovals(), clock, NullLogger<PaymentService>.Instance);
        var intent = Fixtures.Intent();
        var sameIntent = intent with { };
        Assert.Equal(intent.Hash(), sameIntent.Hash(), "the replay has the same intent hash");
        var approval = FakeApprovals.Make(Fixtures.Subject, intent.Hash(), "single-use");
        Task<SubmitResult> Submit(string key, string assertion) =>
            service.SubmitAsync(Fixtures.Caller, key, key, sameIntent, assertion, CancellationToken.None);

        var first = await Submit("release:first", approval);
        Assert.Equal(SubmitStatus.Accepted, first.Status, "first use");
        var retry = await Submit("release:first", approval);
        Assert.Equal(SubmitStatus.Replayed, retry.Status, "same request returns existing payment");
        Assert.Equal(first.Payment!.Id, retry.Payment!.Id, "same payment");
        var reused = await Submit("release:second", approval);
        Assert.Equal(SubmitStatus.Denied, reused.Status, "new key cannot reuse approval despite identical intent hash");
        Assert.True(reused.Decision!.Reasons.Contains("approval_already_used"), "single-use refusal");
        Assert.Equal(1, store.Outbox.Count, "denied replay has no new event");
        var fresh = await Submit("release:third", FakeApprovals.Make(Fixtures.Subject, sameIntent.Hash(), "fresh"));
        Assert.Equal(SubmitStatus.Accepted, fresh.Status, "new approval permits identical intent under a new key");
        Assert.True(first.Payment.Id != fresh.Payment!.Id, "intent hash is not a global deduplication key");
    }
}
