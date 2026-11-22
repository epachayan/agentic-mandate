using System.Text.Json;
using Mandate.Bank.Domain;

namespace Mandate.Bank.Tests;

public static class Paths
{
    public static string Contracts
    {
        get
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "contracts")))
            {
                dir = dir.Parent;
            }
            return Path.Combine(dir?.FullName ?? throw new DirectoryNotFoundException("contracts/"), "contracts");
        }
    }
}

public sealed class DomainTests
{
    private static JsonDocument Vectors() => JsonDocument.Parse(File.ReadAllText(Path.Combine(Paths.Contracts, "testdata", "intent-vectors.json")));

    [Test]
    public void Canonicalization_matches_golden_vectors()
    {
        using var v = Vectors();
        var n = 0;
        foreach (var c in v.RootElement.GetProperty("canonicalization").EnumerateArray())
        {
            var map = c.GetProperty("input").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!);
            var name = c.GetProperty("name").GetString();
            Assert.Equal(c.GetProperty("canonical").GetString(), PaymentIntent.Canonicalize(map), $"canonical {name}");
            Assert.Equal(c.GetProperty("intent_hash").GetString(), PaymentIntent.HashMap(map), $"hash {name}");
            n++;
        }
        Assert.True(n >= 8, "vectors present");
    }

    [Test]
    public void Valid_and_invalid_vectors()
    {
        using var v = Vectors();
        foreach (var c in v.RootElement.GetProperty("valid").EnumerateArray())
        {
            var intent = PaymentIntent.Parse(c.GetProperty("input"));
            Assert.Equal(c.GetProperty("intent_hash").GetString(), intent.Hash(), c.GetProperty("name").GetString()!);
        }
        foreach (var c in v.RootElement.GetProperty("invalid").EnumerateArray())
        {
            Assert.Throws<InvalidIntentException>(() => PaymentIntent.Parse(c.GetProperty("input")), c.GetProperty("name").GetString()!);
        }
    }

    [Test]
    public void Amount_minor_units()
    {
        Assert.Equal(145000L, Fixtures.Intent("1450.00").AmountMinor, "1450.00");
        Assert.Equal(1L, Fixtures.Intent("0.01").AmountMinor, "0.01");
        Assert.Equal(99999999999999L, Fixtures.Intent("999999999999.99").AmountMinor, "max");
    }

    [Test]
    public void Payment_lifecycle_rejects_illegal_transitions()
    {
        var now = DateTimeOffset.UtcNow;
        var p = Payment.NewAccepted(Fixtures.Subject, "run-1", Fixtures.Intent(), null, now);
        Assert.True(p.Id.StartsWith("pay_", StringComparison.Ordinal) && p.Id.Length == 26, "payment id format");
        Assert.Equal(32, p.EndToEndId.Length, "end-to-end id length");
        var settled = p.TransitionTo(PaymentStatus.Submitted, now).TransitionTo(PaymentStatus.Settled, now);
        Assert.Throws<InvalidOperationException>(() => settled.TransitionTo(PaymentStatus.Failed, now), "terminal is final");
        Assert.Throws<InvalidOperationException>(() => p.TransitionTo(PaymentStatus.Accepted, now), "no self transition");
    }

    [Test]
    public void Retry_backoff_grows_and_is_capped()
    {
        var now = DateTimeOffset.UtcNow;
        var p = Payment.NewAccepted(Fixtures.Subject, "run-1", Fixtures.Intent(), null, now);
        var r1 = p.ScheduleRetry(now, "x");
        var r5 = Enumerable.Range(0, 4).Aggregate(r1, (acc, _) => acc.ScheduleRetry(now, "x"));
        var r20 = Enumerable.Range(0, 15).Aggregate(r5, (acc, _) => acc.ScheduleRetry(now, "x"));
        Assert.True(r1.NextAttemptAt - now >= TimeSpan.FromSeconds(5) && r1.NextAttemptAt - now < TimeSpan.FromSeconds(7), "first delay ~5s");
        Assert.True(r5.NextAttemptAt - now >= TimeSpan.FromSeconds(80), "fifth delay grows");
        Assert.True(r20.NextAttemptAt - now <= TimeSpan.FromSeconds(360), "capped at ~5 min");
        Assert.Equal(20, r20.Attempts, "attempts counted");
    }

    [Test]
    public void Mandate_period_alignment()
    {
        var m = new MandateConsent("m", "s", "authorised", "INR", 1, 1, "Week", null, "d");
        var wed = new DateTimeOffset(2026, 11, 11, 15, 30, 0, TimeSpan.Zero);
        Assert.Equal(new DateTimeOffset(2026, 11, 9, 0, 0, 0, TimeSpan.Zero), m.PeriodStart(wed), "week starts Monday");
        Assert.Equal(new DateTimeOffset(2026, 11, 1, 0, 0, 0, TimeSpan.Zero), (m with { PeriodType = "Month" }).PeriodStart(wed), "month");
    }

    [Test]
    public void Masked_account_shows_last_four_only()
    {
        var p = new Payee("p", "s", "BESCOM", "IN.IFSC.ACCOUNT", "HDFC0000001:50100012341234", "active", [], null);
        Assert.Equal("XXXXXXXX1234", p.MaskedAccount, "masked");
    }
}
