using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Mandate.Bank.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;

namespace Mandate.Bank.Tests;

/// <summary>Revocation cache rules from the CX-1 reviews (docs/handoff/codex-review.md).</summary>
public sealed class RevocationCacheTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 1, 12, 0, 0, TimeSpan.Zero);
    private const string Iss = "https://trust-authority.mandate.internal";

    private sealed class Lists
    {
        public readonly ECDsa Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public readonly ManualClock Clock = new(Now);
        public readonly RevocationCache Cache;

        public Lists(HttpClient? http = null)
        {
            Cache = new RevocationCache(http ?? new HttpClient(), new Uri("https://trust.test/v1/revocations"), new Uri("https://trust.test/jwks"),
                Clock, NullLogger<RevocationCache>.Instance) { ExpectedIssuer = Iss };
            Cache.SetKeys(Jwks());
        }

        public string Jwks()
        {
            var p = Key.ExportParameters(false);
            return JsonSerializer.Serialize(new { keys = new[] { new { kty = "EC", crv = "P-256", kid = "t1", x = Base64Url.EncodeToString(p.Q.X), y = Base64Url.EncodeToString(p.Q.Y) } } });
        }

        public string Sign(long number, DateTimeOffset issuedAt, string[]? serials = null, string iss = Iss) =>
            SignRaw(JsonSerializer.Serialize(new { iss, number, issued_at = issuedAt.ToUnixTimeSeconds(), serials = serials ?? [] }));

        public string SignRaw(string payload, string? header = null)
        {
            var head = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(header ?? JsonSerializer.Serialize(new { alg = "ES256", typ = RevocationCache.Typ, kid = "t1" })));
            var body = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(payload));
            var sig = Key.SignData(Encoding.ASCII.GetBytes(head + "." + body), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            return head + "." + body + "." + Base64Url.EncodeToString(sig);
        }
    }

    /// <summary>CXR-05: a list stamped beyond the leeway in the future, or from another issuer, is not installed.</summary>
    [Test]
    public void Future_or_foreign_lists_are_not_installed()
    {
        var l = new Lists();
        Assert.True(l.Cache.Accept(l.Sign(1, Now.AddSeconds(-5)), out var why), "fresh list: " + why);
        Assert.True(!l.Cache.Accept(l.Sign(2, Now.AddDays(7)), out why) && why.Contains("future"), "list from the future: " + why);
        Assert.True(!l.Cache.Accept(l.Sign(3, Now, iss: "https://wrong.example"), out why) && why.Contains("issuer"), "wrong issuer: " + why);
        Assert.True(l.Cache.Number == 1 && l.Cache.Snapshot().IssuedAt == Now.AddSeconds(-5), "state unchanged by refused lists");
        Assert.True(l.Cache.Accept(l.Sign(4, Now.AddSeconds(30)), out why), "within the 30 s leeway: " + why);
    }

    /// <summary>Serves queued responses for /jwks and /v1/revocations.</summary>
    private sealed class Script : HttpMessageHandler
    {
        public readonly Queue<string> Jwks = new();
        public readonly Queue<string> List = new();

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var q = request.RequestUri!.AbsolutePath.EndsWith("/jwks", StringComparison.Ordinal) ? Jwks : List;
            var body = q.Count > 1 ? q.Dequeue() : q.Peek();
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent(body) });
        }
    }

    /// <summary>CXR-10: malformed JWKS, list or event shapes never escape the refresh path; the cache keeps
    /// its state, retries, and recovers when good data arrives.</summary>
    [Test]
    public async Task Malformed_remote_data_never_escapes_and_the_cache_recovers()
    {
        var script = new Script();
        var l = new Lists(new HttpClient(script));
        foreach (var bad in new[] { "e30.e30.AA", l.SignRaw("{}"), l.SignRaw("{\"iss\":1,\"number\":\"x\",\"issued_at\":[],\"serials\":{}}"),
                     l.SignRaw("{\"number\":1,\"issued_at\":99999999999999,\"serials\":[]}"), "not a jws" })
        {
            Assert.True(!l.Cache.Accept(bad, out var why) && why.Length > 0, "malformed list is refused, not thrown: " + bad);
        }
        foreach (var bad in new[] { "{}", "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"k\",\"x\":\"AA\",\"y\":\"AA\"}]}", "[]" })
        {
            script.Jwks.Clear();
            script.Jwks.Enqueue(bad);
            script.List.Clear();
            script.List.Enqueue("e30.e30.AA");
            l.Cache.SetKeys("{\"keys\":[]}");
            await l.Cache.RefreshAsync(CancellationToken.None); // must not throw
        }
        foreach (var ev in new[] { "{}", "{\"type\":\"io.mandate.trust.revoked.v1\",\"data\":{\"serials\":[1],\"list_number\":1.5}}", "[" })
        {
            l.Cache.OnEvent(Encoding.UTF8.GetBytes(ev)); // must not throw
        }
        script.Jwks.Clear();
        script.Jwks.Enqueue(l.Jwks());
        script.List.Clear();
        script.List.Enqueue(l.Sign(5, Now.AddSeconds(-2), ["abc"]));
        await l.Cache.RefreshAsync(CancellationToken.None);
        Assert.True(l.Cache.Number == 5 && l.Cache.Snapshot().Serials.Contains("abc"), "recovers with good data");
    }

    /// <summary>CXR-04: a later event with a lower list number never lowers a serial's watermark.</summary>
    [Test]
    public void Event_watermark_never_moves_backwards()
    {
        var l = new Lists();
        Assert.True(l.Cache.Accept(l.Sign(1, Now.AddSeconds(-5)), out _), "list 1");
        l.Cache.AddFromEvent(["abc"], 3);
        l.Cache.AddFromEvent(["abc"], 2); // reordered or duplicated delivery
        Assert.True(l.Cache.Accept(l.Sign(2, Now.AddSeconds(-1)), out _), "list 2 without abc");
        Assert.True(l.Cache.Snapshot().Serials.Contains("abc"), "abc must stay until a list numbered 3 or more");
        Assert.True(l.Cache.Accept(l.Sign(3, Now, ["abc"]), out _), "list 3");
        Assert.True(l.Cache.Snapshot().Serials.Contains("abc"), "list 3 carries it");
    }

    /// <summary>CXR-14: a list with the same number and a newer issued_at refreshes freshness and can only
    /// add serials; a higher number replaces the set (that is how expired serials leave).</summary>
    [Test]
    public void Same_number_list_never_drops_a_serial()
    {
        var l = new Lists();
        Assert.True(l.Cache.Accept(l.Sign(7, Now.AddSeconds(-10), ["abc"]), out _), "list 7 with abc");
        Assert.True(l.Cache.Accept(l.Sign(7, Now.AddSeconds(-5), []), out var why), "same number, newer: accepted for freshness " + why);
        Assert.True(l.Cache.Snapshot().Serials.Contains("abc") && l.Cache.Snapshot().IssuedAt == Now.AddSeconds(-5), "abc kept, freshness moved");
        Assert.True(l.Cache.Accept(l.Sign(8, Now, ["def"]), out _), "list 8");
        Assert.True(!l.Cache.Snapshot().Serials.Contains("abc") && l.Cache.Snapshot().Serials.Contains("def"), "a higher number replaces the set");
    }
}
