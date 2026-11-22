using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using B64 = System.Buffers.Text.Base64Url;

namespace Mandate.Bank.Tests;

/// <summary>CXR-03: the expired-for-replay exception tolerates only expiry; every other rule still runs.</summary>
public sealed class ExpiredReplayTests
{
    private static (DelegationGate Gate, JsonElement V, string Header, string Bundle) Setup(bool revokeLeaf = false, bool staleList = false)
    {
        var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(Paths.Contracts, "testdata", "delegation-vectors.json")));
        var v = doc.RootElement.GetProperty("vectors").EnumerateArray().First(x => x.GetProperty("id").GetString() == "r3_expired_leaf");
        var bundle = doc.RootElement.GetProperty("trust_bundle_pem").GetString()!;
        var header = v.GetProperty("header").GetString()!;
        var now = DateTimeOffset.FromUnixTimeSeconds(v.GetProperty("now").GetInt64());
        var serials = new HashSet<string>();
        if (revokeLeaf)
        {
            serials.Add(LeafSerial(header));
        }
        var cache = new RevocationCache(new HttpClient(), new Uri("https://t/v1/revocations"), new Uri("https://t/jwks"), new ManualClock(now),
            NullLogger<RevocationCache>.Instance);
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var p = key.ExportParameters(false);
        cache.SetKeys(JsonSerializer.Serialize(new { keys = new[] { new { kty = "EC", crv = "P-256", kid = "k", x = B64.EncodeToString(p.Q.X), y = B64.EncodeToString(p.Q.Y) } } }));
        var head = B64.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(new { alg = "ES256", typ = RevocationCache.Typ, kid = "k" }));
        var body = B64.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(new {
            iss = "i",
            number = 1,
            issued_at = (staleList ? now.AddMinutes(-5) : now.AddSeconds(-5)).ToUnixTimeSeconds(),
            serials
        }));
        var sig = key.SignData(System.Text.Encoding.ASCII.GetBytes(head + "." + body), System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        Assert.True(cache.Accept(head + "." + body + "." + B64.EncodeToString(sig), out var why), "list: " + why);
        var gate = new DelegationGate(DelegationMode.Enforce, new DelegationVerifier(bundle), cache, TimeSpan.FromSeconds(30),
            new ManualClock(now), NullLogger<DelegationGate>.Instance);
        return (gate, v, header, bundle);
    }

    private static string[] Entries(string header) => JsonSerializer.Deserialize<string[]>(header)!;

    private static string LeafSerial(string header)
    {
        using var c = X509CertificateLoader.LoadCertificate(B64.DecodeFromChars(Entries(header)[0]));
        return c.SerialNumber.ToLowerInvariant().TrimStart('0');
    }

    private static string Tampered(string header)
    {
        var e = Entries(header);
        var der = B64.DecodeFromChars(e[0]);
        var i = der.AsSpan().IndexOf("\"sub\":\""u8) + 7;
        der[i] ^= 0x01; // one claims byte after signing
        e[0] = B64.EncodeToString(der);
        return JsonSerializer.Serialize(e);
    }

    private static GateOutcome Replay(DelegationGate g, string header, string peer, string sub) =>
        g.Check(header, peer, sub, new DelegationRequest("mail:read"), authorize: false, allowExpiredForReplay: true);

    [Test]
    public void Expired_replay_still_needs_every_other_rule()
    {
        var (g, v, header, _) = Setup();
        var peer = v.GetProperty("peer_spiffe_id").GetString()!;
        var sub = v.GetProperty("token_sub").GetString()!;
        var clean = Replay(g, header, peer, sub);
        Assert.True(!clean.Reject && clean.Result!.OnlyExpired && clean.Policy is { Valid: false, Reason: "expired" }, "a clean expired delegation still replays");
        Assert.True(Replay(g, Tampered(header), peer, sub).Reject, "expired and tampered");
        Assert.True(Replay(g, header, "spiffe://mandate.internal/ns/mandate/sa/gateway", sub).Reject, "expired and presented by another workload");
        Assert.True(Replay(g, header, peer, "someone-else").Reject, "expired and another user's token");
        Assert.True(Replay(Setup(revokeLeaf: true).Gate, header, peer, sub).Reject, "expired and revoked");
        Assert.True(Replay(Setup(staleList: true).Gate, header, peer, sub).Reject, "expired with a stale revocation list");
        Assert.True(g.Check(header, peer, sub, new DelegationRequest("mail:read"), false, allowExpiredForReplay: false).Reject, "no replay exception: rejected");
    }
}
