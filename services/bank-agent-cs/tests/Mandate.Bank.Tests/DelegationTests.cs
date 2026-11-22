using System.Text.Json;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;

namespace Mandate.Bank.Tests;

/// <summary>The C# verifier against the shared golden vectors and the Go-issued samples.</summary>
public sealed class DelegationTests
{
    private static readonly string[] Rules = ["R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11"];

    private static JsonDocument Vectors() =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(Paths.Contracts, "testdata", "delegation-vectors.json")));

    private static DelegationResult Run(DelegationVerifier verifier, JsonElement v)
    {
        if (v.TryGetProperty("trust_bundle_pem", out var own)) // per-vector bundle (intermediate cases)
        {
            verifier = new DelegationVerifier(own.GetString()!) { Skip = verifier.Skip };
        }
        var rev = v.GetProperty("revocation");
        var serials = rev.GetProperty("serials").EnumerateArray().Select(s => s.GetString()!).ToHashSet();
        var req = v.GetProperty("request");
        var request = req.TryGetProperty("payment", out var p)
            ? new DelegationRequest(req.GetProperty("scope").GetString()!, p.GetProperty("payee_id").GetString(), p.GetProperty("currency").GetString(),
                p.GetProperty("amount_minor").GetInt64())
            : new DelegationRequest(req.GetProperty("scope").GetString()!);
        return verifier.Verify(v.GetProperty("header").GetString(), DateTimeOffset.FromUnixTimeSeconds(v.GetProperty("now").GetInt64()),
            new RevocationSnapshot(serials, DateTimeOffset.FromUnixTimeSeconds(rev.GetProperty("issued_at").GetInt64())),
            TimeSpan.FromSeconds(v.GetProperty("max_staleness_seconds").GetInt32()), v.GetProperty("peer_spiffe_id").GetString(),
            v.GetProperty("token_sub").GetString()!, request);
    }

    [Test]
    public void Golden_vectors_pass()
    {
        using var doc = Vectors();
        var verifier = new DelegationVerifier(doc.RootElement.GetProperty("trust_bundle_pem").GetString()!);
        var vectors = doc.RootElement.GetProperty("vectors").EnumerateArray().ToList();
        Assert.True(vectors.Count >= 40, "vector count");
        var failures = new List<string>();
        foreach (var v in vectors)
        {
            var got = Run(verifier, v);
            var want = v.GetProperty("expected").GetString();
            if (got.Reason != want || (want != "accept" && got.Rule != v.GetProperty("expected_rule").GetString()))
            {
                failures.Add($"{v.GetProperty("id").GetString()}: expected {want}, got {got.Reason} ({got.Rule})");
            }
        }
        Assert.True(failures.Count == 0, string.Join("; ", failures));
    }

    /// <summary>CX-2 resource test: hostile sizes are malformed (R1) within a small time budget.</summary>
    [Test]
    public void Hostile_sizes_are_rejected_quickly()
    {
        using var doc = Vectors();
        var verifier = new DelegationVerifier(doc.RootElement.GetProperty("trust_bundle_pem").GetString()!);
        var v = doc.RootElement.GetProperty("vectors")[0];
        var leaf = JsonSerializer.Deserialize<string[]>(v.GetProperty("header").GetString()!)![0];
        var cases = new Dictionary<string, string> {
            ["1 MB header"] = "[\"" + new string('A', 1 << 20) + "\"]",
            ["100 certificates"] = JsonSerializer.Serialize(Enumerable.Repeat(leaf, 100)),
            ["100 entries within 8 KiB"] = JsonSerializer.Serialize(Enumerable.Repeat("AA", 100)),
            ["1 MB of nested JSON arrays"] = new string('[', 1 << 20),
        };
        foreach (var (name, header) in cases)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var r = verifier.Verify(header, DateTimeOffset.FromUnixTimeSeconds(v.GetProperty("now").GetInt64()),
                new RevocationSnapshot(new HashSet<string>(), DateTimeOffset.FromUnixTimeSeconds(v.GetProperty("now").GetInt64())), TimeSpan.FromSeconds(30),
                v.GetProperty("peer_spiffe_id").GetString(), v.GetProperty("token_sub").GetString()!, new DelegationRequest("mail:read"));
            Assert.True(sw.ElapsedMilliseconds < 500, $"{name}: took {sw.ElapsedMilliseconds} ms");
            Assert.True(r.Reason == "malformed" && r.Rule == "R1", $"{name}: {r.Reason} {r.Rule}");
        }
    }

    /// <summary>Disable one rule at a time; at least one vector must then fail (AGENTS.md mutation rule).</summary>
    [Test]
    public void Every_rule_is_caught_by_a_vector()
    {
        using var doc = Vectors();
        var bundle = doc.RootElement.GetProperty("trust_bundle_pem").GetString()!;
        var vectors = doc.RootElement.GetProperty("vectors").EnumerateArray().ToList();
        var table = new List<string>();
        foreach (var rule in Rules)
        {
            var verifier = new DelegationVerifier(bundle) { Skip = new HashSet<string> { rule } };
            var caught = vectors.Where(v => Run(verifier, v).Reason != v.GetProperty("expected").GetString()).Select(v => v.GetProperty("id").GetString()).ToList();
            Assert.True(caught.Count > 0, $"no vector fails with {rule} disabled");
            table.Add($"| {rule} | {caught.Count} | {caught[0]} |");
        }
        Console.WriteLine("     | Rule disabled | Vectors that fail | Example |\n" + string.Join("\n", table.Select(t => "     " + t)));
    }

    /// <summary>Certificates issued by the Go trust authority verify in C# (interop through the OID shim).</summary>
    [Test]
    public void Go_issued_certificates_verify_in_dotnet()
    {
        var path = Path.Combine(Paths.Contracts, "testdata", "generated", "trust-certificates.json");
        if (!File.Exists(path))
        {
            throw new AssertionException("missing trust-certificates.json: run the trust-go tests first (make trust)");
        }
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var s = doc.RootElement;
        var verifier = new DelegationVerifier(s.GetProperty("trust_bundle_pem").GetString()!);
        var at = DateTimeOffset.Parse(s.GetProperty("generated_at").GetString()!, System.Globalization.CultureInfo.InvariantCulture).AddSeconds(5);
        var none = new RevocationSnapshot(new HashSet<string>(), at);
        var peer = s.GetProperty("peer_spiffe_id").GetString();
        var sub = s.GetProperty("token_sub").GetString()!;
        var run = verifier.Verify(s.GetProperty("run_header").GetString(), at, none, TimeSpan.FromSeconds(30), peer, sub, new DelegationRequest("mail:read"));
        Assert.True(run.Ok, "Go run certificate: " + run.Reason);
        var pay = verifier.Verify(s.GetProperty("payment_header").GetString(), at, none, TimeSpan.FromSeconds(30), peer, sub,
            new DelegationRequest("payments:initiate", "pye_bescom", "INR", 245000));
        Assert.True(pay.Ok && pay.Leaf!.Kind == "payment" && pay.Leaf.ParentSerial == s.GetProperty("run_serial").GetString(), "Go payment certificate: " + pay.Reason);
        var revoked = new RevocationSnapshot(new HashSet<string> { s.GetProperty("revoked_serial").GetString()! }, at);
        var r = verifier.Verify(s.GetProperty("revoked_header").GetString(), at, revoked, TimeSpan.FromSeconds(30), peer, sub, new DelegationRequest("mail:read"));
        Assert.Equal("revoked", r.Reason, "revoked Go certificate");
    }
}
