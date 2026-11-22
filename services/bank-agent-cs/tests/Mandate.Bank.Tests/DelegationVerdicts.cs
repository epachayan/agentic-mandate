using System.Text.Json;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;

namespace Mandate.Bank.Tests;

/// <summary>Prints the C# verifier's verdict for every case of a vector file, one JSON object per line,
/// for the differential test (contracts/tools/delegation_diff.py, make delegation-diff).</summary>
public static class DelegationVerdicts
{
    public static int Print(string path)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var verifier = new DelegationVerifier(doc.RootElement.GetProperty("trust_bundle_pem").GetString()!);
        using var stdout = Console.OpenStandardOutput();
        using var w = new StreamWriter(stdout);
        foreach (var v in doc.RootElement.GetProperty("vectors").EnumerateArray())
        {
            var rev = v.GetProperty("revocation");
            var req = v.GetProperty("request");
            var request = req.TryGetProperty("payment", out var p)
                ? new DelegationRequest(req.GetProperty("scope").GetString()!, p.GetProperty("payee_id").GetString(), p.GetProperty("currency").GetString(),
                    p.GetProperty("amount_minor").GetInt64())
                : new DelegationRequest(req.GetProperty("scope").GetString()!);
            string reason, rule;
            try
            {
                var own = v.TryGetProperty("trust_bundle_pem", out var b) ? new DelegationVerifier(b.GetString()!) : verifier;
                var r = own.Verify(v.GetProperty("header").GetString(), DateTimeOffset.FromUnixTimeSeconds(v.GetProperty("now").GetInt64()),
                    new RevocationSnapshot(rev.GetProperty("serials").EnumerateArray().Select(s => s.GetString()!).ToHashSet(),
                        DateTimeOffset.FromUnixTimeSeconds(rev.GetProperty("issued_at").GetInt64())),
                    TimeSpan.FromSeconds(v.GetProperty("max_staleness_seconds").GetInt32()), v.GetProperty("peer_spiffe_id").GetString(),
                    v.GetProperty("token_sub").GetString()!, request);
                (reason, rule) = (r.Reason, r.Rule);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                (reason, rule) = ("exception:" + ex.GetType().Name, "");
            }
            w.WriteLine(JsonSerializer.Serialize(new { id = v.GetProperty("id").GetString(), reason, rule }));
        }
        return 0;
    }
}
