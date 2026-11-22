using System.Text.Json;
using Mandate.Bank.Application;

namespace Mandate.Bank.Infrastructure;

/// <summary>Reads audit proofs from the trust authority over the mTLS client named "trust-authority".</summary>
public sealed class TrustAuthorityClient(HttpClient http, Uri baseUri) : ITrustAuthorityClient
{
    /// <inheritdoc />
    public async Task<AuditProofResult> GetAuditProofAsync(IReadOnlyList<string> serials, long until, CancellationToken ct)
    {
        var query = string.Join("&", serials.Select(s => "serial=" + s));
        try
        {
            using var resp = await http.GetAsync(new Uri(baseUri, $"/v1/audit/proof?{query}&until={until}"), ct);
            if (!resp.IsSuccessStatusCode)
            {
                return AuditProofResult.Failed($"trust authority answered {(int)resp.StatusCode}");
            }
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            return AuditProofResult.Of(doc.RootElement.Clone());
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            return AuditProofResult.Failed(ex.GetType().Name);
        }
    }
}
