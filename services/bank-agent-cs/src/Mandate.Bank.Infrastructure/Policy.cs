using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging;

namespace Mandate.Bank.Infrastructure;

/// <summary>
/// Asks the OPA sidecar (policy/payments.rego) and keeps the exact input sent. Fails closed: a transport
/// error, timeout, non-200, malformed result, or a policy or engine other than the pinned one is a hard deny.
/// </summary>
public sealed class OpaPolicyEngine(HttpClient http, ILogger<OpaPolicyEngine> log, PolicyRelease? release = null) : IPolicyEngine
{
    public const string DecisionPath = PolicyTrace.QueryPath;

    internal static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public async Task<PolicyDecision> EvaluateAsync(PolicyInput input, CancellationToken ct)
    {
        string canonical;
        try { canonical = CanonicalJson.Encode(JsonSerializer.Serialize(input, Json)); }
        catch (JsonException ex)
        {
            log.LogError(ex, "policy input is outside the canonical integer profile");
            return PolicyDecision.FailClosed("policy_input_invalid");
        }
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(2));
            using var content = new StringContent("{\"input\":" + canonical + "}", Encoding.UTF8, "application/json");
            using var response = await http.PostAsync(DecisionPath + "?provenance=true", content, timeout.Token);
            if (!response.IsSuccessStatusCode)
            {
                log.LogError("OPA returned {Status}; failing closed", (int)response.StatusCode);
                return PolicyDecision.FailClosed("policy_unavailable");
            }
            using var body = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(timeout.Token));
            return Parse(body.RootElement, canonical, release);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            if (ct.IsCancellationRequested) throw;
            log.LogError(ex, "OPA response unavailable or malformed; failing closed");
            return PolicyDecision.FailClosed("policy_unavailable");
        }
    }

    private static PolicyDecision Parse(JsonElement body, string input, PolicyRelease? release)
    {
        try { CanonicalJson.Encode(body); }
        catch (JsonException) { return PolicyDecision.FailClosed("policy_provenance_invalid"); }
        if (body.ValueKind != JsonValueKind.Object || !body.TryGetProperty("result", out var result) ||
            result.ValueKind != JsonValueKind.Object || result.EnumerateObject().Count() != 3 ||
            !result.TryGetProperty("allow", out var allow) ||
            allow.ValueKind is not (JsonValueKind.True or JsonValueKind.False) ||
            !result.TryGetProperty("require_approval", out var require) ||
            require.ValueKind is not (JsonValueKind.True or JsonValueKind.False) ||
            !result.TryGetProperty("reasons", out var reasons) || reasons.ValueKind != JsonValueKind.Array ||
            reasons.EnumerateArray().Any(x => x.ValueKind != JsonValueKind.String))
            return PolicyDecision.FailClosed("policy_unavailable");
        if (release is null || !body.TryGetProperty("provenance", out var provenance) ||
            provenance.ValueKind != JsonValueKind.Object ||
            !provenance.TryGetProperty("version", out var version) || version.ValueKind != JsonValueKind.String ||
            version.GetString() != release.Version ||
            !provenance.TryGetProperty("bundles", out var bundles) || bundles.ValueKind != JsonValueKind.Object ||
            bundles.EnumerateObject().Count() != 1 || !bundles.TryGetProperty("mandate", out var mandate) ||
            mandate.ValueKind != JsonValueKind.Object || mandate.EnumerateObject().Count() != 1 ||
            !mandate.TryGetProperty("revision", out var revision) ||
            revision.ValueKind != JsonValueKind.String ||
            revision.GetString() != release.Hash)
            return PolicyDecision.FailClosed("policy_provenance_invalid");
        var decisionId = body.TryGetProperty("decision_id", out var id) && id.ValueKind == JsonValueKind.String ? id.GetString() : null;
        var trace = new PolicyTrace(input, CanonicalJson.Hash(input), release.Hash, release.InventoryJson,
            CanonicalJson.Encode(provenance), decisionId);
        return new PolicyDecision(allow.GetBoolean(), require.GetBoolean(), reasons.EnumerateArray().Select(x => x.GetString()!).ToArray())
        { Trace = trace };
    }
}
