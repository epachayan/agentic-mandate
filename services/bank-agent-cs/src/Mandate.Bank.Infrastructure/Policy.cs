using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging;

namespace Mandate.Bank.Infrastructure;

/// <summary>
/// Asks the OPA sidecar (policy/payments.rego). Fails closed: any transport error, timeout,
/// non-200 or missing result is a hard deny.
/// </summary>
public sealed class OpaPolicyEngine(HttpClient http, ILogger<OpaPolicyEngine> log) : IPolicyEngine
{
    public const string DecisionPath = "v1/data/mandate/payments/decision";

    internal static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull, // an absent valid_to must not reach Rego as null
    };

    public async Task<PolicyDecision> EvaluateAsync(PolicyInput input, CancellationToken ct)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(2));
            using var resp = await http.PostAsJsonAsync(DecisionPath, new { input }, Json, timeout.Token);
            if (!resp.IsSuccessStatusCode)
            {
                log.LogError("OPA returned {Status}; failing closed", (int)resp.StatusCode);
                return PolicyDecision.FailClosed("policy_unavailable");
            }
            var body = await resp.Content.ReadFromJsonAsync<OpaResponse>(Json, timeout.Token);
            if (body?.Result is null)
            {
                log.LogError("OPA returned no decision; is the policy loaded? failing closed");
                return PolicyDecision.FailClosed("policy_unavailable");
            }
            return new PolicyDecision(body.Result.Allow, body.Result.RequireApproval, body.Result.Reasons ?? []);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            if (ct.IsCancellationRequested)
            {
                throw;
            }
            log.LogError(ex, "OPA unreachable; failing closed");
            return PolicyDecision.FailClosed("policy_unavailable");
        }
    }

    private sealed record OpaResponse(OpaDecision? Result);

    private sealed record OpaDecision(bool Allow, bool RequireApproval, List<string>? Reasons);
}
