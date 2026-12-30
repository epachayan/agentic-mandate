using System.Security.Claims;

namespace Mandate.Bank.Api;

/// <summary>Who may export dispute evidence (ADR D27) or reconcile a payment (ADR D35): only an operator. The mTLS peer must be an
/// operator SPIFFE ID, the token's client an operator client, and the token must carry
/// the scope of the call (<c>evidence:read</c> by default). The run's own workload (the orchestrator) is refused.</summary>
public static class EvidenceAccess
{
    public const string Scope = "evidence:read";

    /// <summary>Null when allowed, otherwise the reason it is refused.</summary>
    public static string? Refusal(string? peer, ClaimsPrincipal user, IReadOnlyCollection<string> operatorIds, IReadOnlyCollection<string> operatorAgents,
        string scope = Scope)
    {
        if (peer is null || !operatorIds.Contains(peer, StringComparer.Ordinal))
        {
            return "the mTLS peer is not an operator";
        }
        var azp = user.FindFirst("azp")?.Value;
        if (azp is null || !operatorAgents.Contains(azp, StringComparer.Ordinal))
        {
            return "the token was not issued to an operator client";
        }
        if (!(user.FindFirst("scope")?.Value ?? "").Split(' ').Contains(scope, StringComparer.Ordinal))
        {
            return "the token lacks " + scope;
        }
        return null;
    }
}
