using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;

namespace Mandate.Bank.Api;

/// <summary>RFC 9457 problem answers with the shared type base and, for policy refusals, the reasons.</summary>
internal static class ProblemResults
{
    /// <summary>The problem type URI prefix shared by every service.</summary>
    public const string TypeBase = "https://errors.mandate.internal/";

    /// <summary>A problem of type, with the policy decision's reasons when there is one.</summary>
    public static IResult Problem(int status, string type, string detail, PolicyDecision? decision) => Results.Problem(
        statusCode: status, type: TypeBase + type, detail: detail,
        extensions: decision is null ? null : new Dictionary<string, object?> { ["reasons"] = decision.Reasons, ["require_approval"] = decision.RequireApproval });

    /// <summary>The token's client is not an allowed agent.</summary>
    public static IResult AgentNotAllowed() => Problem(403, "agent_not_allowed", "the calling client is not an allowed agent", null);

    /// <summary>The delegation gate refused the call.</summary>
    public static IResult DelegationDenied(GateOutcome gate) =>
        Problem(403, "policy_denied", "the delegation does not authorise this call (" + (gate.Result?.Reason ?? gate.RejectType) + ")",
            new PolicyDecision(false, false, [gate.RejectType!]));
}
