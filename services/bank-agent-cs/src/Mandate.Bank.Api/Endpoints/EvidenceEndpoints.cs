using System.Text.Json;
using Mandate.Bank.Application;
using Mandate.Bank.Infrastructure;

namespace Mandate.Bank.Api;

/// <summary>GET /v1/payments/{id}/evidence: dispute evidence (contracts/evidence.md), operator only
/// (ADR D27). The mTLS peer is an operator SPIFFE ID, the token an operator client's with
/// evidence:read, and the operator names the user the dispute is about (sub). Not delegation-gated: it
/// must stay readable after the run's certificates expire or are revoked, which is when disputes
/// happen. Verified offline by tools/mandate-verify.</summary>
internal static class EvidenceEndpoints
{
    /// <summary>Maps the evidence route.</summary>
    public static void Map(RouteGroupBuilder v1, BankOptions opts)
    {
        v1.MapGet("/payments/{id}/evidence", async (string id, string? sub, HttpContext http, EvidenceService evidence, ILoggerFactory logs,
            CancellationToken ct) =>
        {
            var peer = RequestContext.Peer(http);
            if (EvidenceAccess.Refusal(peer, http.User, opts.EvidenceOperatorIds, opts.EvidenceAgents) is { } why)
            {
                return ProblemResults.Problem(403, "evidence_operator_only", why, null);
            }
            if (string.IsNullOrEmpty(sub))
            {
                return ProblemResults.Problem(400, "invalid_request", "sub (the user the payment belongs to) is required", null);
            }
            var export = await evidence.ExportAsync(sub, id, ct);
            logs.CreateLogger("Mandate.Bank.Evidence").LogInformation(
                "evidence export of {PaymentId} for {Subject} by {Operator} via {Peer}: {Found}", id, sub, http.User.FindFirst("sub")?.Value, peer,
                export.Status != EvidenceStatus.NotFound);
            return export.Status switch
            {
                EvidenceStatus.Ready => Results.Json(Bundle(export)),
                EvidenceStatus.NotFound => ProblemResults.Problem(404, "not_found", "payment not found", null),
                EvidenceStatus.Unavailable => ProblemResults.Problem(409, "evidence_unavailable",
                    "evidence exists once the payment is final or unresolved and was made with a delegation", null),
                EvidenceStatus.TrustAuthorityUnconfigured => ProblemResults.Problem(503, "trust_authority_unconfigured",
                    "no trust authority to fetch the audit proof from", null),
                _ => ProblemResults.Problem(502, "audit_proof_unavailable", export.Detail ?? "audit proof unavailable", null),
            };
        }).RequireAuthorization(); // any valid token; EvidenceAccess decides, with a typed refusal
    }

    /// <summary>Version 2 (legacy), 3 (decision evidence) or 4 (and the external bank's signed answer); contracts/evidence.md.</summary>
    internal static Dictionary<string, object?> Bundle(EvidenceExport export)
    {
        var p = export.Payment!;
        var bundle = new Dictionary<string, object?>
        {
            ["version"] = p.DecisionEvidenceJson is null ? 2 : p.BankResponse is null ? 3 : 4,
            ["payment_id"] = p.Id,
            ["intent"] = JsonSerializer.Deserialize<JsonElement>(PaymentIntentJson.Serialize(p.Intent)),
            ["accepted_at"] = export.AcceptedAt,
            ["peer_spiffe_id"] = p.DelegationPeer,
            ["delegation"] = p.DelegationHeader,
            ["approval_assertion"] = p.ApprovalAssertion,
            ["receipt"] = p.Receipt,
            ["audit"] = export.Audit,
        };
        if (p.DecisionEvidenceJson is not null)
            bundle["decision_evidence"] = JsonSerializer.Deserialize<JsonElement>(p.DecisionEvidenceJson);
        if (p.DecisionEvidenceJson is not null && p.BankResponse is { } answer)
            bundle["bank_response"] = new Dictionary<string, object?> { ["body"] = answer.Body, ["signature"] = answer.Signature };
        return bundle;
    }
}
