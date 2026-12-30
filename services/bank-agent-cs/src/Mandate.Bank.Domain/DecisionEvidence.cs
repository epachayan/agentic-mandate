using System.Text.Json;

namespace Mandate.Bank.Domain;

/// <summary>Builds the immutable acceptance record using the locked commit checks, not a reconstructed input.</summary>
public static class DecisionEvidence
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
    };

    /// <summary>Finalizes decision evidence in the same store transaction that accepts the payment.</summary>
    public static Payment Accept(Payment payment, PolicyMandate locked)
    {
        if (payment.AcceptanceDecision is not { Trace: { } trace } decision)
            return payment; // Directly seeded legacy records have no new acceptance decision.
        var record = new Dictionary<string, object?>
        {
            ["version"] = 1,
            ["payment_id"] = payment.Id,
            ["subject"] = payment.Subject,
            ["intent_hash"] = payment.IntentHash,
            ["accepted_at"] = payment.CreatedAt.ToUnixTimeSeconds(),
            ["query_path"] = PolicyTrace.QueryPath,
            ["policy_hash"] = trace.PolicyHash,
            ["inventory"] = Element(trace.InventoryJson),
            ["provenance"] = Element(trace.ProvenanceJson),
            ["decision_id"] = trace.DecisionId,
            ["input"] = Element(trace.InputJson),
            ["input_hash"] = trace.InputHash,
            ["evaluated_at"] = trace.EvaluatedAt,
            ["decision"] = new { decision.Allow, decision.RequireApproval, decision.Reasons },
            ["commit_checks"] = new Dictionary<string, object?>
            {
                ["accepted"] = true,
                ["mandate"] = LockedMandate(locked),
            },
            ["extraction_claim"] = Element(payment.ExtractionClaimJson ?? ExtractionClaim.NotSupplied),
        };
        var canonical = CanonicalJson.Encode(JsonSerializer.Serialize(record, Json));
        return payment with { DecisionEvidenceJson = canonical, DecisionEvidenceHash = CanonicalJson.Hash(canonical), DecisionEvidenceVersion = 1 };
    }

    private static JsonElement Element(string json) => JsonSerializer.Deserialize<JsonElement>(json);

    private static Dictionary<string, object> LockedMandate(PolicyMandate mandate)
    {
        var values = new Dictionary<string, object>
        {
            ["status"] = mandate.Status,
            ["currency"] = mandate.Currency,
            ["max_individual_minor"] = mandate.MaxIndividualMinor,
            ["period_limit_minor"] = mandate.PeriodLimitMinor,
            ["period_spent_minor"] = mandate.PeriodSpentMinor,
        };
        if (mandate.ValidTo is not null) values["valid_to"] = mandate.ValidTo;
        return values;
    }
}
