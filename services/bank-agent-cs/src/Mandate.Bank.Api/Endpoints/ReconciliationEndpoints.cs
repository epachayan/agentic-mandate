using System.Text.Json;
using Mandate.Bank.Application;

namespace Mandate.Bank.Api;

/// <summary>POST /v1/payments/{id}/reconciliation: an operator records the bank's answer about an
/// unresolved payment (ADR D35). Operator only, by the rules of the evidence export (ADR D27) with its
/// own scope. Not delegation-gated: the run's certificates have usually expired by then.</summary>
internal static class ReconciliationEndpoints
{
    /// <summary>The scope only the operator client holds.</summary>
    public const string Scope = "payments:reconcile";

    /// <summary>Maps the reconciliation route.</summary>
    public static void Map(RouteGroupBuilder v1, BankOptions opts)
    {
        v1.MapPost("/payments/{id}/reconciliation", async (string id, HttpContext http, IServiceProvider sp, CancellationToken ct) =>
        {
            if (EvidenceAccess.Refusal(RequestContext.Peer(http), http.User, opts.EvidenceOperatorIds, opts.EvidenceAgents, Scope) is { } why)
            {
                return ProblemResults.Problem(403, "reconciliation_operator_only", why, null);
            }
            if (await ReadAsync(http, ct) is not { } body)
            {
                return ProblemResults.Problem(400, "invalid_body",
                    "body must be exactly {sub, outcome: settled | rejected | not_found, bank_reference}", null);
            }
            if (sp.GetService<IReceiptSigner>() is null)
            {
                return ProblemResults.Problem(503, "receipts_unconfigured", "no receipt signing key", null);
            }
            var result = await sp.GetRequiredService<ReconciliationService>().RecordAsync(new ReconciliationRequest(
                http.User.FindFirst("sub")?.Value ?? "", body.Subject, id, http.Request.Headers["Idempotency-Key"].ToString(),
                body.Outcome, body.BankReference), ct);
            return Response(result);
        }).RequireAuthorization(); // any valid token; EvidenceAccess decides, with a typed refusal
    }

    /// <summary>The one place a reconciliation result becomes an HTTP answer.</summary>
    internal static IResult Response(ReconciliationResult r) => r.Status switch
    {
        ReconciliationStatus.Recorded or ReconciliationStatus.Replayed => Results.Json(PaymentDto.From(r.Payment!), BankApp.Json),
        ReconciliationStatus.NotFound => ProblemResults.Problem(404, "not_found", "payment not found", null),
        ReconciliationStatus.KeyConflict => ProblemResults.Problem(422, "idempotency_key_reused", r.Detail!, null),
        ReconciliationStatus.NotUnresolved => ProblemResults.Problem(409, "payment_not_unresolved", r.Detail!, null),
        ReconciliationStatus.NotProven => ProblemResults.Problem(409, "outcome_not_proven", r.Detail!, null),
        _ => ProblemResults.Problem(400, "invalid_request", r.Detail ?? "invalid request", null),
    };

    private sealed record Body(string Subject, ReconciliationOutcome Outcome, string BankReference);

    /// <summary>Exactly the three string members, or null.</summary>
    private static async Task<Body?> ReadAsync(HttpContext http, CancellationToken ct)
    {
        try
        {
            using var doc = await JsonDocument.ParseAsync(http.Request.Body, cancellationToken: ct);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || root.EnumerateObject().Count() != 3 ||
                Text(root, "sub") is not { Length: > 0 } sub || Text(root, "bank_reference") is not { } reference)
            {
                return null;
            }
            return Text(root, "outcome") switch
            {
                "settled" => new Body(sub, ReconciliationOutcome.Settled, reference),
                "rejected" => new Body(sub, ReconciliationOutcome.Rejected, reference),
                "not_found" => new Body(sub, ReconciliationOutcome.NotFound, reference),
                _ => null,
            };
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string? Text(JsonElement root, string name) =>
        root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
