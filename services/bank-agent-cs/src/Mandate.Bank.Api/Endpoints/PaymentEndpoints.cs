using Mandate.Bank.Application;
using Mandate.Bank.Domain;

namespace Mandate.Bank.Api;

/// <summary>POST /v1/payments:evaluate, POST /v1/payments and GET /v1/payments/{id}.</summary>
internal static class PaymentEndpoints
{
    /// <summary>Maps the payment routes.</summary>
    public static void Map(RouteGroupBuilder v1, BankOptions opts)
    {
        v1.MapPost("/payments:evaluate", async (HttpContext http, PaymentService svc, CancellationToken ct) =>
        {
            if (RequestContext.Caller(http, opts) is not { } caller)
            {
                return ProblemResults.AgentNotAllowed();
            }
            var body = await PaymentRequestReader.ReadAsync(http, requireReference: false, ct);
            if (body.Error is not null)
            {
                return body.Error;
            }
            var gate = RequestContext.Gate(http, caller, RequestContext.PaymentRequest(body.Intent!), allowExpiredForReplay: false);
            if (gate.Reject)
            {
                return ProblemResults.DelegationDenied(gate);
            }
            var e = await svc.EvaluateAsync(caller, body.Intent!, body.Assertion, ct, gate.Policy);
            return Results.Ok(new EvaluationDto(e.Decision.Allow, e.Decision.RequireApproval, e.Decision.Reasons, e.IntentHash,
                e.Payee is null ? null : PayeeDto.From(e.Payee)));
        }).RequireAuthorization("payments");

        v1.MapPost("/payments", async (HttpContext http, PaymentService svc, CancellationToken ct) =>
        {
            if (RequestContext.Caller(http, opts) is not { } caller)
            {
                return ProblemResults.AgentNotAllowed();
            }
            var body = await PaymentRequestReader.ReadAsync(http, requireReference: true, ct);
            if (body.Error is not null)
            {
                return body.Error;
            }
            // Verified before the store is touched. An expired delegation alone is let through so that an
            // idempotent replay still returns its payment; a new payment with it is denied by policy.
            var gate = RequestContext.Gate(http, caller, RequestContext.PaymentRequest(body.Intent!), allowExpiredForReplay: true);
            if (gate.Reject)
            {
                return ProblemResults.DelegationDenied(gate);
            }
            var key = http.Request.Headers["Idempotency-Key"].ToString();
            var result = await svc.SubmitAsync(caller, key, body.Reference!, body.Intent!, body.Assertion, ct, gate.Policy,
                RequestContext.Verified(http, gate), body.ExtractionClaimJson);
            return SubmitResponse(result);
        }).RequireAuthorization("payments");

        v1.MapGet("/payments/{id}", async (string id, HttpContext http, PaymentService svc, CancellationToken ct) =>
        {
            if (RequestContext.Caller(http, opts) is not { } caller)
            {
                return ProblemResults.AgentNotAllowed();
            }
            // CXR-16: gated like every agent call. Expiry is tolerated as for a replay (it reads what was done);
            // signature, revocation, binding and the payments:initiate scope still apply.
            if (RequestContext.Gate(http, caller, new DelegationRequest("payments:initiate"), allowExpiredForReplay: true, authorize: true) is
                { Reject: true } denied)
            {
                return ProblemResults.DelegationDenied(denied);
            }
            var p = await svc.GetAsync(caller, id, ct);
            return p is null ? ProblemResults.Problem(404, "not_found", "payment not found", null) : Results.Json(PaymentDto.From(p), BankApp.Json);
        }).RequireAuthorization("payments");
    }

    /// <summary>The one place a submit outcome becomes an HTTP answer.</summary>
    private static IResult SubmitResponse(SubmitResult r) => r.Status switch
    {
        SubmitStatus.Accepted => Results.Json(PaymentDto.From(r.Payment!), BankApp.Json, statusCode: 202),
        SubmitStatus.Replayed => Results.Json(PaymentDto.From(r.Payment!), BankApp.Json, statusCode: 200),
        SubmitStatus.ApprovalRequired => ProblemResults.Problem(403, "approval_required", "a valid approval assertion is required", r.Decision),
        SubmitStatus.Denied => ProblemResults.Problem(403, "policy_denied", "the payment is not allowed", r.Decision),
        SubmitStatus.Conflict => ProblemResults.Problem(422, "idempotency_key_reused", r.Detail!, null),
        SubmitStatus.NotFound => ProblemResults.Problem(404, "mandate_not_found", r.Detail!, r.Decision),
        SubmitStatus.MandateUnavailable => ProblemResults.Problem(409, "mandate_unavailable", r.Detail!, null),
        SubmitStatus.ProvenanceInvalid => ProblemResults.Problem(503, "policy_provenance_invalid", "OPA policy provenance does not match the pinned release", r.Decision),
        SubmitStatus.Forbidden => ProblemResults.Problem(403, "subject_mismatch", r.Detail!, null),
        _ => ProblemResults.Problem(400, "invalid_request", r.Detail ?? "invalid request", null),
    };
}
