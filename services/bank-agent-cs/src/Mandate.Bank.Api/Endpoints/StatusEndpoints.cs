using Mandate.Bank.Application;
using Mandate.Bank.Domain;

namespace Mandate.Bank.Api;

/// <summary>GET /v1/payment-status and GET /v1/payment-status/{id}: what the MCP server may read (ADR D39). It is
/// no agent of the user's run, so it presents no delegation; its identity, its client and its scope open these
/// two routes and nothing else (<see cref="StatusReaderOnly"/>).</summary>
internal static class StatusEndpoints
{
    /// <summary>The scope only the MCP server's client holds. It cannot pay.</summary>
    public const string Scope = "payments:read";

    /// <summary>The path both routes live under.</summary>
    public const string Path = "/payment-status";

    /// <summary>How many payments the list returns.</summary>
    public const int Recent = 20;

    /// <summary>Maps the status routes.</summary>
    public static void Map(RouteGroupBuilder v1, BankOptions opts)
    {
        v1.MapGet(Path + "/{id}", async (string id, HttpContext http, IPaymentStore store, CancellationToken ct) =>
        {
            if (Reader(http, opts) is not { } subject)
            {
                return Refused();
            }
            var p = await store.GetAsync(subject, id, ct);
            return p is null ? ProblemResults.Problem(404, "not_found", "payment not found", null) : Results.Json(PaymentStatusDto.From(p), BankApp.Json);
        }).RequireAuthorization(); // any valid token; Reader decides, with a typed refusal

        v1.MapGet(Path, async (HttpContext http, IPaymentStore store, CancellationToken ct) =>
        {
            if (Reader(http, opts) is not { } subject)
            {
                return Refused();
            }
            var list = await store.ListRecentAsync(subject, Recent, ct);
            return Results.Json(new { payments = list.Select(PaymentStatusDto.From) }, BankApp.Json);
        }).RequireAuthorization();
    }

    /// <summary>The user whose payments may be read, or null when the call is refused.</summary>
    private static string? Reader(HttpContext http, BankOptions opts) =>
        EvidenceAccess.Refusal(RequestContext.Peer(http), http.User, opts.StatusReaderIds, opts.StatusReaderAgents, Scope) is null &&
        http.User.FindFirst("sub")?.Value is { Length: > 0 } subject ? subject : null;

    private static IResult Refused() => ProblemResults.Problem(403, "status_reader_only",
        "only a configured status reader, with its own client and " + Scope + ", may read payment status", null);
}

/// <summary>A payment as a status reader sees it: no account, receipt, reason, reference or bank id.</summary>
internal sealed record PaymentStatusDto(string PaymentId, string Status, string Amount, string Currency, string? PayeeName,
    DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt)
{
    /// <summary>The wire form. The name is the registry's, as it was when the payment was accepted.</summary>
    public static PaymentStatusDto From(Payment p) =>
        new(p.Id, p.Status.Wire(), p.Intent.Amount, p.Intent.Currency, p.Creditor?.Name, p.CreatedAt, p.UpdatedAt);
}
