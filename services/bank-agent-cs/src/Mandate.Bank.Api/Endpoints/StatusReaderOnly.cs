namespace Mandate.Bank.Api;

/// <summary>Confines a status reader (ADR D39) to the payment status routes, whatever token it holds: with a stolen
/// agent token the MCP server's identity still cannot pay, list payees or export evidence.</summary>
internal static class StatusReaderOnly
{
    /// <summary>True when <paramref name="peer"/> may call <paramref name="path"/> as far as this rule goes.</summary>
    public static bool Allows(string? peer, PathString path, IReadOnlyCollection<string> readers) =>
        peer is null || !readers.Contains(peer, StringComparer.Ordinal) || path.StartsWithSegments("/v1" + StatusEndpoints.Path);

    /// <summary>The middleware. It runs before authentication, so no route decides for itself.</summary>
    public static Func<HttpContext, RequestDelegate, Task> Middleware(BankOptions opts) => (ctx, next) =>
        Allows(RequestContext.Peer(ctx), ctx.Request.Path, opts.StatusReaderIds)
            ? next(ctx)
            : ProblemResults.Problem(403, "status_reader_only", "this identity may read payment status only", null).ExecuteAsync(ctx);
}
