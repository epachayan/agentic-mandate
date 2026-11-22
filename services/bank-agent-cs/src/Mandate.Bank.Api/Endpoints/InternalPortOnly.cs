namespace Mandate.Bank.Api;

/// <summary>Serves the /v1 API only on the internal mTLS listener; on the plain health port a /v1 request gets
/// 404 before authentication runs (AGENTS.md invariant 6, ADR D33 R5). It matches the connection's local port,
/// never the Host header, which the caller controls.</summary>
internal static class InternalPortOnly
{
    /// <summary>True when a request for <paramref name="path"/> arriving on <paramref name="localPort"/> may be routed.</summary>
    public static bool Allows(PathString path, int localPort, int internalPort) =>
        !path.StartsWithSegments("/v1") || localPort == internalPort;

    /// <summary>The middleware for an internal listener on <paramref name="internalPort"/>.</summary>
    public static Func<HttpContext, RequestDelegate, Task> Middleware(int internalPort) => (ctx, next) =>
    {
        if (Allows(ctx.Request.Path, ctx.Connection.LocalPort, internalPort))
        {
            return next(ctx);
        }
        ctx.Response.StatusCode = StatusCodes.Status404NotFound;
        return Task.CompletedTask;
    };
}
