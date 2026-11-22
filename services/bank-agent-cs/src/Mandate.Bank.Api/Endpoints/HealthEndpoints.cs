using Mandate.Bank.Infrastructure;

namespace Mandate.Bank.Api;

/// <summary>/healthz, /readyz and the receipt-signing JWKS.</summary>
internal static class HealthEndpoints
{
    /// <summary>Maps the health and key routes.</summary>
    public static void Map(WebApplication app)
    {
        app.MapGet("/healthz", () => Results.NoContent());
        app.MapGet("/readyz", async (IServiceProvider sp, CancellationToken ct) =>
        {
            if (sp.GetService<PostgresStore>() is { } pg)
            {
                try
                {
                    await pg.PingAsync(ct);
                }
                catch (Exception ex) when (ex is Npgsql.NpgsqlException or TimeoutException)
                {
                    return Results.Problem(statusCode: 503, title: "database unavailable");
                }
            }
            return Results.NoContent();
        });

        app.MapGet("/.well-known/jwks.json", (IServiceProvider sp) =>
            sp.GetService<JwsReceiptSigner>() is { } signer
                ? Results.Text(signer.JwksJson(), "application/json")
                : Results.Problem(statusCode: 503, title: "receipt key not configured"));
    }
}
