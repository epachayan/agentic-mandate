namespace Mandate.Bank.Api;

/// <summary>Maps every route. Each group lives in its own file: health and keys, payments, dispute
/// evidence, reconciliation, the payee registry, and payment status for the MCP server. Handlers are thin: they gate the call, call one application
/// service and map its result.</summary>
internal static class Endpoints
{
    /// <summary>Maps the routes of the bank agent.</summary>
    public static void Map(WebApplication app)
    {
        var opts = app.Services.GetRequiredService<BankOptions>();
        HealthEndpoints.Map(app);
        var v1 = app.MapGroup("/v1");
        PaymentEndpoints.Map(v1, opts);
        EvidenceEndpoints.Map(v1, opts);
        ReconciliationEndpoints.Map(v1, opts);
        RegistryEndpoints.Map(v1, opts);
        StatusEndpoints.Map(v1, opts);
    }
}
