using Mandate.Bank.Application;
using Mandate.Bank.Domain;

namespace Mandate.Bank.Api;

/// <summary>GET /v1/payees and GET /v1/mandates: the user's registry, the only source of payees.</summary>
internal static class RegistryEndpoints
{
    /// <summary>Maps the registry routes.</summary>
    public static void Map(RouteGroupBuilder v1, BankOptions opts)
    {
        v1.MapGet("/payees", async (HttpContext http, IRegistry registry, CancellationToken ct) =>
        {
            if (RequestContext.Caller(http, opts) is not { } caller)
            {
                return ProblemResults.AgentNotAllowed();
            }
            if (RequestContext.Gate(http, caller, new DelegationRequest("payees:read"), allowExpiredForReplay: false, authorize: true) is
                { Reject: true } denied)
            {
                return ProblemResults.DelegationDenied(denied);
            }
            var payees = await registry.ListPayeesAsync(caller.Subject, ct);
            return Results.Json(new { payees = payees.Where(p => p.Status == "active").Select(PayeeDto.From) }, BankApp.Json);
        }).RequireAuthorization("payees");

        v1.MapGet("/mandates", async (HttpContext http, IRegistry registry, IPaymentStore store, TimeProvider clock, CancellationToken ct) =>
        {
            if (RequestContext.Caller(http, opts) is not { } caller)
            {
                return ProblemResults.AgentNotAllowed();
            }
            if (RequestContext.Gate(http, caller, new DelegationRequest("payees:read"), allowExpiredForReplay: false, authorize: true) is
                { Reject: true } denied)
            {
                return ProblemResults.DelegationDenied(denied);
            }
            var list = new List<MandateDto>();
            foreach (var m in await registry.ListMandatesAsync(caller.Subject, ct))
            {
                var spent = await store.PeriodSpentAsync(caller.Subject, m.MandateId, m.PeriodStart(clock.GetUtcNow()), ct);
                list.Add(new MandateDto(m.MandateId, m.Status, m.Currency, m.MaxIndividualMinor, m.PeriodLimitMinor, m.PeriodType, spent, m.ValidTo));
            }
            return Results.Json(new { mandates = list }, BankApp.Json);
        }).RequireAuthorization("payees");
    }
}
