using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;

namespace Mandate.Bank.Api;

/// <summary>Who is calling: the token's agent identity, the mTLS peer, and the delegation gate over both.</summary>
internal static class RequestContext
{
    /// <summary>The calling agent, or null when the token's client is not an allowed agent.</summary>
    public static CallerIdentity? Caller(HttpContext http, BankOptions opts) => CallerFactory.FromPrincipal(http.User, opts.AllowedAgents);

    /// <summary>The mTLS peer's SPIFFE ID, or null without a client certificate.</summary>
    public static string? Peer(HttpContext http) =>
        http.Connection.ClientCertificate is { } cert ? SvidFiles.SpiffeId(cert) : null;

    /// <summary>What a payment call asks the delegation for.</summary>
    public static DelegationRequest PaymentRequest(PaymentIntent intent) =>
        new("payments:initiate", intent.PayeeId, intent.Currency, intent.AmountMinor);

    /// <summary>Verifies the Mandate-Delegation header against the mTLS peer and the token subject.
    /// Payment endpoints leave rule R11 to policy (authorize=false) so it is decided beside the money.</summary>
    public static GateOutcome Gate(HttpContext http, CallerIdentity caller, DelegationRequest request, bool allowExpiredForReplay, bool authorize = false)
    {
        var gate = http.RequestServices.GetRequiredService<DelegationGate>();
        var header = http.Request.Headers[DelegationVerifier.HeaderName].ToString();
        return gate.Check(header, Peer(http), caller.Subject, request, authorize, allowExpiredForReplay);
    }

    /// <summary>The delegation the gate verified for this request, kept with an accepted payment.</summary>
    public static AcceptedDelegation? Verified(HttpContext http, GateOutcome gate)
    {
        if (gate.Result is not { Ok: true, Leaf: { } leaf })
        {
            return null;
        }
        return new AcceptedDelegation(http.Request.Headers[DelegationVerifier.HeaderName].ToString(), Peer(http), leaf.Jti, leaf.ParentSerial);
    }
}
