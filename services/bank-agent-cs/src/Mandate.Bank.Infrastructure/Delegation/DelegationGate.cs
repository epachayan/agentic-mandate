using System.Diagnostics.Metrics;
using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging;

namespace Mandate.Bank.Infrastructure;

/// <summary>
/// Applies the rollout mode around the verifier. off: nothing. observe: verify, log and count, never
/// reject. enforce: reject before the store is touched, except that an expired delegation (only R3)
/// is passed on so an idempotent replay can still return its payment (a replay has no new side
/// effect); a new payment with it is then denied by policy as delegation_invalid.
/// </summary>
public sealed class DelegationGate(DelegationMode mode, DelegationVerifier? verifier, RevocationCache? revocations, TimeSpan maxStaleness,
    TimeProvider clock, ILogger<DelegationGate> log)
{
    private static readonly Meter Meter = new("Mandate.Bank.Delegation");
    private static readonly Counter<long> Verifications = Meter.CreateCounter<long>("mandate.delegation.verifications");

    public DelegationMode Mode => mode;

    /// <summary>Check a request. For payment endpoints authorize=false leaves rule R11 to policy (OPA).</summary>
    public GateOutcome Check(string? header, string? peer, string sub, DelegationRequest request, bool authorize, bool allowExpiredForReplay)
    {
        if (mode == DelegationMode.Off)
        {
            return new GateOutcome(null, null, null);
        }
        var modeName = mode == DelegationMode.Enforce ? "enforce" : "observe";
        if (string.IsNullOrEmpty(header))
        {
            Count(modeName, "missing");
            return Decide(new PolicyDelegation(modeName, false, false, false, "missing", null, [], null, null, 0), null, "delegation_missing");
        }
        if (verifier is null || revocations is null)
        {
            Count(modeName, "unconfigured");
            return Decide(new PolicyDelegation(modeName, true, false, false, "unconfigured", null, [], null, null, 0), null, "delegation_invalid");
        }
        var r = verifier.Verify(header, clock.GetUtcNow(), revocations.Snapshot(), maxStaleness, peer, sub, request, authorize,
            tolerateExpiry: allowExpiredForReplay); // CXR-03: a replay may be expired, nothing else
        Count(modeName, r.Reason);
        if (!r.Ok)
        {
            log.LogWarning("delegation {Outcome} ({Rule} {Reason}) mode={Mode} peer={Peer}", mode == DelegationMode.Enforce ? "rejected" : "would be rejected",
                r.Rule, r.Reason, modeName, peer);
        }
        var revoked = r.Reason is "revoked" or "revocation_stale";
        var pd = r.Ok
            ? new PolicyDelegation(modeName, true, true, false, null, r.Leaf!.Kind, r.Leaf.Scopes, r.Leaf.PayeeId, r.Leaf.Currency, r.Leaf.MaxAmountMinor)
            : new PolicyDelegation(modeName, true, false, revoked, r.Reason, null, [], null, null, 0);
        if (r.Ok || (allowExpiredForReplay && r.OnlyExpired))
        {
            return new GateOutcome(pd, r, null);
        }
        return Decide(pd, r, revoked ? "delegation_revoked" : "delegation_invalid");
    }

    private GateOutcome Decide(PolicyDelegation pd, DelegationResult? r, string rejectType) =>
        new(pd, r, mode == DelegationMode.Enforce ? rejectType : null);

    private static void Count(string mode, string reason) =>
        Verifications.Add(1, new KeyValuePair<string, object?>("mode", mode), new KeyValuePair<string, object?>("reason", reason));

    public static DelegationMode ParseMode(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "off" => DelegationMode.Off,
        "observe" or null or "" => DelegationMode.Observe,
        "enforce" => DelegationMode.Enforce,
        _ => throw new InvalidOperationException($"DELEGATION_MODE must be off, observe or enforce, not '{value}'"),
    };
}
