using System.Diagnostics.Metrics;
using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging;

namespace Mandate.Bank.Infrastructure;

/// <summary>Outcome of the gate for one request.</summary>
public sealed record GateOutcome(PolicyDelegation? Policy, DelegationResult? Result, string? RejectType)
{
    public bool Reject => RejectType is not null;
}
