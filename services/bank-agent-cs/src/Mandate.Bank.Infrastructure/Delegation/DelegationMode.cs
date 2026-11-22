using System.Diagnostics.Metrics;
using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging;

namespace Mandate.Bank.Infrastructure;

/// <summary>DELEGATION_MODE (ADR D22). The environment variable is the only source.</summary>
public enum DelegationMode
{
    Off,
    Observe,
    Enforce,
}
