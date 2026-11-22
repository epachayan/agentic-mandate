using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging;

namespace Mandate.Bank.Application;

public sealed record Evaluation(PolicyDecision Decision, string IntentHash, Payee? Payee, MandateConsent? Mandate)
{
    /// <summary>The approval's jti when a valid assertion was presented; consumed on commit.</summary>
    public string? ApprovalJti { get; init; }
}
