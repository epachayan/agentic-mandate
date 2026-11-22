using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging;

namespace Mandate.Bank.Application;

/// <summary>The bank agent's ActivitySource and Meter, and the counters its use cases record.</summary>
public static class BankTelemetry
{
    public static readonly ActivitySource Source = new("Mandate.Bank");
    public static readonly Meter Meter = new("Mandate.Bank");
    public static readonly Counter<long> Submissions = Meter.CreateCounter<long>("mandate.payments.submissions");
    public static readonly Counter<long> Transitions = Meter.CreateCounter<long>("mandate.payments.transitions");
    public static readonly Counter<long> PolicyDecisions = Meter.CreateCounter<long>("mandate.policy.decisions");
}
