using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging;

namespace Mandate.Bank.Application;

public sealed record SubmitResult(
    SubmitStatus Status, Payment? Payment = null, PolicyDecision? Decision = null, string? Detail = null);
