using System.Text.Json;
using Mandate.Bank.Domain;

namespace Mandate.Bank.Application;

/// <summary>The result of an evidence export: the payment and its audit proof when Ready.</summary>
public sealed record EvidenceExport(EvidenceStatus Status, Payment? Payment = null, JsonElement? Audit = null, string? Detail = null)
{
    /// <summary>When the bank accepted the payment, in unix seconds (the proof is complete up to it).</summary>
    public long AcceptedAt => Payment?.CreatedAt.ToUnixTimeSeconds() ?? 0;
}
