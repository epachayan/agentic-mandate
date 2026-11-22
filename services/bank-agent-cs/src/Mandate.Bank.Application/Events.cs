using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Mandate.Bank.Domain;

namespace Mandate.Bank.Application;

/// <summary>Builds CloudEvents (structured JSON mode) for io.mandate.payment.status_changed.v1.</summary>
public static class PaymentEvents
{
    public const string NatsSubject = "mandate.payment.status";
    public const string Type = "io.mandate.payment.status_changed.v1";
    public const string Source = "//bank-agent.mandate.internal";

    private static readonly JsonSerializerOptions Json = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
    };

    public static OutboxMessage StatusChanged(Payment p, PaymentStatus? previous, DateTimeOffset at)
    {
        var data = new StatusChangedData(
            p.Id, p.ClientReference, p.Subject, p.IntentHash, p.Status.Wire(),
            previous?.Wire(), p.Reason, p.Status.IsTerminal() ? p.Receipt : null,
            at.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", System.Globalization.CultureInfo.InvariantCulture));
        var id = Ids.New("evt_");
        var envelope = new Dictionary<string, object?>
        {
            ["specversion"] = "1.0",
            ["id"] = id,
            ["source"] = Source,
            ["type"] = Type,
            ["subject"] = p.Id,
            ["time"] = data.OccurredAt,
            ["datacontenttype"] = "application/json",
            ["traceparent"] = TraceParent(),
            ["correlationid"] = p.ClientReference,
            ["data"] = data,
        };
        return new OutboxMessage(0, NatsSubject, id, JsonSerializer.SerializeToUtf8Bytes(envelope, Json));
    }

    /// <summary>W3C traceparent of the current activity, or a fresh unsampled root.</summary>
    public static string TraceParent()
    {
        var a = Activity.Current;
        if (a is not null && a.IdFormat == ActivityIdFormat.W3C)
        {
            return $"00-{a.TraceId.ToHexString()}-{a.SpanId.ToHexString()}-{(a.Recorded ? "01" : "00")}";
        }
        Span<byte> t = stackalloc byte[16];
        Span<byte> s = stackalloc byte[8];
        RandomNumberGenerator.Fill(t);
        RandomNumberGenerator.Fill(s);
        return $"00-{Convert.ToHexStringLower(t)}-{Convert.ToHexStringLower(s)}-00";
    }

    private sealed record StatusChangedData(
        string PaymentId, string ClientReference, string Subject, string IntentHash, string Status,
        string? PreviousStatus, string? Reason, string? Receipt, string OccurredAt);
}
