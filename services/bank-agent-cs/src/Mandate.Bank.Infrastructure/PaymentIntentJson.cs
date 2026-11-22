using System.Data;
using System.Reflection;
using System.Text.Json;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Npgsql;
using NpgsqlTypes;

namespace Mandate.Bank.Infrastructure;

/// <summary>Stores the intent as its canonical members.</summary>
public static class PaymentIntentJson
{
    public static string Serialize(PaymentIntent i) => JsonSerializer.Serialize(i.ToMap());

    public static PaymentIntent Deserialize(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return PaymentIntent.Parse(doc.RootElement);
    }
}
