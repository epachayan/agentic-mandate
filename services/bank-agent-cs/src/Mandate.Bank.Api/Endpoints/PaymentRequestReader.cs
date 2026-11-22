using System.Text.Json;
using Mandate.Bank.Domain;

namespace Mandate.Bank.Api;

/// <summary>Reads the body of the payment calls: intent, client_reference and approval_assertion only.</summary>
internal static class PaymentRequestReader
{
    /// <summary>Parses the body; requireReference makes client_reference mandatory (POST /v1/payments).</summary>
    public static async Task<PaymentRequestBody> ReadAsync(HttpContext http, bool requireReference, CancellationToken ct)
    {
        JsonDocument doc;
        try
        {
            doc = await JsonDocument.ParseAsync(http.Request.Body, cancellationToken: ct);
        }
        catch (JsonException)
        {
            return Invalid(400, "invalid_body", "body is not JSON");
        }
        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("intent", out var intentEl))
            {
                return Invalid(400, "invalid_body", "body.intent is required");
            }
            foreach (var p in root.EnumerateObject())
            {
                if (p.Name is not ("intent" or "client_reference" or "approval_assertion"))
                {
                    return Invalid(400, "invalid_body", $"unknown field {p.Name}");
                }
            }
            PaymentIntent intent;
            try
            {
                intent = PaymentIntent.Parse(intentEl);
            }
            catch (InvalidIntentException ex)
            {
                return Invalid(422, "invalid_intent", ex.Message);
            }
            var reference = root.TryGetProperty("client_reference", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString() : null;
            if (requireReference && string.IsNullOrEmpty(reference))
            {
                return Invalid(400, "invalid_body", "client_reference is required");
            }
            var assertion = root.TryGetProperty("approval_assertion", out var a) && a.ValueKind == JsonValueKind.String ? a.GetString() : null;
            return new PaymentRequestBody(intent, reference, assertion, null);
        }
    }

    private static PaymentRequestBody Invalid(int status, string type, string detail) =>
        new(null, null, null, ProblemResults.Problem(status, type, detail, null));
}
