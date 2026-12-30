using System.Text.Json;
using Mandate.Bank.Domain;

namespace Mandate.Bank.Api;

/// <summary>Reads payment requests; extraction claims are accepted on submit only.</summary>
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
            var members = new HashSet<string>(StringComparer.Ordinal);
            foreach (var p in root.EnumerateObject())
            {
                if (!members.Add(p.Name))
                    return Invalid(400, "invalid_body", $"duplicate field {p.Name}");
                if (p.Name is not ("intent" or "client_reference" or "approval_assertion") &&
                    !(requireReference && p.Name == "extraction_claim"))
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
            string? claim = null;
            if (root.TryGetProperty("extraction_claim", out var claimElement))
            {
                try { claim = ExtractionClaim.Parse(claimElement); }
                catch (JsonException ex) { return Invalid(400, "invalid_body", ex.Message); }
            }
            return new PaymentRequestBody(intent, reference, assertion, null, claim);
        }
    }

    private static PaymentRequestBody Invalid(int status, string type, string detail) =>
        new(null, null, null, ProblemResults.Problem(status, type, detail, null));
}
