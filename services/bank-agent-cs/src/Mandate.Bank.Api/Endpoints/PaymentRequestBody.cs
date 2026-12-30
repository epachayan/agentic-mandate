using Mandate.Bank.Domain;

namespace Mandate.Bank.Api;

/// <summary>A parsed payment body, or the problem answer for an invalid one.</summary>
internal sealed record PaymentRequestBody(PaymentIntent? Intent, string? Reference, string? Assertion, IResult? Error,
    string? ExtractionClaimJson = null);
