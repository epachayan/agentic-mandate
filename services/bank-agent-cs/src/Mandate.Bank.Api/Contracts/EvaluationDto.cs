namespace Mandate.Bank.Api;

/// <summary>The answer of POST /v1/payments:evaluate.</summary>
internal sealed record EvaluationDto(bool Allow, bool RequireApproval, IReadOnlyList<string> Reasons, string IntentHash, PayeeDto? Payee);
