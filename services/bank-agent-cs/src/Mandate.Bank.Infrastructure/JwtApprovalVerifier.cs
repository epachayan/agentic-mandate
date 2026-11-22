using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Mandate.Bank.Infrastructure;

/// <summary>Verifies gateway approval assertions (contracts/tokens.md §2).</summary>
public sealed class JwtApprovalVerifier(JwksCache keys, string issuer, string audience, TimeProvider clock) : IApprovalVerifier
{
    public const string TokenType = "mandate-approval+jwt";
    private static readonly JsonWebTokenHandler Handler = new() { MapInboundClaims = false };

    public async Task<ApprovalCheck> VerifyAsync(string assertion, string subject, string intentHash, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(assertion) || assertion.Length > 8192 || !Handler.CanReadToken(assertion))
        {
            return ApprovalCheck.Invalid("malformed");
        }
        var kid = Handler.ReadJsonWebToken(assertion).Kid;
        var signingKeys = await keys.GetKeysAsync(kid, ct);
        var now = clock.GetUtcNow().UtcDateTime;
        var parameters = new TokenValidationParameters
        {
            ValidIssuer = issuer,
            ValidAudience = audience,
            IssuerSigningKeys = signingKeys,
            ValidTypes = [TokenType],
            ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256],
            RequireSignedTokens = true,
            RequireExpirationTime = true,
            ValidateIssuerSigningKey = true,
            ClockSkew = TimeSpan.FromSeconds(30),
            LifetimeValidator = (notBefore, expires, _, p) =>
                expires is not null && now < expires.Value + p.ClockSkew && (notBefore is null || now + p.ClockSkew >= notBefore.Value),
        };
        var result = await Handler.ValidateTokenAsync(assertion, parameters);
        if (!result.IsValid)
        {
            return ApprovalCheck.Invalid(result.Exception?.GetType().Name ?? "invalid");
        }
        var token = (JsonWebToken)result.SecurityToken;
        if (!string.Equals(token.Subject, subject, StringComparison.Ordinal))
        {
            return ApprovalCheck.Invalid("subject_mismatch");
        }
        if (!token.TryGetPayloadValue<string>("intent_hash", out var hash) || !CryptographicOperations.FixedTimeEquals(
                System.Text.Encoding.ASCII.GetBytes(hash ?? ""), System.Text.Encoding.ASCII.GetBytes(intentHash)))
        {
            return ApprovalCheck.Invalid("intent_mismatch");
        }
        if (!token.TryGetPayloadValue<string>("decision", out var decision) || decision != "approved")
        {
            return ApprovalCheck.Invalid("not_approved");
        }
        if (string.IsNullOrEmpty(token.Id))
        {
            return ApprovalCheck.Invalid("missing_jti");
        }
        if (ReadDisplay(token) is not { } display)
        {
            return ApprovalCheck.Invalid("display_missing");
        }
        return new ApprovalCheck(true, token.Id, null) { Display = display };
    }

    // The display claim is an object of two strings: what the prompt showed (ADR D30).
    private static ApprovalDisplay? ReadDisplay(JsonWebToken token)
    {
        if (!token.TryGetPayloadValue<JsonElement>("display", out var d) || d.ValueKind != JsonValueKind.Object ||
            !d.TryGetProperty("payee_name", out var name) || name.ValueKind != JsonValueKind.String ||
            !d.TryGetProperty("masked_account", out var masked) || masked.ValueKind != JsonValueKind.String)
        {
            return null;
        }
        return new ApprovalDisplay(name.GetString()!, masked.GetString()!);
    }
}
