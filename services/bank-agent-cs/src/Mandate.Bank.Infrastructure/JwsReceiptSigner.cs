using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Mandate.Bank.Application;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Mandate.Bank.Infrastructure;

/// <summary>Signs payment receipts (contracts/tokens.md §3) with an ES256 key.</summary>
public sealed class JwsReceiptSigner : IReceiptSigner, IDisposable
{
    public const string TokenType = "mandate-receipt+jwt";
    private readonly ECDsa _key;
    private readonly ECDsaSecurityKey _securityKey;
    private readonly string _issuer;
    private readonly JsonWebTokenHandler _handler = new() { SetDefaultTimesOnTokenCreation = false };

    public JwsReceiptSigner(string pkcs8Pem, string issuer, string? keyId = null)
    {
        _key = ECDsa.Create();
        _key.ImportFromPem(pkcs8Pem);
        if (_key.KeySize != 256)
        {
            throw new ArgumentException("receipt signing key must be P-256");
        }
        _securityKey = new ECDsaSecurityKey(_key);
        _securityKey.KeyId = keyId ?? Base64UrlEncoder.Encode(_securityKey.ComputeJwkThumbprint());
        _issuer = issuer;
    }

    public string KeyId => _securityKey.KeyId;

    public string Sign(ReceiptClaims c)
    {
        var claims = new Dictionary<string, object>
        {
            ["iss"] = _issuer,
            ["sub"] = c.Subject,
            ["jti"] = c.PaymentId,
            ["iat"] = c.IssuedAt.ToUnixTimeSeconds(),
            ["intent_hash"] = c.IntentHash,
            ["status"] = c.Status,
            ["end_to_end_id"] = c.EndToEndId,
        };
        if (c.BankPaymentId is not null)
        {
            claims["bank_payment_id"] = c.BankPaymentId;
        }
        if (c.ApprovalJti is not null)
        {
            claims["approval_jti"] = c.ApprovalJti;
        }
        if (c.Reason is not null)
        {
            claims["reason"] = c.Reason;
        }
        if (c.AcceptedAt is { } accepted)
        {
            claims["accepted_at"] = accepted.ToUnixTimeSeconds();
        }
        if (c.DelegationSerial is not null)
        {
            claims["delegation_serial"] = c.DelegationSerial;
        }
        if (c.BankReference is not null)
        {
            claims["resolved_by"] = "operator";
            claims["bank_reference"] = c.BankReference;
        }
        if (c.DecisionEvidenceVersion is { } version && c.DecisionEvidenceHash is { } hash)
        {
            claims["decision_evidence_version"] = version;
            claims["decision_evidence_hash"] = hash;
        }
        return _handler.CreateToken(new SecurityTokenDescriptor
        {
            Claims = claims,
            TokenType = TokenType,
            SigningCredentials = new SigningCredentials(_securityKey, SecurityAlgorithms.EcdsaSha256),
        });
    }

    /// <summary>Public JWKS document for /.well-known/jwks.json.</summary>
    public string JwksJson()
    {
        var p = _key.ExportParameters(false);
        var jwk = new Dictionary<string, string>
        {
            ["kty"] = "EC", ["crv"] = "P-256", ["use"] = "sig", ["alg"] = "ES256", ["kid"] = KeyId,
            ["x"] = Base64UrlEncoder.Encode(p.Q.X!), ["y"] = Base64UrlEncoder.Encode(p.Q.Y!),
        };
        return JsonSerializer.Serialize(new { keys = new[] { jwk } });
    }

    public void Dispose() => _key.Dispose();
}
