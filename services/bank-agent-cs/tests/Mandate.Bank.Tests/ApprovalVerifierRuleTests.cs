using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Mandate.Bank.Application;
using Mandate.Bank.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Mandate.Bank.Tests;

/// <summary>
/// One negative test per approval assertion claim rule that had none (contracts/tokens.md section
/// 2): a correctly signed assertion that is not an approval, or has no jti, unlocks nothing.
/// </summary>
public sealed class ApprovalVerifierRuleTests
{
    private const string Issuer = "https://gateway.mandate.internal";

    private static async Task<(ApprovalCheck Ok, ApprovalCheck Got)> Verify(Action<Dictionary<string, object>> edit)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var sk = new ECDsaSecurityKey(key) { KeyId = "k" };
        string Mint(Action<Dictionary<string, object>> change)
        {
            var claims = new Dictionary<string, object> {
                ["intent_hash"] = "h",
                ["decision"] = "approved",
                ["jti"] = "apv_x",
                ["display"] = new Dictionary<string, object> { ["payee_name"] = "BESCOM", ["masked_account"] = "XXXXXXXX1234" },
            };
            change(claims);
            return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor {
                Issuer = Issuer,
                Audience = "bank-agent",
                Subject = new System.Security.Claims.ClaimsIdentity([new("sub", "u")]),
                Claims = claims,
                TokenType = JwtApprovalVerifier.TokenType,
                SigningCredentials = new SigningCredentials(sk, SecurityAlgorithms.EcdsaSha256),
            });
        }
        var p = key.ExportParameters(false);
        var jwks = JsonSerializer.Serialize(new { keys = new[] { new { kty = "EC", crv = "P-256", kid = "k", x = Base64UrlEncoder.Encode(p.Q.X!), y = Base64UrlEncoder.Encode(p.Q.Y!) } } });
        using var http = new HttpClient(new StubHandler(_ => Task.FromResult(StubHandler.Json(HttpStatusCode.OK, jwks))));
        using var cache = new JwksCache(http, new Uri("https://gateway/jwks"), TimeProvider.System, NullLogger<JwksCache>.Instance);
        var verifier = new JwtApprovalVerifier(cache, Issuer, "bank-agent", TimeProvider.System);
        var ok = await verifier.VerifyAsync(Mint(_ => { }), "u", "h", CancellationToken.None);
        var got = await verifier.VerifyAsync(Mint(edit), "u", "h", CancellationToken.None);
        return (ok, got);
    }

    [Test]
    public async Task A_signed_decision_other_than_approved_is_not_an_approval()
    {
        foreach (var decision in new object[] { "rejected", "expired", "Approved", true })
        {
            var (ok, got) = await Verify(c => c["decision"] = decision);
            Assert.True(ok.Valid, "control assertion valid: " + ok.Reason);
            Assert.True(!got.Valid && got.Reason == "not_approved", $"decision {decision}: {got.Reason}");
        }
        var (_, missing) = await Verify(c => c.Remove("decision"));
        Assert.True(!missing.Valid && missing.Reason == "not_approved", "no decision: " + missing.Reason);
    }

    [Test]
    public async Task An_assertion_without_a_jti_cannot_be_consumed_and_is_refused()
    {
        var (ok, got) = await Verify(c => c.Remove("jti"));
        Assert.True(ok.Valid && ok.Jti == "apv_x", "control assertion valid with its jti: " + ok.Reason);
        Assert.True(!got.Valid && got.Reason == "missing_jti", "no jti: " + got.Reason);
        var (_, empty) = await Verify(c => c["jti"] = "");
        Assert.True(!empty.Valid && empty.Reason == "missing_jti", "empty jti: " + empty.Reason);
    }
}
