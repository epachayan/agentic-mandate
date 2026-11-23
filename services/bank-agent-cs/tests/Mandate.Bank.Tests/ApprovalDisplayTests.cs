using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Mandate.Bank.Tests;

/// <summary>
/// ADR D30: the approval assertion signs the payee text the user saw; the bank accepts the approval
/// only if that text names the registry payee being paid.
/// </summary>
public sealed class ApprovalDisplayTests
{
    private readonly InMemoryStore _store = Fixtures.SeededStore();
    private readonly ManualClock _clock = new(new DateTimeOffset(2026, 11, 7, 10, 0, 0, TimeSpan.Zero));

    private sealed class FixedApprovals(ApprovalCheck check) : IApprovalVerifier
    {
        public Task<ApprovalCheck> VerifyAsync(string assertion, string subject, string intentHash, CancellationToken ct) => Task.FromResult(check);
    }

    private Task<SubmitResult> Submit(ApprovalCheck check, string key) =>
        new PaymentService(_store, _store, new RegoMirrorPolicy(), new FixedApprovals(check), _clock, NullLogger<PaymentService>.Instance)
            .SubmitAsync(Fixtures.Caller, key, key, Fixtures.Intent(), "assertion", CancellationToken.None);

    [Test]
    public void Sanitising_matches_the_shared_vectors()
    {
        var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(Paths.Contracts, "testdata", "approval-display-vectors.json")));
        var n = 0;
        foreach (var c in doc.RootElement.GetProperty("cases").EnumerateArray())
        {
            var got = ApprovalDisplay.Sanitize(c.GetProperty("input").GetString()!, c.GetProperty("max").GetInt32());
            Assert.Equal(c.GetProperty("want").GetString(), got, c.GetProperty("name").GetString()!);
            n++;
        }
        Assert.True(n >= 16, "vectors loaded");
    }

    [Test]
    public async Task Approval_showing_the_registry_payee_unlocks()
    {
        // First payment to the payee: policy requires an approval.
        var r = await Submit(new ApprovalCheck(true, "apv_ok", null) { Display = new ApprovalDisplay("BESCOM", "XXXXXXXX1234") }, "run-ok:pay");
        Assert.Equal(SubmitStatus.Accepted, r.Status, "matching display");
    }

    [Test]
    public async Task Approval_showing_another_payee_does_not_unlock()
    {
        var shown = new ApprovalDisplay("Your Landlord", "XXXXXXXX9999");
        var r = await Submit(new ApprovalCheck(true, "apv_bad", null) { Display = shown }, "run-bad:pay");
        Assert.Equal(SubmitStatus.ApprovalRequired, r.Status, "approval for a prompt that named someone else");
        Assert.Equal(0, _store.Outbox.Count, "nothing committed");

        var sameNameOtherAccount = new ApprovalDisplay("BESCOM", "XXXXXXXX0000");
        r = await Submit(new ApprovalCheck(true, "apv_bad2", null) { Display = sameNameOtherAccount }, "run-bad2:pay");
        Assert.Equal(SubmitStatus.ApprovalRequired, r.Status, "right name, wrong account");
    }

    [Test]
    public async Task Approval_without_display_does_not_unlock()
    {
        var r = await Submit(new ApprovalCheck(true, "apv_none", null), "run-none:pay");
        Assert.Equal(SubmitStatus.ApprovalRequired, r.Status, "no display");
    }

    [Test]
    public void Long_registry_names_match_their_truncated_prompt()
    {
        var name = new string('N', 59) + "ééé";
        var payee = new Payee("p", Fixtures.Subject, name, "IN.IFSC.ACCOUNT", "HDFC0000001:50100012341234", "active", [], null);
        Assert.True(new ApprovalDisplay(new string('N', 59) + "é", "XXXXXXXX1234").Matches(payee), "60 code points shown");
        Assert.True(!new ApprovalDisplay(name, "XXXXXXXX1234").Matches(payee), "the untruncated name is not what the gateway shows");
    }

    [Test]
    public async Task Go_approval_assertion_carries_the_prompt_display()
    {
        // Artefact written by the gateway's test run (cross-language contract, as InteropTests).
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(Paths.Contracts, "testdata", "generated", "gateway-approval_decided.json")));
        var evt = doc.RootElement.GetProperty("data");
        var assertion = evt.GetProperty("assertion").GetString()!;
        var jwks = File.ReadAllText(Path.Combine(Paths.Contracts, "testdata", "generated", "gateway-jwks.json"));
        var clock = new ManualClock(new DateTimeOffset(new JsonWebToken(assertion).IssuedAt, TimeSpan.Zero).AddMinutes(1));
        using var http = new HttpClient(new StubHandler(_ => Task.FromResult(StubHandler.Json(HttpStatusCode.OK, jwks))));
        using var cache = new JwksCache(http, new Uri("https://gateway/.well-known/jwks.json"), clock, NullLogger<JwksCache>.Instance);
        var ok = await new JwtApprovalVerifier(cache, "https://gateway.mandate.internal", "bank-agent", clock)
            .VerifyAsync(assertion, evt.GetProperty("subject").GetString()!, evt.GetProperty("intent_hash").GetString()!, CancellationToken.None);
        Assert.True(ok.Valid, "valid: " + ok.Reason);
        Assert.True(ok.Display is { PayeeName.Length: > 0, MaskedAccount.Length: > 0 }, "the gateway signs the display it showed");
    }

    [Test]
    public async Task Jwt_verifier_requires_and_returns_the_display_claim()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var sk = new ECDsaSecurityKey(key) { KeyId = "k" };
        string Mint(Dictionary<string, object> extra)
        {
            var claims = new Dictionary<string, object> { ["intent_hash"] = "h", ["decision"] = "approved", ["jti"] = "apv_x" };
            foreach (var (k, v) in extra)
            {
                claims[k] = v;
            }
            return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor {
                Issuer = "https://gateway.mandate.internal",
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
        var verifier = new JwtApprovalVerifier(cache, "https://gateway.mandate.internal", "bank-agent", TimeProvider.System);

        var none = await verifier.VerifyAsync(Mint([]), "u", "h", CancellationToken.None);
        Assert.True(!none.Valid && none.Reason == "display_missing", "assertion without display: " + none.Reason);

        var bad = await verifier.VerifyAsync(Mint(new() { ["display"] = new Dictionary<string, object> { ["payee_name"] = "BESCOM", ["masked_account"] = 1234 } }), "u", "h", CancellationToken.None);
        Assert.True(!bad.Valid && bad.Reason == "display_missing", "mistyped display: " + bad.Reason);

        var shown = new Dictionary<string, object> { ["payee_name"] = "BESCOM", ["masked_account"] = "XXXXXXXX1234" };
        var ok = await verifier.VerifyAsync(Mint(new() { ["display"] = shown }), "u", "h", CancellationToken.None);
        Assert.True(ok.Valid, "valid: " + ok.Reason);
        Assert.Equal(new ApprovalDisplay("BESCOM", "XXXXXXXX1234"), ok.Display, "display returned");
    }
}
