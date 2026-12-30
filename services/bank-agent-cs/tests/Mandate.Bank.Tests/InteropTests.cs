using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Mandate.Bank.Tests;

/// <summary>Serves canned responses and records requests.</summary>
public sealed class StubHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> respond) : HttpMessageHandler
{
    public List<(HttpRequestMessage Request, string Body)> Seen { get; } = new();

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
        Seen.Add((request, body));
        return await respond(request);
    }

    public static HttpResponseMessage Json(HttpStatusCode code, string json) => new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
}

/// <summary>Verifies artefacts produced by the Go gateway's own test run (cross-language contract).</summary>
public sealed class InteropTests
{
    private static string Generated(string name) => Path.Combine(Paths.Contracts, "testdata", "generated", name);

    [Test]
    public async Task Go_approval_assertion_verifies_in_dotnet()
    {
        var evt = JsonElement.Parse(File.ReadAllText(Generated("gateway-approval_decided.json"))).GetProperty("data");
        var assertion = evt.GetProperty("assertion").GetString()!;
        var subject = evt.GetProperty("subject").GetString()!;
        var hash = evt.GetProperty("intent_hash").GetString()!;
        var jwks = File.ReadAllText(Generated("gateway-jwks.json"));
        var iat = new JsonWebToken(assertion).IssuedAt;
        var clock = new ManualClock(new DateTimeOffset(iat, TimeSpan.Zero).AddMinutes(1));
        using var http = new HttpClient(new StubHandler(_ => Task.FromResult(StubHandler.Json(HttpStatusCode.OK, jwks))));
        using var cache = new JwksCache(http, new Uri("https://gateway/.well-known/jwks.json"), clock, NullLogger<JwksCache>.Instance);
        var verifier = new JwtApprovalVerifier(cache, "https://gateway.mandate.internal", "bank-agent", clock);

        var ok = await verifier.VerifyAsync(assertion, subject, hash, CancellationToken.None);
        Assert.True(ok.Valid, "valid: " + ok.Reason);
        Assert.Equal(evt.GetProperty("approval_id").GetString(), ok.Jti, "jti is the approval id");

        Assert.True(!(await verifier.VerifyAsync(assertion, "another-user", hash, CancellationToken.None)).Valid, "other subject");
        Assert.True(!(await verifier.VerifyAsync(assertion, subject, Fixtures.Intent().Hash(), CancellationToken.None)).Valid, "other intent");
        var tampered = assertion[..^4] + (assertion[^4] == 'A' ? "B" : "A") + assertion[^3..];
        Assert.True(!(await verifier.VerifyAsync(tampered, subject, hash, CancellationToken.None)).Valid, "tampered signature");
        clock.Now = clock.Now.AddMinutes(20);
        Assert.True(!(await verifier.VerifyAsync(assertion, subject, hash, CancellationToken.None)).Valid, "expired");
    }

    [Test]
    public async Task Assertion_of_wrong_type_is_rejected()
    {
        // A receipt (or any other JWS) signed by a trusted key must not pass as an approval.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var sk = new ECDsaSecurityKey(key) { KeyId = "k" };
        var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor {
            Issuer = "https://gateway.mandate.internal",
            Audience = "bank-agent",
            Subject = new System.Security.Claims.ClaimsIdentity([new("sub", "u")]),
            Claims = new Dictionary<string, object> { ["intent_hash"] = "h", ["decision"] = "approved", ["jti"] = "apv_x" },
            TokenType = "mandate-receipt+jwt",
            SigningCredentials = new SigningCredentials(sk, SecurityAlgorithms.EcdsaSha256),
        });
        var p = key.ExportParameters(false);
        var jwks = JsonSerializer.Serialize(new { keys = new[] { new { kty = "EC", crv = "P-256", kid = "k", x = Base64UrlEncoder.Encode(p.Q.X!), y = Base64UrlEncoder.Encode(p.Q.Y!) } } });
        using var http = new HttpClient(new StubHandler(_ => Task.FromResult(StubHandler.Json(HttpStatusCode.OK, jwks))));
        using var cache = new JwksCache(http, new Uri("https://gateway/jwks"), TimeProvider.System, NullLogger<JwksCache>.Instance);
        var r = await new JwtApprovalVerifier(cache, "https://gateway.mandate.internal", "bank-agent", TimeProvider.System).VerifyAsync(token, "u", "h", CancellationToken.None);
        Assert.True(!r.Valid, "typ confusion rejected");
    }
}

public sealed class VrpAdapterTests
{
    private static readonly RSA Key = RSA.Create(2048);

    private static (OpenBankingVrpAdapter, StubHandler) Adapter(Func<HttpRequestMessage, string, HttpResponseMessage> bank,
        TimeProvider? clock = null, Action? onToken = null)
    {
        StubHandler? h = null;
        h = new StubHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath.EndsWith("/token", StringComparison.Ordinal))
            {
                onToken?.Invoke();
                return Task.FromResult(StubHandler.Json(HttpStatusCode.OK, """{"access_token":"at-1","expires_in":300,"token_type":"Bearer"}"""));
            }
            return Task.FromResult(bank(req, h!.Seen[^1].Body));
        });
        var a = new OpenBankingVrpAdapter(new HttpClient(h), new VrpOptions {
            ApiBase = new Uri("https://ob.bank.example/open-banking/v3.1/pisp/"),
            TokenEndpoint = new Uri("https://as.bank.example/token"),
            ClientId = "tpp-client",
            TokenAudience = "https://as.bank.example",
            SigningKeyId = "seal-1",
            JwsIssuer = "0015800001041REAAY/tpp",
        }, Key, clock ?? TimeProvider.System, NullLogger<OpenBankingVrpAdapter>.Instance);
        return (a, h);
    }

    private static BankInstruction Instruction()
    {
        var m = new MandateConsent("vrp-1", Fixtures.Subject, "authorised", "INR", 1, 1, "Month", null, "d") { InitiationJson = """{"DebtorAccount":{"SchemeName":"x","Identification":"y"}}""" };
        var p = new Payee("payee-bescom", Fixtures.Subject, "BESCOM", "IN.IFSC.ACCOUNT", "HDFC0000001:50100012341234", "active", [], null);
        return new BankInstruction("pay_abc", m, p, Fixtures.Intent(), "E2E123");
    }

    [Test]
    public async Task Submit_uses_private_key_jwt_idempotency_and_detached_jws()
    {
        var (adapter, stub) = Adapter((_, _) => StubHandler.Json(HttpStatusCode.Created,
            """{"Data":{"DomesticVRPId":"vrp-pay-1","Status":"AcceptedSettlementCompleted"}}"""));
        var r = await adapter.SubmitAsync(Instruction(), CancellationToken.None);
        Assert.Equal(BankOutcome.Settled, r.Outcome, "mapped");
        Assert.Equal("vrp-pay-1", r.BankPaymentId, "bank id");

        var (tokenReq, tokenBody) = stub.Seen[0];
        var form = tokenBody.Split('&').Select(kv => kv.Split('=')).ToDictionary(kv => kv[0], kv => Uri.UnescapeDataString(kv[1]));
        Assert.Equal("client_credentials", form["grant_type"], "grant");
        Assert.Equal("urn:ietf:params:oauth:client-assertion-type:jwt-bearer", form["client_assertion_type"], "private_key_jwt");
        var ca = new JsonWebToken(form["client_assertion"]);
        Assert.True(ca.Issuer == "tpp-client" && ca.Subject == "tpp-client" && ca.Audiences.Contains("https://as.bank.example") && ca.Alg == "PS256", "client assertion claims");
        _ = tokenReq;

        var (payReq, payBody) = stub.Seen[1];
        Assert.Equal("pay_abc", payReq.Headers.GetValues("x-idempotency-key").Single(), "idempotency key");
        Assert.Equal("Bearer at-1", payReq.Headers.Authorization!.ToString(), "token used");
        var sig = payReq.Headers.GetValues("x-jws-signature").Single();
        var parts = sig.Split('.');
        Assert.True(parts.Length == 3 && parts[1] == "", "detached");
        var attached = parts[0] + "." + Base64UrlEncoder.Encode(payBody) + "." + parts[2];
        var v = await new JsonWebTokenHandler().ValidateTokenAsync(attached, new TokenValidationParameters {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false,
            RequireExpirationTime = false,
            IssuerSigningKey = new RsaSecurityKey(Key),
            ValidTypes = null,
        });
        Assert.True(v.IsValid, "detached JWS verifies over exact body: " + v.Exception?.Message);
        var header = JsonElement.Parse(Base64UrlEncoder.Decode(parts[0]));
        Assert.Equal(3, header.GetProperty("crit").GetArrayLength(), "crit headers");
        Assert.Equal("seal-1", header.GetProperty("kid").GetString(), "kid");

        var body = JsonElement.Parse(payBody).GetProperty("Data");
        Assert.Equal("vrp-1", body.GetProperty("ConsentId").GetString(), "consent");
        Assert.Equal("1450.00", body.GetProperty("Instruction").GetProperty("InstructedAmount").GetProperty("Amount").GetString(), "amount as string");
        Assert.Equal("y", body.GetProperty("Initiation").GetProperty("DebtorAccount").GetProperty("Identification").GetString(), "initiation echoed");
    }

    [Test]
    public async Task Error_mapping()
    {
        var (a1, _) = Adapter((_, _) => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        await Assert.ThrowsAsync<BankOutcomeUnknownException>(() => a1.SubmitAsync(Instruction(), CancellationToken.None), "503 on submit is unknown (ADR D35)");
        var (a2, _) = Adapter((_, _) => new HttpResponseMessage(HttpStatusCode.InternalServerError));
        await Assert.ThrowsAsync<BankOutcomeUnknownException>(() => a2.SubmitAsync(Instruction(), CancellationToken.None), "500 on submit is unknown");
        var (a3, _) = Adapter((_, _) => StubHandler.Json(HttpStatusCode.BadRequest, """{"Errors":[{"ErrorCode":"UK.OBIE.Rules.FailsControlParameters"}]}"""));
        var r = await a3.SubmitAsync(Instruction(), CancellationToken.None);
        Assert.True(r.Outcome == BankOutcome.Rejected && r.Reason == "UK.OBIE.Rules.FailsControlParameters", "4xx rejected with code");
        var (a4, _) = Adapter((_, _) => throw new TaskCanceledException("timeout"));
        await Assert.ThrowsAsync<BankOutcomeUnknownException>(() => a4.SubmitAsync(Instruction(), CancellationToken.None), "timeout on submit is unknown");
        var (a5, _) = Adapter((_, _) => StubHandler.Json(HttpStatusCode.OK, """{"Data":{"DomesticVRPId":"v","Status":"Rejected","StatusReason":[{"StatusReasonCode":"U001"}]}}"""));
        var polled = await a5.GetStatusAsync("v", new ExpectedPayment("E2E123", Fixtures.Intent(), null), CancellationToken.None);
        Assert.True(polled.Outcome == BankOutcome.Rejected && polled.Reason == "U001", "status reason");
    }

    [Test]
    public async Task Only_the_payments_own_status_rejects_it()
    {
        foreach (var code in new[] { HttpStatusCode.BadRequest, HttpStatusCode.Forbidden, HttpStatusCode.NotFound, HttpStatusCode.RequestTimeout, HttpStatusCode.Found })
        {
            var (a, _) = Adapter((_, _) => StubHandler.Json(code, "{}"));
            await Assert.ThrowsAsync<BankTransientException>(() => a.GetStatusAsync("vrp-1", new ExpectedPayment("E2E123", Fixtures.Intent(), null), CancellationToken.None), $"{(int)code} on a status query is no outcome");
        }
        foreach (var code in new[] { HttpStatusCode.RequestTimeout, HttpStatusCode.Accepted, HttpStatusCode.Found, HttpStatusCode.BadGateway })
        {
            var (a, _) = Adapter((_, _) => StubHandler.Json(code, "{}"));
            await Assert.ThrowsAsync<BankOutcomeUnknownException>(() => a.SubmitAsync(Instruction(), CancellationToken.None), $"{(int)code} on submit is unknown");
        }
        var (refused, _) = Adapter((_, _) => StubHandler.Json(HttpStatusCode.Forbidden, "{}"));
        Assert.True((await refused.SubmitAsync(Instruction(), CancellationToken.None)).RequestRefused, "a 4xx is marked as a refused request");
        var (throttled, _) = Adapter((_, _) => new HttpResponseMessage(HttpStatusCode.TooManyRequests));
        await Assert.ThrowsAsync<BankTransientException>(() => throttled.SubmitAsync(Instruction(), CancellationToken.None), "429 was not processed");
    }

    [Test]
    public async Task A_slow_token_does_not_carry_a_send_past_its_deadline()
    {
        var clock = new ManualClock(new DateTimeOffset(2026, 11, 7, 10, 0, 0, TimeSpan.Zero));
        var delay = TimeSpan.Zero;
        (OpenBankingVrpAdapter, StubHandler) Bank() => Adapter((_, _) => StubHandler.Json(HttpStatusCode.Created,
            """{"Data":{"DomesticVRPId":"v","Status":"AcceptedSettlementCompleted"}}"""), clock, () => clock.Now += delay);
        var instruction = Instruction() with { SendBefore = clock.Now + TimeSpan.FromMinutes(1) };
        var (inTime, sent) = Bank();
        await inTime.SubmitAsync(instruction, CancellationToken.None);
        Assert.Equal(2, sent.Seen.Count, "token, then payment");
        delay = TimeSpan.FromMinutes(1);
        var (late, notSent) = Bank();
        await Assert.ThrowsAsync<BankTransientException>(() => late.SubmitAsync(instruction, CancellationToken.None), "not sent");
        Assert.Equal(1, notSent.Seen.Count, "only the token request left");
    }

    [Test]
    public async Task Non_string_payment_id_is_outcome_unknown()
    {
        var (adapter, _) = Adapter((_, _) => StubHandler.Json(HttpStatusCode.Created,
            """{"Data":{"DomesticVRPId":42,"Status":"AcceptedSettlementCompleted"}}"""));
        await Assert.ThrowsAsync<BankOutcomeUnknownException>(
            () => adapter.SubmitAsync(Instruction(), CancellationToken.None), "numeric payment id after send is unknown");
    }

    [Test]
    public async Task Unparseable_created_body_is_outcome_unknown()
    {
        var (adapter, _) = Adapter((_, _) => StubHandler.Json(HttpStatusCode.Created, "not json"));
        await Assert.ThrowsAsync<BankOutcomeUnknownException>(
            () => adapter.SubmitAsync(Instruction(), CancellationToken.None), "unparseable response after send is unknown");
    }
}
