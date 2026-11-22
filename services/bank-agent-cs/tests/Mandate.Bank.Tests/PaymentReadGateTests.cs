using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using Mandate.Bank.Api;
using Mandate.Bank.Application;
using Mandate.Bank.Infrastructure;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Mandate.Bank.Tests;

/// <summary>CXR-16: the payment status read is gated like every other agent call in enforce mode.</summary>
public sealed class PaymentReadGateTests
{
    [Test]
    public async Task Payment_status_read_needs_a_delegation_in_enforce()
    {
        var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(Paths.Contracts, "testdata", "delegation-vectors.json")));
        var bundle = doc.RootElement.GetProperty("trust_bundle_pem").GetString()!;
        using var idp = RSA.Create(2048);
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Test");
        Environment.SetEnvironmentVariable("Bank__Issuer", "https://idp.test/realms/mandate");
        Environment.SetEnvironmentVariable("Bank__GatewayJwksUrl", "https://gateway.test/.well-known/jwks.json");
        var store = new CountingStore(Fixtures.SeededStore());
        var cache = new RevocationCache(new HttpClient(), new Uri("https://t/v1/revocations"), new Uri("https://t/jwks"), TimeProvider.System,
            NullLogger<RevocationCache>.Instance);
        var key = new RsaSecurityKey(idp) { KeyId = "idp" };
        await using var app = BankApp.Build([], b =>
        {
            b.WebHost.UseUrls("http://127.0.0.1:0");
            b.Services.AddSingleton<IPaymentStore>(store);
            b.Services.AddSingleton<IRegistry>(store);
            b.Services.AddSingleton<IPolicyEngine>(new RegoMirrorPolicy());
            b.Services.AddSingleton<IApprovalVerifier>(new FakeApprovals());
            b.Services.AddSingleton<IEventPublisher>(new DiscardPublisher());
            b.Services.AddSingleton(new DelegationGate(DelegationMode.Enforce, new DelegationVerifier(bundle), cache, TimeSpan.FromSeconds(30),
                TimeProvider.System, NullLogger<DelegationGate>.Instance));
            b.Services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o =>
            {
                o.ConfigurationManager = null;
                o.TokenValidationParameters.IssuerSigningKey = key;
            });
        });
        await app.StartAsync();
        using var http = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
        var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor {
            Issuer = "https://idp.test/realms/mandate",
            Audience = "bank-agent",
            Expires = DateTime.UtcNow.AddMinutes(5),
            Claims = new Dictionary<string, object> { ["sub"] = Fixtures.Subject, ["azp"] = "mandate-agent", ["scope"] = "payments:initiate payees:read" },
            TokenType = "JWT",
            SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.RsaSha256),
        });
        using var get = new HttpRequestMessage(HttpMethod.Get, "/v1/payments/pay_does_not_matter");
        get.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var resp = await http.SendAsync(get);
        var body = await resp.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode, "status read without a delegation: " + body);
        Assert.True(body.Contains("delegation_missing", StringComparison.Ordinal), "reason: " + body);
        Assert.Equal(0, store.Touches, "the store is not touched by a rejected read");
        await app.StopAsync();
    }
}
