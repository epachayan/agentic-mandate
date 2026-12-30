using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Mandate.Bank.Api;
using Mandate.Bank.Application;
using Mandate.Bank.Infrastructure;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Mandate.Bank.Tests;

/// <summary>ADR D27: dispute evidence is exported to operators only (mTLS peer, token client, evidence:read).</summary>
public sealed class EvidenceAccessTests
{
    private const string Operator = "spiffe://mandate.internal/ns/mandate/sa/trust-operator";
    private const string Orchestrator = "spiffe://mandate.internal/ns/mandate/sa/orchestrator";
    private static readonly string[] OperatorIds = [Operator];
    private static readonly string[] OperatorAgents = ["mandate-operator"];

    private static ClaimsPrincipal User(string azp, string scope) =>
        new(new ClaimsIdentity([new Claim("sub", "svc-operator"), new Claim("azp", azp), new Claim("scope", scope)], "test"));

    [Test]
    public void Only_an_operator_peer_and_client_with_evidence_read_may_export()
    {
        var op = User("mandate-operator", "delegations:revoke evidence:read");
        Assert.True(EvidenceAccess.Refusal(Operator, op, OperatorIds, OperatorAgents) is null, "operator allowed");
        Assert.True(EvidenceAccess.Refusal(null, op, OperatorIds, OperatorAgents) is { } a && a.Contains("peer"), "no mTLS peer");
        Assert.True(EvidenceAccess.Refusal(Orchestrator, op, OperatorIds, OperatorAgents) is { } b && b.Contains("peer"),
            "the orchestrator's peer, even with an operator token");
        Assert.True(EvidenceAccess.Refusal(Operator, User("mandate-agent", "evidence:read payments:initiate"), OperatorIds, OperatorAgents) is { } c &&
            c.Contains("client"), "an agent token on the operator peer");
        Assert.True(EvidenceAccess.Refusal(Operator, User("mandate-operator", "delegations:revoke"), OperatorIds, OperatorAgents) is { } d &&
            d.Contains(EvidenceAccess.Scope), "an operator token without evidence:read");
        Assert.True(EvidenceAccess.Refusal(Operator, User("mandate-operator", "evidence:readx"), OperatorIds, OperatorAgents) is not null,
            "scope compared whole");
    }

    [Test]
    public async Task Over_http_the_agent_is_refused_and_the_operator_cannot_act_as_an_agent()
    {
        using var idp = RSA.Create(2048);
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Test");
        Environment.SetEnvironmentVariable("Bank__Issuer", "https://idp.test/realms/mandate");
        Environment.SetEnvironmentVariable("Bank__GatewayJwksUrl", "https://gateway.test/.well-known/jwks.json");
        var store = new CountingStore(Fixtures.SeededStore());
        var key = new RsaSecurityKey(idp) { KeyId = "idp" };
        await using var app = BankApp.Build([], b =>
        {
            b.WebHost.UseUrls("http://127.0.0.1:0");
            b.Services.AddSingleton<IPaymentStore>(store);
            b.Services.AddSingleton<IRegistry>(store);
            b.Services.AddSingleton<IPolicyEngine>(new RegoMirrorPolicy());
            b.Services.AddSingleton<IApprovalVerifier>(new FakeApprovals());
            b.Services.AddSingleton<IEventPublisher>(new DiscardPublisher());
            b.Services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o =>
            {
                o.ConfigurationManager = null;
                o.TokenValidationParameters.IssuerSigningKey = key;
            });
        });
        await app.StartAsync();
        using var http = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
        string Token(string azp, string scope) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor {
            Issuer = "https://idp.test/realms/mandate",
            Audience = "bank-agent",
            Expires = DateTime.UtcNow.AddMinutes(5),
            Claims = new Dictionary<string, object> { ["sub"] = azp == "mandate-agent" ? Fixtures.Subject : "svc-operator", ["azp"] = azp, ["scope"] = scope },
            TokenType = "JWT",
            SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.RsaSha256),
        });
        async Task<(HttpStatusCode Status, string Body)> Get(string path, string token)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, path);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var resp = await http.SendAsync(req);
            return (resp.StatusCode, await resp.Content.ReadAsStringAsync());
        }
        var path = $"/v1/payments/pay_x/evidence?sub={Fixtures.Subject}";

        // the orchestrator's agent token, even if it carried evidence:read, and without an operator peer
        var agent = await Get(path, Token("mandate-agent", "payments:initiate evidence:read"));
        Assert.Equal(HttpStatusCode.Forbidden, agent.Status, "agent token refused");
        Assert.True(agent.Body.Contains("evidence_operator_only"), "typed refusal: " + agent.Body);
        // an agent token without the scope: the same typed refusal
        var noScope = await Get(path, Token("mandate-agent", "payments:initiate"));
        Assert.True(noScope.Status == HttpStatusCode.Forbidden && noScope.Body.Contains("evidence_operator_only"), "no evidence:read: " + noScope.Body);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Get(path, "not-a-token")).Status, "a token is still required");
        // an operator token without the operator's mTLS peer (plain HTTP here) is refused too
        var op = await Get(path, Token("mandate-operator", "evidence:read"));
        Assert.True(op.Status == HttpStatusCode.Forbidden && op.Body.Contains("mTLS peer"), "operator token needs the operator peer: " + op.Body);
        // the operator cannot act as an agent: its client is not an allowed agent on the payment routes
        var payees = await Get("/v1/payees", Token("mandate-operator", "payees:read evidence:read"));
        Assert.True(payees.Status == HttpStatusCode.Forbidden && payees.Body.Contains("agent_not_allowed"), "operator on /v1/payees: " + payees.Body);
        // reconciliation (ADR D35): the same rules with its own scope
        foreach (var (azp, scope, why) in new[] { ("mandate-agent", "payments:initiate payments:reconcile", "mTLS peer"), ("mandate-operator", "payments:reconcile", "mTLS peer") })
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, "/v1/payments/pay_x/reconciliation") {
                Content = new StringContent($$"""{"sub":"{{Fixtures.Subject}}","outcome":"settled","bank_reference":"C1"}""", System.Text.Encoding.UTF8, "application/json"),
            };
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token(azp, scope));
            req.Headers.Add("Idempotency-Key", "recon-0001");
            using var resp = await http.SendAsync(req);
            var text = await resp.Content.ReadAsStringAsync();
            Assert.True(resp.StatusCode == HttpStatusCode.Forbidden && text.Contains("reconciliation_operator_only") && text.Contains(why), "reconcile refused: " + text);
        }
        Assert.True(EvidenceAccess.Refusal(Operator, User("mandate-operator", "evidence:read"), OperatorIds, OperatorAgents, ReconciliationEndpoints.Scope) is not null,
            "evidence:read does not allow reconciliation");
        Assert.True(EvidenceAccess.Refusal(Operator, User("mandate-operator", "payments:reconcile"), OperatorIds, OperatorAgents, ReconciliationEndpoints.Scope) is null,
            "payments:reconcile does");
        Assert.Equal(0, store.Touches, "the store is not touched by refused requests");
        await app.StopAsync();
        _ = JsonDocument.Parse("{}");
    }
}
