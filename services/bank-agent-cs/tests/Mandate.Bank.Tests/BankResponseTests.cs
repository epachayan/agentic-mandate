using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Mandate.Bank.Api;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Url = System.Buffers.Text.Base64Url;

namespace Mandate.Bank.Tests;

/// <summary>The external bank's signed answer (ADR D40): only a verified one about this payment is used or kept.</summary>
public sealed class BankResponseTests
{
    private const string Issuer = "0015800001041RHAAY";
    private static readonly RSA BankKey = RSA.Create(2048), OtherKey = RSA.Create(2048), OurKey = RSA.Create(2048);

    private static string Jwks(RSA key, string kid = "bank-1")
    {
        var p = key.ExportParameters(false);
        return JsonSerializer.Serialize(new { keys = new[] { new { kty = "RSA", use = "sig", kid, n = Url.EncodeToString(p.Modulus), e = Url.EncodeToString(p.Exponent) } } });
    }

    private static Dictionary<string, object> Header() => new() {
        ["alg"] = "PS256",
        ["kid"] = "bank-1",
        ["http://openbanking.org.uk/iat"] = 1762500100,
        ["http://openbanking.org.uk/iss"] = Issuer,
        ["http://openbanking.org.uk/tan"] = "openbanking.org.uk",
        ["crit"] = new[] { "http://openbanking.org.uk/iat", "http://openbanking.org.uk/iss", "http://openbanking.org.uk/tan" },
    };

    private static string Sign(string body, RSA? key = null, Action<Dictionary<string, object>>? change = null)
    {
        var header = Header();
        change?.Invoke(header);
        var head = Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(header));
        var sig = (key ?? BankKey).SignData(Encoding.ASCII.GetBytes(head + "." + Url.EncodeToString(Encoding.UTF8.GetBytes(body))),
            HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        return head + ".." + Url.EncodeToString(sig);
    }

    private static string Body(string status = "AcceptedSettlementCompleted", string e2e = "E2E123", string id = "vrp-1") =>
        $$$"""{"Data":{"DomesticVRPId":"{{{id}}}","Status":"{{{status}}}","Instruction":{"EndToEndIdentification":"{{{e2e}}}"} } }""";

    private static OpenBankingVrpAdapter Adapter(string body, string? signature, bool required = false, HttpStatusCode code = HttpStatusCode.OK) =>
        new(new HttpClient(new StubHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath.EndsWith("/token", StringComparison.Ordinal))
            {
                return Task.FromResult(StubHandler.Json(HttpStatusCode.OK, """{"access_token":"at-1","expires_in":300,"token_type":"Bearer"}"""));
            }
            var resp = StubHandler.Json(code, body);
            if (signature is not null)
            {
                resp.Headers.TryAddWithoutValidation("x-jws-signature", signature);
            }
            return Task.FromResult(resp);
        })), new VrpOptions {
            ApiBase = new Uri("https://ob.bank.example/pisp/"),
            TokenEndpoint = new Uri("https://as.bank.example/token"),
            ClientId = "tpp-client",
            TokenAudience = "https://as.bank.example",
            SigningKeyId = "seal-1",
            JwsIssuer = "org/tpp",
            Responses = new BankResponseVerifier(Jwks(BankKey), Issuer, VrpOptions.DefaultTrustAnchor),
            RequireSignedResponses = required,
        }, OurKey, TimeProvider.System, NullLogger<OpenBankingVrpAdapter>.Instance);

    private static readonly BankInstruction Instruction = new("pay_abc", new CreditorSnapshot("s", "i", "n"), "{}", Fixtures.Intent(), "E2E123");

    private static Task<BankResult> Submit(OpenBankingVrpAdapter a) => a.SubmitAsync(Instruction, CancellationToken.None);

    [Test]
    public async Task Verified_final_answers_are_kept_exactly()
    {
        foreach (var (status, outcome) in new[] { ("AcceptedSettlementCompleted", BankOutcome.Settled), ("Rejected", BankOutcome.Rejected) })
        {
            var body = Body(status) + " \n"; // bytes, not a re-encoding
            var signature = Sign(body);
            var r = await Submit(Adapter(body, signature, required: true));
            Assert.Equal(outcome, r.Outcome, status);
            Assert.Equal(new SignedBankResponse(body, signature), r.Response, "body and signature as received");
        }
        var pending = Body("Pending");
        Assert.True((await Submit(Adapter(pending, Sign(pending)))).Response is null, "an answer that is not final is not evidence");
        var unsigned = await Submit(Adapter(Body(), null));
        Assert.True(unsigned.Outcome == BankOutcome.Settled && unsigned.Response is null, "an unsigned answer is used, but is no evidence");
    }

    [Test]
    public async Task A_wrong_signature_leaves_the_outcome_unknown()
    {
        var body = Body();
        var cases = new (string Name, string Body, string Signature)[]
        {
            ("another key", body, Sign(body, OtherKey)),
            ("another body", body, Sign(Body("Rejected"))),
            ("alg", body, Sign(body, change: h => h["alg"] = "RS256")),
            ("unknown kid", body, Sign(body, change: h => h["kid"] = "bank-2")),
            ("issuer", body, Sign(body, change: h => h["http://openbanking.org.uk/iss"] = "someone")),
            ("trust anchor", body, Sign(body, change: h => h["http://openbanking.org.uk/tan"] = "elsewhere")),
            ("iat", body, Sign(body, change: h => h["http://openbanking.org.uk/iat"] = "today")),
            ("unknown critical header", body, Sign(body, change: h => h["crit"] = new[] { "b64" })),
            ("no crit", body, Sign(body, change: h => h.Remove("crit"))),
            ("attached payload", body, Sign(body).Replace("..", ".e30.", StringComparison.Ordinal)),
            ("empty", body, ""),
            ("another payment", Body(e2e: "OTHER"), Sign(Body(e2e: "OTHER"))),
            ("no bank id", Body(id: ""), Sign(Body(id: ""))),
            ("duplicate member", """{"Data":{},"Data":{}}""", Sign("""{"Data":{},"Data":{}}""")),
        };
        foreach (var (name, text, signature) in cases)
        {
            await Assert.ThrowsAsync<BankOutcomeUnknownException>(() => Submit(Adapter(text, signature)), name + " after a send");
        }
        await Assert.ThrowsAsync<BankTransientException>(() => Adapter(body, Sign(body, OtherKey)).GetStatusAsync("vrp-1", CancellationToken.None), "poll again");
        await Assert.ThrowsAsync<BankTransientException>(() => Adapter(body, Sign(body)).GetStatusAsync("vrp-2", CancellationToken.None), "answer about vrp-1");
        await Assert.ThrowsAsync<BankOutcomeUnknownException>(() => Submit(Adapter("{}", Sign("[]"), code: HttpStatusCode.BadRequest)), "a refusal with a wrong signature");
        await Assert.ThrowsAsync<BankOutcomeUnknownException>(() => Submit(Adapter("{}", Sign("[]"), code: HttpStatusCode.TooManyRequests)), "so is 'try again'");
    }

    [Test]
    public async Task A_missing_signature_is_no_answer_when_one_is_required()
    {
        await Assert.ThrowsAsync<BankOutcomeUnknownException>(() => Submit(Adapter(Body(), null, required: true)), "submit");
        await Assert.ThrowsAsync<BankTransientException>(() => Adapter(Body(), null, required: true).GetStatusAsync("vrp-1", CancellationToken.None), "poll");
        Assert.True((await Submit(Adapter("{}", null, required: true, HttpStatusCode.BadRequest))).RequestRefused, "a refused request carries no payment to sign for");
    }

    [Test]
    public void Unusable_keys_stop_start_up()
    {
        using var small = RSA.Create(1024);
        foreach (var (jwks, issuer) in new[] { ("{}", Issuer), ("nonsense", Issuer), ("""{"keys":[]}""", Issuer), (Jwks(small), Issuer), (Jwks(BankKey, ""), Issuer), (Jwks(BankKey), " ") })
        {
            Assert.Throws<InvalidOperationException>(() => _ = new BankResponseVerifier(jwks, issuer, "t"), jwks[..Math.Min(30, jwks.Length)]);
        }
        foreach (var opts in new[] { new BankOptions { VrpResponseJwksFile = "f" }, new BankOptions { VrpResponseIssuer = "i" }, new BankOptions { VrpRequireSignedResponses = true } })
        {
            Assert.True(ProductionSettings.Errors(opts, null, "Development").Count == 1, "refused everywhere, also in development");
        }
        Assert.Equal(0, ProductionSettings.Errors(new BankOptions { VrpResponseJwksFile = "f", VrpResponseIssuer = "i", VrpRequireSignedResponses = true }, null, "Development").Count, "complete");
    }

    private static async Task<Payment> Settle(IPaymentStore store, IRegistry registry, SignedBankResponse? response)
    {
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        var svc = new PaymentService(store, registry, new RegoMirrorPolicy(), new FakeApprovals(), clock, NullLogger<PaymentService>.Instance);
        var intent = Fixtures.Intent();
        var run = Ids.New("run-");
        var p = (await svc.SubmitAsync(Fixtures.Caller, run + ":pay", run, intent, FakeApprovals.Make(Fixtures.Subject, intent.Hash(), run), CancellationToken.None)).Payment!;
        var bank = new ScriptedBank();
        bank.Submits.Enqueue(_ => new BankResult(BankOutcome.Settled, "vrp-1", null) { Response = response });
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var signer = new JwsReceiptSigner(key.ExportPkcs8PrivateKeyPem(), "https://bank-agent.mandate.internal");
        await new SettlementProcessor(store, registry, bank, signer, clock, new SettlementOptions(), NullLogger<SettlementProcessor>.Instance).RunOnceAsync(10, CancellationToken.None);
        return (await store.GetAsync(p.Subject, p.Id, CancellationToken.None))!;
    }

    [Test]
    public async Task The_bundle_is_version_4_only_with_a_signed_answer()
    {
        var store = Fixtures.SeededStore();
        var signed = new SignedBankResponse("{\"Data\":1}", "h..s");
        var audit = JsonElement.Parse("{}");
        var with = EvidenceEndpoints.Bundle(new EvidenceExport(EvidenceStatus.Ready, await Settle(store, store, signed), audit));
        Assert.Equal(4, (int)with["version"]!, "version");
        Assert.Equal("""{"body":"{\u0022Data\u0022:1}","signature":"h..s"}""", JsonSerializer.Serialize(with["bank_response"]), "as stored");
        var without = EvidenceEndpoints.Bundle(new EvidenceExport(EvidenceStatus.Ready, await Settle(store, store, null), audit));
        Assert.True((int)without["version"]! == 3 && !without.ContainsKey("bank_response"), "version 3 without one");
    }

    [Test, RequiresEnv("MANDATE_TEST_PG")]
    public async Task Postgres_keeps_the_signed_answer_whole()
    {
        var (store, db, _) = await StoreContractTests.Fresh();
        await using var _db = db;
        var signed = new SignedBankResponse("{\"Data\": \"\u00e9 \"}\n", "h..s");
        var p = await Settle(store, store, signed);
        Assert.Equal(signed, p.BankResponse, "byte for byte");
        foreach (var sql in new[] { "UPDATE payments SET bank_response_signature = NULL", "UPDATE payments SET bank_response_body = NULL", "UPDATE payments SET status = 'unresolved'" })
        {
            await using var cmd = db.CreateCommand(sql);
            Assert.Equal("payments_bank_response_set", (await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteNonQueryAsync(), sql)).ConstraintName, sql);
        }
    }
}
