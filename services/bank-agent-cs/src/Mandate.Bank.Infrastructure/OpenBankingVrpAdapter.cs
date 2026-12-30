using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Mandate.Bank.Infrastructure;

public sealed record VrpOptions
{
    public required Uri ApiBase { get; init; }            // https://ob.bank.example/open-banking/v3.1/pisp/
    public required Uri TokenEndpoint { get; init; }
    public required string ClientId { get; init; }
    public required string TokenAudience { get; init; }   // the AS issuer, per FAPI
    public string Scope { get; init; } = "payments";
    public string? FinancialId { get; init; }             // x-fapi-financial-id, if the ASPSP requires it
    public required string SigningKeyId { get; init; }    // kid registered in the directory (OBSeal)
    public required string JwsIssuer { get; init; }       // http://openbanking.org.uk/iss
    public string TrustAnchor { get; init; } = DefaultTrustAnchor;
    public const string DefaultTrustAnchor = "openbanking.org.uk";

    /// <summary>The bank's pinned response keys (ADR D40). Null: response signatures are not looked at.</summary>
    public BankResponseVerifier? Responses { get; init; }
    /// <summary>Treat an answer without a signature as no answer.</summary>
    public bool RequireSignedResponses { get; init; }
}

/// <summary>
/// UK Open Banking Variable Recurring Payments (v3.1.x) adapter with FAPI-style client auth:
/// mutual TLS on every call (the HttpClient carries the transport certificate), private_key_jwt
/// at the token endpoint (RFC 7523), and detached JWS request signing (x-jws-signature, PS256).
///
/// Indian banks expose different APIs (e-mandate / UPI AutoPay via a sponsor bank or PSP); they
/// plug in behind <see cref="IBankAdapter"/> the same way.
/// </summary>
public sealed class OpenBankingVrpAdapter(HttpClient http, VrpOptions options, RSA signingKey, TimeProvider clock, ILogger<OpenBankingVrpAdapter> log)
    : IBankAdapter, IDisposable
{
    public void Dispose() => _tokenGate.Dispose();

    private readonly JsonWebTokenHandler _jwt = new() { SetDefaultTimesOnTokenCreation = false };
    private readonly SemaphoreSlim _tokenGate = new(1, 1);
    private string? _token;
    private DateTimeOffset _tokenExpiry;

    private SigningCredentials Credentials => new(new RsaSecurityKey(signingKey) { KeyId = options.SigningKeyId }, SecurityAlgorithms.RsaSsaPssSha256);

    public async Task<BankResult> SubmitAsync(BankInstruction i, CancellationToken ct)
    {
        JsonNode initiation;
        try
        {
            initiation = JsonNode.Parse(i.InitiationJson) ?? new JsonObject();
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException)
        {
            throw new BankTransientException("stored payment instruction is invalid", ex);
        }
        var body = new JsonObject
        {
            ["Data"] = new JsonObject
            {
                ["ConsentId"] = i.Intent.MandateId,
                ["PSUAuthenticationMethod"] = "UK.OBIE.SCANotRequired",
                ["Initiation"] = initiation,
                ["Instruction"] = new JsonObject
                {
                    ["InstructionIdentification"] = Truncate(i.IdempotencyKey, 35),
                    ["EndToEndIdentification"] = i.EndToEndId,
                    ["RemittanceInformation"] = new JsonObject { ["Reference"] = i.Intent.Reference },
                    ["InstructedAmount"] = new JsonObject { ["Amount"] = i.Intent.Amount, ["Currency"] = i.Intent.Currency },
                    ["CreditorAccount"] = new JsonObject
                    {
                        ["SchemeName"] = i.Creditor.SchemeName,
                        ["Identification"] = i.Creditor.Identification,
                        ["Name"] = Truncate(i.Creditor.Name, 70),
                    },
                },
            },
            ["Risk"] = new JsonObject { ["PaymentContextCode"] = "BillPayment" },
        };
        var payload = body.ToJsonString();
        using var req = new HttpRequestMessage(HttpMethod.Post, new Uri(options.ApiBase, "domestic-vrps"))
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json"),
        };
        req.Headers.Add("x-idempotency-key", i.IdempotencyKey);
        req.Headers.Add("x-jws-signature", DetachedSignature(payload));
        return await SendAsync(req, sent: true, new ExpectedPayment(i.EndToEndId, i.Intent, i.Creditor), null, i.SendBefore, ct);
    }

    public async Task<BankResult> GetStatusAsync(string bankPaymentId, ExpectedPayment expected, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, new Uri(options.ApiBase, "domestic-vrps/" + Uri.EscapeDataString(bankPaymentId)));
        return await SendAsync(req, sent: false, expected, bankPaymentId, null, ct);
    }

    private async Task<BankResult> SendAsync(HttpRequestMessage req, bool sent, ExpectedPayment expected,
        string? bankPaymentId, DateTimeOffset? sendBefore, CancellationToken ct)
    {
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(ct));
        req.Headers.Add("x-fapi-interaction-id", Guid.NewGuid().ToString());
        if (options.FinancialId is not null)
        {
            req.Headers.Add("x-fapi-financial-id", options.FinancialId);
        }
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        // Last, because the token above can take any time: this request has provably not been sent.
        if (clock.GetUtcNow() >= sendBefore)
        {
            throw new BankTransientException("too late to send with this idempotency key");
        }
        HttpResponseMessage resp;
        try
        {
            resp = await http.SendAsync(req, ct);
        }
        catch (HttpRequestException ex) when (ex.HttpRequestError is HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError or HttpRequestError.SecureConnectionError)
        {
            throw new BankTransientException("bank unreachable", ex); // the request never left
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            if (sent)
            {
                throw new BankOutcomeUnknownException("no response from bank", ex);
            }
            throw new BankTransientException("no response from bank", ex);
        }
        using (resp)
        {
            var text = await resp.Content.ReadAsStringAsync(ct);
            var signed = await SignedAsync(resp, sent, expected, bankPaymentId, ct);
            switch (resp.StatusCode)
            {
                case HttpStatusCode.Created or HttpStatusCode.OK:
                    try
                    {
                        var result = MapStatus(signed?.Body ?? text);
                        return result.Outcome == BankOutcome.Pending ? result : result with { Response = signed };
                    }
                    catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException)
                    {
                        if (sent)
                        {
                            throw new BankOutcomeUnknownException("bank response could not be parsed after submission", ex);
                        }
                        throw new BankTransientException("bank status response could not be parsed", ex);
                    }
                case HttpStatusCode.Unauthorized:
                    _token = null; // expired or revoked; next attempt fetches a new one
                    throw new BankTransientException("access token rejected");
                case HttpStatusCode.TooManyRequests:
                    throw new BankTransientException("bank throttled (429)");
                case HttpStatusCode.RequestTimeout or >= HttpStatusCode.InternalServerError or < HttpStatusCode.BadRequest:
                    // May or may not have been processed. A 503 counts too: a proxy can send it after the
                    // bank acted (ADR D35).
                    if (sent)
                    {
                        throw new BankOutcomeUnknownException($"bank error {(int)resp.StatusCode}");
                    }
                    throw new BankTransientException($"bank error {(int)resp.StatusCode}");
                default:
                    if (!sent)
                    {
                        // A refused status query says nothing about the payment.
                        throw new BankTransientException($"status query refused ({(int)resp.StatusCode})");
                    }
                    string? code;
                    try
                    {
                        code = ErrorCode(text);
                    }
                    catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException)
                    {
                        throw new BankOutcomeUnknownException("bank rejection response could not be parsed after submission", ex);
                    }
                    code ??= $"http_{(int)resp.StatusCode}";
                    log.LogWarning("bank rejected request: {Status} {Code}", (int)resp.StatusCode, code);
                    return new BankResult(BankOutcome.Rejected, null, code) { RequestRefused = true };
            }
        }
    }

    /// <summary>The verified signed answer, or null when there is none to verify. A wrong signature, an answer about
    /// another payment or on other terms, or a missing signature where one is required leaves the outcome unknown (ADR D40).</summary>
    private async Task<SignedBankResponse?> SignedAsync(HttpResponseMessage resp, bool sent, ExpectedPayment expected, string? bankPaymentId,
        CancellationToken ct)
    {
        if (options.Responses is null)
        {
            return null;
        }
        var accepted = resp.StatusCode is HttpStatusCode.Created or HttpStatusCode.OK;
        if (!resp.Headers.TryGetValues("x-jws-signature", out var values))
        {
            return accepted && options.RequireSignedResponses ? throw NoAnswer("bank response is not signed") : null;
        }
        var signed = options.Responses.Verify(await resp.Content.ReadAsByteArrayAsync(ct), string.Join(',', values), out var refusal);
        if (signed is null)
        {
            throw NoAnswer("bank response signature: " + refusal);
        }
        return accepted && BankResponseVerifier.AboutAnother(signed, expected, bankPaymentId) is { } why
            ? throw NoAnswer("signed bank response: " + why)
            : signed;

        Exception NoAnswer(string why)
        {
            log.LogError("{Problem}; the outcome is treated as unknown", why);
            return sent ? new BankOutcomeUnknownException(why) : new BankTransientException(why);
        }
    }

    internal static BankResult MapStatus(string json)
    {
        var data = JsonNode.Parse(json)?["Data"] ?? throw new BankOutcomeUnknownException("response without Data");
        var id = data["DomesticVRPId"]?.GetValue<string>();
        var status = data["Status"]?.GetValue<string>();
        return status switch
        {
            "AcceptedSettlementCompleted" or "AcceptedCreditSettlementCompleted" => new BankResult(BankOutcome.Settled, id, null),
            "Rejected" => new BankResult(BankOutcome.Rejected, id,
                data["StatusReason"]?[0]?["StatusReasonCode"]?.GetValue<string>() ?? "rejected_by_bank"),
            "Pending" or "AcceptedSettlementInProcess" or "AcceptedWithoutPosting" => new BankResult(BankOutcome.Pending, id, null),
            _ => throw new BankOutcomeUnknownException($"unknown VRP status '{status}'"),
        };
    }

    private static string? ErrorCode(string json)
    {
        return JsonNode.Parse(json)?["Errors"]?[0]?["ErrorCode"]?.GetValue<string>();
    }

    /// <summary>Detached JWS over the exact request body (header..signature).</summary>
    internal string DetachedSignature(string payload)
    {
        var header = new Dictionary<string, object>
        {
            ["http://openbanking.org.uk/iat"] = clock.GetUtcNow().ToUnixTimeSeconds(),
            ["http://openbanking.org.uk/iss"] = options.JwsIssuer,
            ["http://openbanking.org.uk/tan"] = options.TrustAnchor,
            ["crit"] = new[] { "http://openbanking.org.uk/iat", "http://openbanking.org.uk/iss", "http://openbanking.org.uk/tan" },
        };
        var compact = _jwt.CreateToken(payload, Credentials, header);
        var parts = compact.Split('.');
        return parts[0] + ".." + parts[2];
    }

    private async Task<string> TokenAsync(CancellationToken ct)
    {
        if (_token is not null && clock.GetUtcNow() < _tokenExpiry)
        {
            return _token;
        }
        await _tokenGate.WaitAsync(ct);
        try
        {
            if (_token is not null && clock.GetUtcNow() < _tokenExpiry)
            {
                return _token;
            }
            var now = clock.GetUtcNow();
            var assertion = _jwt.CreateToken(new SecurityTokenDescriptor
            {
                Issuer = options.ClientId,
                Audience = options.TokenAudience,
                Claims = new Dictionary<string, object>
                {
                    ["sub"] = options.ClientId,
                    ["jti"] = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)),
                    ["iat"] = now.ToUnixTimeSeconds(),
                    ["exp"] = now.AddMinutes(1).ToUnixTimeSeconds(),
                },
                SigningCredentials = Credentials,
            });
            using var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["scope"] = options.Scope,
                ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ["client_assertion"] = assertion,
            });
            HttpResponseMessage resp;
            try
            {
                resp = await http.PostAsync(options.TokenEndpoint, form, ct);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
            {
                throw new BankTransientException("token endpoint unreachable", ex);
            }
            using (resp)
            {
                if (!resp.IsSuccessStatusCode)
                {
                    throw new BankTransientException($"token endpoint returned {(int)resp.StatusCode}");
                }
                TokenResponse tok;
                try
                {
                    tok = await resp.Content.ReadFromJsonAsync<TokenResponse>(ct)
                          ?? throw new BankTransientException("empty token response");
                }
                catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException)
                {
                    throw new BankTransientException("token response could not be parsed", ex);
                }
                _token = tok.access_token;
                _tokenExpiry = now.AddSeconds(Math.Max(30, tok.expires_in - 60));
                return _token;
            }
        }
        finally
        {
            _tokenGate.Release();
        }
    }

    private static string Truncate(string s, int n) => s.Length <= n ? s : s[..n];

#pragma warning disable IDE1006, CA1812 // wire names
    private sealed record TokenResponse(string access_token, int expires_in);
#pragma warning restore IDE1006, CA1812
}
