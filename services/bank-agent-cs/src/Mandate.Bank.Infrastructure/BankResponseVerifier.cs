using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Mandate.Bank.Domain;
using Base64Url = System.Buffers.Text.Base64Url;

namespace Mandate.Bank.Infrastructure;

/// <summary>Verifies the external bank's <c>x-jws-signature</c> on a response (UK Open Banking: PS256 over the exact
/// body, detached) against keys and an issuer that the operator pinned, never keys the response points to.
/// tools/mandate-verify/bank_response.py applies the same rules offline.</summary>
public sealed partial class BankResponseVerifier
{
    private const string Iat = "http://openbanking.org.uk/iat", Iss = "http://openbanking.org.uk/iss", Tan = "http://openbanking.org.uk/tan";
    private static readonly JsonDocumentOptions Strict = new() { AllowDuplicateProperties = false };

    private readonly Dictionary<string, RSAParameters> _keys;
    private readonly string _issuer, _trustAnchor;

    /// <summary>Loads the bank's public keys. Throws <see cref="InvalidOperationException"/> on a set that cannot verify anything.</summary>
    public BankResponseVerifier(string jwks, string issuer, string trustAnchor)
    {
        if (string.IsNullOrWhiteSpace(issuer))
        {
            throw new InvalidOperationException("the bank's response issuer is required with its keys");
        }
        (_issuer, _trustAnchor) = (issuer, trustAnchor);
        try
        {
            using var doc = JsonDocument.Parse(jwks, Strict);
            _keys = doc.RootElement.GetProperty("keys").EnumerateArray()
                .Where(k => k.GetProperty("kty").GetString() == "RSA" && !(k.TryGetProperty("use", out var use) && use.GetString() != "sig"))
                .ToDictionary(k => k.GetProperty("kid").GetString() ?? "", k => new RSAParameters
                {
                    Modulus = Base64Url.DecodeFromChars(k.GetProperty("n").GetString()),
                    Exponent = Base64Url.DecodeFromChars(k.GetProperty("e").GetString()),
                }, StringComparer.Ordinal);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException or ArgumentException)
        {
            throw new InvalidOperationException("the bank's response JWKS is not usable: " + ex.Message, ex);
        }
        if (_keys.Count == 0 || _keys.Any(k => k.Key.Length == 0 || k.Value.Modulus!.Length < 256))
        {
            throw new InvalidOperationException("the bank's response JWKS needs RSA signing keys of at least 2048 bits, each with a kid");
        }
    }

    [GeneratedRegex(@"\A([A-Za-z0-9_-]+)\.\.([A-Za-z0-9_-]+)\z", RegexOptions.CultureInvariant)]
    private static partial Regex Detached();

    /// <summary>The body with its signature if both verify; otherwise null and why not.</summary>
    public SignedBankResponse? Verify(ReadOnlySpan<byte> body, string signature, out string? refusal)
    {
        try
        {
            refusal = Refusal(body, signature);
            return refusal is null ? new SignedBankResponse(new UTF8Encoding(false, true).GetString(body), signature) : null;
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException or CryptographicException
            or DecoderFallbackException)
        {
            refusal = "unreadable: " + ex.Message;
            return null;
        }
    }

    private string? Refusal(ReadOnlySpan<byte> body, string signature)
    {
        var parts = Detached().Match(signature);
        if (!parts.Success)
        {
            return "not one detached JWS";
        }
        var head = parts.Groups[1].Value;
        using var doc = JsonDocument.Parse(Base64Url.DecodeFromChars(head), Strict);
        var h = doc.RootElement;
        if (h.GetProperty("alg").GetString() != "PS256")
        {
            return "alg is not PS256";
        }
        var crit = h.GetProperty("crit").EnumerateArray().Select(c => c.GetString()).Order(StringComparer.Ordinal);
        if (!crit.SequenceEqual([Iat, Iss, Tan], StringComparer.Ordinal))
        {
            return "crit is not the three Open Banking headers";
        }
        if (!h.GetProperty(Iat).TryGetInt64(out _) || h.GetProperty(Iss).GetString() != _issuer || h.GetProperty(Tan).GetString() != _trustAnchor)
        {
            return "iat, iss or tan";
        }
        if (h.GetProperty("kid").GetString() is not { } kid || !_keys.TryGetValue(kid, out var key))
        {
            return "unknown kid";
        }
        using var rsa = RSA.Create(key);
        var input = Encoding.ASCII.GetBytes(string.Create(CultureInfo.InvariantCulture, $"{head}.{Base64Url.EncodeToString(body)}"));
        return rsa.VerifyData(input, Base64Url.DecodeFromChars(parts.Groups[2].Value), HashAlgorithmName.SHA256, RSASignaturePadding.Pss)
            ? null
            : "bad signature";
    }

    /// <summary>Why a verified answer cannot be used: it must name this payment, by the end-to-end id we sent or the
    /// bank's own id. A genuine answer about another payment says nothing about this one.</summary>
    public static string? AboutAnother(SignedBankResponse response, string? endToEndId, string? bankPaymentId)
    {
        try
        {
            using var doc = JsonDocument.Parse(response.Body, Strict);
            var data = doc.RootElement.GetProperty("Data");
            var id = data.GetProperty("DomesticVRPId").GetString();
            if (string.IsNullOrEmpty(id) || (bankPaymentId is not null && id != bankPaymentId))
            {
                return "DomesticVRPId is not this payment's";
            }
            return endToEndId is not null && data.GetProperty("Instruction").GetProperty("EndToEndIdentification").GetString() != endToEndId
                ? "EndToEndIdentification is not this payment's"
                : null;
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return "unreadable: " + ex.Message;
        }
    }
}
