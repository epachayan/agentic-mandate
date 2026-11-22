using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Mandate.Bank.Api;
using Mandate.Bank.Infrastructure;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;

namespace Mandate.Bank.Tests;

/// <summary>Production start-up rules for delegation settings (AGENTS.md invariant 6) from the CX-1 reviews.</summary>
public sealed class DelegationStartupTests
{
    private sealed class Env(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "bank";
        public string ContentRootPath { get; set; } = ".";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private static DelegationOptions From(params (string Key, string Value)[] kv) =>
        DelegationOptions.From(new ConfigurationBuilder().AddInMemoryCollection(kv.Select(p => new KeyValuePair<string, string?>(p.Key, p.Value))).Build());

    private static readonly (string, string)[] Secure =
        [("DELEGATION_MODE", "enforce"), ("DELEGATION_TRUST_BUNDLE_FILE", "b.pem"), ("DELEGATION_REVOCATION_URL", "https://trust/v1/revocations")];

    /// <summary>CXR-11: production refuses a plaintext JWKS URL override; https or a file is fine.</summary>
    [Test]
    public void Production_refuses_a_plaintext_jwks_url()
    {
        var prod = new Env("Production");
        Assert.Throws<InvalidOperationException>(() => From([.. Secure, ("DELEGATION_JWKS_URL", "http://attacker/jwks")]).Validate(prod), "plaintext JWKS URL");
        From([.. Secure, ("DELEGATION_JWKS_URL", "https://trust/.well-known/jwks.json")]).Validate(prod);
        var withFile = From([.. Secure, ("DELEGATION_JWKS_FILE", "jwks.json")]);
        withFile.Validate(prod);
        Assert.Equal("jwks.json", withFile.JwksFile, "DELEGATION_JWKS_FILE is read (contract section 11)");
    }

    /// <summary>CXR-21: an unset DELEGATION_MODE is refused outside Development and Test, never a silent observe.</summary>
    [Test]
    public void Production_refuses_an_unset_delegation_mode()
    {
        var unset = From(("DELEGATION_TRUST_BUNDLE_FILE", "b.pem"), ("DELEGATION_REVOCATION_URL", "https://trust/v1/revocations"));
        Assert.Throws<InvalidOperationException>(() => unset.Validate(new Env("Production")), "unset mode in production");
        Assert.Throws<InvalidOperationException>(() => unset.Validate(new Env("Staging")), "unset mode in staging");
        unset.Validate(new Env("Development"));
        From(Secure).Validate(new Env("Production"));
    }

    /// <summary>F15: with a JWKS file the cache never fetches keys over the network.</summary>
    [Test]
    public async Task Jwks_file_is_used_instead_of_the_network()
    {
        var now = DateTimeOffset.UtcNow;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = key.ExportParameters(false);
        var path = Path.Combine(Path.GetTempPath(), $"jwks-{Guid.NewGuid():N}.json");
        await File.WriteAllTextAsync(path, JsonSerializer.Serialize(new { keys = new[] { new { kty = "EC", crv = "P-256", kid = "f1", x = Base64Url.EncodeToString(p.Q.X), y = Base64Url.EncodeToString(p.Q.Y) } } }));
        try
        {
            var head = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { alg = "ES256", typ = RevocationCache.Typ, kid = "f1" })));
            var body = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { iss = "i", number = 1, issued_at = now.ToUnixTimeSeconds(), serials = new[] { "abc" } })));
            var jws = head + "." + body + "." + Base64Url.EncodeToString(key.SignData(Encoding.ASCII.GetBytes(head + "." + body), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
            var handler = new ListOnly(jws);
            var cache = new RevocationCache(new HttpClient(handler), new Uri("https://trust.test/v1/revocations"), new Uri("https://trust.test/jwks"),
                new ManualClock(now), NullLogger<RevocationCache>.Instance) { JwksFile = path };
            await cache.RefreshAsync(CancellationToken.None);
            Assert.True(cache.Number == 1 && cache.Snapshot().Serials.Contains("abc"), "list verified with the file's key");
            Assert.True(!handler.JwksFetched, "no JWKS request when a file is configured");
        }
        finally
        {
            File.Delete(path);
        }
    }

    private sealed class ListOnly(string jws) : HttpMessageHandler
    {
        public bool JwksFetched { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (!request.RequestUri!.AbsolutePath.EndsWith("/revocations", StringComparison.Ordinal))
            {
                JwksFetched = true;
                return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.NotFound));
            }
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent(jws) });
        }
    }
}
