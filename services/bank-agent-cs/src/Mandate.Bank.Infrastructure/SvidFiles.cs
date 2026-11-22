using System.Formats.Asn1;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;

namespace Mandate.Bank.Infrastructure;

/// <summary>
/// X.509 SVIDs from files written by spiffe-helper (or csi-driver-spiffe), reloaded on rotation.
/// SPIRE has no official .NET SDK; the file contract is the supported integration path, and the
/// peer check below is exactly the SPIFFE X.509-SVID rule: chain to the trust bundle, then match
/// the single URI SAN against an allow-list.
/// </summary>
public sealed class SvidFiles : IDisposable
{
    private readonly string _cert, _key, _bundle;
    private readonly ILogger _log;
    private readonly Timer _timer;
    private DateTime _stamp;
    private volatile X509Certificate2 _svid;
    private volatile X509Certificate2Collection _trust;

    public SvidFiles(string certFile, string keyFile, string bundleFile, ILogger log)
    {
        (_cert, _key, _bundle, _log) = (certFile, keyFile, bundleFile, log);
        (_svid, _trust, _stamp) = Load();
        _timer = new Timer(_ => Reload(), null, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(10));
    }

    public X509Certificate2 Current => _svid;

    public X509Certificate2Collection TrustBundle => _trust;

    private (X509Certificate2, X509Certificate2Collection, DateTime) Load()
    {
        var pem = X509Certificate2.CreateFromPemFile(_cert, _key);
        // Re-import so the private key is usable by SslStream on every platform.
        var svid = X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), null);
        var trust = new X509Certificate2Collection();
        trust.ImportFromPemFile(_bundle);
        return (svid, trust, Stamp());
    }

    private DateTime Stamp() => new[] { _cert, _key, _bundle }.Select(File.GetLastWriteTimeUtc).Max();

    private void Reload()
    {
        try
        {
            if (Stamp() <= _stamp)
            {
                return;
            }
            (_svid, _trust, _stamp) = Load();
            _log.LogInformation("SVID reloaded, expires {NotAfter}", _svid.NotAfter);
        }
        catch (Exception ex) when (ex is IOException or System.Security.Cryptography.CryptographicException)
        {
            _log.LogWarning(ex, "SVID reload failed; keeping the previous one");
        }
    }

    /// <summary>Validates a peer SVID: chains to the bundle and carries an allowed SPIFFE ID.</summary>
    public bool ValidatePeer(X509Certificate? certificate, IReadOnlyCollection<string> allowedIds, out string? spiffeId)
    {
        spiffeId = null;
        if (certificate is null)
        {
            return false;
        }
        using var leaf = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(_trust);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // SVIDs are short-lived instead
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        if (!chain.Build(leaf))
        {
            return false;
        }
        spiffeId = SpiffeId(leaf);
        return spiffeId is not null && allowedIds.Contains(spiffeId);
    }

    /// <summary>The certificate's single spiffe:// URI SAN, or null.</summary>
    public static string? SpiffeId(X509Certificate2 cert)
    {
        var ext = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
        if (ext is null)
        {
            return null;
        }
        var uris = new List<string>();
        try
        {
            // GeneralNames ::= SEQUENCE OF GeneralName; uniformResourceIdentifier is [6] IA5String.
            var seq = new AsnReader(ext.RawData, AsnEncodingRules.DER).ReadSequence();
            var uriTag = new Asn1Tag(TagClass.ContextSpecific, 6);
            while (seq.HasData)
            {
                if (seq.PeekTag().HasSameClassAndValue(uriTag))
                {
                    uris.Add(seq.ReadCharacterString(UniversalTagNumber.IA5String, uriTag));
                }
                else
                {
                    seq.ReadEncodedValue();
                }
            }
        }
        catch (AsnContentException)
        {
            return null;
        }
        uris = uris.Where(u => u.StartsWith("spiffe://", StringComparison.Ordinal)).ToList();
        return uris.Count == 1 ? uris[0] : null;
    }

    /// <summary>Client options for calling another SPIFFE workload.</summary>
    public SslClientAuthenticationOptions ClientOptions(IReadOnlyCollection<string> allowedServerIds) => new()
    {
        LocalCertificateSelectionCallback = (_, _, _, _, _) => Current,
        RemoteCertificateValidationCallback = (_, cert, _, _) => ValidatePeer(cert, allowedServerIds, out _),
    };

    public void Dispose()
    {
        _timer.Dispose();
        _svid.Dispose();
    }
}
