using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
namespace Mandate.Bank.Infrastructure;

/// <summary>A minimal, strict X.509 reader: only the fields the rules need, read straight from DER.</summary>
public sealed partial class DelegationVerifier
{
    /// <summary>One X.509 extension as read from DER.</summary>
    internal sealed record CertificateExtension(string Oid, bool Critical, byte[] Value);

    /// <summary>The fields the rules need, read straight from DER.</summary>
    internal sealed class ParsedCertificate
    {
        public required byte[] Der { get; init; }
        public required byte[] Tbs { get; init; }
        public required string SignatureAlgorithm { get; init; }
        public required byte[] Signature { get; init; }
        public required BigInteger Serial { get; init; }
        public required byte[] Issuer { get; init; }
        public required byte[] Subject { get; init; }
        public required DateTimeOffset NotBefore { get; init; }
        public required DateTimeOffset NotAfter { get; init; }
        public required byte[] Spki { get; init; }
        public required IReadOnlyList<CertificateExtension> Extensions { get; init; }

        public string SerialHex => Serial.ToString("x", System.Globalization.CultureInfo.InvariantCulture).TrimStart('0') is { Length: > 0 } s ? s : "0";
        public bool HasDuplicateExtensions => Extensions.Select(e => e.Oid).Distinct().Count() != Extensions.Count;
        public bool HasBasicConstraints => Extensions.Any(e => e.Oid == OidBasicConstraints);
        public bool IsCa => BasicConstraints().Ca;

        /// <summary>BasicConstraints critical; KeyUsage present, critical, digitalSignature only (contract section 2, CXR-15).</summary>
        public bool AgentProfile =>
            Extensions.Any(e => e.Oid == OidBasicConstraints && e.Critical) &&
            Extensions.Any(e => e.Oid == OidKeyUsage && e.Critical && e.Value.AsSpan().SequenceEqual(new byte[] { 0x03, 0x02, 0x07, 0x80 }));
        public int? PathLen => BasicConstraints().PathLen;

        /// <summary>Intermediate: KeyUsage present, critical, exactly keyCertSign and cRLSign (contract section 2, CX-5).</summary>
        public bool IntermediateProfile =>
            Extensions.FirstOrDefault(e => e.Oid == OidKeyUsage) is { Critical: true } ku &&
            ku.Value.AsSpan().SequenceEqual(new byte[] { 0x03, 0x02, 0x01, 0x06 });

        /// <summary>Agent subject exactly O=Mandate, OU=agent, CN=&lt;serial_hex&gt;, one attribute per RDN, each a
        /// PrintableString or UTF8String (contract section 2, CX-5). R1 has already parsed the Name.</summary>
        public bool AgentSubject
        {
            get
            {
                try
                {
                    var want = new[] { ("2.5.4.10", "Mandate"), ("2.5.4.11", "agent"), ("2.5.4.3", SerialHex) };
                    var outer = new AsnReader(Subject, AsnEncodingRules.DER);
                    var name = outer.ReadSequence();
                    outer.ThrowIfNotEmpty();
                    foreach (var (oid, value) in want)
                    {
                        if (!name.HasData)
                        {
                            return false;
                        }
                        var rdn = name.ReadSetOf();
                        var atv = rdn.ReadSequence();
                        rdn.ThrowIfNotEmpty();
                        if (atv.ReadObjectIdentifier() != oid)
                        {
                            return false;
                        }
                        var tag = atv.PeekTag();
                        string got;
                        if (tag.HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.PrintableString)))
                        {
                            got = atv.ReadCharacterString(UniversalTagNumber.PrintableString);
                        }
                        else if (tag.HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.UTF8String)))
                        {
                            got = atv.ReadCharacterString(UniversalTagNumber.UTF8String);
                        }
                        else
                        {
                            return false;
                        }
                        atv.ThrowIfNotEmpty();
                        if (!string.Equals(got, value, StringComparison.Ordinal))
                        {
                            return false;
                        }
                    }
                    return !name.HasData;
                }
                catch (Exception ex) when (ex is AsnContentException or CryptographicException)
                {
                    return false;
                }
            }
        }

        public string? SanUri
        {
            get
            {
                var ext = Extensions.FirstOrDefault(e => e.Oid == OidSan);
                if (ext is null)
                {
                    return null;
                }
                try
                {
                    var seq = new AsnReader(ext.Value, AsnEncodingRules.DER).ReadSequence();
                    var names = new List<Asn1Tag>();
                    string? uri = null;
                    while (seq.HasData)
                    {
                        var tag = seq.PeekTag();
                        names.Add(tag);
                        if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 6)))
                        {
                            uri = seq.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 6));
                        }
                        else
                        {
                            seq.ReadEncodedValue();
                        }
                    }
                    return names.Count == 1 ? uri : null;
                }
                catch (AsnContentException)
                {
                    return null;
                }
            }
        }

        public bool IsP256Key
        {
            get
            {
                try
                {
                    var spki = new AsnReader(Spki, AsnEncodingRules.DER).ReadSequence();
                    var alg = spki.ReadSequence();
                    return alg.ReadObjectIdentifier() == EcPublicKey && alg.HasData && alg.ReadObjectIdentifier() == P256;
                }
                catch (AsnContentException)
                {
                    return false;
                }
            }
        }

        public bool VerifySignatureOf(ParsedCertificate child)
        {
            try
            {
                using var key = ECDsa.Create();
                key.ImportSubjectPublicKeyInfo(Spki, out _);
                return key.VerifyData(child.Tbs, child.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            }
            catch (CryptographicException)
            {
                return false;
            }
        }

        private (bool Ca, int? PathLen) BasicConstraints()
        {
            var ext = Extensions.FirstOrDefault(e => e.Oid == OidBasicConstraints);
            if (ext is null)
            {
                return (false, null);
            }
            try
            {
                var seq = new AsnReader(ext.Value, AsnEncodingRules.DER).ReadSequence();
                var ca = seq.HasData && seq.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && seq.ReadBoolean();
                int? pathLen = null;
                if (seq.HasData)
                {
                    if (!seq.TryReadInt32(out var n))
                    {
                        return (false, null); // CXR-07: an out-of-range pathLen is no constraint we accept
                    }
                    pathLen = n;
                }
                return (ca, pathLen);
            }
            catch (AsnContentException)
            {
                return (false, null);
            }
        }

        public static ParsedCertificate Parse(byte[] der)
        {
            var outer = new AsnReader(der, AsnEncodingRules.DER);
            var cert = outer.ReadSequence();
            outer.ThrowIfNotEmpty();
            var tbsRaw = cert.PeekEncodedValue().ToArray();
            var tbs = cert.ReadSequence();
            var outerAlg = cert.PeekEncodedValue().ToArray();
            var algSeq = cert.ReadSequence();
            var sigAlg = algSeq.ReadObjectIdentifier();
            var signature = cert.ReadBitString(out _);
            cert.ThrowIfNotEmpty();

            var version = 1;
            if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                var explicitVersion = tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
                if (!explicitVersion.TryReadInt32(out var v) || explicitVersion.HasData)
                {
                    throw new FormatException("version is not a small INTEGER"); // CXR-07: typed, never an overflow
                }
                version = v + 1;
            }
            if (version != 3)
            {
                throw new FormatException("not an X.509 v3 certificate");
            }
            var serial = tbs.ReadInteger();
            if (!tbs.ReadEncodedValue().Span.SequenceEqual(outerAlg)) // signature algorithm inside TBS (CXR-13)
            {
                throw new FormatException("TBSCertificate.signature differs from signatureAlgorithm");
            }
            var issuer = tbs.ReadEncodedValue().ToArray();
            StrictName(issuer);
            var validity = tbs.ReadSequence();
            var notBefore = ReadTime(validity);
            var notAfter = ReadTime(validity);
            var subject = tbs.ReadEncodedValue().ToArray();
            StrictName(subject);
            var spki = tbs.ReadEncodedValue().ToArray();
            KeyParses(spki);
            var exts = new List<CertificateExtension>();
            var lastField = 0;
            while (tbs.HasData)
            {
                var tag = tbs.PeekTag();
                // only [1] issuerUniqueID, [2] subjectUniqueID, [3] extensions, in order (CX-2)
                if (tag.TagClass != TagClass.ContextSpecific || tag.TagValue <= lastField || tag.TagValue > 3 || tag.IsConstructed != (tag.TagValue == 3))
                {
                    throw new FormatException("TBSCertificate fields");
                }
                lastField = tag.TagValue;
                if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 3, true)))
                {
                    var seq = tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 3, true)).ReadSequence();
                    while (seq.HasData)
                    {
                        var e = seq.ReadSequence();
                        var oid = e.ReadObjectIdentifier();
                        if (oid == "2.999" || oid.StartsWith("2.999.", StringComparison.Ordinal))
                        {
                            throw new FormatException("extension under the example arc 2.999"); // reserved (Go's placeholders)
                        }
                        var critical = false;
                        if (e.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean))
                        {
                            critical = e.ReadBoolean();
                            if (!critical)
                            {
                                throw new FormatException("encoded DEFAULT critical FALSE"); // CXR-22
                            }
                        }
                        var value = e.ReadOctetString();
                        e.ThrowIfNotEmpty();
                        StrictProfileValue(oid, value);
                        StrictValueSyntax(oid, value);
                        exts.Add(new CertificateExtension(oid, critical, value));
                    }
                }
                else
                {
                    tbs.ReadEncodedValue(); // issuer/subject unique ids
                }
            }
            return new ParsedCertificate
            {
                Der = der, Tbs = tbsRaw, SignatureAlgorithm = sigAlg, Signature = signature, Serial = serial, Issuer = issuer,
                Subject = subject, NotBefore = notBefore, NotAfter = notAfter, Spki = spki, Extensions = exts,
            };
        }

        /// <summary>R1 (CX-2): Name ::= SEQUENCE OF SET OF SEQUENCE { OID, string }, with the string checks Go's
        /// parser applies (T61, Printable, UTF8, BMP, IA5, Numeric).</summary>
        private static void StrictName(byte[] name)
        {
            var outer = new AsnReader(name, AsnEncodingRules.DER);
            var seq = outer.ReadSequence();
            outer.ThrowIfNotEmpty();
            while (seq.HasData)
            {
                var rdn = seq.ReadSetOf(skipSortOrderValidation: true);
                while (rdn.HasData)
                {
                    var atv = rdn.ReadSequence();
                    atv.ReadObjectIdentifier();
                    var tag = atv.PeekTag();
                    var v = atv.PeekContentBytes().Span;
                    var ok = tag.TagClass != TagClass.Universal || tag.IsConstructed || tag.TagValue switch
                    {
                        20 => true, // T61String
                        19 => v.ToArray().All(b => b is (>= (byte)'A' and <= (byte)'Z') or (>= (byte)'a' and <= (byte)'z') or (>= (byte)'0' and <= (byte)'9')
                            or (byte)' ' or (byte)'\'' or (byte)'(' or (byte)')' or (byte)'+' or (byte)',' or (byte)'-' or (byte)'.' or (byte)'/'
                            or (byte)':' or (byte)'=' or (byte)'?' or (byte)'*' or (byte)'&'),
                        12 => Utf8Valid(v),
                        30 => BmpValid(v),
                        22 => v.ToArray().All(b => b < 0x80),
                        18 => v.ToArray().All(b => b is (byte)' ' or (>= (byte)'0' and <= (byte)'9')),
                        1 => v.Length == 1 && v[0] is 0x00 or 0xff, // BOOLEAN
                        2 => v.Length is >= 1 and <= 8 && !(v.Length > 1 && ((v[0] == 0 && v[1] < 0x80) || (v[0] == 0xff && v[1] >= 0x80))), // INTEGER
                        3 => v.Length >= 1 && v[0] <= 7 && (v.Length > 1 || v[0] == 0) && (v.Length == 1 || (v[^1] & ((1 << v[0]) - 1)) == 0),
                        6 => OidValid(v),
                        _ => true, // any other element is kept as raw data, as Go does
                    };
                    if (!ok)
                    {
                        throw new FormatException("Name value string");
                    }
                    atv.ReadEncodedValue();
                    atv.ThrowIfNotEmpty();
                }
            }
        }

        private static bool BmpValid(ReadOnlySpan<byte> v)
        {
            if (v.Length % 2 != 0)
            {
                return false;
            }
            if (v.Length >= 2 && v[^1] == 0 && v[^2] == 0)
            {
                v = v[..^2]; // terminator
            }
            for (var i = 0; i < v.Length; i += 2)
            {
                var p = (v[i] << 8) | v[i + 1];
                if (p is 0xfffe or 0xffff or (>= 0xfdd0 and <= 0xfdef) or (>= 0xd800 and <= 0xdfff))
                {
                    return false;
                }
            }
            return true;
        }

        private static bool OidValid(ReadOnlySpan<byte> v)
        {
            if (v.Length == 0 || (v[^1] & 0x80) != 0)
            {
                return false;
            }
            for (var i = 0; i < v.Length; i++)
            {
                if (v[i] == 0x80 && (i == 0 || (v[i - 1] & 0x80) == 0))
                {
                    return false;
                }
            }
            return true;
        }

        private static bool Utf8Valid(ReadOnlySpan<byte> v)
        {
            try
            {
                _ = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(v);
                return true;
            }
            catch (DecoderFallbackException)
            {
                return false;
            }
        }

        /// <summary>The URI checks Go's url.Parse applies to a SAN URI (see delegation_ref.uri_parses).</summary>
        private static bool UriParses(ReadOnlySpan<byte> uri)
        {
            foreach (var b in uri)
            {
                if (b is >= 0x80 or < 0x20 or 0x7f)
                {
                    return false;
                }
            }
            var s = Encoding.ASCII.GetString(uri);
            for (var i = s.IndexOf('%', StringComparison.Ordinal); i >= 0; i = s.IndexOf('%', i + 3))
            {
                if (i + 2 >= s.Length || !Uri.IsHexDigit(s[i + 1]) || !Uri.IsHexDigit(s[i + 2]))
                {
                    return false;
                }
            }
            var colon = s.IndexOf(':', StringComparison.Ordinal);
            var stop = new[] { s.IndexOf('/', StringComparison.Ordinal), s.IndexOf('?', StringComparison.Ordinal), s.IndexOf('#', StringComparison.Ordinal) }
                .Where(p => p >= 0).DefaultIfEmpty(s.Length).Min();
            return colon < 0 || colon >= stop || (colon > 0 && UriScheme().IsMatch(s[..colon]));
        }

        /// <summary>Value syntax of KeyUsage, SKI, AKI and SubjectAltName beyond one DER value (CX-2).</summary>
        private static void StrictValueSyntax(string oid, byte[] value)
        {
            var r = new AsnReader(value, AsnEncodingRules.DER);
            switch (oid)
            {
                case OidKeyUsage:
                    r.ReadBitString(out _); // DER: unused bits <= 7 and zero
                    break;
                case "2.5.29.14":
                    r.ReadOctetString();
                    break;
                case "2.5.29.35":
                    var aki = r.ReadSequence();
                    var last = -1;
                    while (aki.HasData)
                    {
                        var t = aki.PeekTag();
                        var n = t.TagClass == TagClass.ContextSpecific ? t.TagValue : 99;
                        if (n > 2 || n <= last || (n == 1) != t.IsConstructed)
                        {
                            throw new FormatException("AuthorityKeyIdentifier fields");
                        }
                        last = n;
                        aki.ReadEncodedValue();
                    }
                    break;
                case OidSan:
                    var names = r.ReadSequence();
                    while (names.HasData)
                    {
                        var t = names.PeekTag();
                        var content = names.PeekContentBytes().Span;
                        if (t.TagClass == TagClass.ContextSpecific && !t.IsConstructed &&
                            ((t.TagValue is 1 or 2 && content.ToArray().Any(b => b >= 0x80)) ||
                             (t.TagValue == 6 && !UriParses(content)) || (t.TagValue == 7 && content.Length is not (4 or 16))))
                        {
                            throw new FormatException("SubjectAltName name syntax");
                        }
                        names.ReadEncodedValue();
                    }
                    break;
            }
        }

        private static readonly BigInteger P256Prime = BigInteger.Parse("0FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture);
        private static readonly BigInteger P256B = BigInteger.Parse("05AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture);

        /// <summary>R1 (CX-2 differential test): a key of a known algorithm parses. An EC key is an uncompressed
        /// point on a supported named curve (P-256 checked here by curve arithmetic, other NIST curves by the
        /// platform); a key of an unknown algorithm is left to R4.</summary>
        private static void KeyParses(byte[] spkiDer)
        {
            var spki = new AsnReader(spkiDer, AsnEncodingRules.DER).ReadSequence();
            var alg = spki.ReadSequence();
            var oid = alg.ReadObjectIdentifier();
            if (oid == EcPublicKey)
            {
                var curve = alg.ReadObjectIdentifier();
                alg.ThrowIfNotEmpty();
                var point = spki.ReadBitString(out var unused);
                spki.ThrowIfNotEmpty();
                if (unused != 0 || point.Length < 1 || point[0] != 0x04)
                {
                    throw new FormatException("EC key is not an uncompressed point");
                }
                if (curve == P256)
                {
                    if (point.Length != 65)
                    {
                        throw new FormatException("P-256 point length");
                    }
                    var x = new BigInteger(point.AsSpan(1, 32), isUnsigned: true, isBigEndian: true);
                    var y = new BigInteger(point.AsSpan(33, 32), isUnsigned: true, isBigEndian: true);
                    var p = P256Prime;
                    if (x >= p || y >= p || BigInteger.ModPow(y, 2, p) != ((BigInteger.ModPow(x, 3, p) - 3 * x + P256B) % p + p) % p)
                    {
                        throw new FormatException("P-256 point not on the curve");
                    }
                    return;
                }
                if (curve is not ("1.3.132.0.33" or "1.3.132.0.34" or "1.3.132.0.35"))
                {
                    throw new FormatException("unsupported elliptic curve");
                }
                using var k = ECDsa.Create();
                k.ImportSubjectPublicKeyInfo(spkiDer, out _); // throws CryptographicException when invalid
                return;
            }
            if (oid == "1.2.840.113549.1.1.1")
            {
                using var r = RSA.Create();
                r.ImportSubjectPublicKeyInfo(spkiDer, out _);
            }
        }

        /// <summary>R1 DER strictness for profile extensions (CXR-22): BasicConstraints, KeyUsage,
        /// SubjectAltName, SKI and AKI values are exactly one DER value; BasicConstraints does not encode
        /// cA FALSE and has a pathLenConstraint only with cA TRUE.</summary>
        private static void StrictProfileValue(string oid, byte[] value)
        {
            if (oid is not (OidBasicConstraints or OidKeyUsage or OidSan or "2.5.29.14" or "2.5.29.35"))
            {
                return;
            }
            var reader = new AsnReader(value, AsnEncodingRules.DER);
            if (oid != OidBasicConstraints)
            {
                reader.ReadEncodedValue();
                reader.ThrowIfNotEmpty();
                return;
            }
            var bc = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            var ca = false;
            if (bc.HasData && bc.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean))
            {
                ca = bc.ReadBoolean();
                if (!ca)
                {
                    throw new FormatException("BasicConstraints encodes the DEFAULT cA FALSE");
                }
            }
            if (bc.HasData)
            {
                if (!ca)
                {
                    throw new FormatException("pathLenConstraint without cA");
                }
                bc.ReadInteger();
            }
            bc.ThrowIfNotEmpty();
        }

        private static DateTimeOffset ReadTime(AsnReader r) =>
            r.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime) ? r.ReadUtcTime() : r.ReadGeneralizedTime();
    }
}
