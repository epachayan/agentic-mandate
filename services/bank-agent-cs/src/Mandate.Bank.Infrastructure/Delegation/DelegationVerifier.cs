using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Mandate.Bank.Domain;

namespace Mandate.Bank.Infrastructure;

/// <summary>
/// Verifies Mandate-Delegation headers (contracts/delegation.md section 6, rules R1 to R11, first
/// failure wins). Certificates are read with System.Formats.Asn1 rather than X509Certificate2 so
/// that no library behaviour (duplicate extensions, unusual OIDs, chain building) decides a rule;
/// signatures are checked with ECDsa over the exact signed bytes. Held to
/// contracts/testdata/delegation-vectors.json like the Go and Python verifiers.
/// </summary>
public sealed partial class DelegationVerifier
{
    public const string HeaderName = "Mandate-Delegation";
    public const string ClaimsOid = "2.25.319905057644264469046240087723214167632";
    private const string EcdsaSha256 = "1.2.840.10045.4.3.2";
    private const string EcPublicKey = "1.2.840.10045.2.1";
    private const string P256 = "1.2.840.10045.3.1.7";
    private const string OidBasicConstraints = "2.5.29.19";
    private const string OidKeyUsage = "2.5.29.15";
    private const string OidSan = "2.5.29.17";
    private static readonly TimeSpan Leeway = TimeSpan.FromSeconds(30);
    private static readonly string[] Vocabulary = ["approvals:request", "mail:read", "notify:send", "payees:read", "payments:initiate"];

    private readonly ParsedCertificate _root;
    private readonly IReadOnlyList<ParsedCertificate> _intermediates;

    /// <summary>Rule ids to skip; mutation tests only.</summary>
    internal IReadOnlySet<string> Skip { get; init; } = new HashSet<string>();

    public DelegationVerifier(string trustBundlePem)
    {
        var certs = PemCertificates(trustBundlePem).Select(ParsedCertificate.Parse).ToList();
        var roots = certs.Where(c => c.IsCa && c.Issuer.AsSpan().SequenceEqual(c.Subject)).ToList();
        if (roots.Count != 1)
        {
            throw new ArgumentException("trust bundle must contain exactly one root", nameof(trustBundlePem));
        }
        _root = roots[0];
        _intermediates = certs.Where(c => c.IsCa && !c.Issuer.AsSpan().SequenceEqual(c.Subject)).ToList();
    }

    public DelegationResult Verify(string? header, DateTimeOffset now, RevocationSnapshot revocation, TimeSpan maxStaleness,
        string? peerSpiffeId, string tokenSub, DelegationRequest request, bool authorize = true, bool tolerateExpiry = false)
    {
        try
        {
            return Run(header ?? "", now, revocation, maxStaleness, peerSpiffeId, tokenSub, request, authorize, tolerateExpiry);
        }
        catch (Exception ex) when (Skip.Count > 0 && ex is not OutOfMemoryException)
        {
            return DelegationResult.Fail("", "error:" + ex.GetType().Name); // only reachable with a rule skipped
        }
    }

    private bool On(string rule) => !Skip.Contains(rule);

    /// <summary>The header's certificates and the claims read from them, shared by the rules.</summary>
    private sealed class Chain(List<ParsedCertificate> certs, List<byte[]> ders)
    {
        public List<ParsedCertificate> Certs { get; } = certs;
        public List<byte[]> Ders { get; } = ders;
        public ParsedCertificate Intermediate { get; } = certs[^1];
        public List<ParsedCertificate> Agents { get; } = certs.Take(certs.Count - 1).ToList();
        public ParsedCertificate? Parent { get; } = certs.Count == 3 ? certs[1] : null;
        public List<DelegationClaims> Claims { get; } = [];
        public DelegationClaims Leaf => Claims[0];
        public DelegationClaims? ParentClaims => Parent is null ? null : Claims[1];
        public bool ExpiredSeen { get; set; }
    }

    /// <summary>Runs R1 to R11 in order; the first failure wins.</summary>
    private DelegationResult Run(string header, DateTimeOffset now, RevocationSnapshot rev, TimeSpan maxStaleness,
        string? peer, string sub, DelegationRequest req, bool authorize, bool tolerateExpiry)
    {
        var (chain, malformed) = ReadChain(header);
        if (malformed is not null)
        {
            return malformed;
        }
        var failure = CheckPath(chain!)
                      ?? CheckValidity(chain!, now, tolerateExpiry)
                      ?? CheckSignatures(chain!)
                      ?? CheckSan(chain!)
                      ?? ReadClaimsExtension(chain!)
                      ?? CheckLineage(chain!)
                      ?? CheckNarrowing(chain!)
                      ?? CheckRevocation(chain!, now, rev, maxStaleness)
                      ?? CheckBinding(chain!, peer, sub)
                      ?? (authorize ? CheckAuthorization(chain!, req) : null);
        if (failure is not null)
        {
            return failure;
        }
        var serials = chain!.Certs.Select(c => c.SerialHex).ToList();
        if (chain.ExpiredSeen)
        {
            return new DelegationResult(false, "expired", "R3", chain.Leaf, serials) { CheckedPastExpiry = true };
        }
        return new DelegationResult(true, "accept", "", chain.Leaf, serials);
    }

    /// <summary>R1 parse and structure: size, a JSON array of two or three base64url DER certificates,
    /// strictly parsed, without duplicates, the agents issued by the last entry.</summary>
    private (Chain? Chain, DelegationResult? Failure) ReadChain(string header)
    {
        var certs = new List<ParsedCertificate>();
        var ders = new List<byte[]>();
        if (On("R1") && Encoding.UTF8.GetByteCount(header) > 8192)
        {
            return (null, DelegationResult.Fail("R1", "malformed"));
        }
        var entries = ParseHeader(header);
        if (entries is null)
        {
            return (null, DelegationResult.Fail("R1", "malformed")); // not a JSON array of strings: nothing below can run
        }
        if (On("R1") && entries.Count is < 2 or > 3)
        {
            return (null, DelegationResult.Fail("R1", "malformed"));
        }
        foreach (var e in entries)
        {
            byte[] der;
            ParsedCertificate c;
            try
            {
                if (!B64Url().IsMatch(e))
                {
                    throw new FormatException("not base64url");
                }
                der = System.Buffers.Text.Base64Url.DecodeFromChars(e);
                if (der.Length > 2048)
                {
                    throw new FormatException("entry too large");
                }
                c = ParsedCertificate.Parse(der);
                if (On("R1") && c.HasDuplicateExtensions)
                {
                    throw new FormatException("duplicate extensions");
                }
            }
            catch (Exception ex) when (ex is FormatException or AsnContentException or CryptographicException or ArgumentException
                                           or OverflowException or InvalidOperationException)
            {
                if (On("R1"))
                {
                    return (null, DelegationResult.Fail("R1", "malformed"));
                }
                continue;
            }
            ders.Add(der);
            certs.Add(c);
        }
        if (certs.Count < 2)
        {
            return (null, DelegationResult.Fail("R1", "malformed"));
        }
        var chain = new Chain(certs, ders);
        if (On("R1"))
        {
            for (var i = 0; i < ders.Count; i++)
            {
                for (var j = i + 1; j < ders.Count; j++)
                {
                    if (ders[i].AsSpan().SequenceEqual(ders[j]))
                    {
                        return (null, DelegationResult.Fail("R1", "malformed"));
                    }
                }
            }
            if (chain.Agents.Any(a => !a.Issuer.AsSpan().SequenceEqual(chain.Intermediate.Subject)))
            {
                return (null, DelegationResult.Fail("R1", "malformed"));
            }
        }
        return (chain, null);
    }

    /// <summary>R2 path: a pinned intermediate under the root with the intermediate profile, and agent
    /// certificates with the agent profile issued by it.</summary>
    private DelegationResult? CheckPath(Chain chain)
    {
        if (!On("R2"))
        {
            return null;
        }
        var pinned = _intermediates.FirstOrDefault(b => b.Der.AsSpan().SequenceEqual(chain.Intermediate.Der));
        if (pinned is null || !pinned.IsCa || pinned.PathLen != 0 || !pinned.Issuer.AsSpan().SequenceEqual(_root.Subject) ||
            !pinned.IntermediateProfile)
        {
            return DelegationResult.Fail("R2", "untrusted_path");
        }
        if (chain.Agents.Any(a => !a.Issuer.AsSpan().SequenceEqual(pinned.Subject) || !a.HasBasicConstraints || a.IsCa || !a.AgentProfile ||
                                  !a.AgentSubject))
        {
            return DelegationResult.Fail("R2", "untrusted_path");
        }
        return null;
    }

    /// <summary>R3 validity. With tolerateExpiry (idempotent replays only) expiry is noted and every later
    /// rule still runs; the result is then "expired" with CheckedPastExpiry (CXR-03).</summary>
    private DelegationResult? CheckValidity(Chain chain, DateTimeOffset now, bool tolerateExpiry)
    {
        if (!On("R3"))
        {
            return null;
        }
        foreach (var c in chain.Certs)
        {
            if (now + Leeway < c.NotBefore)
            {
                return DelegationResult.Fail("R3", "not_yet_valid");
            }
            if (now - Leeway > c.NotAfter)
            {
                if (!tolerateExpiry)
                {
                    return DelegationResult.Fail("R3", "expired");
                }
                chain.ExpiredSeen = true;
            }
        }
        return null;
    }

    /// <summary>R4 signatures: ECDSA P-256 with SHA-256 on every link up to the root.</summary>
    private DelegationResult? CheckSignatures(Chain chain)
    {
        if (!On("R4"))
        {
            return null;
        }
        foreach (var (c, issuer) in chain.Agents.Select(a => (a, chain.Intermediate)).Append((chain.Intermediate, _root)))
        {
            if (c.SignatureAlgorithm != EcdsaSha256 || !c.IsP256Key || !issuer.IsP256Key || !issuer.VerifySignatureOf(c))
            {
                return DelegationResult.Fail("R4", "bad_signature");
            }
        }
        return null;
    }

    /// <summary>R5 URI SAN: exactly one valid SPIFFE ID per agent certificate.</summary>
    private DelegationResult? CheckSan(Chain chain) =>
        On("R5") && chain.Agents.Any(a => a.SanUri is null || !ValidSpiffe(a.SanUri)) ? DelegationResult.Fail("R5", "bad_san") : null;

    /// <summary>R6 claims extension: exactly one, critical, one OCTET STRING of strict canonical claims, and
    /// no unknown critical extension. The claims are read even when R6 is skipped, so later rules run.</summary>
    private DelegationResult? ReadClaimsExtension(Chain chain)
    {
        foreach (var a in chain.Agents)
        {
            var mine = a.Extensions.Where(x => x.Oid == ClaimsOid).ToList();
            var unknownCritical = a.Extensions.Any(x => x.Critical && x.Oid is not (OidBasicConstraints or OidKeyUsage or OidSan or ClaimsOid));
            DelegationClaims? parsed = null;
            if (mine.Count == 1)
            {
                try
                {
                    var reader = new AsnReader(mine[0].Value, AsnEncodingRules.DER);
                    var payload = reader.ReadOctetString();
                    reader.ThrowIfNotEmpty(); // CXR-06: one OCTET STRING, nothing after it
                    parsed = ParseClaims(payload, a.SerialHex);
                }
                catch (AsnContentException)
                {
                }
            }
            if (On("R6") && (mine.Count != 1 || !mine[0].Critical || parsed is null || unknownCritical))
            {
                return DelegationResult.Fail("R6", "bad_extension");
            }
            chain.Claims.Add(parsed ?? new DelegationClaims("", "", "", "", [], null, 0, null, null, ""));
        }
        return null;
    }

    /// <summary>R7 kind and lineage: a run certificate stands alone with SAN workload/run/run_id; a payment
    /// certificate sits under its run certificate with SAN parent-SAN/pay/n.</summary>
    private DelegationResult? CheckLineage(Chain chain)
    {
        if (!On("R7"))
        {
            return null;
        }
        var leaf = chain.Leaf;
        var parent = chain.Parent;
        var pc = chain.ParentClaims;
        var san = chain.Certs[0].SanUri ?? "";
        if (leaf.Kind == "run")
        {
            return parent is not null || san != $"{leaf.Workload}/run/{leaf.RunId}" ? DelegationResult.Fail("R7", "lineage_invalid") : null;
        }
        if (parent is null || pc is null || pc.Kind != "run" || leaf.ParentSerial != parent.SerialHex ||
            leaf.Workload != pc.Workload || leaf.Sub != pc.Sub || leaf.RunId != pc.RunId)
        {
            return DelegationResult.Fail("R7", "lineage_invalid");
        }
        var psan = parent.SanUri ?? "\u0000";
        if (psan != $"{pc.Workload}/run/{pc.RunId}" || // CXR-08: OVERRIDES 9d for the parent too
            !san.StartsWith(psan, StringComparison.Ordinal) || !PaySuffix().IsMatch(san[psan.Length..]))
        {
            return DelegationResult.Fail("R7", "lineage_invalid");
        }
        return null;
    }

    /// <summary>R8 narrowing: a payment certificate asks for no more than its parent in scope, time and money.</summary>
    private DelegationResult? CheckNarrowing(Chain chain)
    {
        var parent = chain.Parent;
        var pc = chain.ParentClaims;
        if (!On("R8") || parent is null || pc is null)
        {
            return null;
        }
        var leaf = chain.Leaf;
        if (leaf.Scopes.Any(s => !pc.Scopes.Contains(s)))
        {
            return DelegationResult.Fail("R8", "scope_widening");
        }
        if (chain.Certs[0].NotAfter > parent.NotAfter)
        {
            return DelegationResult.Fail("R8", "ttl_exceeds_parent");
        }
        if (leaf.MaxAmountMinor > pc.MaxAmountMinor)
        {
            return DelegationResult.Fail("R8", "ceiling_exceeds_parent");
        }
        return leaf.Currency != pc.Currency ? DelegationResult.Fail("R8", "currency_mismatch_parent") : null;
    }

    /// <summary>R9 revocation: a fresh list (not from the future, CXR-05) that names no certificate of the chain.</summary>
    private DelegationResult? CheckRevocation(Chain chain, DateTimeOffset now, RevocationSnapshot rev, TimeSpan maxStaleness)
    {
        if (!On("R9"))
        {
            return null;
        }
        if (now - rev.IssuedAt > maxStaleness || rev.IssuedAt - now > Leeway)
        {
            return DelegationResult.Fail("R9", "revocation_stale");
        }
        return chain.Certs.Any(c => rev.Serials.Contains(c.SerialHex)) ? DelegationResult.Fail("R9", "revoked") : null;
    }

    /// <summary>R10 binding: the leaf's workload is the mTLS peer and its sub is the token subject.</summary>
    private DelegationResult? CheckBinding(Chain chain, string? peer, string sub)
    {
        if (!On("R10"))
        {
            return null;
        }
        if (chain.Leaf.Workload != peer)
        {
            return DelegationResult.Fail("R10", "peer_mismatch");
        }
        return chain.Leaf.Sub != sub ? DelegationResult.Fail("R10", "sub_mismatch") : null;
    }

    /// <summary>R11 authorization (the bank's payment endpoints decide it in policy instead: authorize=false).</summary>
    private DelegationResult? CheckAuthorization(Chain chain, DelegationRequest req)
    {
        if (!On("R11"))
        {
            return null;
        }
        var reason = Authorize(chain.Leaf, req);
        return reason is null ? null : DelegationResult.Fail("R11", reason);
    }


    /// <summary>Rule R11 alone, for callers that verify R1 to R10 first and decide R11 in policy.</summary>
    public static string? Authorize(DelegationClaims leaf, DelegationRequest req)
    {
        if (!leaf.Scopes.Contains(req.Scope))
        {
            return "scope_missing";
        }
        if (!req.IsPayment)
        {
            return null;
        }
        if (leaf.Kind != "payment")
        {
            return "kind_mismatch";
        }
        if (req.PayeeId != leaf.PayeeId)
        {
            return "payee_mismatch";
        }
        if (req.Currency != leaf.Currency)
        {
            return "currency_mismatch";
        }
        return req.AmountMinor is not { } amount || amount > leaf.MaxAmountMinor ? "amount_exceeds" : null;
    }

    public static bool ValidSpiffe(string uri) =>
        uri.Length <= 2048 && Spiffe().IsMatch(uri) && uri["spiffe://".Length..].Split('/').Skip(1).All(s => s is not ("." or ".."));

    private static IEnumerable<byte[]> PemCertificates(string pem)
    {
        foreach (Match m in PemBlock().Matches(pem))
        {
            yield return Convert.FromBase64String(Regex.Replace(m.Groups[1].Value, @"\s+", ""));
        }
    }
}
