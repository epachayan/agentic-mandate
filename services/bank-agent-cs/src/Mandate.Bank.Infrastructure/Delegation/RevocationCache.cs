using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace Mandate.Bank.Infrastructure;

/// <summary>
/// The trust authority's signed revocation list (contracts/delegation.md section 8), refreshed with
/// ETags and topped up by io.mandate.trust.revoked.v1 events. The snapshot carries the issued_at of
/// the newest verified list; the verifier fails closed (revocation_stale) when it is too old.
/// </summary>
public sealed class RevocationCache(HttpClient http, Uri listUrl, Uri jwksUrl, TimeProvider clock, ILogger<RevocationCache> log)
{
    public const string Typ = "mandate-revocations+jwt";

    /// <summary>DELEGATION_JWKS_FILE: when set, the list keys come from this file, never the network.</summary>
    public string? JwksFile { get; init; }

    /// <summary>The list's required iss; null skips the check (tests that predate it).</summary>
    public string? ExpectedIssuer { get; init; }

    /// <summary>How far in the future a list's issued_at may be (the verifier's leeway).</summary>
    public static readonly TimeSpan FutureLeeway = TimeSpan.FromSeconds(30);

    private readonly object _stateLock = new();
    private HashSet<string> _listed = [];
    private readonly Dictionary<string, long> _fromEvents = new(StringComparer.Ordinal);
    private long _number = -1;
    private DateTimeOffset _issuedAt = DateTimeOffset.MinValue;
    private string? _etag;
    private Dictionary<string, ECDsa> _keys = new(StringComparer.Ordinal);

    public RevocationSnapshot Snapshot()
    {
        lock (_stateLock)
        {
            var all = new HashSet<string>(_listed, StringComparer.Ordinal);
            all.UnionWith(_fromEvents.Keys);
            return new RevocationSnapshot(all, _issuedAt);
        }
    }

    public long Number
    {
        get
        {
            lock (_stateLock)
            {
                return _number;
            }
        }
    }

    /// <summary>Fetch the list; keep the previous state on any failure (the staleness bound then applies).</summary>
    public async Task RefreshAsync(CancellationToken ct)
    {
        try
        {
            if (_keys.Count == 0)
            {
                await LoadKeysAsync(ct);
            }
            using var req = new HttpRequestMessage(HttpMethod.Get, listUrl);
            if (_etag is not null)
            {
                req.Headers.TryAddWithoutValidation("If-None-Match", _etag);
            }
            using var resp = await http.SendAsync(req, ct);
            if (resp.StatusCode == HttpStatusCode.NotModified)
            {
                return; // freshness comes only from a signed issued_at, never from a 304
            }
            resp.EnsureSuccessStatusCode();
            var jws = await resp.Content.ReadAsStringAsync(ct);
            if (!Accept(jws, out var why))
            {
                await LoadKeysAsync(ct); // key rotation: retry once with fresh keys
                if (!Accept(jws, out why))
                {
                    log.LogWarning("revocation list rejected: {Reason}", why);
                    return;
                }
            }
            _etag = resp.Headers.ETag?.Tag;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested && ex is not OutOfMemoryException)
        {
            // CXR-10: any malformed remote data keeps the previous state; the worker retries next time
            log.LogWarning(ex, "revocation list refresh failed; keeping the previous list");
        }
    }

    /// <summary>Verify and apply a list. Lists with a lower number than one already seen are ignored.
    /// Malformed input is refused with a reason, never thrown (CXR-10).</summary>
    public bool Accept(string jws, out string why)
    {
        try
        {
            return AcceptCore(jws, out why);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException
                                       or ArgumentException or CryptographicException)
        {
            why = "malformed list: " + ex.GetType().Name;
            return false;
        }
    }

    private bool AcceptCore(string jws, out string why)
    {
        why = "";
        var parts = jws.Trim().Split('.');
        if (parts.Length != 3)
        {
            why = "not a compact JWS";
            return false;
        }
        using var head = JsonDocument.Parse(System.Buffers.Text.Base64Url.DecodeFromChars(parts[0]));
        var h = head.RootElement;
        if (h.GetProperty("alg").GetString() != "ES256" || h.GetProperty("typ").GetString() != Typ)
        {
            why = "alg or typ";
            return false;
        }
        var kid = h.GetProperty("kid").GetString() ?? "";
        ECDsa? key;
        lock (_stateLock)
        {
            _keys.TryGetValue(kid, out key);
        }
        var sig = System.Buffers.Text.Base64Url.DecodeFromChars(parts[2]);
        if (key is null || !key.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), sig, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
        {
            why = key is null ? "unknown kid" : "bad signature";
            return false;
        }
        using var payload = JsonDocument.Parse(System.Buffers.Text.Base64Url.DecodeFromChars(parts[1]));
        var p = payload.RootElement;
        var number = p.GetProperty("number").GetInt64();
        var issuedAt = DateTimeOffset.FromUnixTimeSeconds(p.GetProperty("issued_at").GetInt64());
        var serials = p.GetProperty("serials").EnumerateArray().Select(s => s.GetString()!).ToHashSet(StringComparer.Ordinal);
        if (issuedAt - clock.GetUtcNow() > FutureLeeway)
        {
            why = "issued_at is in the future"; // CXR-05: would stretch the staleness bound
            return false;
        }
        if (ExpectedIssuer is not null && (!p.TryGetProperty("iss", out var iss) || iss.ValueKind != JsonValueKind.String || iss.GetString() != ExpectedIssuer))
        {
            why = "wrong issuer";
            return false;
        }
        lock (_stateLock)
        {
            if (number < _number || (number == _number && issuedAt <= _issuedAt))
            {
                why = "older than the current list";
                return number == _number; // same list re-read: not an error
            }
            if (number == _number)
            {
                serials.UnionWith(_listed); // CXR-14: the same number only refreshes freshness and can only add
            }
            _number = number;
            _issuedAt = issuedAt;
            _listed = serials;
            foreach (var k in _fromEvents.Where(e => e.Value <= number).Select(e => e.Key).ToList())
            {
                _fromEvents.Remove(k); // the signed list now speaks for these
            }
        }
        return true;
    }

    /// <summary>Apply a trust.revoked.v1 event at once. Events can only add revocations.</summary>
    public void AddFromEvent(IEnumerable<string> serials, long listNumber)
    {
        lock (_stateLock)
        {
            foreach (var s in serials)
            {
                // CXR-04: keep the highest list number seen for the serial; never move it backwards
                _fromEvents[s] = _fromEvents.TryGetValue(s, out var seen) ? Math.Max(seen, listNumber) : listNumber;
            }
        }
    }

    /// <summary>Handle a raw CloudEvent body from NATS.</summary>
    public void OnEvent(ReadOnlySpan<byte> cloudEvent)
    {
        try
        {
            using var doc = JsonDocument.Parse(cloudEvent.ToArray());
            if (doc.RootElement.GetProperty("type").GetString() != "io.mandate.trust.revoked.v1")
            {
                return;
            }
            var data = doc.RootElement.GetProperty("data");
            var serials = data.GetProperty("serials").EnumerateArray().Select(s => s.ValueKind == JsonValueKind.String
                ? s.GetString()! : throw new FormatException("serial is not a string")).ToList(); // all or nothing
            AddFromEvent(serials, data.GetProperty("list_number").GetInt64());
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException or ArgumentException)
        {
            log.LogWarning(ex, "unreadable trust.revoked event ignored");
        }
    }

    public void SetKeys(string jwksJson)
    {
        var keys = new Dictionary<string, ECDsa>(StringComparer.Ordinal);
        using var doc = JsonDocument.Parse(jwksJson);
        foreach (var k in doc.RootElement.GetProperty("keys").EnumerateArray())
        {
            if (k.GetProperty("kty").GetString() != "EC" || k.GetProperty("crv").GetString() != "P-256")
            {
                continue;
            }
            keys[k.GetProperty("kid").GetString()!] = ECDsa.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint
                {
                    X = System.Buffers.Text.Base64Url.DecodeFromChars(k.GetProperty("x").GetString()!),
                    Y = System.Buffers.Text.Base64Url.DecodeFromChars(k.GetProperty("y").GetString()!),
                },
            });
        }
        lock (_stateLock)
        {
            _keys = keys;
        }
    }

    private async Task LoadKeysAsync(CancellationToken ct) =>
        SetKeys(JwksFile is not null ? await File.ReadAllTextAsync(JwksFile, ct) : await http.GetStringAsync(jwksUrl, ct));

    internal DateTimeOffset Now => clock.GetUtcNow();
}
