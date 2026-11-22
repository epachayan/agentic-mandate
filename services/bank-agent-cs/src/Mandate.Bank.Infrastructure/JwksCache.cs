using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Mandate.Bank.Application;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Mandate.Bank.Infrastructure;

/// <summary>Fetches and caches a JWKS, refetching on an unknown kid at most once per interval.</summary>
public sealed class JwksCache(HttpClient http, Uri jwksUri, TimeProvider clock, ILogger<JwksCache> log) : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private IList<SecurityKey> _keys = [];
    private DateTimeOffset _fetchedAt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastMissFetch = DateTimeOffset.MinValue;
    public TimeSpan MaxAge { get; init; } = TimeSpan.FromMinutes(10);
    public TimeSpan MissRefetchInterval { get; init; } = TimeSpan.FromSeconds(30);

    public void Dispose() => _gate.Dispose();

    public async Task<IList<SecurityKey>> GetKeysAsync(string? kid, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var keys = _keys;
        var hit = kid is null || keys.Any(k => k.KeyId == kid);
        if (hit && now - _fetchedAt < MaxAge)
        {
            return keys;
        }
        await _gate.WaitAsync(ct);
        try
        {
            now = clock.GetUtcNow();
            hit = kid is null || _keys.Any(k => k.KeyId == kid);
            var stale = now - _fetchedAt >= MaxAge;
            if (stale || (!hit && now - _lastMissFetch >= MissRefetchInterval))
            {
                if (!hit)
                {
                    _lastMissFetch = now;
                }
                try
                {
                    var json = await http.GetStringAsync(jwksUri, ct);
                    var set = new JsonWebKeySet(json);
                    _keys = set.GetSigningKeys();
                    _fetchedAt = now;
                }
                catch (Exception ex) when (ex is HttpRequestException or ArgumentException or TaskCanceledException)
                {
                    log.LogWarning(ex, "JWKS fetch from {Uri} failed", jwksUri);
                }
            }
            return _keys;
        }
        finally
        {
            _gate.Release();
        }
    }
}
