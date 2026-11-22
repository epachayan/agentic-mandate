using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Mandate.Bank.Application;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Mandate.Bank.Infrastructure;

/// <summary>Maps validated access-token claims to a caller.</summary>
public static class CallerFactory
{
    public static CallerIdentity? FromPrincipal(ClaimsPrincipal user, IReadOnlyCollection<string> allowedAgents)
    {
        var sub = user.FindFirst("sub")?.Value;
        var azp = user.FindFirst("azp")?.Value;
        if (string.IsNullOrEmpty(sub) || azp is null || !allowedAgents.Contains(azp))
        {
            return null;
        }
        var scopes = (user.FindFirst("scope")?.Value ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return new CallerIdentity(sub, azp, scopes);
    }
}
