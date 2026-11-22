namespace Mandate.Bank.Application;

/// <summary>The trust authority, as the evidence export needs it: the audit proof for a payment's
/// certificates (contracts/evidence.md, version 2).</summary>
public interface ITrustAuthorityClient
{
    /// <summary>GET /v1/audit/proof for the serials, complete up to until (unix seconds).</summary>
    Task<AuditProofResult> GetAuditProofAsync(IReadOnlyList<string> serials, long until, CancellationToken ct);
}
