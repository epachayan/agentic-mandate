namespace Mandate.Bank.Application;

/// <summary>Outcome of an evidence export; the API maps each to one HTTP status.</summary>
public enum EvidenceStatus
{
    /// <summary>The bundle is ready.</summary>
    Ready,

    /// <summary>No such payment for the named user.</summary>
    NotFound,

    /// <summary>The payment is not terminal or was made without a delegation.</summary>
    Unavailable,

    /// <summary>No trust authority is configured to fetch the audit proof from.</summary>
    TrustAuthorityUnconfigured,

    /// <summary>The trust authority failed or returned no inclusion proof.</summary>
    AuditProofUnavailable,
}
