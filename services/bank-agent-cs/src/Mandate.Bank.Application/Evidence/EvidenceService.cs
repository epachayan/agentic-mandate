using System.Text.Json;
using Mandate.Bank.Domain;

namespace Mandate.Bank.Application;

/// <summary>Assembles dispute evidence for one payment (contracts/evidence.md): the payment with the
/// delegation, approval and receipt kept at acceptance, and the trust authority's audit proof that the
/// delegation's issuance was logged, complete up to the acceptance time. Who may ask is decided by
/// the caller (ADR D27).</summary>
public sealed class EvidenceService(IPaymentStore store, ITrustAuthorityClient? trustAuthority)
{
    /// <summary>Exports the evidence of paymentId, which must belong to subject.</summary>
    public async Task<EvidenceExport> ExportAsync(string subject, string paymentId, CancellationToken ct)
    {
        var payment = await store.GetAsync(subject, paymentId, ct);
        if (payment is null)
        {
            return new EvidenceExport(EvidenceStatus.NotFound);
        }
        if (payment.Receipt is null || payment.DelegationHeader is null || payment.DelegationSerial is null)
        {
            return new EvidenceExport(EvidenceStatus.Unavailable, payment);
        }
        if (trustAuthority is null)
        {
            return new EvidenceExport(EvidenceStatus.TrustAuthorityUnconfigured, payment);
        }
        IReadOnlyList<string> serials = payment.ParentSerial is null ? [payment.DelegationSerial] : [payment.DelegationSerial, payment.ParentSerial];
        var proof = await trustAuthority.GetAuditProofAsync(serials, payment.CreatedAt.ToUnixTimeSeconds(), ct);
        if (proof.Proof is not { } audit)
        {
            return new EvidenceExport(EvidenceStatus.AuditProofUnavailable, payment, Detail: proof.Failure);
        }
        if (audit.ValueKind != JsonValueKind.Object || !audit.TryGetProperty("inclusion", out _))
        {
            return new EvidenceExport(EvidenceStatus.AuditProofUnavailable, payment, Detail: "the trust authority returned no inclusion proof");
        }
        return new EvidenceExport(EvidenceStatus.Ready, payment, audit);
    }
}
