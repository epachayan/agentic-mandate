using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Mandate.Bank.Domain;
using Microsoft.Extensions.Logging;

namespace Mandate.Bank.Application;

/// <summary>
/// Evaluate and submit payments. The order of checks matters: identity and request shape first,
/// then the registry (payee and mandate must exist for this subject), then the approval
/// assertion, then policy, and finally an atomic commit that re-checks the period limit.
/// </summary>
public sealed partial class PaymentService(
    IPaymentStore store,
    IRegistry registry,
    IPolicyEngine policy,
    IApprovalVerifier approvals,
    TimeProvider clock,
    ILogger<PaymentService> log)
{
    public const string RequiredScope = "payments:initiate";

    [GeneratedRegex(@"^[A-Za-z0-9_\-:.]{8,255}$", RegexOptions.CultureInvariant)]
    private static partial Regex IdempotencyKeyPattern();

    public static bool IsValidIdempotencyKey(string? key) => key is not null && IdempotencyKeyPattern().IsMatch(key);

    public async Task<Evaluation> EvaluateAsync(CallerIdentity caller, PaymentIntent intent, string? approvalAssertion, CancellationToken ct,
        PolicyDelegation? delegation = null)
    {
        using var activity = BankTelemetry.Source.StartActivity("payments.evaluate");
        var intentHash = intent.Hash();
        if (!string.Equals(intent.Subject, caller.Subject, StringComparison.Ordinal))
        {
            return new Evaluation(PolicyDecision.FailClosed("subject_mismatch"), intentHash, null, null);
        }
        var payee = await registry.GetPayeeAsync(caller.Subject, intent.PayeeId, ct);
        var mandate = await registry.GetMandateAsync(caller.Subject, intent.MandateId, ct);
        if (mandate is null)
        {
            return new Evaluation(PolicyDecision.FailClosed("mandate_not_found"), intentHash, payee, null);
        }
        var approval = approvalAssertion is null
            ? null
            : await approvals.VerifyAsync(approvalAssertion, caller.Subject, intentHash, ct);
        if (approval is { Valid: true } && (payee is null || approval.Display is null || !approval.Display.Matches(payee)))
        {
            // The user approved a prompt naming another payee than the one being paid (ADR D30).
            approval = ApprovalCheck.Invalid("display_mismatch");
        }
        if (approval is { Valid: false })
        {
            log.LogWarning("approval assertion rejected: {Reason}", approval.Reason);
        }
        var now = clock.GetUtcNow();
        var spent = await store.PeriodSpentAsync(caller.Subject, mandate.MandateId, mandate.PeriodStart(now), ct);
        var prior = payee is null ? 0 : await store.PriorSettledPaymentsAsync(caller.Subject, payee.PayeeId, ct);
        var input = new PolicyInput(
            Now: now.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
            Actor: new PolicyActor(caller.ClientId),
            Subject: caller.Subject,
            Scopes: caller.Scopes,
            Intent: new PolicyIntent(intent.AmountMinor, intent.Currency, intent.PayeeId),
            Payee: new PolicyPayee(payee is not null, payee?.Status ?? "", prior),
            Mandate: new PolicyMandate(mandate.Status, mandate.Currency, mandate.MaxIndividualMinor, mandate.PeriodLimitMinor, spent,
                mandate.ValidTo?.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)),
            Approval: new PolicyApproval(approval is not null, approval?.Valid ?? false)) { Delegation = delegation };
        var decision = await policy.EvaluateAsync(input, ct);
        BankTelemetry.PolicyDecisions.Add(1, new KeyValuePair<string, object?>("allow", decision.Allow),
            new KeyValuePair<string, object?>("require_approval", decision.RequireApproval));
        activity?.SetTag("policy.allow", decision.Allow);
        return new Evaluation(decision, intentHash, payee, mandate) { ApprovalJti = approval?.Valid == true ? approval.Jti : null };
    }

    public async Task<SubmitResult> SubmitAsync(
        CallerIdentity caller, string idempotencyKey, string clientReference, PaymentIntent intent, string? approvalAssertion, CancellationToken ct,
        PolicyDelegation? delegation = null, AcceptedDelegation? verified = null, string? extractionClaimJson = null)
    {
        using var activity = BankTelemetry.Source.StartActivity("payments.submit");
        if (CheckRequest(caller, idempotencyKey, clientReference, intent) is { } invalid)
        {
            return invalid;
        }
        var requestHash = RequestHash(intent, clientReference);

        var existing = await store.FindIdempotencyAsync(caller.Subject, idempotencyKey, ct);
        if (existing is not null)
        {
            return await ReplayAsync(caller, existing, requestHash, ct);
        }

        var evaluation = await EvaluateAsync(caller, intent, approvalAssertion, ct, delegation);
        var decision = evaluation.Decision;
        if (evaluation.Mandate is null)
        {
            return new SubmitResult(SubmitStatus.NotFound, Decision: decision, Detail: "mandate not found for this user");
        }
        if (!decision.Allow)
        {
            if (decision.Reasons.Contains("policy_provenance_invalid"))
                return new SubmitResult(SubmitStatus.ProvenanceInvalid, Decision: decision);
            BankTelemetry.Submissions.Add(1, new KeyValuePair<string, object?>("outcome", decision.RequireApproval ? "approval_required" : "denied"));
            return new SubmitResult(decision.RequireApproval ? SubmitStatus.ApprovalRequired : SubmitStatus.Denied, Decision: decision);
        }
        if (decision.Trace is null)
            return new SubmitResult(SubmitStatus.ProvenanceInvalid, Decision: PolicyDecision.FailClosed("policy_provenance_invalid"));

        var now = clock.GetUtcNow();
        var payment = Payment.NewAccepted(caller.Subject, clientReference, intent, evaluation.ApprovalJti,
            evaluation.Payee!, evaluation.Mandate, now) with
        {
            DelegationSerial = verified?.Serial,
            ParentSerial = verified?.ParentSerial,
            DelegationHeader = verified?.Header,
            DelegationPeer = verified?.Peer,
            ApprovalAssertion = evaluation.ApprovalJti is null ? null : approvalAssertion,
            AcceptanceDecision = decision,
            ExtractionClaimJson = extractionClaimJson ?? ExtractionClaim.NotSupplied,
        };
        var outcome = await store.CreateAcceptedAsync(new NewPayment(
            payment, idempotencyKey, requestHash, PaymentEvents.StatusChanged(payment, null, now),
            evaluation.Mandate.PeriodStart(now)), ct);

        return Outcome(outcome, payment, decision, clientReference);
    }

    /// <summary>The request checks that need no store: key and reference syntax, and the intent's subject.</summary>
    private static SubmitResult? CheckRequest(CallerIdentity caller, string idempotencyKey, string clientReference, PaymentIntent intent)
    {
        if (!IsValidIdempotencyKey(idempotencyKey))
        {
            return new SubmitResult(SubmitStatus.Invalid, Detail: "Idempotency-Key header: 8-255 of [A-Za-z0-9_-:.]");
        }
        if (string.IsNullOrEmpty(clientReference) || clientReference.Length > 128)
        {
            return new SubmitResult(SubmitStatus.Invalid, Detail: "client_reference is required (max 128)");
        }
        if (!string.Equals(intent.Subject, caller.Subject, StringComparison.Ordinal))
        {
            return new SubmitResult(SubmitStatus.Forbidden, Detail: "intent.subject does not match the token subject");
        }
        return null;
    }

    /// <summary>Maps the store's atomic create to the submit result.</summary>
    private SubmitResult Outcome(CreateOutcome outcome, Payment payment, PolicyDecision decision, string clientReference)
    {
        switch (outcome.Status)
        {
            case CreateStatus.Created:
                BankTelemetry.Submissions.Add(1, new KeyValuePair<string, object?>("outcome", "accepted"));
                log.LogInformation("payment {PaymentId} accepted for {ClientReference}", payment.Id, clientReference);
                return new SubmitResult(SubmitStatus.Accepted, outcome.Payment, decision);
            case CreateStatus.Replay:
                return new SubmitResult(SubmitStatus.Replayed, outcome.Payment, decision);
            case CreateStatus.KeyConflict:
                return new SubmitResult(SubmitStatus.Conflict, Detail: "Idempotency-Key was used for a different request");
            case CreateStatus.ApprovalReplayed:
                return new SubmitResult(SubmitStatus.Denied, Decision: PolicyDecision.FailClosed("approval_already_used"));
            case CreateStatus.PeriodLimitExceeded:
                return new SubmitResult(SubmitStatus.Denied, Decision: PolicyDecision.FailClosed("exceeds_period_limit"));
            case CreateStatus.MandateUnavailable:
                return new SubmitResult(SubmitStatus.MandateUnavailable, Detail: "mandate changed before the payment was accepted");
            default:
                throw new UnreachableException();
        }
    }

    private async Task<SubmitResult> ReplayAsync(CallerIdentity caller, IdempotencyRecord existing, string requestHash, CancellationToken ct)
    {
        if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(existing.RequestHash), Encoding.ASCII.GetBytes(requestHash)))
        {
            return new SubmitResult(SubmitStatus.Conflict, Detail: "Idempotency-Key was used for a different request");
        }
        var payment = await store.GetAsync(caller.Subject, existing.PaymentId, ct);
        return new SubmitResult(SubmitStatus.Replayed, payment);
    }

    public Task<Payment?> GetAsync(CallerIdentity caller, string paymentId, CancellationToken ct) =>
        store.GetAsync(caller.Subject, paymentId, ct);

    /// <summary>The fingerprint an idempotency key is bound to. The approval assertion is excluded on
    /// purpose: a retry that adds an approval after "approval_required" is the same request.</summary>
    internal static string RequestHash(PaymentIntent intent, string clientReference) =>
        Base64Url.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(intent.Hash() + "\n" + clientReference)));
}
