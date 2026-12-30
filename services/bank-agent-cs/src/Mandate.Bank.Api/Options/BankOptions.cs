namespace Mandate.Bank.Api;

/// <summary>Bound from the "Bank" configuration section (env: Bank__Issuer, ...).</summary>
public sealed class BankOptions
{
    public string Issuer { get; set; } = "";
    public string Audience { get; set; } = "bank-agent";
    public string? MetadataAddress { get; set; }
    public string[] AllowedAgents { get; set; } = ["mandate-agent"];
    public string InternalUrl { get; set; } = "https://0.0.0.0:8443";
    public string HealthUrl { get; set; } = "http://0.0.0.0:8080";
    public string SvidMode { get; set; } = "files"; // files | insecure-dev
    public string SvidCertFile { get; set; } = "/run/spiffe/svid.pem";
    public string SvidKeyFile { get; set; } = "/run/spiffe/svid_key.pem";
    public string SvidBundleFile { get; set; } = "/run/spiffe/bundle.pem";
    public string[] AllowedCallerIds { get; set; } = ["spiffe://mandate.internal/ns/mandate/sa/orchestrator"];
    /// <summary>Operators who may export dispute evidence (ADR D27): mTLS peer IDs and token clients.</summary>
    public string[] EvidenceOperatorIds { get; set; } = ["spiffe://mandate.internal/ns/mandate/sa/trust-operator"];
    public string[] EvidenceAgents { get; set; } = ["mandate-operator"];
    /// <summary>Who may read payment status and nothing else (ADR D39): the MCP server's mTLS peer ID and token
    /// client. No reader unless one is configured.</summary>
    public string[] StatusReaderIds { get; set; } = [];
    public string[] StatusReaderAgents { get; set; } = ["mandate-mcp"];
    public string GatewayJwksUrl { get; set; } = "";
    public string[] GatewayServerIds { get; set; } = ["spiffe://mandate.internal/ns/mandate/sa/gateway"];
    public string ApprovalIssuer { get; set; } = "https://gateway.mandate.internal";
    public string ReceiptIssuer { get; set; } = "https://bank-agent.mandate.internal";
    public string ReceiptSigningKeyFile { get; set; } = "";
    public string OpaUrl { get; set; } = "http://127.0.0.1:8181/";
    public string ExpectedPolicyHash { get; set; } = "";
    public string ExpectedOpaVersion { get; set; } = "";
    public string PolicyInventoryFile { get; set; } = "";
    public string NatsUrl { get; set; } = "nats://nats:4222";
    public string? NatsCredsFile { get; set; }
    public string BankAdapter { get; set; } = "openbanking-vrp";
    public string? VrpApiBase { get; set; }
    public string? VrpTokenEndpoint { get; set; }
    public string? VrpClientId { get; set; }
    public string? VrpTokenAudience { get; set; }
    public string? VrpSigningKeyFile { get; set; }
    public string? VrpSigningKeyId { get; set; }
    public string? VrpJwsIssuer { get; set; }
    public string? VrpTransportCertFile { get; set; }
    public string? VrpTransportKeyFile { get; set; }
    public string? VrpFinancialId { get; set; }
    /// <summary>The external bank's response signing keys (JWKS), pinned by the operator, and its iss (ADR D40).</summary>
    public string? VrpResponseJwksFile { get; set; }
    public string? VrpResponseIssuer { get; set; }
    /// <summary>An answer without a signature is no answer. Needs the keys.</summary>
    public bool VrpRequireSignedResponses { get; set; }
    public int WorkerBatch { get; set; } = 50;
}
