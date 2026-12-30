[CmdletBinding()]
param(
    [switch]$Test,
    [switch]$RenderKubernetes
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest

function Invoke-Checked {
    param([string]$Command, [string[]]$Arguments)
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Command failed with exit code $LASTEXITCODE"
    }
}

Push-Location $PSScriptRoot
try {
    foreach ($tool in @('go', 'dotnet', 'python')) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
            throw "Missing prerequisite: $tool. See README.md for supported versions."
        }
    }
    Invoke-Checked python @('-c', 'import sys; assert sys.version_info >= (3, 12), "Python 3.12+ required"')
    New-Item -ItemType Directory -Force artifacts | Out-Null
    if (-not (Test-Path .venv/Scripts/python.exe)) {
        Invoke-Checked python @('-m', 'venv', '.venv')
    }
    $python = Join-Path $PSScriptRoot '.venv/Scripts/python.exe'
    Invoke-Checked $python @('-m', 'pip', 'install', '-e', './services/orchestrator-py[test]', '-e', './services/mcp-py[test]', 'build')
    Invoke-Checked $python @('-m', 'pip', 'check')
    Invoke-Checked $python @('-m', 'build', '--outdir', './artifacts/orchestrator', './services/orchestrator-py')
    Invoke-Checked $python @('-c', 'import mandate_orchestrator.app')

    Push-Location services/gateway-go
    try {
        Invoke-Checked go @('build', '-trimpath', '-o', '../../artifacts/gateway.exe', './cmd/gateway')
        if ($Test) {
            Invoke-Checked go @('vet', './...')
            Invoke-Checked go @('test', '-race', '-count=1', './...')
        }
    } finally { Pop-Location }

    Invoke-Checked dotnet @('publish', 'services/bank-agent-cs/src/Mandate.Bank.Api', '-c', 'Release', '-o', 'artifacts/bank', '--nologo')

    $opaCommand = Get-Command opa -ErrorAction SilentlyContinue
    if ($opaCommand) {
        $opa = $opaCommand.Source
    } else {
        $opa = Join-Path $PSScriptRoot '.tools/opa.exe'
        if (-not (Test-Path $opa)) {
            New-Item -ItemType Directory -Force .tools | Out-Null
            # Same OPA release as CI; install only inside this workspace.
            $download = "$opa.download"
            Invoke-WebRequest 'https://github.com/open-policy-agent/opa/releases/download/v1.10.1/opa_windows_amd64.exe' -OutFile $download
            Move-Item -LiteralPath $download -Destination $opa -Force
        }
    }
    Invoke-Checked $opa @('fmt', '--fail', '--list', 'policy')
    Invoke-Checked $opa @('check', '--strict', 'policy/payments.rego', 'policy/payments_test.rego')
    if ($Test) {
        Invoke-Checked $opa @('test', '-v', '--coverage', '--threshold', '95', 'policy/payments.rego', 'policy/payments_test.rego')
        # Gateway tests must run first: the bank verifies the assertions they emit.
        Invoke-Checked dotnet @('run', '-c', 'Release', '--project', 'services/bank-agent-cs/tests/Mandate.Bank.Tests')
        Invoke-Checked $python @('-m', 'pytest', '-q', 'services/orchestrator-py/tests')
        Invoke-Checked $python @('-m', 'pytest', '-q', '-c', 'services/mcp-py/pyproject.toml', 'services/mcp-py/tests')
        Invoke-Checked $python @('contracts/tools/validate_samples.py', 'gateway-message_received', 'gateway-approval_decided', 'bank-payment_accepted', 'bank-payment_settled', 'bank-payment_unresolved', 'bank-payment_rejected')
    }
    if ($RenderKubernetes) {
        $manifest = & kubectl kustomize --load-restrictor LoadRestrictionsNone deploy/k8s/overlays/production
        if ($LASTEXITCODE -ne 0) { throw 'Kubernetes manifest rendering failed' }
        $manifest | Set-Content -Encoding UTF8 artifacts/kubernetes.yaml
    }
    Write-Host 'Local build succeeded. Outputs are in artifacts/.'
} finally { Pop-Location }
