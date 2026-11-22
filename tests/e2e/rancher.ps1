[CmdletBinding()]
param([switch]$Full, [switch]$Demo)

$ErrorActionPreference = 'Stop'
$linuxDirectory = & rdctl shell -- wslpath -a -u $PSScriptRoot
if ($LASTEXITCODE -ne 0) { throw 'Cannot access Rancher Desktop WSL. Start Rancher Desktop first.' }
$mode = if ($Full) { '--full' } elseif ($Demo) { '--demo' } else { '--e2e' }
& rdctl shell -- sh "$($linuxDirectory.Trim())/rancher.sh" $mode
if ($LASTEXITCODE -ne 0) { throw "Rancher end-to-end tests failed ($LASTEXITCODE). See artifacts/e2e/." }
