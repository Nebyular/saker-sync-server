# Removes the Saker Sync Server service and its firewall rule. Data is kept
# unless -RemoveData is given (that deletes every user's synced data and the
# server secret; make a backup first).
param(
    [string]$Data = "$env:ProgramData\SakerSync",
    [switch]$RemoveData
)
$ErrorActionPreference = "Stop"
$exe = Join-Path "$env:ProgramFiles\Saker Sync" "saker-sync.exe"
if (-not (Test-Path $exe)) { $exe = Join-Path $PSScriptRoot "saker-sync.exe" }
$argList = @("uninstall", "--data", $Data)
if ($RemoveData) { $argList += "--remove-data" }
& $exe @argList
