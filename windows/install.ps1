# Installs Saker Sync Server as a Windows service.
# Run from an administrator PowerShell in the folder holding saker-sync.exe:
#   powershell -ExecutionPolicy Bypass -File install.ps1 [-Port 8443] [-Data C:\ProgramData\SakerSync]
param(
    [int]$Port = 8443,
    [string]$Data = "$env:ProgramData\SakerSync",
    [ValidateSet("private,domain", "any")][string]$FirewallProfile = "private,domain"
)
$ErrorActionPreference = "Stop"
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this from an administrator PowerShell."
}
$exe = Join-Path $PSScriptRoot "saker-sync.exe"
if (-not (Test-Path $exe)) { throw "saker-sync.exe isn't next to this script." }
& $exe install --port $Port --data $Data --firewall-profile $FirewallProfile
if ($LASTEXITCODE -ne 0) { throw "Installation failed." }
