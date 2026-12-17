<#
  Split DNS MMC snap-in - install.
  Copies SplitDnsSnapIn.dll to "%ProgramFiles%\SplitDns" and registers it for 64-bit MMC.
  Run in 64-bit Windows PowerShell 5.1 as Administrator, from this folder:
      powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1
  ASCII only (Windows PowerShell 5.1).
#>
param([string]$Target = (Join-Path $env:ProgramFiles 'SplitDns'))

$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell (powershell.exe), not the x86 one.' }
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run PowerShell as Administrator.' }
if (Get-Process mmc -ErrorAction SilentlyContinue) { throw 'Close all MMC windows first (the DLL may be in use).' }

$source = Join-Path $PSScriptRoot 'SplitDnsSnapIn.dll'
if (-not (Test-Path -LiteralPath $source)) { throw "SplitDnsSnapIn.dll not found next to the script." }

# Checksum from the package, if present
$sumFile = Join-Path $PSScriptRoot 'SHA256SUMS.txt'
if (Test-Path -LiteralPath $sumFile) {
    $expected = (Get-Content -LiteralPath $sumFile | Where-Object { $_ -match 'SplitDnsSnapIn\.dll' } | Select-Object -First 1) -split '\s+' | Select-Object -First 1
    $actual = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    if ($expected -and $expected -ne $actual) { throw "Checksum mismatch: expected $expected, got $actual." }
    Write-Host "Checksum ok: $actual"
}

# DNS Server tools are needed on the computer where MMC runs
if (-not (Get-Module -ListAvailable DnsServer)) {
    Write-Warning 'PowerShell module DnsServer not found. Install "DNS Server Tools" (RSAT) before opening the snap-in.'
}

$installer = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe'
$dll = Join-Path $Target 'SplitDnsSnapIn.dll'

# Unregister a previous copy at the same place
if (Test-Path -LiteralPath $dll) {
    Write-Host 'Previous version found - unregistering it.'
    & $installer /u /LogFile= /LogToConsole=false $dll | Out-Null
}

New-Item -ItemType Directory -Force -Path $Target | Out-Null
Copy-Item -LiteralPath $source -Destination $dll -Force
Unblock-File -LiteralPath $dll

& $installer /LogFile= /LogToConsole=false $dll
if ($LASTEXITCODE -ne 0) { throw "InstallUtil failed ($LASTEXITCODE). Run it by hand to see the log: & '$installer' '$dll'" }

Write-Host ''
Write-Host "Installed: $dll" -ForegroundColor Green
Write-Host 'Open mmc.exe, press Ctrl+M and add "Split DNS".'
