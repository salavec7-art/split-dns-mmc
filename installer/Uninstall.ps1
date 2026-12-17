<#
  Split DNS MMC snap-in - uninstall.
  Run in 64-bit Windows PowerShell 5.1 as Administrator:
      powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Uninstall.ps1
  Saved connections and *.sdns*.xml backups made with the snap-in are not touched.
  ASCII only (Windows PowerShell 5.1).
#>
param([string]$Target = (Join-Path $env:ProgramFiles 'SplitDns'))

$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell (powershell.exe).' }
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run PowerShell as Administrator.' }
if (Get-Process mmc -ErrorAction SilentlyContinue) { throw 'Close all MMC windows first.' }

$installer = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe'
$dll = Join-Path $Target 'SplitDnsSnapIn.dll'
if (-not (Test-Path -LiteralPath $dll)) { Write-Host "Nothing to remove: $dll not found."; return }

& $installer /u /LogFile= /LogToConsole=false $dll
if ($LASTEXITCODE -ne 0) { Write-Warning "InstallUtil /u returned $LASTEXITCODE - the files are removed anyway." }
Remove-Item -LiteralPath $Target -Recurse -Force
Write-Host "Removed: $Target" -ForegroundColor Green
Write-Host 'Saved .msc console files that contain Split DNS will show an error until the snap-in is installed again.'
