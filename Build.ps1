# Run in 64-bit Windows PowerShell 5.1.
param([string]$OutputDirectory = (Join-Path $PSScriptRoot 'build'))

$ErrorActionPreference = 'Stop'
$src = Join-Path $PSScriptRoot 'src'
if (-not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Use 64-bit Windows PowerShell 5.1 (powershell.exe).'
}

$framework = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$mmc = Get-ChildItem (Join-Path $env:WINDIR 'assembly\GAC_MSIL\Microsoft.ManagementConsole') `
    -Filter Microsoft.ManagementConsole.dll -Recurse | Select-Object -First 1
if (-not $mmc) { throw 'The MMC 3.0 managed assembly was not found.' }

$automation = [System.Management.Automation.PowerShell].Assembly.Location
$output = New-Item -ItemType Directory -Force -Path $OutputDirectory
$assembly = Join-Path $output.FullName 'SplitDnsSnapIn.dll'
$source = Join-Path $src 'SplitDnsSnapIn.cs'
$editor = Join-Path $src 'PolicyEditor.cs'
$theme = Join-Path $src 'DnsTheme.cs'
$icons = Join-Path $src 'DnsIcons.cs'
$text = Join-Path $src 'DnsText.cs'
$setup = Join-Path $src 'SplitSetupWizard.cs'
$ad = Join-Path $src 'AdReplication.cs'
$adBatch = Join-Path $src 'AdBatchDialog.cs'
$zoneProperties = Join-Path $src 'ZonePropertiesDialog.cs'
$zoneMove = Join-Path $src 'ZoneMoveDialog.cs'
$dnsAudit = Join-Path $src 'DnsAuditDialog.cs'
$responseProbe = Join-Path $src 'DnsResponseProbe.cs'
$dcCleanup = Join-Path $src 'DcCleanupDialog.cs'
$russian = Join-Path $src 'DnsText.ru.txt'
$replication = Join-Path $src 'ReplicationDetailsDialog.cs'
$deployment = Join-Path $src 'PolicyDeploymentDialog.cs'
$settingHelp = Join-Path $src 'DnsSettingHelp.cs'
$dnsSec = Join-Path $src 'DnsSecDialog.cs'
$transfer = Join-Path $src 'TransferPolicyDialog.cs'
$journal = Join-Path $src 'JournalDialog.cs'
$replace = Join-Path $src 'ReplaceDialog.cs'
$helpSource = Join-Path $src 'DnsHelp.cs'
$helpBundle = Join-Path $output.FullName 'Help.bundle'
$helpRoot = Join-Path $src 'Help'
$helpText = New-Object System.Text.StringBuilder
$helpFiles = @(Get-Item -LiteralPath (Join-Path $helpRoot 'toc.json')) + @(Get-ChildItem -LiteralPath $helpRoot -Recurse -Filter '*.md' | Sort-Object FullName)
foreach ($file in $helpFiles) {
    $relative = $file.FullName.Substring($helpRoot.Length + 1).Replace('\', '/')
    [void]$helpText.Append('@@@ ' + $relative + "`n").Append(([IO.File]::ReadAllText($file.FullName, [Text.Encoding]::UTF8)).Replace("`r", '').TrimEnd("`n") + "`n")
}
[IO.File]::WriteAllText($helpBundle, $helpText.ToString(), [Text.UTF8Encoding]::new($false))
$query = Join-Path $output.FullName 'Read-Dns.bundle.ps1'
$querySource = [IO.File]::ReadAllText((Join-Path $src 'Read-Dns.ps1'))
$moduleStart = '# BEGIN DNS MODULES'
$moduleEnd = '# END DNS MODULES'
$start = $querySource.IndexOf($moduleStart, [StringComparison]::Ordinal)
$end = $querySource.IndexOf($moduleEnd, [StringComparison]::Ordinal)
if ($start -lt 0 -or $end -le $start) { throw 'DNS PowerShell module markers are missing.' }
$fragments = foreach ($module in @('DnsCommon','DnsPolicies','DnsReplication','DnsZoneProperties','DnsAudit','DnsSec','DnsTransfer','DnsJournal','DnsReplace','DnsMaintenance','DnsDcCleanup','DnsAdMetadata')) {
    [IO.File]::ReadAllText((Join-Path $src "$module.ps1"))
}
$bundled = $querySource.Substring(0, $start) + ($fragments -join [Environment]::NewLine) + $querySource.Substring($end + $moduleEnd.Length)
[IO.File]::WriteAllText($query, $bundled, [Text.UTF8Encoding]::new($true))
$smallIcon = Join-Path $src 'split-dns-16.png'
$largeIcon = Join-Path $src 'split-dns-32.png'

& (Join-Path $framework 'csc.exe') /nologo /target:library /platform:x64 /warnaserror `
    "/out:$assembly" "/reference:$($mmc.FullName)" "/reference:$automation" `
    /reference:System.Configuration.Install.dll /reference:System.Windows.Forms.dll `
    /reference:System.Drawing.dll /reference:System.DirectoryServices.dll /reference:System.DirectoryServices.Protocols.dll /reference:System.Web.Extensions.dll "/resource:$query,Read-Dns.ps1" "/resource:$smallIcon,split-dns-16.png" "/resource:$largeIcon,split-dns-32.png" "/resource:$russian,DnsText.ru.txt" "/resource:$helpBundle,Help.bundle" $source $editor $theme $icons $text $replication $deployment $setup $ad $adBatch $zoneProperties $zoneMove $dnsAudit $responseProbe $dcCleanup $settingHelp $dnsSec $transfer $journal $replace $helpSource
if ($LASTEXITCODE -ne 0) { throw "Build failed ($LASTEXITCODE)." }
Get-Item -LiteralPath $assembly
