<#
.SYNOPSIS
    DC Locator check from a branch computer. Read-only: changes nothing.

.DESCRIPTION
    Run on an ordinary domain computer in the branch (no admin rights needed):
        powershell -ExecutionPolicy Bypass -File DcLocatorCheck.ps1
    The script shows:
      - the AD site of this computer (an empty site means its subnet is not linked to a site);
      - which DC the Windows locator picks (any, writable, global catalog) and from which site;
      - the SRV records of the site and of the domain, as the configured DNS servers return them;
      - whether LDAP, Kerberos, SMB, RPC and GC ports of those DCs are reachable from this computer.
    The report is also saved to a text file (path printed at the end).
    Works with PowerShell 2.0 and later.
#>
param(
    [string]$Domain,
    [string]$OutFile,
    [int]$TimeoutMs = 1500,
    [int]$MaxDcs = 15
)

$ErrorActionPreference = 'Continue'
$report = New-Object System.Collections.ArrayList
$problems = New-Object System.Collections.ArrayList
function Out-Line([string]$Text) { [void]$report.Add($Text); Write-Host $Text }
function Add-Problem([string]$Text) { [void]$problems.Add($Text) }

if (-not $Domain) {
    try { $Domain = (Get-WmiObject Win32_ComputerSystem).Domain } catch { }
    if (-not $Domain) { $Domain = $env:USERDNSDOMAIN }
}
$Domain = ([string]$Domain).TrimEnd('.').ToLower()
$nltest = Join-Path $env:WINDIR 'System32\nltest.exe'
$hasNltest = Test-Path $nltest

Out-Line "DC Locator check from $env:COMPUTERNAME, $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
Out-Line "Domain: $Domain"
Out-Line ''

# ---- Network ----
Out-Line '== Network'
$dnsServers = @()
foreach ($nic in @(Get-WmiObject Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE')) {
    $ips = @($nic.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
    if (-not $ips.Count) { continue }
    Out-Line "  $($nic.Description)"
    Out-Line "    IPv4: $($ips -join ', ')"
    Out-Line "    DNS servers: $(@($nic.DNSServerSearchOrder) -join ', ')"
    $dnsServers += @($nic.DNSServerSearchOrder)
}
$dnsServers = @($dnsServers | Where-Object { $_ } | Select-Object -Unique)
if (-not $dnsServers.Count) { Add-Problem 'No DNS servers are configured.' }
Out-Line ''

# ---- Site ----
Out-Line '== AD site of this computer'
$site = ''
if ($hasNltest) {
    $out = @(& $nltest /dsgetsite 2>&1)
    if ($LASTEXITCODE -eq 0 -and $out.Count) { $site = ([string]$out[0]).Trim() }
    else { Out-Line "  nltest /dsgetsite: $(($out | Select-Object -First 1))" }
}
if (-not $site) {
    try { $site = [System.DirectoryServices.ActiveDirectory.ActiveDirectorySite]::GetComputerSite().Name } catch { }
}
if ($site) { Out-Line "  Site: $site" }
else {
    Out-Line '  Site: none'
    Add-Problem 'This computer has no AD site: its subnet is not linked to a site in AD Sites and Services. The locator then uses any DC of the domain.'
}
Out-Line ''

# ---- Locator ----
Out-Line '== DC chosen by the Windows locator'
$locatorDcs = @()
$variants = @(@('any DC', '/force'), @('writable DC', '/writable /force'), @('global catalog', '/gc /force'))
foreach ($variant in $variants) {
    if ($hasNltest) {
        $args2 = @("/dsgetdc:$Domain") + ($variant[1] -split ' ')
        $out = @(& $nltest $args2 2>&1)
        $text = ($out | ForEach-Object { [string]$_ }) -join "`n"
        if ($LASTEXITCODE -ne 0) {
            Out-Line "  $($variant[0]): failed ($(($out | Select-Object -First 1)))"
            Add-Problem "The locator found no $($variant[0])."
            continue
        }
        $dc = if ($text -match 'DC:\s*\\\\(\S+)') { $Matches[1].ToLower() } else { '?' }
        $address = if ($text -match 'Address:\s*\\\\(\S+)') { $Matches[1] } else { '?' }
        $dcSite = if ($text -match 'Dc Site Name:\s*(\S+)') { $Matches[1] } else { '?' }
        $ourSite = if ($text -match 'Our Site Name:\s*(\S+)') { $Matches[1] } else { '' }
        Out-Line "  $($variant[0]): $dc ($address), DC site $dcSite$(if ($ourSite) { ", our site $ourSite" })"
        $locatorDcs += $dc
        if ($site -and $dcSite -ne '?' -and $dcSite -ne $site -and $variant[0] -eq 'any DC') {
            Add-Problem "The locator chose a DC of site $dcSite, not of the own site $site (no DC of the site answered, or the site has none)."
        }
    }
    elseif ($variant[0] -eq 'any DC') {
        try {
            $context = New-Object System.DirectoryServices.ActiveDirectory.DirectoryContext('Domain', $Domain)
            $found = [System.DirectoryServices.ActiveDirectory.DomainController]::FindOne($context)
            Out-Line "  any DC: $($found.Name.ToLower()) ($($found.IPAddress)), DC site $($found.SiteName)"
            $locatorDcs += $found.Name.ToLower()
        }
        catch { Out-Line "  any DC: failed ($($_.Exception.Message))"; Add-Problem 'The locator found no DC.' }
    }
}
Out-Line ''

# ---- SRV records ----
function Get-SrvTargets([string]$Name, [string]$Server) {
    $targets = @()
    if (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue) {
        try {
            $targets = @(Resolve-DnsName -Name $Name -Type SRV -Server $Server -DnsOnly -ErrorAction Stop |
                Where-Object { $_.Type -eq 'SRV' } | ForEach-Object { ([string]$_.NameTarget).TrimEnd('.').ToLower() })
            return New-Object PSObject -Property @{ Ok = $true; Targets = @($targets | Sort-Object -Unique); Error = '' }
        }
        catch {
            $message = $_.Exception.Message
            if ($message -match 'does not exist|DNS name does not exist|No records') { return New-Object PSObject -Property @{ Ok = $true; Targets = @(); Error = '' } }
            return New-Object PSObject -Property @{ Ok = $false; Targets = @(); Error = $message }
        }
    }
    $out = @(nslookup -type=SRV $Name $Server 2>&1 | ForEach-Object { [string]$_ })
    foreach ($line in $out) { if ($line -match 'svr hostname\s*=\s*(\S+)') { $targets += $Matches[1].TrimEnd('.').ToLower() } }
    $failed = -not $targets.Count -and (($out -join ' ') -match 'timed out|refused|server failed|No response')
    New-Object PSObject -Property @{ Ok = -not $failed; Targets = @($targets | Sort-Object -Unique); Error = $(if ($failed) { ($out | Select-Object -Last 1) } else { '' }) }
}

Out-Line '== SRV records (as the configured DNS servers return them)'
$names = @()
if ($site) {
    $names += "_ldap._tcp.$site._sites.dc._msdcs.$Domain"
    $names += "_kerberos._tcp.$site._sites.dc._msdcs.$Domain"
    $names += "_ldap._tcp.$site._sites.gc._msdcs.$Domain"
}
$names += "_ldap._tcp.dc._msdcs.$Domain"
$names += "_kerberos._tcp.dc._msdcs.$Domain"
$allTargets = @()
$siteTargets = @()
foreach ($name in $names) {
    Out-Line "  $name"
    $answers = @()
    foreach ($server in $dnsServers) {
        $answer = Get-SrvTargets $name $server
        if (-not $answer.Ok) { Out-Line "    ${server}: query failed ($($answer.Error))"; Add-Problem "DNS server $server did not answer $name."; continue }
        $text = if ($answer.Targets.Count) { $answer.Targets -join ', ' } else { 'no records' }
        Out-Line "    ${server}: $text"
        $answers += ,$text
        $allTargets += $answer.Targets
        if ($name -like "*._sites.*") { $siteTargets += $answer.Targets }
        if (-not $answer.Targets.Count -and $name -like "*._sites.dc.*") {
            Add-Problem "DNS server $server returns no ${name}: clients of the site do not find a site DC."
        }
    }
    if (@($answers | Select-Object -Unique).Count -gt 1) { Add-Problem "The DNS servers of this computer return different records for $name." }
}
Out-Line ''

# ---- Ports ----
Out-Line '== DC ports reachable from this computer'
$ports = @(@(389, 'LDAP'), @(88, 'Kerberos'), @(445, 'SMB'), @(135, 'RPC'), @(3268, 'GC'))
$dcs = @(@($locatorDcs) + @($siteTargets) + @($allTargets) | Where-Object { $_ -and $_ -ne '?' } | Select-Object -Unique | Select-Object -First $MaxDcs)
foreach ($dc in $dcs) {
    $addresses = @()
    try { $addresses = @([System.Net.Dns]::GetHostAddresses($dc) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.ToString() }) } catch { }
    if (-not $addresses.Count) { Out-Line "  ${dc}: name does not resolve"; Add-Problem "$dc does not resolve."; continue }
    foreach ($address in $addresses) {
        $parts = @()
        $closed = @()
        foreach ($port in $ports) {
            $client = New-Object System.Net.Sockets.TcpClient
            $state = 'timeout'
            try {
                $async = $client.BeginConnect($address, $port[0], $null, $null)
                if ($async.AsyncWaitHandle.WaitOne($TimeoutMs)) {
                    try { $client.EndConnect($async); $state = 'open' } catch { $state = 'closed' }
                }
            }
            catch { $state = 'error' }
            finally { $client.Close() }
            $parts += "$($port[1]) $($port[0]) $state"
            if ($state -ne 'open' -and $port[0] -ne 3268) { $closed += "$($port[1]) $($port[0])" }
        }
        Out-Line "  $dc $address`: $($parts -join ', ')"
        if ($closed.Count -and ($siteTargets -contains $dc -or $locatorDcs -contains $dc)) {
            Add-Problem "$dc ($address) is not reachable on $($closed -join ', ') from this computer."
        }
    }
}
Out-Line ''

# ---- Summary ----
Out-Line '== Summary'
if ($problems.Count) { foreach ($item in $problems) { Out-Line "  PROBLEM: $item" } }
else { Out-Line '  No problems found: the site, its SRV records and the DCs are in order from this computer.' }

if (-not $OutFile) { $OutFile = Join-Path $env:TEMP ("DcLocatorCheck-$env:COMPUTERNAME-" + (Get-Date -Format 'yyyyMMdd-HHmm') + '.txt') }
$report | Out-File -FilePath $OutFile -Encoding UTF8
Write-Host ''
Write-Host "Report saved: $OutFile"
