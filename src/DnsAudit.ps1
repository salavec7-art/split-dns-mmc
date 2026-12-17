# $Zone comes from the caller. A caller looping over zone objects may hold a DnsServerZone there: its name is kept, not the type name.
function New-DnsAuditFinding([string]$Severity, [string]$Check, [string]$Object, [string]$Details, $Record, [string]$RecordScope, [string]$NsVisibility) {
    [pscustomobject]@{
        Zone = $(if ($null -eq $Zone) { '' } elseif ($Zone -is [string]) { $Zone } elseif ($Zone.PSObject.Properties['ZoneName']) { [string]$Zone.ZoneName } else { [string]$Zone }); Severity = $Severity; Check = $Check; Object = $Object; Details = $Details
        RecordName = $Record.HostName; RecordType = [string]$Record.RecordType
        RecordData = Format-DnsValue $Record.RecordData; RecordScope = $RecordScope
        RecordTtl = [long]$Record.TimeToLive.TotalSeconds
        RecordTimestamp = if ($Record.Timestamp -is [datetime]) { [string]$Record.Timestamp.Ticks } else { '' }
        DirectoryServer = $AuditDirectoryServer; 'NS visibility' = $NsVisibility
        CanDelete = $Check -eq 'DC target absent from AD inventory' -and (Test-AuditControllerDelete $Record)
    }
}

function Get-AuditOwnerName($Name) {
    $ownerName = ([string]$Name).TrimEnd('.')
    if ($ownerName -in @('', '@', $Zone)) { return $Zone }
    if (([string]$Name).EndsWith('.') -or $ownerName.EndsWith(".$Zone", [StringComparison]::OrdinalIgnoreCase)) { return $ownerName }
    return "$ownerName.$Zone"
}

function Get-AuditControllerTarget($Record) {
    $ownerName = Get-AuditOwnerName $Record.HostName
    $relative = if ($ownerName.EndsWith(".$Zone", [StringComparison]::OrdinalIgnoreCase)) {
        $ownerName.Substring(0, $ownerName.Length - $Zone.Length - 1)
    }
    if ($Record.RecordType -eq 'SRV' -and
        $relative -match '^_(?:ldap|kerberos|kpasswd|gc)\._(?:tcp|udp)(?:\.|$)' -and
        ($relative -match '^_gc\._tcp(?:\.[^.]+\._sites)?$' -or
            $relative -match '^_(?:ldap|kerberos|kpasswd)\._(?:tcp|udp)(?:\.[^.]+\._sites)?$' -or
            $Zone -like '_msdcs.*' -or $Zone -match '^(?:DomainDnsZones|ForestDnsZones)\.' -or
            $relative -match '(?:^|\.)(?:dc|gc|pdc)\._msdcs(?:\.|$)|\.(?:DomainDnsZones|ForestDnsZones)$')) {
        return ([string]$Record.RecordData.DomainName).TrimEnd('.')
    }
    if ($Record.RecordType -eq 'CNAME' -and $relative -match '^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(\._msdcs)?$' -and
        ($Matches[1] -or $Zone -like '_msdcs.*')) {
        return ([string]$Record.RecordData.HostNameAlias).TrimEnd('.')
    }
}

function Test-AuditControllerDelete($Record) {
    return $Record.RecordType -eq 'CNAME' -or ($Record.RecordType -eq 'SRV' -and
        ($Zone -like '_msdcs.*' -or $Record.HostName -match '(?:^|\.)(?:dc|gc|pdc)\._msdcs(?:\.|$)'))
}

function Remove-AuditControllerRecord($Target) {
    $hosted = Get-HostedZone $Target
    if (-not $hosted.IsDsIntegrated -or $hosted.ZoneType -ne 'Primary' -or $hosted.IsReadOnly -or
        -not $Name -or $RecordType -notin @('CNAME','SRV')) {
        throw 'Select an AD controller record in a writable AD-integrated primary zone.'
    }
    $scopeArgs = @{}
    if ($Scope -and $Scope -ne $Zone) { $scopeArgs.ZoneScope = $Scope }
    $directoryServer = if ($AuditDirectoryServer) { $AuditDirectoryServer } elseif ($Computer) { $Computer } else { $env:COMPUTERNAME }
    $liveControllers = [SplitDns.AdReplication]::ReadForestControllers($directoryServer, $Credential)
    $matches = @(Get-DnsServerResourceRecord @Target @scopeArgs -Name $Name -Node -RRType $RecordType | Where-Object {
        (Format-DnsValue $_.RecordData) -ceq $OriginalData -and
        [long]$_.TimeToLive.TotalSeconds -eq [long]$OriginalTtlSeconds -and
        $(if ($_.Timestamp -is [datetime]) { [string]$_.Timestamp.Ticks } else { '' }) -eq $ExpectedPlan
    })
    if ($matches.Count -ne 1) { throw 'The selected record changed or is ambiguous. Refresh and select it again.' }
    $controller = Get-AuditControllerTarget $matches[0]
    if (-not (Test-AuditControllerDelete $matches[0]) -or -not $controller -or $controller -in $liveControllers) {
        throw 'The target is no longer eligible for deletion. Run the audit again.'
    }
    Remove-DnsServerResourceRecord @Target @scopeArgs -InputObject $matches[0] -Force | Out-Null
}

function Test-AuditTimingRange($Value, [long]$Minimum, [long]$Maximum, [string]$Check, [string]$Label, $Record, [string]$RecordScope,
    [string]$Severity = 'Review', [string]$Note = '') {
    if ($null -eq $Value) { return }
    $seconds = [long]$Value.TotalSeconds
    if ($seconds -lt $Minimum -or $seconds -gt $Maximum) {
        $details = "{0} → {1}–{2}" -f $seconds, $Minimum, $Maximum
        if ($Note) { $details += [Environment]::NewLine + $Note }
        New-DnsAuditFinding $Severity $Check $Label $details $Record $RecordScope
    }
}

# IANA root servers (named.root). Root hints are compared with this list.
$script:AuditRootServers = @{
    'a' = @('198.41.0.4', '2001:503:ba3e::2:30');  'b' = @('170.247.170.2', '2801:1b8:10::b')
    'c' = @('192.33.4.12', '2001:500:2::c');       'd' = @('199.7.91.13', '2001:500:2d::d')
    'e' = @('192.203.230.10', '2001:500:a8::e');   'f' = @('192.5.5.241', '2001:500:2f::f')
    'g' = @('192.112.36.4', '2001:500:12::d0d');   'h' = @('198.97.190.53', '2001:500:1::53')
    'i' = @('192.36.148.17', '2001:7fe::53');      'j' = @('192.58.128.30', '2001:503:c27::2:30')
    'k' = @('193.0.14.129', '2001:7fd::1');        'l' = @('199.7.83.42', '2001:500:9f::42')
    'm' = @('202.12.27.33', '2001:dc3::35')
}

# Returns a problem text when a root hint differs from the IANA list, otherwise nothing.
function Test-AuditRootHint([string]$NameServer, [string[]]$Addresses) {
    $hostName = $NameServer.Trim().TrimEnd('.').ToLowerInvariant()
    if ($hostName -notmatch '^([a-m])\.root-servers\.net$') { return 'Not a root server of the IANA list' }
    $expected = $script:AuditRootServers[$Matches[1]]
    $actual = @($Addresses | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    $normalized = @($actual | ForEach-Object { ([ipaddress]$_).ToString() })
    # "Label: value" lines: the audit dialog translates the label of each line
    $problems = @()
    $duplicates = @($normalized | Group-Object | Where-Object Count -gt 1 | ForEach-Object Name)
    if ($duplicates.Count) { $problems += 'Duplicate address: ' + ($duplicates -join ', ') }
    $outdated = @($normalized | Where-Object { $_ -notin $expected } | Sort-Object -Unique)
    if ($outdated.Count) { $problems += 'Outdated address: ' + ($outdated -join ', ') }
    if ($expected[0] -notin $normalized) { $problems += 'Missing address: ' + $expected[0] }
    if ($problems.Count) { return (($problems + ('IANA list: ' + ($expected -join ', '))) -join "`n") }
}

# Well-known public resolvers: provider profile, filtering level and addresses (IPv4 and IPv6).
# Levels, from none to strictest: None, Malware (malware and phishing), Ads (ads, trackers and malware),
# Family (adult content and malware), Account (filtering is set in the provider account).
# Mixing levels makes answers depend on which forwarder replied. Profile names contain no ':' (report lines are "profile: addresses").
$script:AuditResolverCatalog = @(
    @('Yandex basic',              'None',    '77.88.8.8', '77.88.8.1', '2a02:6b8::feed:ff', '2a02:6b8:0:1::feed:ff'),
    @('Yandex safe',               'Malware', '77.88.8.88', '77.88.8.2', '2a02:6b8::feed:bad', '2a02:6b8:0:1::feed:bad'),
    @('Yandex family',             'Family',  '77.88.8.7', '77.88.8.3', '2a02:6b8::feed:a11', '2a02:6b8:0:1::feed:a11'),
    @('Google Public DNS',         'None',    '8.8.8.8', '8.8.4.4', '2001:4860:4860::8888', '2001:4860:4860::8844'),
    @('Cloudflare',                'None',    '1.1.1.1', '1.0.0.1', '2606:4700:4700::1111', '2606:4700:4700::1001'),
    @('Cloudflare malware',        'Malware', '1.1.1.2', '1.0.0.2', '2606:4700:4700::1112', '2606:4700:4700::1002'),
    @('Cloudflare family',         'Family',  '1.1.1.3', '1.0.0.3', '2606:4700:4700::1113', '2606:4700:4700::1003'),
    @('Quad9',                     'Malware', '9.9.9.9', '149.112.112.112', '2620:fe::fe', '2620:fe::9'),
    @('Quad9 with ECS',            'Malware', '9.9.9.11', '149.112.112.11', '2620:fe::11', '2620:fe::fe:11'),
    @('Quad9 unsecured',           'None',    '9.9.9.10', '149.112.112.10', '2620:fe::10', '2620:fe::fe:10'),
    @('AdGuard default',           'Ads',     '94.140.14.14', '94.140.15.15', '2a10:50c0::ad1:ff', '2a10:50c0::ad2:ff'),
    @('AdGuard family',            'Family',  '94.140.14.15', '94.140.15.16', '2a10:50c0::bad1:ff', '2a10:50c0::bad2:ff'),
    @('AdGuard non-filtering',     'None',    '94.140.14.140', '94.140.14.141', '2a10:50c0::1:ff', '2a10:50c0::2:ff'),
    @('OpenDNS Home',              'Malware', '208.67.222.222', '208.67.220.220', '2620:119:35::35', '2620:119:53::53'),
    @('OpenDNS FamilyShield',      'Family',  '208.67.222.123', '208.67.220.123', '2620:119:35::123', '2620:119:53::123'),
    @('OpenDNS Sandbox',           'None',    '208.67.222.2', '208.67.220.2', '2620:0:ccc::2', '2620:0:ccd::2'),
    @('CleanBrowsing security',    'Malware', '185.228.168.9', '185.228.169.9', '2a0d:2a00:1::2', '2a0d:2a00:2::2'),
    @('CleanBrowsing adult',       'Family',  '185.228.168.10', '185.228.169.11', '2a0d:2a00:1::1', '2a0d:2a00:2::1'),
    @('CleanBrowsing family',      'Family',  '185.228.168.168', '185.228.169.168', '2a0d:2a00:1::', '2a0d:2a00:2::'),
    @('Comodo Secure DNS',         'Malware', '8.26.56.26', '8.20.247.20'),
    @('Control D unfiltered',      'None',    '76.76.2.0', '76.76.10.0', '2606:1a40::', '2606:1a40:1::'),
    @('Control D malware',         'Malware', '76.76.2.1', '76.76.10.1', '2606:1a40::1', '2606:1a40:1::1'),
    @('Control D ads',             'Ads',     '76.76.2.2', '76.76.10.2', '2606:1a40::2', '2606:1a40:1::2'),
    @('Control D family',          'Family',  '76.76.2.4', '76.76.10.4', '2606:1a40::4', '2606:1a40:1::4'),
    @('DNS.SB',                    'None',    '185.222.222.222', '45.11.45.11', '2a09::', '2a11::'),
    @('Level3',                    'None',    '4.2.2.1', '4.2.2.2', '4.2.2.3', '4.2.2.4', '4.2.2.5', '4.2.2.6'),
    @('SkyDNS',                    'Account', '193.58.251.251')
)
$script:AuditResolverLevels = @('None', 'Malware', 'Ads', 'Family', 'Account')
$script:AuditResolverProfiles = @{}
foreach ($entry in $script:AuditResolverCatalog) {
    foreach ($address in $entry[2..($entry.Count - 1)]) {
        $script:AuditResolverProfiles[([ipaddress]$address).ToString()] = [pscustomobject]@{ Profile = $entry[0]; Level = $entry[1] }
    }
}

# Known public resolver for one address, or nothing.
function Get-AuditResolverProfile([string]$Address) {
    $ip = $null
    if (-not [ipaddress]::TryParse(([string]$Address).Trim(), [ref]$ip)) { return }
    $script:AuditResolverProfiles[$ip.ToString()]
}

# "Profile (level): addresses" lines for forwarders, strictest level last; unknown addresses on their own line.
function Format-AuditForwarderProfiles([string[]]$Addresses) {
    $items = @(foreach ($address in $Addresses) {
        $key = ([string]$address).Trim()
        if (-not $key) { continue }
        $known = Get-AuditResolverProfile $key
        if ($known) { [pscustomobject]@{ Address = $key; Profile = $known.Profile; Level = $known.Level } }
        else { [pscustomobject]@{ Address = $key; Profile = ''; Level = '' } }
    })
    $lines = @($items | Where-Object Profile | Group-Object Profile |
        Sort-Object @{ Expression = { $script:AuditResolverLevels.IndexOf($_.Group[0].Level) } }, Name | ForEach-Object {
            "$($_.Name) ($($_.Group[0].Level)): " + (($_.Group | ForEach-Object Address) -join ', ')
        })
    $unknown = @($items | Where-Object { -not $_.Profile } | ForEach-Object Address)
    if ($unknown.Count) { $lines += 'Not a known public resolver: ' + ($unknown -join ', ') }
    return [pscustomobject]@{
        Lines = $lines
        Levels = @($items | Where-Object Profile | ForEach-Object Level | Sort-Object -Unique)
    }
}

# Returns the forwarder lines when known public forwarders use different filtering levels, otherwise nothing.
function Test-AuditForwarderProfiles([string[]]$Addresses) {
    $result = Format-AuditForwarderProfiles $Addresses
    if ($result.Levels.Count -gt 1) { return ($result.Lines -join "`n") }
}

# Address reachable from the internet: not RFC 1918, loopback, link-local, CGNAT (100.64/10), ULA or site-local.
function Test-AuditPublicAddress([string]$Address) {
    $ip = $null
    if (-not [ipaddress]::TryParse(([string]$Address).Trim(), [ref]$ip)) { return $false }
    if ($ip.AddressFamily -eq 'InterNetworkV6') {
        if ($ip.IsIPv4MappedToIPv6) { return Test-AuditPublicAddress $ip.MapToIPv4().ToString() }
        $first = $ip.GetAddressBytes()[0]
        return -not ([ipaddress]::IsLoopback($ip) -or $ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal -or ($first -band 0xFE) -eq 0xFC -or $ip.Equals([ipaddress]::IPv6Any))
    }
    $b = $ip.GetAddressBytes()
    return -not ($b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -eq 0 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
        ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127))
}

# "ClientSubnet EQ,Internal (10.0.0.0/8, 172.16.0.0/12); FQDN EQ,*.example" for a policy, with client subnets expanded.
function Format-AuditPolicyCriteria($Policy, [hashtable]$Subnets) {
    $parts = foreach ($criterion in @($Policy.Criteria)) {
        if (-not $criterion) { continue }
        $type = [string]$criterion.CriteriaType
        foreach ($value in @($criterion.Criteria | ForEach-Object { [string]$_ } | Where-Object { $_ })) {
            if ($type -eq 'ClientSubnet' -and $Subnets) {
                $names = @($value -split '[,;]' | Where-Object { $_ -and $_ -notin @('EQ', 'NE') })
                $expanded = @($names | Where-Object { $Subnets.ContainsKey($_) } | ForEach-Object { $Subnets[$_] })
                if ($expanded.Count) { $value += ' (' + ($expanded -join ', ') + ')' }
            }
            "$type $value"
        }
    }
    $text = @($parts) -join '; '
    if (@($Policy.Criteria).Count -gt 1 -and [string]$Policy.Condition) { $text = "$($Policy.Condition): $text" }
    return $text
}

# Who may use recursion. Windows has a default recursion scope '.' (the server recursion setting) and optional named
# scopes chosen by server-level query resolution policies; the documented way to limit recursion to internal clients is
# '.' off + a scope with recursion on + an Allow policy by client subnet or interface.
# Mode: Off (no recursion), Limited (recursion depends on client subnet or interface), All (any client that reaches the server).
function Get-AuditRecursionAccess($Recursion, $Scopes, $Policies, [hashtable]$Subnets) {
    $scopeList = @($Scopes | Where-Object { $_ })
    $default = $scopeList | Where-Object { [string]$_.Name -eq '.' } | Select-Object -First 1
    $defaultOn = if ($default) { [bool]$default.EnableRecursion } else { [bool]$Recursion.Enable }
    $enabledScopes = @($scopeList | Where-Object { $_.EnableRecursion } | ForEach-Object { [string]$_.Name })
    $active = @($Policies | Where-Object { $_ -and $_.IsEnabled -ne $false -and [string]$_.IsEnabled -ne 'False' })
    $clientCriteria = { param($p) @($p.Criteria | Where-Object { [string]$_.CriteriaType -in @('ClientSubnet', 'ServerInterfaceIP') }).Count -gt 0 }
    $fqdnCriteria = { param($p) @($p.Criteria | Where-Object { [string]$_.CriteriaType -eq 'Fqdn' }).Count -gt 0 }
    $limiting = @($active | Where-Object {
        $action = [string]$_.Action
        $scope = [string]$_.RecursionScope
        if (-not (& $clientCriteria $_)) { $false }
        elseif ($defaultOn) {
            # recursion on by default: a client policy that refuses queries or picks a scope without recursion limits it
            ($action -in @('Deny', 'Ignore') -and -not (& $fqdnCriteria $_)) -or ($action -eq 'Allow' -and $scope -and $scope -notin $enabledScopes)
        }
        else { $action -eq 'Allow' -and $scope -and $scope -in $enabledScopes }
    })
    $lines = @($limiting | Sort-Object ProcessingOrder | ForEach-Object {
        $label = [string]$_.Action
        if ([string]$_.RecursionScope) { $label += ', recursion scope ' + $_.RecursionScope }
        "$($_.Name) ($label): " + (Format-AuditPolicyCriteria $_ $Subnets)
    })
    $mode = if ($limiting.Count) { 'Limited' } elseif ($defaultOn) { 'All' } else { 'Off' }
    [pscustomobject]@{ Mode = $mode; Lines = $lines }
}

# Server-level policies that refuse or drop queries for domain names (Deny/Ignore with an FQDN criterion).
function Get-AuditBlockingPolicies($Policies, [hashtable]$Subnets) {
    @($Policies | Where-Object {
        $_ -and $_.IsEnabled -ne $false -and [string]$_.IsEnabled -ne 'False' -and [string]$_.Action -in @('Deny', 'Ignore') -and
        @($_.Criteria | Where-Object { [string]$_.CriteriaType -eq 'Fqdn' }).Count -gt 0
    } | Sort-Object ProcessingOrder | ForEach-Object { "$($_.Name) ($($_.Action)): " + (Format-AuditPolicyCriteria $_ $Subnets) })
}

# Protection of the resolver cache against poisoning (Kaminsky attack): cache locking keeps a cached record from being
# overwritten before the given percent of its TTL has passed; the socket pool randomizes source ports so that forged
# replies are hard to match. Both matter only when the server resolves other domains (recursion not Off).
# Pass one of $Locking / $PoolSize; returns Severity, Check, Details.
# Socket pool: $SendPort other than 0 makes every outgoing query leave from one fixed port, so the pool is not used;
# $ExcludedRanges ("from-to" or single ports) take ports away from it.
function Get-AuditCacheProtection($Locking, $PoolSize, [string]$RecursionMode, $SendPort = 0, $ExcludedRanges = @()) {
    $unused = $RecursionMode -eq 'Off'
    if ($null -ne $Locking) {
        $value = [int]$Locking
        $severity, $details = if ($unused) { 'Information', "Value: $value %`nNot used, because recursion is disabled and the server caches no other domains." }
            elseif ($value -ge 100) { 'Information', "Value: $value %`nA cached record cannot be overwritten during its whole TTL." }
            elseif ($value -le 0) { 'Warning', "Value: 0 %`nCache locking is off. Any reply can overwrite a cached record, which makes cache poisoning (Kaminsky attack) easier. Recommended value 100 %." }
            else { 'Review', "Value: $value %`nA cached record can be overwritten before its TTL ends, which makes cache poisoning easier. Recommended value 100 % (Windows default)." }
        return [pscustomobject]@{ Severity = $severity; Check = 'Cache locking (%)'; Details = $details }
    }
    if ($null -ne $PoolSize) {
        $value = [int]$PoolSize
        $port = [int]$SendPort
        $ranges = @($ExcludedRanges | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
        $excluded = 0
        foreach ($range in $ranges) {
            $bounds = @($range -split '-' | ForEach-Object { [int]$_.Trim() })
            $excluded += if ($bounds.Count -ge 2) { [math]::Abs($bounds[1] - $bounds[0]) + 1 } else { 1 }
        }
        $lines = @("Value: $value")
        if ($port -ne 0) { $lines += "Send port: $port" }
        if ($ranges.Count) { $lines += "Excluded port ranges: $($ranges -join ', ') ($excluded)" }
        $level = 0   # 0 Information, 1 Review, 2 Warning
        if ($unused) { $lines += 'Not used, because recursion is disabled.' }
        else {
            if ($port -ne 0) {
                $level = 2
                $lines += 'All outgoing queries leave from one fixed port (SendPort), so the socket pool is not used and a forged reply only has to guess the query ID. Recommended SendPort 0 (random port).'
            }
            if ($value -le 0) {
                $level = 2
                $lines += 'Few source ports. Forged replies are easy to match, which makes cache poisoning easier. Recommended value 2500 or more.'
            }
            elseif ($value -lt 2500) {
                $level = [math]::Max($level, 1)
                $lines += 'Fewer random source ports than the Windows default. Recommended value 2500 or more.'
            }
            if ($excluded -gt 10000) {
                $level = [math]::Max($level, 1)
                $lines += 'Excluded port ranges take a large part of the ports away from the socket pool. Check that every excluded range is really needed.'
            }
            if ($level -eq 0) { $lines += 'Random source ports protect against forged replies.' }
        }
        $severity = @('Information', 'Review', 'Warning')[$level]
        return [pscustomobject]@{ Severity = $severity; Check = 'Socket pool size'; Details = ($lines -join "`n") }
    }
}

# Remote management of the DNS server. Whoever may manage it can set ServerLevelPluginDll, a DLL that the DNS service
# (SYSTEM) loads at start: on a domain controller that is control of the domain. The right to manage an AD-integrated
# DNS server comes from the ACL of CN=MicrosoftDNS,CN=System (DnsAdmins, Domain/Enterprise Admins by default).

# Write ACEs that apply to the object itself and let a principal manage it. $Rules: access rules with SecurityIdentifier
# identities; $Standard: SIDs that are expected to have these rights. Returns Sid, Rights and Inherited.
# An object ACE (ObjectType set) grants only what is tied to that type: creating/deleting children of that class or writing
# that attribute. Exchange /PrepareAD puts such ACEs on the domain root (GenericAll limited to msExchDynamicDistributionList
# and the like); they reach CN=MicrosoftDNS but do not let anyone manage it. Only ACEs without ObjectType, or with the
# object's own class ($ObjectClass, container by default), count.
function Get-AuditManagementAces($Rules, [string[]]$Standard, [guid]$ObjectClass = 'bf967a8b-0de6-11d0-a285-00aa003049e2') {
    $managing = 'GenericAll|GenericWrite|WriteDacl|WriteOwner'
    @($Rules | Where-Object {
        [string]$_.AccessControlType -eq 'Allow' -and
        [string]$_.InheritanceType -in @('None', 'All', 'SelfAndChildren') -and
        ([guid]$_.InheritedObjectType) -eq [guid]::Empty -and
        ([guid]$_.ObjectType) -in @([guid]::Empty, $ObjectClass) -and
        ([string]$_.ActiveDirectoryRights -match $managing -or [string]$_.ActiveDirectoryRights -match 'WriteProperty') -and
        [string]$_.IdentityReference -notin $Standard
    } | Group-Object { [string]$_.IdentityReference } | ForEach-Object {
        $rights = @($_.Group | ForEach-Object { ([string]$_.ActiveDirectoryRights -split ',\s*') } |
            Where-Object { $_ -match "^($managing|WriteProperty)$" } | Sort-Object -Unique)
        [pscustomobject]@{ Sid = $_.Name; Rights = ($rights -join ', '); Inherited = @($_.Group | Where-Object { -not $_.IsInherited }).Count -eq 0 }
    })
}

# The ADSI adapter of PowerShell swallows a failed bind (wrong credentials, DC not reachable) and returns $null for
# every property, which then shows as "Cannot index into a null array". LDAP entries are bound here, so the real error is thrown.
function Connect-AuditDirectoryEntry($Entry, [string]$Path) {
    if ($Path -notlike 'LDAP://*') { return $Entry }
    try {
        if ($Path -match '/RootDSE$') { $Entry.PSBase.RefreshCache() } else { $Entry.PSBase.RefreshCache([string[]]@('objectClass')) }
    }
    catch {
        $failure = $_.Exception
        while ($failure.InnerException) { $failure = $failure.InnerException }
        try { $Entry.PSBase.Dispose() } catch { }
        throw "LDAP connection failed: $Path`: $(([string]$failure.Message).Trim())"
    }
    $Entry
}

# "user@DOMAIN" with a NetBIOS domain (no dot) is not a UPN for an ADSI bind: WinRM accepts it, LDAP answers
# "unknown user name or bad password". The same account as "DOMAIN\user" binds. Other names are kept as they are.
function Get-AuditBindUser([string]$UserName) {
    if ($UserName -match '^([^@\\]+)@([^@.\\]+)$') { return "$($Matches[2])\$($Matches[1])" }
    $UserName
}

function Get-AuditDirectoryEntry([string]$Path) {
    $entry = if ($Credential) { New-Object DirectoryServices.DirectoryEntry($Path, (Get-AuditBindUser $Credential.UserName), $Credential.GetNetworkCredential().Password) }
        else { New-Object DirectoryServices.DirectoryEntry($Path) }
    Connect-AuditDirectoryEntry $entry $Path
}

function Resolve-AuditSid([string]$Sid) {
    try { return ([Security.Principal.SecurityIdentifier]$Sid).Translate([Security.Principal.NTAccount]).Value } catch { return $Sid }
}

function Write-AuditRemoteManagement($Target, [string]$Source, $Setting, [bool]$PublicAddress) {
    # RPC protocols of the DNS management interface: 0x1 TCP, 0x2 named pipes, 0x4 LPC (local; the WMI/CIM provider
    # used by PowerShell and this snap-in runs on the server and needs only LPC).
    if ($Setting -and $null -ne $Setting.RpcProtocol) {
        $rpc = [int]$Setting.RpcProtocol
        $names = @(@{ 1 = 'TCP'; 2 = 'Named pipes'; 4 = 'LPC' }.GetEnumerator() | Sort-Object Key | Where-Object { $rpc -band $_.Key } | ForEach-Object Value)
        $text = "RPC protocols: $(if ($names.Count) { $names -join ', ' } else { '-' }) ($rpc)"
        if ($rpc -eq 0) { New-DnsAuditFinding 'Information' 'DNS management over RPC' $Source "$text`nRemote management over RPC is turned off." }
        elseif ($PublicAddress -and ($rpc -band 1)) {
            New-DnsAuditFinding 'Review' 'DNS management over RPC on a server with a public address' $Source (
                "$text`nBlock TCP 135 and the dynamic RPC ports at the firewall. If the server is managed only through WinRM and PowerShell, RPC over TCP is not needed (RpcProtocol 4).")
        }
        elseif ($rpc -band 2) { New-DnsAuditFinding 'Review' 'DNS management over RPC' $Source "$text`nNamed pipes (SMB) are not needed by current management tools. Recommended RpcProtocol 5 (TCP and LPC, Windows default)." }
        else { New-DnsAuditFinding 'Information' 'DNS management over RPC' $Source $text }
    }

    # ServerLevelPluginDll: read the registry through CIM (StdRegProv), no PowerShell remoting needed
    try {
        $registry = @{ Namespace = 'root/default'; ClassName = 'StdRegProv'; MethodName = 'GetStringValue'; ErrorAction = 'Stop'
            Arguments = @{ hDefKey = [uint32]2147483650; sSubKeyName = 'SYSTEM\CurrentControlSet\Services\DNS\Parameters'; sValueName = 'ServerLevelPluginDll' } }
        if ($Target.CimSession) { $registry.CimSession = $Target.CimSession } elseif ($Computer) { $registry.ComputerName = $Computer }
        $read = Invoke-CimMethod @registry
        # 0: value read, 1: no such value; anything else (2: no DNS Parameters key) means the registry was not read
        if ([int]$read.ReturnValue -notin @(0, 1)) { throw "Registry read failed (code $([int]$read.ReturnValue))." }
        $plugin = [string]$read.sValue
        if ($plugin) {
            New-DnsAuditFinding 'Critical' 'DNS server plug-in DLL is configured' $Source (
                "ServerLevelPluginDll: $plugin`nThe DNS service loads this DLL as SYSTEM. Unless it is a known product, treat it as a compromise: remove the value and restart the DNS service.")
        }
        else { New-DnsAuditFinding 'Information' 'DNS server plug-in DLL' $Source 'ServerLevelPluginDll is not set.' }
    }
    catch { New-DnsAuditFinding 'Not verified' 'DNS server plug-in DLL' $Source $_.Exception.Message }

    $fqdn = [string]$Setting.ComputerName
    $domain = if ($fqdn.Contains('.')) { $fqdn.Substring($fqdn.IndexOf('.') + 1) } else { '' }
    if (-not $Setting.DsAvailable -or -not $domain) {
        # Not AD-integrated: the server is managed by its local Administrators
        try {
            # The group name is localized (Administrators, Администраторы...): find it by the well-known SID.
            $groupHost = if ($fqdn) { $fqdn } else { $Source }
            $lookup = @{ ClassName = 'Win32_Group'; Filter = "LocalAccount=True AND SID='S-1-5-32-544'"; ErrorAction = 'Stop' }
            if ($Target.CimSession) { $lookup.CimSession = $Target.CimSession } elseif ($Computer) { $lookup.ComputerName = $Computer }
            $groupName = [string](@(Get-CimInstance @lookup) | Select-Object -First 1 -ExpandProperty Name)
            if (-not $groupName) { $groupName = 'Administrators' }
            $group = Get-AuditDirectoryEntry "WinNT://$groupHost/$groupName,group"
            $members = @($group.Invoke('Members') | ForEach-Object { ([string]$_.GetType().InvokeMember('AdsPath', 'GetProperty', $null, $_, $null)) -replace '^WinNT://', '' -replace '/', '\' })
            New-DnsAuditFinding 'Information' 'DNS server is managed by local administrators' $Source ('Administrators: ' + ($members -join ', '))
        }
        catch { New-DnsAuditFinding 'Not verified' 'DNS server is managed by local administrators' $Source $_.Exception.Message }
        return
    }
    try {
        $rootDse = Get-AuditDirectoryEntry "LDAP://$domain/RootDSE"
        $naming = [string]$rootDse.Properties['defaultNamingContext'].Value
        $domainSid = (New-Object Security.Principal.SecurityIdentifier([byte[]](Get-AuditDirectoryEntry "LDAP://$domain/$naming").Properties['objectSid'].Value, 0)).Value
        $searcher = New-Object DirectoryServices.DirectorySearcher((Get-AuditDirectoryEntry "LDAP://$domain/$naming"), '(&(objectCategory=group)(sAMAccountName=DnsAdmins))', [string[]]@('distinguishedName', 'objectSid'))
        $dnsAdmins = $searcher.FindOne()
        $standard = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-9', 'S-1-3-0', 'S-1-5-10', "$domainSid-512", "$domainSid-516", "$domainSid-519")
        if ($dnsAdmins) {
            $standard += (New-Object Security.Principal.SecurityIdentifier([byte[]]$dnsAdmins.Properties['objectsid'][0], 0)).Value
            $dn = [string]$dnsAdmins.Properties['distinguishedname'][0]
            $nested = New-Object DirectoryServices.DirectorySearcher((Get-AuditDirectoryEntry "LDAP://$domain/$naming"), "(memberOf:1.2.840.113556.1.4.1941:=$dn)", [string[]]@('sAMAccountName', 'objectClass'))
            $nested.PageSize = 500
            $members = @($nested.FindAll() | ForEach-Object { [string]$_.Properties['samaccountname'][0] } | Sort-Object)
            if ($members.Count) {
                New-DnsAuditFinding 'Review' 'DnsAdmins group has members' $Source (
                    "Members (with nested groups): $($members -join ', ')`nMembers of DnsAdmins can make the DNS service on domain controllers run their code as SYSTEM. Keep the group empty or treat its members as domain administrators.")
            }
            else { New-DnsAuditFinding 'Information' 'DnsAdmins group' $Source 'The group has no members.' }
        }
        $container = New-Object DirectoryServices.DirectorySearcher((Get-AuditDirectoryEntry "LDAP://$domain/CN=MicrosoftDNS,CN=System,$naming"), '(objectClass=*)', [string[]]@('nTSecurityDescriptor'), 'Base')
        $container.SecurityMasks = [DirectoryServices.SecurityMasks]::Dacl
        $descriptor = New-Object DirectoryServices.ActiveDirectorySecurity
        $found = $container.FindOne()
        if (-not $found -or -not $found.Properties['ntsecuritydescriptor'].Count) { throw "The permissions of CN=MicrosoftDNS,CN=System,$naming could not be read." }
        $descriptor.SetSecurityDescriptorBinaryForm([byte[]]$found.Properties['ntsecuritydescriptor'][0])
        $extra = @(Get-AuditManagementAces $descriptor.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) $standard)
        if ($extra.Count) {
            $lines = @($extra | ForEach-Object { "$(Resolve-AuditSid $_.Sid): $($_.Rights)$(if ($_.Inherited) { ' (inherited)' })" } | Sort-Object)
            New-DnsAuditFinding 'Warning' 'Non-standard principals can manage the DNS server' $Source (
                ($lines + 'Rights on CN=MicrosoftDNS,CN=System let these principals manage the DNS server and load a plug-in DLL as SYSTEM on domain controllers. Inherited rights come from the domain root (often from Exchange setup).') -join "`n")
        }
        else { New-DnsAuditFinding 'Information' 'DNS server management rights' $Source 'Only the standard groups can manage the DNS server.' }
    }
    catch { New-DnsAuditFinding 'Not verified' 'DNS server management rights' $Source $_.Exception.Message }
}

# BindSecondaries (the "Enable BIND secondaries" box): True makes the server send zone transfers to non-Microsoft
# secondaries one record per message, for BIND older than 4.9.4 (1996). Modern BIND, NSD, Knot and PowerDNS accept the
# fast format (many records per message); the slow format only makes transfers longer. $Transfers: zones that allow
# transfers. Returns Severity, Check, Details.
function Get-AuditBindSecondariesFinding($Setting, [string[]]$Transfers) {
    if (-not [bool]$Setting.BindSecondaries) {
        return [pscustomobject]@{ Severity = 'Information'; Check = 'BIND secondaries'; Details = 'Off. Zone transfers use the fast format (many records per message).' }
    }
    $lines = @('On. Zone transfers to non-Microsoft servers send one record per message. This is needed only for BIND older than 4.9.4 (1996); modern servers accept the fast format. Transfers of large and signed zones take many more packets and longer. Turn it off on the DNS server settings page (BIND secondaries False).')
    if ($Transfers.Count) { $lines += 'Zones that allow transfers: ' + ($Transfers -join ', ') }
    $severity = if ($Transfers.Count) { 'Review' } else { 'Information' }
    [pscustomobject]@{ Severity = $severity; Check = 'BIND secondaries'; Details = ($lines -join "`n") }
}

# Zone transfer timeouts (MS-DNSP 3.1.1.1.1). XfrConnectTimeout: seconds to wait for the TCP connection to the
# primary during a transfer; default 30, should be 5-120, 0 means the default. XfrThrottleMultiplier: after a
# transfer the zone refuses new transfers for (duration of the transfer x multiplier), at most 10 minutes;
# default 10, should be 0-100, 0 turns the throttling off. Returns Connect, Throttle and the problem texts.
function Get-AuditTransferTimeoutState($Setting) {
    $connect = [int]$Setting.XfrConnectTimeout
    if ($connect -eq 0) { $connect = 30 }
    $throttle = [int]$Setting.XfrThrottleMultiplier
    $connectProblem = if ($connect -lt 5) { 'Too short. A primary behind a slow or busy link is treated as unreachable, transfers fail and secondary zones may expire.' }
        elseif ($connect -gt 120) { 'Too long. An unreachable primary blocks the transfer for minutes before the next primary is tried.' }
    $throttleProblem = if ($throttle -eq 0) { 'Throttling is off. Repeated transfer requests are served immediately, a client can load the server with full transfers of large zones.' }
        elseif ($throttle -gt 100) { 'Above 100. After a transfer the zone refuses new transfers for a long time (up to 10 minutes), secondaries lag behind.' }
    [pscustomobject]@{ Connect = $connect; Throttle = $throttle; ConnectProblem = $connectProblem; ThrottleProblem = $throttleProblem }
}

# Record types excluded from dynamic updates (UpdateOptions, MS-DNSP 3.1.1.1.1), server-wide. Non-secure updates:
# 0x1 SOA, 0x2 NS at the zone root, 0x4 delegation NS, 0x8 address records of the DNS server's own host name;
# secure updates: 0x100, 0x200, 0x400, 0x800 the same. Default 0x30F leaves secure updates free to create
# delegations (NS below the root). 0x800 is not recommended: it also blocks the DC from registering its own address.
$script:AuditUpdateOptionBits = @{ 1 = 'SOA'; 2 = 'NS at the zone root'; 4 = 'Delegation NS'; 8 = 'Address of the DNS server itself' }
$script:AuditRecommendedUpdateOptions = 0x70F
function Get-AuditUpdateOptionsFinding($Options, $Zones) {
    $value = [uint32]$Options
    $nonsecure = @($Zones | Where-Object DynamicUpdate -eq 'NonsecureAndSecure' | ForEach-Object Zone)
    $secure = @($Zones | Where-Object DynamicUpdate -eq 'Secure' | ForEach-Object Zone)
    $openNonsecure = @(1, 2, 4, 8 | Where-Object { -not ($value -band $_) })
    $openSecure = @(1, 2, 4, 8 | Where-Object { -not ($value -band ($_ -shl 8)) })
    # Fixed texts one per line so that each line is translated as a whole
    $names = { param($bits) if ($bits.Count) { $bits | ForEach-Object { $script:AuditUpdateOptionBits[[int]$_] } } else { 'No record types' } }
    $lines = @(('Update options: 0x{0:X8}' -f $value), "Zones with non-secure updates: $($nonsecure.Count)", "Zones with secure updates: $($secure.Count)")
    $lines += 'Allowed in non-secure updates'
    $lines += @(& $names $openNonsecure)
    $lines += 'Allowed in secure updates'
    $lines += @(& $names $openSecure)
    $severity = 'Information'
    if ($nonsecure.Count -and @($openNonsecure | Where-Object { $_ -in 1, 2, 4 }).Count) {
        $severity = 'Warning'
        $lines += 'Anyone who can send an unauthenticated update can replace the SOA or name servers of these zones or delegate a subdomain to own servers.'
    }
    elseif ($nonsecure.Count -and $openNonsecure -contains 8) {
        $severity = 'Review'
        $lines += 'An unauthenticated update can replace the address of the DNS server itself.'
    }
    if ($secure.Count -and @($openSecure | Where-Object { $_ -in 1, 2, 4 }).Count) {
        if ($severity -eq 'Information') { $severity = 'Review' }
        $lines += 'Any computer or user with update rights in a secure zone can change the SOA or name servers or create a delegation (NS records below the zone root) and redirect a whole subdomain.'
    }
    if ($severity -ne 'Information') {
        $lines += ('Recommended value: 0x{0:X8}' -f $script:AuditRecommendedUpdateOptions)
        $lines += 'It excludes SOA, root NS and delegation NS from all updates and the server address from non-secure ones. Delegations are created by administrators, not by dynamic update.'
    }
    [pscustomobject]@{ Severity = $severity; Check = 'Record types in dynamic updates'; Details = ($lines -join "`n") }
}

# Netmask ordering mask (LocalNetPriorityMask): set bits are the host part ignored when comparing a client address
# with record addresses; default 0xFF = /24. Returns the prefix length or $null for a non-contiguous mask.
function ConvertTo-AuditNetmaskPrefix($Mask) {
    $value = [uint32]$Mask
    for ($bits = 0; $bits -le 32; $bits++) {
        if ([uint64]$value -eq ([uint64]1 -shl $bits) - 1) { return 32 - $bits }
    }
    $null
}

function ConvertFrom-AuditNetmaskPrefix([int]$Prefix) { [uint32](([uint64]1 -shl (32 - $Prefix)) - 1) }

# Round robin rotates the addresses of a name between answers; netmask ordering (LocalNetPriority) first puts the
# addresses from the client's own subnet (by LocalNetPriorityMask), the rest are rotated. DoNotRoundRobinTypes
# (registry only) lists record types that are never rotated. Returns Severity, Check, Details.
function Get-AuditAddressOrderingFindings($Setting, [string]$NoRoundRobinTypes, [bool]$Recursion) {
    $types = @($NoRoundRobinTypes -split '[\s,;]+' | Where-Object { $_ } | ForEach-Object { $_.ToUpperInvariant() })
    $lines = @("Round robin: $([bool]$Setting.RoundRobin)")
    if ($types.Count) { $lines += 'Types not rotated: ' + ($types -join ', ') }
    $severity = 'Information'
    if (-not [bool]$Setting.RoundRobin) {
        $severity = 'Review'
        $lines += 'Round robin is off. Names with several addresses are always answered in the same order, so the first address takes the load (domain controllers, apex of AD zones, clusters).'
    }
    elseif (@($types | Where-Object { $_ -in @('A', 'AAAA') }).Count) {
        $severity = 'Review'
        $lines += 'Addresses (A or AAAA) are excluded from round robin, the first address takes the load. Clear DoNotRoundRobinTypes unless this is intended.'
    }
    [pscustomobject]@{ Severity = $severity; Check = 'Round robin'; Details = ($lines -join "`n") }

    $mask = [uint32]$Setting.LocalNetPriorityMask
    $prefix = ConvertTo-AuditNetmaskPrefix $mask
    $lines = @("Netmask ordering: $([bool]$Setting.LocalNetPriority)", ('Mask: {0} (0x{1:X8})' -f $(if ($null -ne $prefix) { "/$prefix" } else { 'non-contiguous' }), $mask))
    $severity = 'Information'
    if ([bool]$Setting.LocalNetPriority) {
        if ($null -eq $prefix) { $severity = 'Review'; $lines += 'The mask is not a contiguous host part. Set it by prefix length, for example /24 (0x000000FF) or /16 (0x0000FFFF).' }
        elseif ($prefix -lt 8) { $severity = 'Review'; $lines += 'The prefix is shorter than /8. Almost every address counts as local, netmask ordering has no effect.' }
    }
    elseif ($Recursion) {
        $severity = 'Review'
        $lines += 'Netmask ordering is off on a server for clients. A client may get the address of a remote site first when a name has addresses in several sites.'
    }
    [pscustomobject]@{ Severity = $severity; Check = 'Netmask ordering'; Details = ($lines -join "`n") }
}

# Name checking (NameCheckFlag): 0 Strict RFC (ANSI, RFC 952/1123 letters, digits, hyphen), 1 Non RFC (ANSI, plus
# underscore), 2 Multibyte (UTF-8, RFC 2181, Windows default), 3 All names (no check). Names with an underscore are
# common (AD SRV records _ldap._tcp, DKIM _domainkey, DMARC _dmarc, ACME _acme-challenge), so Strict RFC breaks them.
# An authoritative-only server can use Non RFC; a caching server for clients Multibyte. Length limits (63 bytes per
# label, 255 in total) always apply. Returns Severity, Check, Details.
$script:AuditNameCheckModes = @('Strict RFC (ANSI)', 'Non RFC (ANSI)', 'Multibyte (UTF8)', 'All names')
function Get-AuditNameCheckingFinding($Flag, [bool]$Recursion, [bool]$AdZones) {
    $value = [int]$Flag
    $mode = if ($value -ge 0 -and $value -lt 4) { $script:AuditNameCheckModes[$value] } else { "Unknown ($value)" }
    $lines = @("Name checking: $mode")
    $severity = 'Information'
    switch ($value) {
        0 {
            $severity = if ($AdZones) { 'Warning' } else { 'Review' }
            $lines += 'Names with an underscore are rejected. This breaks Active Directory SRV records (_ldap._tcp) and DKIM, DMARC and ACME records (_domainkey, _dmarc, _acme-challenge). Use Non RFC (ANSI) or Multibyte (UTF8).'
        }
        1 { if ($Recursion) { $lines += 'Clients that query names in UTF-8 get errors. For a caching server Multibyte (UTF8) is usually used.' } }
        2 { if (-not $Recursion) { $lines += 'The server answers only for its own zones. If the zones have no names in national alphabets, Non RFC (ANSI) is enough and rejects malformed queries.' } }
        3 {
            $severity = 'Review'
            $lines += 'Name checking is off. The server processes any query string, including malformed names. Use Multibyte (UTF8), or Non RFC (ANSI) on an authoritative-only server.'
        }
        default { $severity = 'Review'; $lines += 'Valid values are 0-3.' }
    }
    [pscustomobject]@{ Severity = $severity; Check = 'Name checking'; Details = ($lines -join "`n") }
}

# Zone size in transfers. Windows DNS has no limit on the size of a transferred zone (no analog of BIND max-records
# or Knot zone-max-size): a secondary zone accepts whatever its primary sends. $Zones: Zone, Type, Masters, Records
# (-1 = not counted) for secondary zones and primary zones that allow transfers. Returns Severity, Check, Object, Details.
$script:AuditLargeZoneRecords = 50000
function Get-AuditZoneSizeFindings($Zones, [int]$Skipped = 0) {
    $counted = @($Zones | Where-Object { $_.Records -ge 0 } | Sort-Object Records -Descending)
    $lines = @('Windows DNS does not limit the size of a zone in transfers. A secondary zone accepts any number of records from its primary.')
    if ($counted.Count) { $lines += 'Records in the largest zones' }
    $lines += @($counted | Select-Object -First 10 | ForEach-Object { "$($_.Zone): $($_.Records)" })
    if ($Skipped) { $lines += "Zones not counted: $Skipped" }
    [pscustomobject]@{ Severity = 'Information'; Check = 'Zone size in transfers'; Object = ''; Details = ($lines -join "`n") }
    foreach ($zoneItem in $Zones) {
        $external = @($zoneItem.Masters | Where-Object { $_ -and (Test-AuditPublicAddress $_) })
        if ($zoneItem.Type -eq 'Secondary' -and $external.Count) {
            [pscustomobject]@{ Severity = 'Review'; Check = 'Secondary zone from an external primary'; Object = $zoneItem.Zone; Details = (@(
                "Primary servers: $($external -join ', ')"; if ($zoneItem.Records -ge 0) { "Records: $($zoneItem.Records)" }
                'The zone content and size are controlled outside your network. A faulty or compromised primary can fill memory and disk of this server, Windows DNS cannot limit it. Keep only trusted primaries and watch the zone size.') -join "`n") }
        }
        if ($zoneItem.Records -gt $script:AuditLargeZoneRecords) {
            [pscustomobject]@{ Severity = 'Review'; Check = 'Large zone in transfers'; Object = $zoneItem.Zone; Details = (@(
                "Records: $($zoneItem.Records)", "Type: $($zoneItem.Type)",
                'Every full transfer (AXFR) of this zone loads the servers and the network. Make sure secondaries use IXFR and transfers go only to known servers.') -join "`n") }
        }
    }
}

function Write-AuditZoneSize($Target, [string]$Source, [int]$Limit = 300) {
    try {
        $zones = @(Get-DnsServerZone @Target -ErrorAction Stop | Where-Object {
            -not $_.IsAutoCreated -and ($_.ZoneType -eq 'Secondary' -or ($_.ZoneType -eq 'Primary' -and $_.SecureSecondaries -ne 'NoTransfer')) } | Sort-Object ZoneName)
        $rows = @(for ($i = 0; $i -lt $zones.Count; $i++) {
            $zoneItem = $zones[$i]
            $records = -1
            if ($i -lt $Limit) { try { $records = @(Get-DnsServerResourceRecord @Target -ZoneName $zoneItem.ZoneName -ErrorAction Stop).Count } catch { } }
            [pscustomobject]@{ Zone = $zoneItem.ZoneName; Type = [string]$zoneItem.ZoneType; Masters = @($zoneItem.MasterServers | ForEach-Object { [string]$_ }); Records = $records }
        })
        foreach ($finding in (Get-AuditZoneSizeFindings $rows ([math]::Max(0, $zones.Count - $Limit)))) {
            New-DnsAuditFinding $finding.Severity $finding.Check $(if ($finding.Object) { $finding.Object } else { $Source }) $finding.Details
        }
    }
    catch { New-DnsAuditFinding 'Not verified' 'Zone size in transfers' $Source $_.Exception.Message }
}

function Get-AuditTransferTimeoutFinding($Setting) {
    $state = Get-AuditTransferTimeoutState $Setting
    $lines = @("Connect timeout (seconds): $($state.Connect)", "Throttle multiplier: $($state.Throttle)")
    $lines += @($state.ConnectProblem, $state.ThrottleProblem | Where-Object { $_ })
    $severity = if ($state.ConnectProblem -or $state.ThrottleProblem) { 'Review' } else { 'Information' }
    [pscustomobject]@{ Severity = $severity; Check = 'Zone transfer timeouts'; Details = ($lines -join "`n") }
}

# EDNS0 (RFC 6891): EnableReception - answer EDNS queries of clients (larger UDP answers, DNSSEC records by the DO bit);
# EnableProbes - send EDNS to other servers when resolving; CacheTimeout - how long a server that did not understand
# EDNS is queried without it (default 15 minutes). MaximumUdpPacketSize is the advertised EDNS buffer.
function Get-AuditEdnsFinding($Edns, [int]$UdpSize, [bool]$Recursion, [bool]$Signed, [bool]$Validation) {
    $timeout = [int]([timespan]$Edns.CacheTimeout).TotalSeconds
    $lines = @("EDNS reception: $([bool]$Edns.EnableReception)", "EDNS probes: $([bool]$Edns.EnableProbes)",
        "EDNS cache timeout (seconds): $timeout", "Maximum UDP packet size (bytes): $UdpSize")
    $levels = @('Information')
    if (-not [bool]$Edns.EnableReception) {
        $levels += $(if ($Signed) { 'Warning' } else { 'Review' })
        $lines += 'EDNS queries of clients are not accepted. Answers over UDP are limited to 512 bytes, larger ones are truncated and repeated over TCP, and clients do not get DNSSEC records.'
    }
    if ($Recursion -and -not [bool]$Edns.EnableProbes) {
        $levels += $(if ($Validation) { 'Warning' } else { 'Review' })
        $lines += 'The server does not use EDNS when resolving names. It does not get DNSSEC records from other servers, so validation fails, and large answers come truncated and are repeated over TCP.'
    }
    if ($timeout -gt 86400) {
        $levels += 'Review'
        $lines += 'A server that once did not answer an EDNS query is queried without EDNS for more than a day. Recommended 900 seconds (Windows default).'
    }
    if ($UdpSize -le 512) {
        $levels += 'Review'
        $lines += 'The UDP buffer is 512 bytes or less, EDNS gives no larger answers. Recommended 1232.'
    }
    $severity = if ($levels -contains 'Warning') { 'Warning' } elseif ($levels -contains 'Review') { 'Review' } else { 'Information' }
    [pscustomobject]@{ Severity = $severity; Check = 'EDNS0'; Details = ($lines -join "`n") }
}

# Size of DNS answers. AddressAnswerLimit caps the A/AAAA records in one answer (0 = all, otherwise 5-28; round robin
# rotates which ones are returned). MaximumUdpPacketSize is the EDNS UDP size: larger answers fragment, and on the
# internet 1232 bytes is the safe size (DNS Flag Day 2020) that also limits amplification. MaxResourceRecordsInNonSecureUpdate
# caps records per unauthenticated update; TcpReceivePacketSize 0xFF00 is the CVE-2020-1350 (SIGRed) workaround.
# $Sets: Name, Count, Bytes of the largest address sets. Returns Severity, Check, Details.
function Get-AuditResponseSizeFindings($Setting, [bool]$Exposed, $Sets) {
    $limit = [int]$Setting.AddressAnswerLimit
    $udp = [int]$Setting.MaximumUdpPacketSize
    $largest = @($Sets | Sort-Object Count -Descending | Select-Object -First 5)
    $lines = @("Address answer limit: $(if ($limit) { $limit } else { 'unlimited (0)' })")
    if ($largest.Count) { $lines += 'Largest address answers (addresses / approximate bytes)' }
    $lines += @($largest | ForEach-Object { "$($_.Name): $($_.Count) / ~$($_.Bytes) B" })
    $severity = 'Information'
    $top = $largest | Select-Object -First 1
    if ($limit -ne 0 -and ($limit -lt 5 -or $limit -gt 28)) {
        $severity = 'Review'; $lines += 'Valid values are 0 (no limit) or 5-28.'
    }
    elseif ($limit -eq 0 -and $top -and $top.Count -gt 28) {
        $severity = 'Review'; $lines += 'More than 28 addresses in one answer: the answer is large and some old clients mishandle it. Consider AddressAnswerLimit (5-28): round robin still spreads clients over all addresses.'
    }
    elseif ($limit -gt 0 -and $top -and $top.Count -gt $limit) {
        $lines += 'Clients get only part of the addresses of these names; round robin rotates them.'
    }
    if ($top -and $top.Bytes -gt $udp) { $lines += 'The largest answer does not fit into one UDP response: clients retry over TCP.' }
    [pscustomobject]@{ Severity = $severity; Check = 'Records in one answer'; Details = ($lines -join "`n") }

    $udpDetails = "Maximum UDP packet size (bytes): $udp"
    if ($Exposed -and $udp -gt 1232) {
        [pscustomobject]@{ Severity = 'Review'; Check = 'Large UDP answers on an internet-facing server'; Details = (
            "$udpDetails`nAnswers above 1232 bytes are fragmented on the internet and raise the amplification factor. Recommended value 1232 (DNS Flag Day 2020); larger answers go over TCP.") }
    }
    else { [pscustomobject]@{ Severity = 'Information'; Check = 'UDP answer size'; Details = $udpDetails } }

    $update = [int]$Setting.MaxResourceRecordsInNonSecureUpdate
    if ($update -gt 30) {
        [pscustomobject]@{ Severity = 'Review'; Check = 'Unauthenticated updates may change many records'; Details = (
            "Records per unauthenticated update: $update`nOne unauthenticated update can add or replace this many records. Recommended value 30 (Windows default).") }
    }
    $tcp = [int]$Setting.TcpReceivePacketSize
    if ($tcp -eq 0xFF00) {
        [pscustomobject]@{ Severity = 'Information'; Check = 'TCP receive packet size'; Details = "Value: $tcp`nThe CVE-2020-1350 (SIGRed) workaround is set. It is not needed on patched servers and only limits large TCP answers." }
    }
}

# Largest A/AAAA sets of the names where all domain controllers register: zone apex, DomainDnsZones, ForestDnsZones, gc._msdcs.
function Get-AuditAddressSets($Target, [int]$ZoneLimit = 40) {
    $zones = @(Get-DnsServerZone @Target | Where-Object {
        -not $_.IsAutoCreated -and -not $_.IsReverseLookupZone -and $_.ZoneType -in @('Primary', 'Secondary') -and $_.ZoneName -ne 'TrustAnchors'
    } | Select-Object -First $ZoneLimit)
    foreach ($zoneItem in $zones) {
        $names = if ($zoneItem.ZoneName -like '_msdcs.*') { @('gc') } else { @('@', 'DomainDnsZones', 'ForestDnsZones') }
        foreach ($name in $names) {
            $owner = if ($name -eq '@') { $zoneItem.ZoneName } else { "$name.$($zoneItem.ZoneName)" }
            $groups = @(Get-DnsServerResourceRecord @Target -ZoneName $zoneItem.ZoneName -Name $name -Node -ErrorAction SilentlyContinue |
                Where-Object { [string]$_.RecordType -in @('A', 'AAAA') } | Group-Object { [string]$_.RecordType })
            foreach ($group in $groups) {
                if ($group.Count -lt 2) { continue }
                # header 12 + question + EDNS OPT 11 + per record: compressed name 2, type/class/ttl/length 10, data 4 or 16
                $perRecord = if ($group.Name -eq 'A') { 16 } else { 28 }
                [pscustomobject]@{ Name = "$owner ($($group.Name))"; Count = $group.Count; Bytes = 12 + $owner.Length + 6 + 11 + $perRecord * $group.Count }
            }
        }
    }
}

# Interface names that usually mark service networks where clients do not send DNS queries.
$script:AuditServiceNetworkPattern = 'iscsi|storage|\bsan\b|backup|heartbeat|cluster|csv|live ?migration|vmotion|replica|\brepl|sync|\bmgmt\b|management|\bilo\b|idrac|\bbmc\b'

# Binding of the DNS service to network interfaces. $Listening: addresses the DNS service listens on (Get-DnsServerSetting
# ListeningIPAddress; equal to all addresses when not restricted); $All: addresses of the server (AllIPAddress);
# $Interfaces: address -> interface alias; $Registered: A/AAAA of the server name as clients resolve it.
# Returns objects with Severity, Check and Details.
function Get-AuditListeningFindings([string[]]$Listening, [string[]]$All, [hashtable]$Interfaces, [string[]]$Registered) {
    $normalize = { param($list) @($list | ForEach-Object { $ip = $null; if ([ipaddress]::TryParse(([string]$_).Trim(), [ref]$ip)) { $ip.ToString() } } | Sort-Object -Unique) }
    $listen = & $normalize $Listening
    $server = & $normalize $All
    if (-not $Interfaces) { $Interfaces = @{} }
    $describe = { param($address) if ($Interfaces.ContainsKey($address)) { "$address ($($Interfaces[$address]))" } else { $address } }
    $usable = { param($address) $ip = [ipaddress]$address; -not ([ipaddress]::IsLoopback($ip) -or $ip.IsIPv6LinkLocal) }
    $serverUsable = @($server | Where-Object { & $usable $_ })
    $listenUsable = @($listen | Where-Object { & $usable $_ })
    $restricted = $listen.Count -gt 0 -and @($server | Where-Object { $_ -notin $listen -and (& $usable $_) }).Count -gt 0
    $label = if ($restricted) { 'Listening addresses' } else { 'Listening on all addresses' }
    [pscustomobject]@{ Severity = 'Information'; Check = 'DNS server listening addresses'; Details = ("${label}: " + (($listenUsable | ForEach-Object { & $describe $_ }) -join ', ')) }

    $missing = @($listen | Where-Object { $server.Count -and $_ -notin $server -and (& $usable $_) })
    if ($missing.Count) {
        [pscustomobject]@{ Severity = 'Warning'; Check = 'Listening address is not configured on the server'; Details = (
            "Addresses: $($missing -join ', ')`nThe address list was not updated after the server address changed. Remove these addresses from the DNS server interfaces.") }
    }
    $service = @($listenUsable | Where-Object { $Interfaces.ContainsKey($_) -and $Interfaces[$_] -match $script:AuditServiceNetworkPattern })
    $apipa = @($listenUsable | Where-Object { $_ -like '169.254.*' })
    if ($service.Count -or $apipa.Count) {
        [pscustomobject]@{ Severity = 'Review'; Check = 'DNS server listens on service network interfaces'; Details = (
            "Addresses: $((@($service) + @($apipa) | Sort-Object -Unique | ForEach-Object { & $describe $_ }) -join ', ')`nListen only on the addresses that clients use; exclude storage, backup, cluster and management networks.") }
    }
    elseif (-not $restricted -and $serverUsable.Count -gt 1) {
        [pscustomobject]@{ Severity = 'Review'; Check = 'DNS server listens on every address of a multi-homed server'; Details = (
            "Addresses: $(($serverUsable | ForEach-Object { & $describe $_ }) -join ', ')`nIf some of these networks are not meant for DNS clients, limit the DNS server interfaces to the client addresses.") }
    }
    $deaf = @(& $normalize $Registered | Where-Object { $_ -notin $listen -and $listen.Count })
    if ($deaf.Count) {
        [pscustomobject]@{ Severity = 'Warning'; Check = 'Server name resolves to an address where DNS does not listen'; Details = (
            "Addresses: $(($deaf | ForEach-Object { & $describe $_ }) -join ', ')`nClients that pick this address get no answer. Stop registering it in DNS (adapter setting or DNS server PublishAddresses) or let the DNS server listen on it.") }
    }
}

# Reads the listening data of the server and writes the findings.
function Write-AuditListening($Target, [string]$Source, $Setting) {
    $interfaces = @{}
    try {
        $netArgs = @{ ErrorAction = 'Stop' }
        if ($Target.CimSession) { $netArgs.CimSession = $Target.CimSession }
        elseif ($Computer) { $netArgs.CimSession = $Computer }
        foreach ($address in @(Get-NetIPAddress @netArgs)) {
            $ip = $null
            if ([ipaddress]::TryParse([string]$address.IPAddress, [ref]$ip)) { $interfaces[$ip.ToString()] = [string]$address.InterfaceAlias }
        }
    }
    catch { }
    $registered = @()
    $name = [string]$Setting.ComputerName
    if ($name) {
        $registered = @(Resolve-DnsName -Name $name -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue |
            Where-Object { $_.Type -in @('A', 'AAAA') } | ForEach-Object { [string]$_.IPAddress })
    }
    foreach ($finding in (Get-AuditListeningFindings @($Setting.ListeningIPAddress | ForEach-Object { [string]$_ }) @($Setting.AllIPAddress | ForEach-Object { [string]$_ }) $interfaces $registered)) {
        New-DnsAuditFinding $finding.Severity $finding.Check $Source $finding.Details
    }
}

# Response rate limiting against DNS amplification: a server reachable from the internet answers forged-source queries
# with replies much larger than the query (DNSSEC answers most of all) and so floods the victim. RRL limits identical
# responses per client subnet; TruncateRate sends TC so that real clients retry over TCP, LeakRate lets some answers through.
# $Exposed: confirmed reachable from the internet (public address, zones whose SOA matches the internet); $ExposedReason:
# the lines that say why. $LikelyReason: signs of a NAT-published authoritative server, which the audit cannot confirm.
# Returns Severity, Check and Details.
function Get-AuditRrlFinding($Rrl, $Exceptions, [bool]$Exposed, [string[]]$SignedZones, [string[]]$ExposedReason = @(), [string[]]$LikelyReason = @()) {
    $mode = [string]$Rrl.Mode
    $lines = @("Mode: $mode")
    if ($Exposed) { $lines += @($ExposedReason | Where-Object { $_ }) }
    $likely = -not $Exposed -and @($LikelyReason | Where-Object { $_ }).Count -gt 0
    if ($mode -ne 'Disable') {
        $lines += "Responses per second: $($Rrl.ResponsesPerSec)", "Errors per second: $($Rrl.ErrorsPerSec)", "Window (s): $($Rrl.WindowInSec)",
            "Leak rate: $($Rrl.LeakRate)", "Truncate rate: $($Rrl.TruncateRate)", "Client subnet prefix: /$($Rrl.IPv4PrefixLength), /$($Rrl.IPv6PrefixLength)"
        $names = @($Exceptions | Where-Object { $_ } | ForEach-Object { [string]$_.Name })
        $lines += 'Exceptions: ' + $(if ($names.Count) { $names -join ', ' } else { '-' })
    }
    if ($SignedZones.Count) { $lines += 'Signed zones: ' + ($SignedZones -join ', ') }
    $severity = 'Information'
    if ($Exposed) {
        switch ($mode) {
            'Disable' {
                $severity = 'Warning'
                $lines += 'The server is reachable from the internet and does not limit responses. It can be used to amplify DDoS attacks with forged-source queries.'
                if ($SignedZones.Count) { $lines += 'DNSSEC answers are large, which raises the amplification factor.' }
                $lines += 'Turn RRL on in LogOnly mode, check the DNS event log for a few days, then switch to Enable.'
            }
            'LogOnly' {
                $severity = 'Review'
                $lines += 'LogOnly only logs the responses that would be dropped. After checking the DNS event log switch to Enable.'
            }
            default {
                if ([int]$Rrl.TruncateRate -le 0) {
                    $severity = 'Review'
                    $lines += 'Truncate rate 0 means limited clients get no truncated answer and cannot retry over TCP. Recommended value 2.'
                }
                if ([int]$Rrl.ResponsesPerSec -gt 20) {
                    $severity = 'Review'
                    $lines += 'More than 20 identical responses per second are allowed, which limits amplification weakly. Recommended value 5.'
                }
            }
        }
    }
    elseif ($mode -eq 'Disable' -and $likely) {
        $severity = 'Review'
        $lines += 'Reachability from the internet is not confirmed.'
        $lines += @($LikelyReason | Where-Object { $_ })
        $lines += 'If the server is published on the internet (for example through NAT), turn RRL on: the audit sees only the addresses of the server itself.'
    }
    elseif ($mode -eq 'Disable') {
        $lines += 'Normal for an internal server that is not reachable from the internet (Windows default).'
        $lines += 'If the server is published on the internet (for example through NAT), turn RRL on: the audit sees only the addresses of the server itself.'
    }
    elseif (-not @($Exceptions | Where-Object { $_ }).Count) {
        $severity = 'Review'
        $lines += 'On an internal server RRL can throttle many clients of one subnet or a NAT address. Add internal subnets to the RRL exception list or turn RRL off.'
    }
    [pscustomobject]@{ Severity = $severity; Check = 'DNS response rate limiting'; Details = ($lines -join "`n") }
}

# Why a server counts as reachable from the internet. Confirmed: a public address, or public zones whose SOA matches the
# internet. Likely only: a server that resolves nothing for clients (recursion off), has no AD-integrated zones and hosts
# forward zones with names outside .lan/.local looks like an authoritative server published through NAT (example: ns3
# a branch DNS server, 10.0.0.53 behind 203.0.113.53), but a private zone such as corp.example.com looks the same, so this
# is not taken as exposure. Returns Confirmed and Likely reason lines.
function Get-AuditExposureReasons([string[]]$Addresses, [string[]]$PublicZones, $Zones, $RecursionEnabled) {
    $confirmed = @()
    $likely = @()
    $public = @($Addresses | Where-Object { Test-AuditPublicAddress $_ })
    $served = @($PublicZones | Where-Object { $_ })
    if ($public.Count) { $confirmed += "Public address: $($public -join ', ')" }
    if ($served.Count) { $confirmed += "Zones served on the internet: $($served -join ', ')" }
    if (-not $confirmed.Count -and $RecursionEnabled -eq $false -and -not @($Zones | Where-Object { $_.IsDsIntegrated }).Count) {
        $names = @($Zones | Where-Object { -not $_.IsAutoCreated -and [string]$_.ZoneType -in @('Primary', 'Secondary') -and -not $_.IsReverseLookupZone -and
            $_.ZoneName -ne 'TrustAnchors' -and -not (Test-AuditInternalZone $_.ZoneName) } | ForEach-Object ZoneName | Sort-Object)
        if ($names.Count) {
            $likely += 'Recursion is off, there are no AD-integrated zones and the server hosts zones with public-looking names: it may be an authoritative server published through NAT.'
            $likely += "Public zones: $((@($names | Select-Object -First 5)) -join ', ')$(if ($names.Count -gt 5) { " (+$($names.Count - 5))" })"
        }
    }
    [pscustomobject]@{ Confirmed = $confirmed; Likely = $likely }
}

# Global query block list: the server does not answer names whose first label is in the list, in any zone it hosts.
# wpad and isatap are there by default because a client that registers wpad.<domain> by dynamic update becomes the proxy
# of every browser with automatic proxy detection (WPAD hijacking). $Zones: Zone, ZoneType, DynamicUpdate of forward zones;
# $Records: Zone, Label, Type, Data, Dynamic of records at the blocked and default names. Returns Severity, Check, Details.
function Get-AuditBlockListFindings($Block, $Zones, $Records) {
    $names = @($Block.List | ForEach-Object { ([string]$_).ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique)
    $blocked = if ($Block.Enable) { $names } else { @() }
    $state = if ($Block.Enable) { 'Enabled' } else { 'Disabled' }
    $lines = @("State: $state", "Names: $(if ($names.Count) { $names -join ', ' } else { '-' })")
    $custom = @($names | Where-Object { $_ -notin @('wpad', 'isatap') })
    if ($custom.Count) { $lines += 'Added names: ' + ($custom -join ', ') }
    [pscustomobject]@{ Severity = 'Information'; Check = 'Global query block list'; Details = ($lines -join "`n") }

    $hidden = @($Records | Where-Object { $_.Label -in $blocked })
    if ($hidden.Count) {
        [pscustomobject]@{ Severity = 'Information'; Check = 'Records hidden by the global query block list'; Details = (
            (@($hidden | ForEach-Object { "$($_.Label).$($_.Zone): $($_.Type) $($_.Data)$(if ($_.Dynamic) { ' (dynamic)' })" }) +
                'The server does not answer these names. If a record is needed, remove the name from the block list.') -join "`n") }
    }
    foreach ($label in @('wpad', 'isatap')) {
        if ($label -in $blocked) { continue }
        $existing = @($Records | Where-Object Label -eq $label)
        $dynamic = @($existing | Where-Object Dynamic)
        $withRecord = @($existing | ForEach-Object Zone | Sort-Object -Unique)
        $open = @($Zones | Where-Object { $_.ZoneType -eq 'Primary' -and $_.DynamicUpdate -eq 'NonsecureAndSecure' -and $_.Zone -notin $withRecord } | ForEach-Object Zone)
        $secure = @($Zones | Where-Object { $_.ZoneType -eq 'Primary' -and $_.DynamicUpdate -eq 'Secure' -and $_.Zone -notin $withRecord } | ForEach-Object Zone)
        $risk = if ($label -eq 'wpad') { 'proxy auto-discovery of browsers (WPAD)' } else { 'IPv6 transition tunnels (ISATAP)' }
        if ($dynamic.Count) {
            [pscustomobject]@{ Severity = 'Warning'; Check = "$label is registered dynamically"; Details = (
                (@($dynamic | ForEach-Object { "$label.$($_.Zone): $($_.Type) $($_.Data)" }) +
                    "A client registered this name and receives the traffic of $risk. Check the address, delete the record and add $label to the block list.") -join "`n") }
        }
        if ($open.Count) {
            [pscustomobject]@{ Severity = $(if ($label -eq 'wpad') { 'Critical' } else { 'Warning' }); Check = "$label is not blocked and any client can register it"; Details = (
                "Zones with unauthenticated dynamic updates: $($open -join ', ')`nAdd $label to the global query block list or switch these zones to secure updates.") }
        }
        if ($secure.Count) {
            [pscustomobject]@{ Severity = 'Review'; Check = "$label is not blocked and domain computers can register it"; Details = (
                "Zones with secure dynamic updates: $($secure -join ', ')`nAdd $label to the global query block list unless the name is used deliberately.") }
        }
        $static = @($existing | Where-Object { -not $_.Dynamic })
        if ($static.Count -and -not $dynamic.Count) {
            [pscustomobject]@{ Severity = 'Information'; Check = "$label is used deliberately"; Details = (
                @($static | ForEach-Object { "$label.$($_.Zone): $($_.Type) $($_.Data)" }) -join "`n") }
        }
        elseif (-not $existing.Count -and -not $open.Count -and -not $secure.Count) {
            [pscustomobject]@{ Severity = 'Review'; Check = "$label is not in the global query block list"; Details = "No zone on this server accepts dynamic updates now, but $label should stay blocked (Windows default)." }
        }
    }
}

# Recursion timeouts (Get-DnsServerRecursion): how long the server waits for an upstream answer. Windows clients give up
# after about 10 s, so a server timeout above 15 s keeps answering after the client stopped waiting.
function Get-AuditRecursionTimeoutFinding($Recursion) {
    $timeout = [int]$Recursion.Timeout
    $retry = [int]$Recursion.RetryInterval
    $details = "Timeout (s): $timeout`nRetry interval (s): $retry`nAdditional timeout (s): $([int]$Recursion.AdditionalTimeout)"
    $severity = 'Information'
    if ($timeout -lt 2 -or $timeout -gt 15) { $severity = 'Review'; $details += "`nRecursion timeout outside 2-15 s. Recommended value 8 s (Windows default)." }
    if ($retry -ge $timeout -and $timeout -gt 0) { $severity = 'Review'; $details += "`nThe retry interval is not shorter than the timeout, so a lost query is not retried. Recommended value 3 s." }
    [pscustomobject]@{ Severity = $severity; Check = 'Recursion timeouts'; Details = $details }
}

# Forwarders: loops to the server itself, a single forwarder, a long timeout and test results from the server.
# $Tests: IPAddress, Result, RoundTripTime from Test-DnsServer run on the server.
function Get-AuditForwarderFindings($Forwarder, [string[]]$ServerAddresses, $Tests) {
    $addresses = @($Forwarder.IPAddress | ForEach-Object { [string]$_ } | Where-Object { $_ })
    if (-not $addresses.Count) { return }
    $self = @($addresses | Where-Object { $_ -in $ServerAddresses -or $_ -like '127.*' -or $_ -eq '::1' })
    if ($self.Count) {
        [pscustomobject]@{ Severity = 'Warning'; Check = 'Server forwards queries to itself'; Details = "Addresses: $($self -join ', ')`nRemove the server's own addresses from the forwarders: such queries loop until they time out." }
    }
    if ($addresses.Count -eq 1) {
        [pscustomobject]@{ Severity = 'Review'; Check = 'Only one forwarder'; Details = "Forwarder: $($addresses[0])`nIf it fails, recursive queries fail or fall back to root hints. Add a second forwarder of the same filtering level." }
    }
    if ([int]$Forwarder.Timeout -gt 5) {
        [pscustomobject]@{ Severity = 'Review'; Check = 'Forwarder timeout is long'; Details = "Timeout (s): $($Forwarder.Timeout)`nThe server waits this long before the next forwarder. Recommended value 3 s (Windows default)." }
    }
    $failed = @($Tests | Where-Object { [string]$_.Result -ne 'Success' })
    $ok = @($Tests | Where-Object { [string]$_.Result -eq 'Success' })
    if ($failed.Count) {
        $severity = if ($ok.Count) { 'Warning' } else { 'Critical' }
        [pscustomobject]@{ Severity = $severity; Check = 'Forwarder does not answer the server'; Details = (
            (@($failed | ForEach-Object { "$($_.IPAddress): $($_.Result)" }) + 'Each query first waits for the forwarder timeout. Remove or replace forwarders that do not answer.') -join "`n") }
    }
    if ($ok.Count) {
        [pscustomobject]@{ Severity = 'Information'; Check = 'Forwarders answer the server'; Details = (
            @($ok | ForEach-Object { "$($_.IPAddress): $([int]([timespan]$_.RoundTripTime).TotalMilliseconds) ms" }) -join "`n") }
    }
}

# Cache limits: how long the server keeps answers (MaxTTL) and negative answers (MaxNegativeTtl).
function Get-AuditCacheLimitFinding($Cache) {
    $maxTtl = [timespan]$Cache.MaxTTL
    $negative = [timespan]$Cache.MaxNegativeTtl
    $size = if ([int64]$Cache.MaxKBSize -gt 0) { "$($Cache.MaxKBSize) KB" } else { 'unlimited' }
    $details = "Maximum TTL (s): $([int64]$maxTtl.TotalSeconds)`nMaximum negative TTL (s): $([int64]$negative.TotalSeconds)`nCache size: $size"
    $severity = 'Information'
    if ($maxTtl.TotalDays -gt 1) { $severity = 'Review'; $details += "`nCached records are kept longer than 1 day: changes in other domains reach clients late. Recommended value 1 day (Windows default)." }
    if ($negative.TotalHours -gt 1) { $severity = 'Review'; $details += "`nA missing name stays cached for more than 1 hour after it is created. Recommended value 15 min (Windows default)." }
    [pscustomobject]@{ Severity = $severity; Check = 'Resolver cache limits'; Details = $details }
}

# Runs Test-DnsServer on the DNS server itself for up to $Limit addresses (an unreachable address takes about 12 s).
function Invoke-AuditServerDnsTest($Target, [string[]]$Addresses, [string]$Context, [string]$ZoneName, [int]$Limit = 6) {
    foreach ($address in @($Addresses | Select-Object -First $Limit)) {
        # -Context and -ZoneName belong to different parameter sets of Test-DnsServer: never pass both
        $test = @{ IPAddress = $address; ErrorAction = 'Stop' }
        if ($ZoneName) { $test.ZoneName = $ZoneName } else { $test.Context = $Context }
        try { Test-DnsServer @Target @test | Select-Object -First 1 }
        catch { [pscustomobject]@{ IPAddress = $address; Result = $_.Exception.Message; RoundTripTime = [timespan]::Zero } }
    }
}

# How the server handles recursive queries: timeouts, forwarders, root hints, conditional forwarders, cache limits.
function Write-AuditRecursionHandling($Target, [string]$Source, [string]$Mode, $Recursion, [string[]]$ServerAddresses) {
    $conditional = @(try { Get-DnsServerZone @Target -ErrorAction Stop | Where-Object { [string]$_.ZoneType -eq 'Forwarder' } } catch { })
    if ($Mode -eq 'Off') {
        if ($conditional.Count) {
            New-DnsAuditFinding 'Review' 'Conditional forwarders on a server without recursion' $Source (
                "Zones: $(($conditional | ForEach-Object ZoneName) -join ', ')`nWith recursion disabled the server does not forward these queries. Remove the conditional forwarders or allow recursion.")
        }
        return
    }
    if ($Recursion) { $f = Get-AuditRecursionTimeoutFinding $Recursion; New-DnsAuditFinding $f.Severity $f.Check $Source $f.Details }
    try {
        $forwarder = Get-DnsServerForwarder @Target -ErrorAction Stop
        $addresses = @($forwarder.IPAddress | ForEach-Object { [string]$_ } | Where-Object { $_ })
        $tests = @(Invoke-AuditServerDnsTest $Target ($addresses | Where-Object { $_ -notin $ServerAddresses }) 'Forwarder')
        foreach ($f in (Get-AuditForwarderFindings $forwarder $ServerAddresses $tests)) { New-DnsAuditFinding $f.Severity $f.Check $Source $f.Details }
        if (-not $addresses.Count -or $forwarder.UseRootHint) {
            $hints = @(Get-DnsServerRootHint @Target -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress } |
                ForEach-Object { [string]$_.RecordData.IPv4Address } | Where-Object { $_ } | Select-Object -First 2)
            $rootTests = @(Invoke-AuditServerDnsTest $Target $hints 'RootHints' '' 2)
            if (-not $hints.Count) { New-DnsAuditFinding 'Warning' 'Root hints have no addresses' $Source 'The server cannot resolve names without forwarders.' }
            elseif (-not @($rootTests | Where-Object { [string]$_.Result -eq 'Success' }).Count) {
                $severity = if ($addresses.Count) { 'Review' } else { 'Critical' }
                New-DnsAuditFinding $severity 'Root servers do not answer the server' $Source (
                    (@($rootTests | ForEach-Object { "$($_.IPAddress): $($_.Result)" }) + 'Outgoing DNS (UDP/TCP 53) to the internet is probably blocked. Use forwarders or open the firewall.') -join "`n")
            }
            elseif (-not $addresses.Count) { New-DnsAuditFinding 'Information' 'Resolution through root hints' $Source 'The server has no forwarders and the root servers answer.' }
        }
    }
    catch { New-DnsAuditFinding 'Not verified' 'Server forwarders' $Source $_.Exception.Message }

    foreach ($zoneItem in ($conditional | Select-Object -First 10)) {
        $masters = @($zoneItem.MasterServers | ForEach-Object { [string]$_ } | Where-Object { $_ })
        $tests = @(Invoke-AuditServerDnsTest $Target $masters 'DnsServer' ([string]$zoneItem.ZoneName) 3)
        $failed = @($tests | Where-Object { [string]$_.Result -ne 'Success' })
        if ($failed.Count) {
            $severity = if ($failed.Count -eq $tests.Count) { 'Warning' } else { 'Review' }
            New-DnsAuditFinding $severity 'Conditional forwarder target does not answer for the zone' ([string]$zoneItem.ZoneName) (
                (@($failed | ForEach-Object { "$($_.IPAddress): $($_.Result)" }) + 'Queries for this zone wait for the forwarder timeout and may fail. Check the addresses or the firewall.') -join "`n")
        }
    }
    if ($conditional.Count -gt 10) { New-DnsAuditFinding 'Information' 'Conditional forwarders tested' $Source "First 10 of $($conditional.Count)." }
    try { $f = Get-AuditCacheLimitFinding (Get-DnsServerCache @Target -ErrorAction Stop); New-DnsAuditFinding $f.Severity $f.Check $Source $f.Details }
    catch { New-DnsAuditFinding 'Not verified' 'Resolver cache limits' $Source $_.Exception.Message }
}

# DNS rebinding: an external name first resolves to the attacker's server and then to an internal address, so a page in
# the browser reaches internal services under its own origin. Windows DNS cannot drop answers with internal addresses,
# so protection comes from forwarders that filter them, from policies that block rebinding services, and from the
# services themselves (Host header checks). Public services that map a name to any address:
$script:AuditRebindingServices = @('nip.io', 'sslip.io', 'xip.io', 'traefik.me', 'localtest.me', 'lvh.me', 'rbndr.us', '1u.ms', 'rebind.it', 'lock.cmpxchg8b.com')
$script:AuditRebindingProbe = '10.0.0.1.nip.io'

# $Probe: addresses returned for the probe name ($null when the server could not be asked); $Blocking: lines of
# domain-blocking policies; $Leaks: Name, Address of internal addresses in zones served on the internet.
function Get-AuditRebindingFindings([string]$Mode, $Probe, [string]$ProbeError, [string[]]$Blocking, $Leaks) {
    if ($Mode -and $Mode -ne 'Off') {
        $blockedServices = @($script:AuditRebindingServices | Where-Object { $service = $_; @($Blocking | Where-Object { $_ -match [regex]::Escape($service) }).Count })
        $internal = @($Probe | Where-Object { $_ -and -not (Test-AuditPublicAddress $_) })
        $servicesLine = 'Rebinding services blocked by policies: ' + $(if ($blockedServices.Count) { $blockedServices -join ', ' } else { '-' })
        if ($null -eq $Probe) {
            [pscustomobject]@{ Severity = 'Not verified'; Check = 'DNS rebinding protection'; Details = "Probe: $script:AuditRebindingProbe`n$ProbeError`n$servicesLine" }
        }
        elseif ($internal.Count) {
            [pscustomobject]@{ Severity = 'Review'; Check = 'No DNS rebinding protection'; Details = (
                "Probe: $script:AuditRebindingProbe -> $($internal -join ', ')`n$servicesLine`nAn external name resolved to an internal address. Windows DNS cannot filter such answers. Forward to a resolver that drops private addresses in external answers, block rebinding services with a query resolution policy (Deny, FQDN criterion), and make internal web services check the Host header.") }
        }
        else {
            [pscustomobject]@{ Severity = 'Information'; Check = 'DNS rebinding protection'; Details = "Probe: $script:AuditRebindingProbe -> $(if (@($Probe).Count) { @($Probe) -join ', ' } else { 'no address' })`n$servicesLine`nAn external name with an internal address was not returned." }
        }
    }
    $leakList = @($Leaks | Where-Object { $_ })
    if ($leakList.Count) {
        $shown = @($leakList | Select-Object -First 15 | ForEach-Object { "$($_.Name): $($_.Address)" })
        if ($leakList.Count -gt 15) { $shown += "Total: $($leakList.Count)" }
        [pscustomobject]@{ Severity = 'Review'; Check = 'Zones served on the internet contain internal addresses'; Details = (
            ($shown + 'Internal addresses in public zones reveal the internal network and can be used for DNS rebinding. Keep them in the internal copy of the zone (split DNS).') -join "`n") }
    }
}

function Write-AuditRebinding($Target, [string]$Source, [string]$Mode, [string[]]$Blocking, [string[]]$ServerAddresses, [string[]]$PublicZones) {
    $probe = $null
    $probeError = ''
    if ($Mode -and $Mode -ne 'Off') {
        $server = @($ServerAddresses | Where-Object { ([ipaddress]$_).AddressFamily -eq 'InterNetwork' -and -not [ipaddress]::IsLoopback([ipaddress]$_) }) | Select-Object -First 1
        if (-not $server) { $server = $Source }
        try {
            $probe = @(Resolve-DnsName -Name $script:AuditRebindingProbe -Type A -Server $server -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop |
                Where-Object { $_.Type -eq 'A' } | ForEach-Object { [string]$_.IPAddress })
        }
        catch {
            $probeError = $_.Exception.Message
            if ((Get-DnsQueryErrorId $_) -in @('RCODE_NAME_ERROR', 'DNS_INFO_NO_RECORDS')) { $probe = @() }
        }
    }
    $leaks = @(foreach ($zoneItem in @($PublicZones | Select-Object -First 20)) {
        foreach ($type in @('A', 'AAAA')) {
            Get-DnsServerResourceRecord @Target -ZoneName $zoneItem -RRType $type -ErrorAction SilentlyContinue | ForEach-Object {
                $address = [string]$_.RecordData.IPv4Address + [string]$_.RecordData.IPv6Address
                if ($address -and -not (Test-AuditPublicAddress $address)) {
                    $owner = if ($_.HostName -eq '@') { $zoneItem } else { "$($_.HostName).$zoneItem" }
                    [pscustomobject]@{ Name = $owner; Address = $address }
                }
            }
        }
    })
    foreach ($finding in (Get-AuditRebindingFindings $Mode $probe $probeError $Blocking $leaks)) {
        New-DnsAuditFinding $finding.Severity $finding.Check $Source $finding.Details
    }
}

# Query filtering of the server: who may use recursion, which domains are blocked, whether filtering can be bypassed.
# $PublicZones: zones that this server serves to the internet (public SOA serial equals the local one).
function Write-AuditQueryFiltering($Target, [string]$Source, [string[]]$ServerAddresses, [string[]]$PublicZones) {
    $policies = @()
    $subnets = @{}
    $policiesRead = $true
    try {
        $policies = @(Get-DnsServerQueryResolutionPolicy @Target -ErrorAction Stop)
        foreach ($subnet in @(Get-DnsServerClientSubnet @Target -ErrorAction Stop)) {
            $subnets[[string]$subnet.Name] = (@($subnet.IPv4Subnet) + @($subnet.IPv6Subnet) | Where-Object { $_ }) -join ', '
        }
    }
    catch {
        $policiesRead = $false
        New-DnsAuditFinding 'Not verified' 'Query resolution policies' $Source $_.Exception.Message
    }
    $recursion = $null
    $access = $null
    try {
        $recursion = Get-DnsServerRecursion @Target -ErrorAction Stop
        $scopes = @(try { Get-DnsServerRecursionScope @Target -ErrorAction Stop } catch { })
        $access = Get-AuditRecursionAccess $recursion $scopes $policies $subnets
    }
    catch { New-DnsAuditFinding 'Not verified' 'Recursion' $Source $_.Exception.Message }
    $public = @($ServerAddresses | Where-Object { Test-AuditPublicAddress $_ })
    if ($access) {
        switch ($access.Mode) {
            'Off' { New-DnsAuditFinding 'Information' 'Recursion is disabled' $Source 'The server answers only for its own zones.' }
            'Limited' { New-DnsAuditFinding 'Information' 'Recursion is limited by policies' $Source ($access.Lines -join "`n") }
            default {
                if ($public.Count) {
                    New-DnsAuditFinding 'Critical' 'Open resolver: recursion for any client on a public address' $Source ('Public addresses: ' + ($public -join ', '))
                }
                elseif ($PublicZones.Count) {
                    New-DnsAuditFinding 'Warning' 'Recursion for any client on a server whose zones are served on the internet' $Source (
                        "Zones served on the internet: $($PublicZones -join ', ')`nIf the server is reachable from the internet, disable recursion or allow it only for internal subnets (recursion scope and query resolution policy).")
                }
                elseif ($policiesRead) {
                    New-DnsAuditFinding 'Information' 'Recursion is enabled for all clients' $Source 'Normal for an internal server behind a firewall. To allow recursion only for some subnets use a recursion scope and a query resolution policy.'
                }
            }
        }
        if ($access.Mode -ne 'Off' -and $recursion -and -not $recursion.SecureResponse) {
            New-DnsAuditFinding 'Warning' 'Cache pollution protection is off' $Source 'SecureResponse is off, the server caches records from outside the queried domain.'
        }
    }

    $mode = if ($access) { $access.Mode } else { '' }
    try { Get-AuditCacheProtection (Get-DnsServerCache @Target -ErrorAction Stop).LockingPercent $null $mode | ForEach-Object { New-DnsAuditFinding $_.Severity $_.Check $Source $_.Details } }
    catch { New-DnsAuditFinding 'Not verified' 'Cache locking (%)' $Source $_.Exception.Message }
    try {
        $setting = Get-DnsServerSetting @Target -All -WarningAction SilentlyContinue -ErrorAction Stop
        Get-AuditCacheProtection $null $setting.SocketPoolSize $mode $setting.SendPort @($setting.SocketPoolExcludedPortRanges) |
            ForEach-Object { New-DnsAuditFinding $_.Severity $_.Check $Source $_.Details }
    }
    catch { New-DnsAuditFinding 'Not verified' 'Socket pool size' $Source $_.Exception.Message }

    try {
        $block = Get-DnsServerGlobalQueryBlockList @Target -ErrorAction Stop
        $zones = @(Get-DnsServerZone @Target | Where-Object {
            -not $_.IsAutoCreated -and -not $_.IsReverseLookupZone -and $_.ZoneType -in @('Primary', 'Secondary') -and $_.ZoneName -ne 'TrustAnchors'
        } | ForEach-Object { [pscustomobject]@{ Zone = [string]$_.ZoneName; ZoneType = [string]$_.ZoneType; DynamicUpdate = [string]$_.DynamicUpdate } })
        $labels = @(@('wpad', 'isatap') + @($block.List | ForEach-Object { ([string]$_).ToLowerInvariant() }) | Where-Object { $_ } | Sort-Object -Unique)
        $records = @(foreach ($zoneItem in $zones) {
            foreach ($label in $labels) {
                Get-DnsServerResourceRecord @Target -ZoneName $zoneItem.Zone -Name $label -Node -ErrorAction SilentlyContinue |
                    Where-Object { [string]$_.RecordType -notin @('NS', 'SOA', 'RRSIG', 'NSEC', 'NSEC3', 'DNSKEY') } | ForEach-Object {
                        [pscustomobject]@{ Zone = $zoneItem.Zone; Label = $label; Type = [string]$_.RecordType
                            Data = (Format-DnsValue $_.RecordData); Dynamic = $_.Timestamp -is [datetime] }
                    }
            }
        })
        foreach ($finding in (Get-AuditBlockListFindings $block $zones $records)) { New-DnsAuditFinding $finding.Severity $finding.Check $Source $finding.Details }
    }
    catch { New-DnsAuditFinding 'Not verified' 'Global query block list' $Source $_.Exception.Message }

    if ($access) { Write-AuditRecursionHandling $Target $Source $access.Mode $recursion $ServerAddresses }
    $blocking = Get-AuditBlockingPolicies $policies $subnets
    Write-AuditRebinding $Target $Source $(if ($access) { $access.Mode } else { '' }) $blocking $ServerAddresses $PublicZones
    if (-not $access -or $access.Mode -eq 'Off') { return }
    if ($blocking.Count) { New-DnsAuditFinding 'Information' 'Domains blocked by policies' $Source ($blocking -join "`n") }
    try {
        $forwarder = Get-DnsServerForwarder @Target -ErrorAction Stop
        $addresses = @($forwarder.IPAddress | ForEach-Object { [string]$_ } | Where-Object { $_ })
        $profiles = Format-AuditForwarderProfiles $addresses
        $known = @($addresses | Where-Object { Get-AuditResolverProfile $_ })
        $filtering = $addresses.Count -gt 0 -and $known.Count -eq $addresses.Count -and 'None' -notin $profiles.Levels
        if ($filtering -and $forwarder.UseRootHint) {
            New-DnsAuditFinding 'Review' 'Forwarder filtering can be bypassed through root hints' $Source (
                "When the forwarders do not answer, the server resolves names itself from the root servers, without filtering.`nRecommendation: Set-DnsServerForwarder -UseRootHint `$false")
        }
        if (-not $blocking.Count) {
            if ($filtering) {
                New-DnsAuditFinding 'Information' 'Domains are filtered by the forwarders only' $Source ($profiles.Lines -join "`n")
            }
            # A known unfiltered resolver among the forwarders lets names through whatever the others do.
            elseif ($addresses.Count -and $known.Count -lt $addresses.Count -and 'None' -notin $profiles.Levels) {
                $lines = @('Forwarders are not known public resolvers; check filtering on them.') + @($profiles.Lines)
                New-DnsAuditFinding 'Information' 'Domain filtering is not known' $Source ($lines -join "`n")
            }
            else {
                $lines = @(if ($addresses.Count) { $profiles.Lines } else { 'No forwarders, names are resolved from the root servers.' })
                $lines += 'Block unwanted domains with a query resolution policy (Action Deny or Ignore, FQDN criterion) or forward to a filtering resolver.'
                New-DnsAuditFinding 'Review' 'No domain filtering' $Source ($lines -join "`n")
            }
        }
    }
    catch { New-DnsAuditFinding 'Not verified' 'Server forwarders' $Source $_.Exception.Message }
}

# Hosted primary zones with public names whose SOA serial on the internet equals the local one: this server is the source
# of the public data (directly or as a hidden primary). At most $Limit zones are queried.
function Get-AuditPublicZones($Target, [string]$Resolver, [int]$Limit = 20) {
    # Zone names go to the public resolver only when the user chose one: no resolver, no query.
    if (-not $Resolver) { return }
    $zones = @(Get-DnsServerZone @Target | Where-Object {
        -not $_.IsAutoCreated -and $_.ZoneType -eq 'Primary' -and -not $_.IsReverseLookupZone -and $_.ZoneName -ne 'TrustAnchors' -and
        -not (Test-AuditInternalZone $_.ZoneName)
    } | Select-Object -First $Limit)
    foreach ($zoneItem in $zones) {
        try {
            $local = (Get-DnsServerResourceRecord @Target -ZoneName $zoneItem.ZoneName -Name '@' -RRType SOA -ErrorAction Stop | Select-Object -First 1).RecordData.SerialNumber
            $remote = (Resolve-DnsName -Name "$($zoneItem.ZoneName)." -Type SOA -Server $Resolver -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop |
                Where-Object { $_.Type -eq 'SOA' } | Select-Object -First 1).SerialNumber
            if ($local -and $remote -and [uint32]$local -eq [uint32]$remote) { $zoneItem.ZoneName }
        }
        catch { }
    }
}

# A zone whose parent zone is hosted on the same server: records of the parent at the child's name are hidden on this
# server, while servers without the child zone answer from the parent (example: app.example.com on one NS, CNAME app in example.com).
function Write-AuditParentOverlap([string]$ZoneName, $Hosted) {
    if ($ZoneName -eq 'TrustAnchors' -or $Hosted.IsAutoCreated) { return }
    $serverArgs = Get-AuditServerArgs
    try {
        $hostedNames = @(Get-DnsServerZone @serverArgs | Where-Object { -not $_.IsAutoCreated -and $_.ZoneType -in @('Primary', 'Secondary', 'Stub') } |
            ForEach-Object ZoneName)
    }
    catch { return }
    $parent = $hostedNames | Where-Object { $ZoneName.EndsWith(".$_", [StringComparison]::OrdinalIgnoreCase) } |
        Sort-Object Length -Descending | Select-Object -First 1
    if (-not $parent) { return }
    $relative = $ZoneName.Substring(0, $ZoneName.Length - $parent.Length - 1)
    try { $node = @(Get-DnsServerResourceRecord @serverArgs -ZoneName $parent -Name $relative -Node -ErrorAction Stop) }
    catch { $node = @() }
    $hidden = @($node | Where-Object { [string]$_.RecordType -notin @('NS', 'DS', 'DNSKEY', 'RRSIG', 'NSEC', 'NSEC3') })
    if ($hidden.Count) {
        $types = ($hidden | ForEach-Object { [string]$_.RecordType } | Sort-Object -Unique) -join ', '
        New-DnsAuditFinding 'Review' 'Zone hides records of its parent zone on this server' $ZoneName "$parent · $relative ($types)"
    }
    $delegated = @($node | Where-Object { [string]$_.RecordType -eq 'NS' }).Count -gt 0
    $reverse = $Hosted.IsReverseLookupZone -or $ZoneName -match '\.(?:in-addr|ip6)\.arpa$'
    if (-not $delegated -and -not $reverse) {
        New-DnsAuditFinding 'Review' 'Zone is not delegated from its parent zone' $ZoneName "$parent · $relative"
    }
}

# DNSSEC of the zone (DnsSec.ps1): all checks for a signed primary zone; for an unsigned public zone only the case that
# breaks it, a DS in the parent zone. An unsigned internal copy of a zone signed on the public NS is information only.
function Write-AuditDnsSec([string]$ZoneName, $Hosted) {
    if ($Hosted.IsReverseLookupZone -or $Hosted.IsAutoCreated -or $ZoneName -eq 'TrustAnchors') { return }
    # Zone names go to the outside only through the public resolver set for the audit; with the field empty no public query is made.
    # Internal names (.lan, .local, private reverse zones) never go to the public resolver, signed or not.
    $internal = Test-AuditInternalZone $ZoneName
    $resolver = if ($publicResolver -and -not $internal) { [string]$publicResolver } else { '' }
    if ($Hosted.IsSigned -and $Hosted.ZoneType -eq 'Primary') {
        try {
            $state = if ($resolver) { Get-DnsSecZoneState $Target $ZoneName -Resolver $resolver } else { Get-DnsSecZoneState $Target $ZoneName -Light }
        }
        catch { New-DnsAuditFinding 'Not verified' 'DNSSEC state' $ZoneName $_.Exception.Message; return }
        foreach ($check in $state.Checks) { New-DnsAuditFinding $check.Severity $check.Check $ZoneName $check.Details }
        return
    }
    if ($Hosted.IsSigned -or -not $resolver) { return }
    try {
        $ds = @(Resolve-DnsName -Name "$ZoneName." -Type DS -Server $resolver -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop |
            Where-Object { $_.Type -eq 'DS' })
    }
    catch { return }
    if (-not $ds.Count) { return }
    $details = ($ds | ForEach-Object { "$($_.KeyTag) $($_.Algorithm) $($_.DigestType)" }) -join ', '
    # Only a real "no DNSKEY" answer proves that the public zone is unsigned; a timeout or an error proves nothing.
    $publicKeys = @()
    try {
        $publicKeys = @(Resolve-DnsName -Name "$ZoneName." -Type DNSKEY -Server $resolver -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop |
            Where-Object { $_.Type -eq 'DNSKEY' })
    }
    catch {
        if ((Get-DnsQueryErrorId $_) -notin @('RCODE_NAME_ERROR', 'DNS_INFO_NO_RECORDS')) {
            New-DnsAuditFinding 'Not verified' 'Public DNSKEY of a zone with a parent DS could not be read' $ZoneName "$details`n$resolver · $($_.Exception.Message)"
            return
        }
    }
    if ($publicKeys.Count) {
        New-DnsAuditFinding 'Information' 'Unsigned internal copy of a zone that is signed on its public name servers' $ZoneName $details
    }
    else {
        New-DnsAuditFinding 'Critical' 'Zone is not signed, but the parent zone has a DS: validating resolvers return SERVFAIL' $ZoneName $details
    }
}

function Get-AuditServerArgs {
    # $Target of the current request without ZoneName: for server-wide cmdlets
    $serverArgs = @{}
    # $Target is a hashtable in tests and a PSCustomObject from the snap-in
    foreach ($key in @('ComputerName', 'CimSession')) {
        $value = $null
        if ($Target -is [Collections.IDictionary]) { if ($Target.Contains($key)) { $value = $Target[$key] } }
        elseif ($Target -and $Target.PSObject.Properties[$key]) { $value = $Target.$key }
        if ($null -ne $value -and "$value" -ne '') { $serverArgs[$key] = $value }
    }
    return $serverArgs
}

function Get-AuditHostAddresses([string]$HostName, [string]$Server) {
    @(foreach ($type in @('A', 'AAAA')) {
        try {
            Resolve-DnsName -Name "$($HostName.TrimEnd('.'))." -Type $type -Server $Server -DnsOnly -NoHostsFile -QuickTimeout |
                Where-Object { $_.Section -eq 'Answer' -and $_.Type -eq $type -and $_.IPAddress } |
                ForEach-Object { ([ipaddress]$_.IPAddress).ToString() }
        }
        catch { }
    }) | Sort-Object -Unique
}

# A secondary without PTR is often an NS of other zones on the same server (for example a DC of another forest):
# take its name from there. Results are cached for the run.
function Find-AuditHostByNs([string]$Address, [string]$Source) {
    # The runspace may be reused: keep the map per server and rebuild it after ten minutes.
    if (-not $script:AuditNsHostMap -or $script:AuditNsHostSource -ne $Source -or
        ([datetime]::UtcNow - $script:AuditNsHostTime).TotalMinutes -gt 10) {
        $script:AuditNsHostSource = $Source
        $script:AuditNsHostTime = [datetime]::UtcNow
        $script:AuditNsHostMap = @{}
        $serverArgs = Get-AuditServerArgs
        $zones = @(Get-DnsServerZone @serverArgs | Where-Object {
            -not $_.IsAutoCreated -and -not $_.IsReverseLookupZone -and $_.ZoneType -in @('Primary', 'Secondary') -and $_.ZoneName -ne 'TrustAnchors'
        })
        $names = @(foreach ($item in $zones) {
            try {
                Get-DnsServerResourceRecord @serverArgs -ZoneName $item.ZoneName -Name '@' -RRType NS |
                    ForEach-Object { ([string]$_.RecordData.NameServer).TrimEnd('.') }
            }
            catch { }
        }) | Where-Object { $_ -and $_.Contains('.') } | Sort-Object -Unique
        foreach ($hostName in $names) {
            foreach ($ip in (Get-AuditHostAddresses $hostName $Source)) {
                if (-not $script:AuditNsHostMap.ContainsKey($ip)) { $script:AuditNsHostMap[$ip] = @() }
                $script:AuditNsHostMap[$ip] += $hostName
            }
        }
    }
    $key = ([ipaddress]$Address).ToString()
    $found = @($script:AuditNsHostMap[$key] | Sort-Object -Unique)
    if ($found.Count -eq 1) { return $found[0] }
}

# True when the host is not in the DNS namespace of the audited server's domain: Kerberos to it (WinRM) is not expected to work.
function Test-AuditOutsideForest([string]$HostName, [string]$Source) {
    $domain = ''
    $sourceName = $Source.TrimEnd('.')
    if ($sourceName.Contains('.')) { $domain = $sourceName.Substring($sourceName.IndexOf('.') + 1) }
    if (-not $domain) {
        try { $domain = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName } catch { }
    }
    if (-not $domain -or -not $HostName) { return $false }
    $name = $HostName.TrimEnd('.')
    return -not ($name -ieq $domain -or $name.EndsWith(".$domain", [StringComparison]::OrdinalIgnoreCase))
}

function Write-AuditNsVisibility($Records, [string]$Resolver) {
    foreach ($owners in ($Records | Group-Object Owner)) {
        $ownerName = $owners.Name
        $publicTargets = @()
        $verified = $true
        $reason = ''
        if ($Resolver) {
            try {
                $publicTargets = @(Resolve-DnsName -Name "$ownerName." -Server $Resolver -Type NS -DnsOnly -NoHostsFile -QuickTimeout |
                    Where-Object { $_.Type -eq 'NS' -and $_.Section -eq 'Answer' -and ([string]$_.Name).TrimEnd('.') -eq $ownerName } |
                    ForEach-Object { ([string]$_.NameHost).TrimEnd('.') })
            }
            catch {
                $failure = (Get-DnsQueryErrorId $_)
                if ($failure -notin @('RCODE_NAME_ERROR','DNS_INFO_NO_RECORDS')) {
                    $verified = $false
                    $reason = $_.Exception.Message
                }
            }
        }
        foreach ($targets in ($owners.Group | Group-Object Target)) {
            $public = $targets.Name -in $publicTargets
            $ambiguous = $public -and @($targets.Group | ForEach-Object { $_.Record.TimeToLive } | Select-Object -Unique).Count -gt 1
            foreach ($entry in $targets.Group) {
                $label = "$($entry.Label) → $($entry.Target)"
                $ttl = $entry.Record.TimeToLive.TotalSeconds
                if (-not $verified) {
                    New-DnsAuditFinding 'Not verified' 'Public NS visibility' $label $reason $entry.Record $entry.Scope 'Could not verify'
                }
                elseif (-not $public) {
                    New-DnsAuditFinding 'Information' 'Public NS visibility' $label '' $entry.Record $entry.Scope 'Internal only'
                }
                elseif ($ambiguous) {
                    New-DnsAuditFinding 'Information' 'Public NS scope is ambiguous' $label '' $entry.Record $entry.Scope 'Public NS'
                }
                elseif ($null -ne $ttl -and ($ttl -lt 14400 -or $ttl -gt 86400)) {
                    New-DnsAuditFinding 'Review' 'Public NS TTL outside recommended range (s)' $label "$ttl → 14400–86400" $entry.Record $entry.Scope 'Public NS'
                }
                else {
                    New-DnsAuditFinding 'Information' 'Public NS visibility' $label '' $entry.Record $entry.Scope 'Public NS'
                }
            }
        }
    }
}

function Test-AuditInternalZone([string]$ZoneName) {
    $zoneName = $ZoneName.TrimEnd('.')
    return $zoneName -match '(?:^|\.)(?:lan|local)$' -or
        $zoneName -match '(?:^|\.)(?:10|127|(?:1[6-9]|2[0-9]|3[01])\.172|168\.192|254\.169)\.in-addr\.arpa$' -or
        $zoneName -match '(?:^|\.)(?:[cd]\.f|[89ab]\.e\.f)\.ip6\.arpa$' -or
        $zoneName -eq ('1.' + ('0.' * 31) + 'ip6.arpa')
}

function Resolve-AuditSrvTarget([string]$Name, [string]$Server) {
    $results = @()
    $errors = @()
    $refused = $false
    foreach ($queryType in @('A', 'AAAA')) {
        try {
            $results += @(Resolve-DnsName -Name "$Name." -Server $Server -Type $queryType -DnsOnly -NoHostsFile -QuickTimeout |
                Where-Object { $_.Section -eq 'Answer' -and ([string]$_.Name).TrimEnd('.') -eq $Name })
        }
        catch {
            $errorId = Get-DnsQueryErrorId $_
            if ($errorId -eq 'RCODE_REFUSED') { $refused = $true }
            if ($errorId -notin @('RCODE_NAME_ERROR', 'DNS_INFO_NO_RECORDS')) {
                $errors += $_.Exception.Message
            }
        }
    }
    $types = @($results | ForEach-Object { [string]$_.Type })
    if ('CNAME' -in $types) { return @{ Severity = 'Warning'; Check = 'SRV target is a CNAME' } }
    if ('A' -in $types -or 'AAAA' -in $types) { return @{ Severity = 'Information'; Check = 'SRV target has an address' } }
    if ($errors.Count) { return @{ Severity = 'Not verified'; Check = 'SRV target lookup failed'; Error = $errors[0]; Refused = $refused } }
    return @{ Severity = 'Review'; Check = 'SRV target has no A or AAAA in DNS response' }
}

function Write-AuditSrvFindings($Records, [string]$ScopeName, [string]$Server, [hashtable]$Lookups) {
    $srvRecords = @($Records | Where-Object RecordType -eq 'SRV')
    if (-not $srvRecords.Count) { return }
    $hostsByName = @{}
    foreach ($item in ($Records | Where-Object RecordType -in @('A','AAAA','CNAME'))) {
        $ownerName = Get-AuditOwnerName $item.HostName
        if ($item.RecordType -eq 'CNAME' -or -not $hostsByName.ContainsKey($ownerName)) {
            $hostsByName[$ownerName] = [string]$item.RecordType
        }
    }
    foreach ($record in $srvRecords) {
        $targetName = [string]$record.RecordData.DomainName
        $label = "$ScopeName / $($record.HostName) (SRV)"
        if ($targetName -eq '.') {
            New-DnsAuditFinding 'Information' 'SRV service explicitly unavailable' $label $targetName $record $ScopeName
            continue
        }
        $targetName = $targetName.TrimEnd('.')
        if ([Uri]::CheckHostName($targetName) -ne [UriHostNameType]::Dns) {
            New-DnsAuditFinding 'Warning' 'Invalid SRV target hostname' $label $targetName $record $ScopeName
            continue
        }
        if ($hostsByName.ContainsKey($targetName)) {
            $type = $hostsByName[$targetName]
            if ($type -eq 'CNAME') {
                New-DnsAuditFinding 'Warning' 'SRV target is a CNAME' $label "$targetName · $ScopeName" $record $ScopeName
            }
            else {
                New-DnsAuditFinding 'Information' 'SRV target has an address' $label "$targetName · $ScopeName ($type)" $record $ScopeName
            }
            continue
        }
        if (-not $Lookups.ContainsKey($targetName)) {
            $resolvedBy = $Server
            $lookup = Resolve-AuditSrvTarget $targetName $Server
            # A server without recursion refuses names outside its zones: ask the public resolver instead.
            if ($lookup.Refused) {
                # internal names (.lan, .local) are never sent to the public resolver
                $fallback = if ($publicResolver -and -not (Test-AuditInternalZone $targetName)) { [string]$publicResolver } else {
                    @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                        ForEach-Object ServerAddresses | Where-Object { $_ -and $_ -ne $Server }) | Select-Object -First 1 }
                if ($fallback) {
                    $resolvedBy = [string]$fallback
                    $lookup = Resolve-AuditSrvTarget $targetName $resolvedBy
                }
            }
            $lookup.ResolvedBy = $resolvedBy
            $Lookups[$targetName] = $lookup
        }
        $result = $Lookups[$targetName]
        $details = "$targetName · DNS: $($result.ResolvedBy)"
        if ($result.Error) { $details += " · $($result.Error)" }
        New-DnsAuditFinding $result.Severity $result.Check $label $details $record $ScopeName
    }
}

function Get-AuditDnsEndpointResult([string]$Owner, [string]$Server, [bool]$Tcp, [bool]$Recursive = $false) {
    try {
        $response = @(Resolve-DnsName -Name "$Owner." -Server $Server -Type SOA -DnsOnly -NoHostsFile -NoRecursion:(-not $Recursive) -QuickTimeout -TcpOnly:$Tcp |
            Where-Object { $_.Type -eq 'SOA' -and $_.Section -eq 'Answer' -and ([string]$_.Name).TrimEnd('.') -eq $Owner })
        if ($response.Count) { return @{ Status = 'Confirmed'; Details = '' } }
        return @{ Status = 'NoSoa'; Details = 'No matching SOA in DNS answer' }
    }
    catch {
        $errorId = Get-DnsQueryErrorId $_
        $status = if ($errorId -eq 'DNS_REQUEST_PENDING') { 'Pending' }
            elseif ($errorId -match '^RCODE_' -or $errorId -eq 'DNS_INFO_NO_RECORDS') { 'NoSoa' }
            elseif ($errorId -in @('ERROR_TIMEOUT','WAIT_TIMEOUT','WSAETIMEDOUT','WSAECONNREFUSED','WSAECONNRESET',
                'WSAEHOSTUNREACH','WSAENETUNREACH','ERROR_HOST_UNREACHABLE','ERROR_NETWORK_UNREACHABLE','DNS_ERROR_NO_DNS_SERVERS') -or
                $_.CategoryInfo.Category -in @('OperationTimeout','ConnectionError')) { 'NoResponse' }
            else { 'NotVerified' }
        return @{ Status = $status; Details = $_.Exception.Message }
    }
}

function Get-DnsQueryErrorId($ErrorRecord) {
    return (($ErrorRecord.FullyQualifiedErrorId -split ',')[0] -replace '^DNS_ERROR_(?=RCODE_)', '')
}

# Addresses of a name server: first from the audited server (it often holds the zone with the glue records), then from the
# public resolver, then from the resolver of this computer. A server without recursion or another site cannot resolve
# every NS name itself, so asking it alone gives false "host unknown" results.
function Resolve-AuditNsAddresses([string]$NameServer, [string]$Source, $PublicResolver) {
    $servers = @($Source)
    if ($PublicResolver -and -not (Test-AuditInternalZone $NameServer)) { $servers += [string]$PublicResolver }
    foreach ($server in $servers) {
        $found = @(Get-AuditHostAddresses $NameServer $server)
        if ($found.Count) { return $found }
    }
    try {
        return @([Net.Dns]::GetHostAddresses($NameServer.TrimEnd('.')) | ForEach-Object { $_.ToString() } | Sort-Object -Unique)
    }
    catch { return @() }
}

# SOA probe of an NS by its addresses. Status Unreached: the NS name did not resolve or no address answered from here;
# that is a limit of the place the audit runs from (another site, firewall, no hairpin NAT), not proof that the NS is down.
function Get-AuditNsProbe([string]$Owner, [string]$NameServer, [string]$Source, $PublicResolver) {
    $addresses = @(Resolve-AuditNsAddresses $NameServer $Source $PublicResolver)
    if (-not $addresses.Count) {
        return @{ Status = 'Unreached'; Details = 'The NS name does not resolve from this computer.'; Addresses = @() }
    }
    # Every address is asked: one address of the NS may be wrong while another serves the zone correctly.
    $failure = $null
    $timeout = $null
    foreach ($address in ($addresses | Sort-Object { ([ipaddress]$_).AddressFamily -ne 'InterNetwork' })) {
        $result = Get-AuditDnsEndpointResult $Owner $address $false
        if ($result.Status -eq 'Confirmed') { return @{ Status = 'Confirmed'; Details = ''; Addresses = $addresses } }
        if ($result.Status -eq 'NoResponse') { if (-not $timeout) { $timeout = $result } }
        elseif (-not $failure) { $failure = $result; $failure.Details = "$address · $($result.Details)" }
    }
    if ($failure) { return @{ Status = $failure.Status; Details = $failure.Details; Addresses = $addresses } }
    return @{ Status = 'Unreached'; Details = $timeout.Details; Addresses = $addresses }
}

function Write-AuditAddressPairs($Records, [string]$ScopeName, [string]$Server, [hashtable]$Lookups) {
    foreach ($record in ($Records | Where-Object RecordType -in @('A','PTR'))) {
        $ownerName = Get-AuditOwnerName $record.HostName
        if ($record.RecordType -eq 'A') {
            $ip = [string]$record.RecordData.IPv4Address
            $lookup = $ip
            $query = 'PTR'
            $expected = $ownerName
            $missing = 'Address has no PTR'
            $different = 'PTR points to a different name'
        }
        else {
            if ($ownerName -notmatch '^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.in-addr\.arpa$') { continue }
            $ip = '{0}.{1}.{2}.{3}' -f $Matches[4], $Matches[3], $Matches[2], $Matches[1]
            $lookup = ([string]$record.RecordData.PtrDomainName).TrimEnd('.')
            if (-not $lookup) { continue }
            $query = 'A'
            $expected = $ip
            $missing = 'PTR target has no A record'
            $different = 'PTR target resolves to a different address'
        }
        $key = "$query|$lookup"
        $label = "$ScopeName / $($record.HostName) ($($record.RecordType))"
        if (-not $Lookups.ContainsKey($key)) {
            $name = if ($query -eq 'A') { "$lookup." } else { $lookup }
            $result = @{ Values = @(); Error = '' }
            try {
                $result.Values = @(Resolve-DnsName -Name $name -Type $query -Server $Server -DnsOnly -NoHostsFile -QuickTimeout |
                    Where-Object { $_.Type -eq $query -and $_.Section -eq 'Answer' } | ForEach-Object {
                        if ($query -eq 'A' -and ([string]$_.Name).TrimEnd('.') -eq $lookup) { [string]$_.IPAddress }
                        if ($query -eq 'PTR' -and $_.NameHost) { ([string]$_.NameHost).TrimEnd('.') }
                    })
            }
            catch {
                if ((Get-DnsQueryErrorId $_) -notin @('RCODE_NAME_ERROR','DNS_INFO_NO_RECORDS')) { $result.Error = $_.Exception.Message }
            }
            $Lookups[$key] = $result
        }
        $result = $Lookups[$key]
        if ($result.Error) {
            New-DnsAuditFinding 'Not verified' 'A and PTR consistency could not be checked' $label "$lookup · $Server · $($result.Error)" $record $ScopeName
        }
        elseif (-not $result.Values.Count) {
            New-DnsAuditFinding 'Review' $missing $label "$lookup · $Server" $record $ScopeName
        }
        elseif ($expected -notin $result.Values) {
            # One address often carries several names (aliases, web sites on one host). A PTR to another
            # name is only a problem when that name no longer resolves back to the address (stale PTR).
            $consistent = @()
            if ($query -eq 'PTR') {
                foreach ($ptrName in $result.Values) {
                    $backKey = "A|$ptrName"
                    if (-not $Lookups.ContainsKey($backKey)) {
                        $back = @{ Values = @(); Error = '' }
                        try {
                            $back.Values = @(Resolve-DnsName -Name "$ptrName." -Type A -Server $Server -DnsOnly -NoHostsFile -QuickTimeout |
                                Where-Object { $_.Type -eq 'A' -and $_.Section -eq 'Answer' -and ([string]$_.Name).TrimEnd('.') -eq $ptrName } |
                                ForEach-Object { [string]$_.IPAddress })
                        }
                        catch {
                            if ((Get-DnsQueryErrorId $_) -notin @('RCODE_NAME_ERROR','DNS_INFO_NO_RECORDS')) { $back.Error = $_.Exception.Message }
                        }
                        $Lookups[$backKey] = $back
                    }
                    if ($ip -in $Lookups[$backKey].Values) { $consistent += $ptrName }
                }
            }
            if ($consistent.Count) {
                New-DnsAuditFinding 'Information' 'PTR names another host of this address' $label "$lookup → $($consistent -join ', ') · $Server" $record $ScopeName
            }
            else {
                New-DnsAuditFinding 'Review' $different $label "$lookup → $($result.Values -join ', ') · $Server" $record $ScopeName
            }
        }
    }
}

function Get-AuditDnsEndpointProblem([string]$Owner, [string]$Server, [bool]$Tcp, [bool]$Recursive = $false) {
    (Get-AuditDnsEndpointResult $Owner $Server $Tcp $Recursive).Details
}

function Get-AuditSecondaryHost([string]$Address, [string]$Source) {
    $ip = [Net.IPAddress]::Parse($Address)
    $type = if ($ip.AddressFamily -eq 'InterNetwork') { 'A' } else { 'AAAA' }
    $names = @()
    # A public server without recursion refuses the reverse zone of an internal address: then ask the resolver of this computer.
    $lookup = @{ Server = $Source }
    foreach ($attempt in 1..2) {
        try {
            $names = @(Resolve-DnsName -Name $Address -Type PTR @lookup -DnsOnly -NoHostsFile -QuickTimeout |
                Where-Object { $_.Type -eq 'PTR' -and $_.Section -eq 'Answer' -and $_.NameHost } |
                ForEach-Object { ([string]$_.NameHost).TrimEnd('.') } | Sort-Object -Unique)
            break
        }
        catch {
            $errorId = Get-DnsQueryErrorId $_
            if ($errorId -in @('RCODE_NAME_ERROR','DNS_INFO_NO_RECORDS')) { break }
            if ($attempt -eq 2 -or $errorId -notin @('RCODE_REFUSED','RCODE_SERVER_FAILURE')) { throw }
            $lookup = @{}
        }
    }
    if (-not $names.Count) {
        $byNs = Find-AuditHostByNs $Address $Source
        if ($byNs) { return $byNs }
        throw 'The secondary IP has no PTR record and is not listed in the zone NS records, so no DNS name for Kerberos is known.'
    }
    $confirmed = @(foreach ($hostName in $names) {
        if ([Uri]::CheckHostName($hostName) -ne 'Dns' -or -not $hostName.Contains('.')) { continue }
        $answers = @(Resolve-DnsName -Name "$hostName." -Type $type @lookup -DnsOnly -NoHostsFile -QuickTimeout |
            Where-Object { $_.Type -eq $type -and $_.Section -eq 'Answer' -and $_.IPAddress })
        if (@($answers | Where-Object { [Net.IPAddress]::Parse($_.IPAddress).Equals($ip) }).Count) { $hostName }
    })
    if ($confirmed.Count -ne 1) { throw 'No unique DNS name for Kerberos could be confirmed for this secondary IP.' }
    return $confirmed[0]
}

function Set-AuditSecondaryState($Row, $Secondary, [string]$ProbeStatus) {
    $Row.SecondaryMasters = $Secondary.MasterServers -join ', '
    $code = $Secondary.LastZoneTransferResult
    $attempt = $Secondary.LastZoneTransferAttempt
    $success = $Secondary.LastSuccessfulZoneTransfer
    if ($attempt -is [datetime] -and $attempt.Year -gt 1970) {
        $Row.TransferAttempt = $attempt.ToString('u')
        if ($null -ne $code) { $Row.TransferCode = [string]$code }
    }
    if ($success -is [datetime] -and $success.Year -gt 1970) {
        $Row.TransferSuccess = $success.ToString('u')
    }
    # The service keeps transfer times only since it started: a copy whose serial already matched the master was never
    # transferred again, and its last successful SOA check is the proof that it is in sync (seen on a DC for a secondary zone).
    $soaCheck = $Secondary.LastSuccessfulSOACheck
    $soaChecked = $soaCheck -is [datetime] -and $soaCheck.Year -gt 1970
    if ($soaChecked) { $Row | Add-Member -NotePropertyName SoaCheck -NotePropertyValue $soaCheck.ToString('u') -Force }
    $Row.TransferState = if ($Row.TransferSuccess) { '' }
        elseif ($soaChecked) { 'No transfer since the service started: the last SOA check succeeded' }
        elseif ($success -is [datetime]) { 'No successful zone transfer recorded' }
        else { 'Zone transfer history could not be verified' }
    $Row.SecondaryState = if ($Secondary.IsShutdown) { 'Stopped' }
        elseif ($Secondary.IsPaused) { 'Paused' }
        elseif (-not $Row.SecondaryMasters) { 'Secondary zone has no configured masters' }
        elseif ($code -eq 9506) { 'Zone transfer is pending' }
        elseif ($Row.TransferAttempt -and $null -ne $code -and $code -notin @(0, 9751) -and
            (-not $Row.TransferSuccess -or $attempt -gt $success)) { 'Last zone transfer attempt failed' }
        else { 'Running' }
    if ($Row.SecondaryState -in @('Stopped','Paused') -or $Row.TransferState -eq 'No successful zone transfer recorded') {
        $Row.Severity = 'Critical'
    }
    elseif ($Row.Severity -eq 'Information' -and $Row.SecondaryState -ne 'Running') { $Row.Severity = 'Review' }
    elseif ($Row.Severity -eq 'Information' -and $Row.TransferState -and -not $soaChecked) { $Row.Severity = 'Not verified' }
    $Row.CanTransfer = $ProbeStatus -in @('NoSoa','Pending') -and $Row.SecondaryMasters -and -not $Secondary.IsPaused -and
        -not $Secondary.IsShutdown -and -not $Secondary.IsReadOnly -and $code -ne 9506
}

# Time left before a secondary zone expires if the master stays unreachable. The expire timer restarts on a
# successful SOA check as well as on a transfer, so the later of the two is the last contact with the master.
function Get-AuditSecondaryExpiryFinding($Secondary, $Soa, [string]$Source, [datetime]$Now = [datetime]::Now) {
    if (-not $Soa) { return New-DnsAuditFinding 'Not verified' 'Secondary zone expiry margin' $Source 'The SOA of the secondary copy could not be read.' }
    $contacts = @($Secondary.LastSuccessfulSoaCheck, $Secondary.LastSuccessfulZoneTransfer | Where-Object { $_ -is [datetime] -and $_.Year -gt 1970 } |
        ForEach-Object { if ($_.Kind -eq 'Utc') { $_.ToLocalTime() } else { $_ } } | Sort-Object -Descending)
    $expire = [TimeSpan]$Soa.ExpireLimit
    $refresh = [TimeSpan]$Soa.RefreshInterval
    if (-not $contacts.Count) {
        return New-DnsAuditFinding 'Not verified' 'Secondary zone expiry margin' $Source ("No successful SOA check or transfer is recorded.`nExpire (d.hh:mm): {0}" -f (Format-AuditDuration $expire))
    }
    $last = $contacts[0]
    $silence = $Now - $last
    $left = $expire - $silence
    $details = "Last contact with the master: {0}`nWithout contact (d.hh:mm): {1}`nExpire (d.hh:mm): {2}`nTime left (d.hh:mm): {3}" -f $last.ToString('yyyy-MM-dd HH:mm'),
        (Format-AuditDuration $silence), (Format-AuditDuration $expire), (Format-AuditDuration $left)
    $severity = 'Information'
    $check = 'Secondary zone expiry margin'
    if ($left -le [TimeSpan]::Zero) { $severity = 'Critical'; $check = 'Secondary zone has expired' }
    elseif ($silence -gt [TimeSpan]::FromTicks([Math]::Max(2 * $refresh.Ticks, [TimeSpan]::FromHours(1).Ticks))) {
        $severity = if ($left -lt [TimeSpan]::FromDays(1) -or $left.Ticks -lt $expire.Ticks / 4) { 'Warning' } else { 'Review' }
        $check = 'Secondary zone is not refreshing from the master'
        $details += "`nThe zone stops answering when the time left runs out. Check the connection to the master and the transfer settings there."
    }
    return New-DnsAuditFinding $severity $check $Source $details
}

function Format-AuditDuration([TimeSpan]$Span) {
    $sign = if ($Span -lt [TimeSpan]::Zero) { '-' } else { '' }
    $s = $Span.Duration()
    return '{0}{1}.{2:00}:{3:00}' -f $sign, [int][Math]::Floor($s.TotalDays), $s.Hours, $s.Minutes
}

# ---- Query resolution policies: missing references and order ------------------------------------------------
# Windows evaluates server-level policies first, then the policies of the zone, each list by processing order;
# the first matching policy decides (Allow, Deny and Ignore all end the evaluation). A policy is modelled only when
# every clause is EQ and the condition is And (or it has one criterion type): then "matches every query of" can be
# proven. Other policies still get the reference checks.
$script:AuditPolicySetTypes = @('QType', 'TransportProtocol', 'InternetProtocol', 'ServerInterfaceIP', 'TimeOfDay')

function Get-AuditPrefix([string]$Text) {
    $parts = $Text.Trim() -split '/', 2
    $address = $null
    if (-not [ipaddress]::TryParse($parts[0], [ref]$address)) { return $null }
    $bits = 8 * $address.GetAddressBytes().Length
    $length = $bits
    if ($parts.Count -eq 2 -and (-not [int]::TryParse($parts[1], [ref]$length) -or $length -lt 0 -or $length -gt $bits)) { return $null }
    $bytes = $address.GetAddressBytes()
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $keep = [Math]::Max(0, [Math]::Min(8, $length - 8 * $i))
        $bytes[$i] = $bytes[$i] -band (255 -band (255 -shl (8 - $keep)))
    }
    return [pscustomobject]@{ Text = $Text.Trim(); Bytes = $bytes; Length = $length; Family = [string]$address.AddressFamily }
}

function Test-AuditPrefixCovers($Outer, $Inner) {
    if (-not $Outer -or -not $Inner -or $Outer.Family -ne $Inner.Family -or $Outer.Length -gt $Inner.Length) { return $false }
    for ($i = 0; $i -lt $Outer.Bytes.Length; $i++) {
        $keep = [Math]::Max(0, [Math]::Min(8, $Outer.Length - 8 * $i))
        $mask = 255 -band (255 -shl (8 - $keep))
        if (($Outer.Bytes[$i] -band $mask) -ne ($Inner.Bytes[$i] -band $mask)) { return $false }
    }
    return $true
}

function Test-AuditPrefixOverlap($A, $B) { (Test-AuditPrefixCovers $A $B) -or (Test-AuditPrefixCovers $B $A) }

# An address inside the prefix for an example query: the network address, +1 when the prefix leaves room for hosts.
function Get-AuditPrefixSample($Prefix) {
    $bytes = [byte[]]$Prefix.Bytes.Clone()
    if ($Prefix.Length -le 8 * $bytes.Length - 2) { $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bor 1 }
    return ([ipaddress]$bytes).IPAddressToString
}

function Test-AuditFqdnCovers([string]$Outer, [string]$Inner) {
    $o = $Outer.Trim().TrimEnd('.').ToLowerInvariant()
    $i = $Inner.Trim().TrimEnd('.').ToLowerInvariant()
    if ($o -eq $i -or $o -eq '*') { return $true }
    if ($o.StartsWith('*.') -and $o.IndexOf('*', 1) -lt 0) { return $i.EndsWith($o.Substring(1)) -and $i.Length -gt $o.Length - 1 }
    return $false
}

function Get-AuditFqdnSample([string]$A, [string]$B) {
    # the narrower pattern of two intersecting ones, '*' turned into a label
    $narrow = if (Test-AuditFqdnCovers $A $B) { $B } else { $A }
    return ($narrow.Trim().TrimEnd('.') -replace '^\*$', 'test.example' -replace '\*', 'test')
}

function ConvertTo-AuditPolicyModel($Policy, [hashtable]$Subnets, [string]$ZoneName) {
    $values = @{}
    $exact = $true
    $missing = @()
    $types = @($Policy.Criteria | Where-Object { $_ } | ForEach-Object { [string]$_.CriteriaType })
    if (@($types | Sort-Object -Unique).Count -ne $types.Count) { $exact = $false }
    if ($types.Count -gt 1 -and [string]$Policy.Condition -eq 'Or') { $exact = $false }
    foreach ($criterion in @($Policy.Criteria | Where-Object { $_ })) {
        $type = [string]$criterion.CriteriaType
        $list = @()
        foreach ($clause in (@($criterion.Criteria | ForEach-Object { [string]$_ }) -join ';' -split ';' | Where-Object { $_.Trim() })) {
            $parts = @($clause -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            if ($parts.Count -lt 2 -or $parts[0] -ne 'EQ') { $exact = $false }
            foreach ($value in @($parts | Select-Object -Skip 1)) {
                if ($type -eq 'ClientSubnet' -and -not $Subnets.ContainsKey($value)) { $missing += $value }
                $list += $value
            }
        }
        if ($type -notin @(@('ClientSubnet', 'Fqdn') + $script:AuditPolicySetTypes)) { $exact = $false }
        $values[$type] = $list
    }
    $level = if ([string]$Policy.Level -eq 'Zone' -or $ZoneName) { 'Zone' } else { 'Server' }
    [pscustomobject]@{
        Name = [string]$Policy.Name; Order = [int]$Policy.ProcessingOrder; Level = $level; Zone = $ZoneName
        Action = [string]$Policy.Action; AppliesOn = [string]$Policy.AppliesOn; Exact = $exact; Values = $values
        MissingSubnets = @($missing | Sort-Object -Unique)
        Scopes = @($Policy.Content | Where-Object { $_ } | ForEach-Object { [string]$_.ScopeName } | Where-Object { $_ })
        RecursionScope = [string]$Policy.RecursionScope; Policy = $Policy
    }
}

function Get-AuditSubnetPrefixes([hashtable]$Subnets, [string[]]$Names) {
    @($Names | Where-Object { $Subnets.ContainsKey($_) } | ForEach-Object { @($Subnets[$_]) } | ForEach-Object { Get-AuditPrefix $_ } | Where-Object { $_ })
}

# How the earlier policy $P relates to the later $Q: 'All' (every query of Q goes to P), 'Part' (some do), '' (none or unknown).
# Sample: an example query that P takes away from Q.
function Compare-AuditPolicies($P, $Q, [hashtable]$Subnets) {
    $none = [pscustomobject]@{ Relation = ''; Sample = $null }
    if (-not $P.Exact -or -not $Q.Exact) { return $none }
    $all = $true
    $sample = @{ Name = ''; Type = ''; Address = '' }
    foreach ($type in @($P.Values.Keys + $Q.Values.Keys | Sort-Object -Unique)) {
        $pv = $P.Values[$type]
        $qv = $Q.Values[$type]
        if ($null -eq $pv) {
            # P does not look at this type: it takes the queries of Q whatever the value
            if ($type -eq 'Fqdn') { $sample.Name = Get-AuditFqdnSample $qv[0] $qv[0] }
            elseif ($type -eq 'ClientSubnet') { $pp = @(Get-AuditSubnetPrefixes $Subnets $qv); if ($pp.Count) { $sample.Address = Get-AuditPrefixSample $pp[0] } }
            elseif ($type -eq 'QType') { $sample.Type = $qv[0] }
            continue
        }
        if ($null -eq $qv) { $all = $false; $qv = $null }
        switch ($type) {
            'ClientSubnet' {
                $pp = @(Get-AuditSubnetPrefixes $Subnets $pv)
                if ($null -eq $qv) { if ($pp.Count) { $sample.Address = Get-AuditPrefixSample $pp[0] }; continue }
                $qp = @(Get-AuditSubnetPrefixes $Subnets $qv)
                if (-not $pp.Count -or -not $qp.Count) { return $none }
                $pairs = @(foreach ($a in $pp) { foreach ($b in $qp) { if (Test-AuditPrefixOverlap $a $b) {
                    if (Test-AuditPrefixCovers $a $b) { $b } else { $a } } } })
                if (-not $pairs.Count) { return $none }
                $sample.Address = Get-AuditPrefixSample $pairs[0]
                foreach ($b in $qp) { if (-not @($pp | Where-Object { Test-AuditPrefixCovers $_ $b }).Count) { $all = $false } }
            }
            'Fqdn' {
                if ($null -eq $qv) { $sample.Name = Get-AuditFqdnSample $pv[0] $pv[0]; continue }
                $hit = $null
                foreach ($a in $pv) { foreach ($b in $qv) { if (-not $hit -and ((Test-AuditFqdnCovers $a $b) -or (Test-AuditFqdnCovers $b $a))) { $hit = Get-AuditFqdnSample $a $b } } }
                if (-not $hit) { return $none }
                $sample.Name = $hit
                foreach ($b in $qv) { if (-not @($pv | Where-Object { Test-AuditFqdnCovers $_ $b }).Count) { $all = $false } }
            }
            default {
                if ($null -eq $qv) { if ($type -eq 'QType') { $sample.Type = $pv[0] }; continue }
                if ($type -eq 'TimeOfDay') {
                    # time ranges are not compared: equal lists cover, anything else may overlap
                    if ((@($pv | Sort-Object) -join ',') -ne (@($qv | Sort-Object) -join ',')) { $all = $false }
                    continue
                }
                $common = @($qv | Where-Object { $v = $_; @($pv | Where-Object { $_ -eq $v }).Count })
                if (-not $common.Count) { return $none }
                if ($common.Count -ne @($qv).Count) { $all = $false }
                if ($type -eq 'QType') { $sample.Type = $common[0] }
            }
        }
    }
    [pscustomobject]@{ Relation = if ($all) { 'All' } else { 'Part' }; Sample = $sample }
}

function Format-AuditPolicyLabel($Model) {
    $where = if ($Model.Level -eq 'Zone') { "zone $($Model.Zone)" } else { 'server' }
    "$($Model.Name) ($where, order $($Model.Order), $($Model.Action))"
}

# $ServerPolicies: server-level policies; $ZonePolicies: policies of $ZoneName ('' = server audit: only server-level checks).
# $Subnets: client subnet name -> prefixes; $ZoneScopes / $RecursionScopes: existing scope names ($null = not read).
function Get-AuditPolicyFindings($ServerPolicies, $ZonePolicies, [hashtable]$Subnets, $ZoneScopes, $RecursionScopes, [string]$ZoneName, [string]$Source) {
    $enabled = { param($p) $p -and $p.IsEnabled -ne $false -and [string]$p.IsEnabled -ne 'False' }
    $server = @($ServerPolicies | Where-Object { & $enabled $_ } | ForEach-Object { ConvertTo-AuditPolicyModel $_ $Subnets '' } | Sort-Object Order)
    $zone = @($ZonePolicies | Where-Object { & $enabled $_ } | ForEach-Object { ConvertTo-AuditPolicyModel $_ $Subnets $ZoneName } | Sort-Object Order)
    $own = if ($ZoneName) { $zone } else { $server }
    foreach ($m in $own) {
        foreach ($name in $m.MissingSubnets) {
            New-DnsAuditFinding 'Warning' 'Policy refers to a missing client subnet' $m.Name ("Policy: {0}`nClient subnet: {1}`nThe criterion never matches; queries go on to the next policy." -f (Format-AuditPolicyLabel $m), $name)
        }
        if ($m.Level -eq 'Zone' -and $null -ne $ZoneScopes) {
            foreach ($scope in @($m.Scopes | Where-Object { $_ -ne $ZoneName -and $_ -notin @($ZoneScopes) })) {
                New-DnsAuditFinding 'Warning' 'Policy refers to a missing zone scope' $m.Name ("Policy: {0}`nZone scope: {1}" -f (Format-AuditPolicyLabel $m), $scope)
            }
        }
        if ($m.Level -eq 'Server' -and $m.RecursionScope -and $null -ne $RecursionScopes -and $m.RecursionScope -notin @($RecursionScopes)) {
            New-DnsAuditFinding 'Warning' 'Policy refers to a missing recursion scope' $m.Name ("Policy: {0}`nRecursion scope: {1}" -f (Format-AuditPolicyLabel $m), $m.RecursionScope)
        }
    }
    # Pairs (earlier, later) in evaluation order. Zone audit: server-level and earlier zone policies against each zone policy.
    # Recursion policies decide only for queries the server is not authoritative for, so they are not compared with zone ones.
    $pairs = @()
    if ($ZoneName) {
        for ($j = 0; $j -lt $zone.Count; $j++) {
            foreach ($p in ($server | Where-Object { $_.AppliesOn -notmatch 'Recursion' })) { $pairs += ,@($p, $zone[$j]) }
            for ($i = 0; $i -lt $j; $i++) { $pairs += ,@($zone[$i], $zone[$j]) }
        }
    }
    else {
        for ($j = 0; $j -lt $server.Count; $j++) {
            for ($i = 0; $i -lt $j; $i++) { if ($server[$i].AppliesOn -eq $server[$j].AppliesOn) { $pairs += ,@($server[$i], $server[$j]) } }
        }
    }
    foreach ($pair in $pairs) {
        $p = $pair[0]; $q = $pair[1]
        $result = Compare-AuditPolicies $p $q $Subnets
        if (-not $result.Relation) { continue }
        $s = $result.Sample
        $example = '{0} {1} from {2}' -f $(if ($s.Name) { $s.Name } elseif ($ZoneName) { "test.$ZoneName" } else { 'any name' }),
            $(if ($s.Type) { $s.Type } else { 'A' }), $(if ($s.Address) { $s.Address } else { 'any client' })
        $lines = @("Applies first: $(Format-AuditPolicyLabel $p)", "Meant for: $(Format-AuditPolicyLabel $q)", "Example query: $example",
            "Earlier criteria: $(Format-AuditPolicyCriteria $p.Policy $null)", "Later criteria: $(Format-AuditPolicyCriteria $q.Policy $null)")
        if ($result.Relation -eq 'All') {
            New-DnsAuditFinding 'Warning' 'Policy never applies: an earlier policy takes all its queries' $q.Name (($lines + 'Change the processing order or the criteria.') -join "`n")
        }
        else {
            New-DnsAuditFinding 'Review' 'An earlier policy takes part of the queries of a later one' $q.Name (($lines + 'Check that these queries should get the earlier policy.') -join "`n")
        }
    }
    if (-not $ZoneName) {
        # Overlapping client subnets: on their own a reason to check which policy a client in the overlap gets.
        $names = @($Subnets.Keys | Sort-Object)
        for ($i = 0; $i -lt $names.Count; $i++) {
            for ($j = $i + 1; $j -lt $names.Count; $j++) {
                foreach ($a in @(Get-AuditSubnetPrefixes $Subnets @($names[$i]))) {
                    foreach ($b in @(Get-AuditSubnetPrefixes $Subnets @($names[$j]))) {
                        if (Test-AuditPrefixOverlap $a $b) {
                            $inner = if (Test-AuditPrefixCovers $a $b) { $b } else { $a }
                            New-DnsAuditFinding 'Review' 'Client subnets overlap' "$($names[$i]), $($names[$j])" ("{0}: {1}`n{2}: {3}`nExample client: {4}`nA client in the overlap matches both subnets; the first policy in order decides." -f $names[$i], $a.Text, $names[$j], $b.Text, (Get-AuditPrefixSample $inner))
                        }
                    }
                }
            }
        }
    }
}

# Reads what Get-AuditPolicyFindings needs. Zone audit: pass the zone name.
function Write-AuditPolicies([string]$ZoneName, [string]$Source) {
    $serverArgs = Get-AuditServerArgs
    try {
        $subnets = @{}
        foreach ($subnet in @(Get-DnsServerClientSubnet @serverArgs -ErrorAction Stop)) {
            $subnets[[string]$subnet.Name] = @(@($subnet.IPv4Subnet) + @($subnet.IPv6Subnet) | ForEach-Object { [string]$_ } | Where-Object { $_ })
        }
        $serverPolicies = @(Get-DnsServerQueryResolutionPolicy @serverArgs -ErrorAction Stop)
        $zonePolicies = @()
        $zoneScopes = $null
        $recursionScopes = $null
        if ($ZoneName) {
            $zonePolicies = @(Get-DnsServerQueryResolutionPolicy @serverArgs -ZoneName $ZoneName -ErrorAction Stop)
            if (-not $zonePolicies.Count) { return }
            $zoneScopes = @(Get-DnsServerZoneScope @serverArgs -ZoneName $ZoneName -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.ZoneScope })
        }
        else {
            $recursionScopes = @(Get-DnsServerRecursionScope @serverArgs -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name })
        }
        Get-AuditPolicyFindings $serverPolicies $zonePolicies $subnets $zoneScopes $recursionScopes $ZoneName $Source
    }
    catch { New-DnsAuditFinding 'Not verified' 'Policy order and references' $Source $_.Exception.Message; return }
    if (-not $ZoneName) { return }
    try {
        $networks = @{}
        foreach ($name in $subnets.Keys) {
            $networks[$name] = [pscustomobject]@{ Name = $name
                IPv4Subnet = @($subnets[$name] | Where-Object { $_ -notmatch ':' }); IPv6Subnet = @($subnets[$name] | Where-Object { $_ -match ':' }) }
        }
        $apex = @(Get-DnsServerResourceRecord @serverArgs -ZoneName $ZoneName -Name '@' -RRType NS -ErrorAction SilentlyContinue |
            ForEach-Object { ([string]$_.RecordData.NameServer).TrimEnd('.') } | Where-Object { $_.Contains('.') })
        $endpoints = @(Get-AuditNsEndpoints $apex $Source | Where-Object { $_.Address })
        Write-AuditSplitControl $ZoneName $Source $serverPolicies $zonePolicies $networks $zoneScopes $endpoints
    }
    catch { New-DnsAuditFinding 'Not verified' 'Split DNS control queries' $ZoneName $_.Exception.Message }
}

# ---- Split DNS control queries --------------------------------------------------------------------------------
# For names that have records in a zone scope other than the default one: which scope each client network should get by
# the policies of the audited server, and what every NS of the zone really answers to this computer. Queries can only
# leave from this computer's address, so the other networks are shown as "only simulation".

# Which policy decides for $Request (Name, Type, Address, Protocol, Transport, Time): Policy, Action, Scopes, State
# (Match, Default, Unknown). $Policies: server-level (not recursion) then zone policies, each in processing order.
function Get-AuditPolicyDecision($Policies, $Request, [hashtable]$Networks, [string]$ZoneName) {
    foreach ($policy in $Policies) {
        $states = @(foreach ($entry in (@($policy.Criteria | Where-Object { $_ }) | Group-Object { [string]$_.CriteriaType })) {
            $and = @(foreach ($clause in (@($entry.Group | ForEach-Object { @($_.Criteria) | ForEach-Object { [string]$_ } }) -join ';' -split ';' | Where-Object { $_.Trim() })) {
                $parts = @($clause -split ',' | ForEach-Object { $_.Trim() })
                if ($parts.Count -lt 2 -or $parts[0] -notin @('EQ', 'NE')) { $null; continue }
                $hits = @(foreach ($value in $parts[1..($parts.Count - 1)]) {
                    if ($entry.Name -eq 'TransportProtocol') { $value -eq $Request.Transport }
                    else { Test-DnsPolicyValue $entry.Name $value $Request $Networks }
                })
                if ($true -in $hits) { $parts[0] -eq 'EQ' } elseif ($null -in $hits) { $null } else { $parts[0] -eq 'NE' }
            })
            if ($false -in $and) { $false } elseif ($null -in $and -or -not $and.Count) { $null } else { $true }
        })
        $state = if ([string]$policy.Condition -eq 'Or') {
            if ($true -in $states) { 'Match' } elseif ($null -in $states -or -not $states.Count) { 'Unknown' } else { 'NoMatch' }
        }
        else { if ($false -in $states) { 'NoMatch' } elseif ($null -in $states) { 'Unknown' } else { 'Match' } }
        if ($state -eq 'NoMatch') { continue }
        $scopes = @($policy.Content | Where-Object { $_ } | ForEach-Object { [string]$_.ScopeName } | Where-Object { $_ })
        if (-not $scopes.Count -and [string]$policy.Action -eq 'Allow') { $scopes = @($ZoneName) }
        return [pscustomobject]@{ Policy = [string]$policy.Name; Action = [string]$policy.Action; Scopes = $scopes; State = $state; Level = [string]$policy.Level }
    }
    [pscustomobject]@{ Policy = ''; Action = 'Allow'; Scopes = @($ZoneName); State = 'Default' }
}

function Get-AuditSourceAddress([string]$Server) {
    # The local address Windows would use towards $Server: connect a UDP socket (nothing is sent) and read its end point.
    $address = [ipaddress]$Server
    $socket = New-Object Net.Sockets.Socket($address.AddressFamily, [Net.Sockets.SocketType]::Dgram, [Net.Sockets.ProtocolType]::Udp)
    try { $socket.Connect($address, 53); return $socket.LocalEndPoint.Address.IPAddressToString }
    finally { $socket.Close() }
}

function ConvertTo-AuditAnswerText($Values) {
    $list = @($Values | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim().TrimEnd('.').ToLowerInvariant() } | Sort-Object -Unique)
    if ($list.Count) { $list -join ', ' } else { '' }
}

# Get-DnsServerResourceRecord -Name '@' -RRType A also returns A records of other names of the zone (seen on a public DNS server:
# ns1 and ns3 for its zone). Only records whose owner is the asked name are kept.
function Select-AuditOwnRecords([string]$Relative) {
    process {
        $owner = ([string]$_.HostName).TrimEnd('.')
        if ($owner -eq $Relative -or ($Relative -eq '@' -and $owner -in @('', '@'))) { $_ }
    }
}
$script:AuditServerRecordField = @{ A = 'IPv4Address'; AAAA = 'IPv6Address'; CNAME = 'HostNameAlias'; MX = 'MailExchange'; SRV = 'DomainName'
    TXT = 'DescriptiveText'; PTR = 'PtrDomainName'; NS = 'NameServer' }

# A read that found nothing (no such record, policy, zone) is not a read that was refused or failed.
function Test-AuditNotFound($ErrorRecord) {
    [string]$ErrorRecord.CategoryInfo.Category -eq 'ObjectNotFound' -or [string]$ErrorRecord.FullyQualifiedErrorId -match 'WIN32 (9714|9601)'
}

# Answer text of one name in one zone scope. A name with no records of the type but a CNAME is answered with the alias
# (a query for A returns the CNAME and the server follows it): Cname is then set. Error: the records could not be read
# (rights, connection), which is not the same as no records.
function Get-AuditScopeRecordText([hashtable]$ServerArgs, [string]$ZoneName, [string]$Scope, [string]$Relative, [string]$Type) {
    $scopeArgs = @{}
    if ($Scope -and $Scope -ne $ZoneName) { $scopeArgs.ZoneScope = $Scope }
    $read = {
        param([string]$RecordType)
        $field = $script:AuditServerRecordField[$RecordType]
        try {
            $values = @(Get-DnsServerResourceRecord @ServerArgs @scopeArgs -ZoneName $ZoneName -Name $Relative -RRType $RecordType -ErrorAction Stop | Select-AuditOwnRecords $Relative |
                ForEach-Object { if ($RecordType -eq 'TXT') { @($_.RecordData.$field) -join '' } else { [string]$_.RecordData.$field } })
            [pscustomobject]@{ Data = (ConvertTo-AuditAnswerText $values); Error = '' }
        }
        catch {
            if (Test-AuditNotFound $_) { [pscustomobject]@{ Data = ''; Error = '' } }
            else { [pscustomobject]@{ Data = ''; Error = $_.Exception.Message } }
        }
    }
    $typed = & $read $Type
    if ($typed.Error -or $typed.Data -or $Type -eq 'CNAME') { return [pscustomobject]@{ Data = $typed.Data; Cname = $false; Error = $typed.Error } }
    $alias = & $read 'CNAME'
    [pscustomobject]@{ Data = $alias.Data; Cname = [bool]$alias.Data; Error = $alias.Error }
}

# Answer text of a name in several zone scopes: Data and Cname by scope, Errors for scopes that could not be read.
function Get-AuditScopeData([hashtable]$ServerArgs, [string]$ZoneName, $Scopes, [string]$Name, [string]$Type) {
    $relative = if ($Name -eq $ZoneName) { '@' } else { $Name.Substring(0, $Name.Length - $ZoneName.Length - 1) }
    $result = [pscustomobject]@{ Data = @{}; Cname = @{}; Errors = @() }
    foreach ($scope in @($Scopes | Where-Object { $_ } | Sort-Object -Unique)) {
        $text = Get-AuditScopeRecordText $ServerArgs $ZoneName $scope $relative $Type
        $result.Data[$scope] = $text.Data
        if ($text.Cname) { $result.Cname[$scope] = $true }
        if ($text.Error) { $result.Errors += "Records of a zone scope could not be read: $scope - $($text.Error)" }
    }
    $result
}

# The answer of $Server to $Name/$Type without recursion: Code (NOERROR, NXDOMAIN, REFUSED, TIMEOUT, ...), Data, Ttl.
function Invoke-AuditSplitQuery([string]$Server, [string]$Name, [string]$Type) {
    $answer = Invoke-AuditSplitQueryOnce $Server $Name $Type
    Add-AuditBaselineEntry 'Split' $Server $Name $Type $false (ConvertTo-AuditBaselineSplit $answer)
    $answer
}

function Invoke-AuditSplitQueryOnce([string]$Server, [string]$Name, [string]$Type) {
    try {
        $answers = @(Resolve-DnsName -Name $Name -Type $Type -Server $Server -DnsOnly -NoRecursion -NoHostsFile -QuickTimeout -ErrorAction Stop |
            Where-Object { [string]$_.Section -eq 'Answer' -and [string]$_.Type -in @($Type, 'CNAME') })
        $data = foreach ($a in $answers) {
            switch ([string]$a.Type) {
                { $_ -in @('A', 'AAAA') } { $a.IPAddress }
                'CNAME' { $a.NameHost }
                'MX' { $a.NameExchange }
                'SRV' { $a.NameTarget }
                'TXT' { @($a.Strings) -join '' }
                default { $a.NameHost }
            }
        }
        $ttl = @($answers | ForEach-Object { [int]$_.TTL } | Sort-Object | Select-Object -First 1)
        # Raw keeps the case of text records for the baseline; Data is compared with the zone without case.
        $raw = if ($Type -in $script:AuditCaseSensitiveTypes) {
            (@($data | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim().TrimEnd('.') } | Sort-Object -CaseSensitive -Unique)) -join ', '
        } else { $null }
        [pscustomobject]@{ Code = 'NOERROR'; Data = (ConvertTo-AuditAnswerText $data); Ttl = $(if ($ttl.Count) { [string]$ttl[0] } else { '' }); Error = ''; Raw = $raw }
    }
    catch {
        $id = [string](Get-DnsQueryErrorId $_)
        $code = if ($id -match 'NAME_ERROR') { 'NXDOMAIN' } elseif ($id -match 'NO_RECORDS') { 'NOERROR' } elseif ($id -match 'REFUSED') { 'REFUSED' }
            elseif ($id -match 'TIMEOUT') { 'TIMEOUT' } elseif ($id -match 'SERVER_FAILURE') { 'SERVFAIL' } else { 'ERROR' }
        [pscustomobject]@{ Code = $code; Data = ''; Ttl = ''; Error = $_.Exception.Message }
    }
}

# What a client should get by the decision: Code and Data (the union of the chosen scopes; weights pick one of them).
# $CnameScopes: scopes where the name has a CNAME instead of records of the type; the answer then starts with the alias.
function Get-AuditExpectedAnswer($Decision, [hashtable]$ScopeData, [hashtable]$CnameScopes = @{}) {
    if ($Decision.Action -eq 'Deny') { return [pscustomobject]@{ Code = 'REFUSED'; Data = ''; Alternatives = @(); Cname = $false } }
    if ($Decision.Action -eq 'Ignore') { return [pscustomobject]@{ Code = 'TIMEOUT'; Data = ''; Alternatives = @(); Cname = $false } }
    $alternatives = @($Decision.Scopes | ForEach-Object { [string]$ScopeData[$_] })
    $data = ConvertTo-AuditAnswerText (@($alternatives | ForEach-Object { $_ -split ', ' }))
    $cname = @($Decision.Scopes | Where-Object { $CnameScopes -and $CnameScopes[$_] }).Count -gt 0
    [pscustomobject]@{ Code = 'NOERROR'; Data = $data; Alternatives = $alternatives; Cname = $cname }
}

function Test-AuditSplitAnswer($Expected, $Actual) {
    if ($Actual.Code -in @('TIMEOUT', 'ERROR') -and $Expected.Code -ne 'TIMEOUT') { return 'Failed' }
    # SERVFAIL is a failure of the server (zone not loaded, DNSSEC, forwarders), not an answer of another scope.
    if ($Actual.Code -eq 'SERVFAIL' -and $Expected.Code -ne 'SERVFAIL') { return 'ServerError' }
    # no records in the chosen scope: NXDOMAIN and an empty NOERROR are both right
    if ($Expected.Code -eq 'NOERROR' -and -not $Expected.Data -and $Actual.Code -in @('NOERROR', 'NXDOMAIN') -and -not $Actual.Data) { return 'Matches' }
    if ($Expected.Code -ne $Actual.Code) { return 'Differs' }
    if ($Expected.Code -ne 'NOERROR') { return 'Matches' }
    # an alias in the scope: the answer starts with the CNAME and may carry the records of its target as well
    if ($Expected.PSObject.Properties['Cname'] -and $Expected.Cname) {
        $items = @(([string]$Actual.Data) -split ', ' | Where-Object { $_ })
        if (@(@($Expected.Alternatives) + @($Expected.Data) | Where-Object { $_ -and $_ -in $items }).Count) { return 'Matches' }
        return 'Differs'
    }
    # weighted scopes: any one of them is a right answer
    if ($Actual.Data -eq $Expected.Data -or $Actual.Data -in @($Expected.Alternatives)) { return 'Matches' }
    return 'Differs'
}

function Format-AuditDecisionScope($Decision) { if ($Decision.Action -eq 'Allow') { $Decision.Scopes -join ', ' } else { $Decision.Action } }
function Format-AuditDecisionPolicy($Decision) { if ($Decision.Policy) { $Decision.Policy } else { 'none (default scope)' } }
function Format-AuditExpected($Expected) { if ($Expected.Data) { $Expected.Data } elseif ($Expected.Code -eq 'NOERROR') { 'no records' } else { $Expected.Code } }

# Why a server answers other than the policies say: its own copy of the deciding policy and of the chosen scope.
# A policy and scope that are there and give the expected answer mean the running service has not taken them:
# seen on DCs where the zone scope came by AD replication; only a restart of the DNS Server service helped.
function Get-AuditSplitDiffersHint([string]$ZoneName, [string]$Name, [string]$Type, $Decision, $Expected, [hashtable]$ServerArgs) {
    if ($Decision.Action -ne 'Allow' -or -not $Decision.Policy -or $Decision.Level -eq 'Server') { return @() }
    try {
        $policy = @(Get-DnsServerQueryResolutionPolicy @ServerArgs -ZoneName $ZoneName -ErrorAction Stop | Where-Object { [string]$_.Name -eq $Decision.Policy })[0]
    }
    catch { return @("Policies of this server could not be read: $($_.Exception.Message)") }
    if (-not $policy) { return @("Policy is not on this server: $($Decision.Policy)", 'Deploy the policies to this server.') }
    if ($policy.IsEnabled -eq $false -or [string]$policy.IsEnabled -eq 'False') { return @("Policy is disabled on this server: $($Decision.Policy)") }
    $scopes = @($policy.Content | ForEach-Object { [string]$_.ScopeName } | Where-Object { $_ } | Sort-Object)
    if (($scopes -join ',') -ne (@($Decision.Scopes | Sort-Object) -join ',')) {
        return @("Policy on this server sends clients to another scope: $($Decision.Policy) -> $(if ($scopes.Count) { $scopes -join ', ' } else { '-' })")
    }
    $scopeData = Get-AuditScopeData $ServerArgs $ZoneName $scopes $Name $Type
    if ($scopeData.Errors.Count) { return @($scopeData.Errors) }
    $data = @($scopes | ForEach-Object { [string]$scopeData.Data[$_] })
    if (-not ($Expected.Data -eq ($data -join ', ') -or @($data | Where-Object { $_ -and $_ -in @($Expected.Alternatives) }).Count)) {
        return @("Zone scope on this server has other records: $($scopes -join ', ') = $(if (($data -join '')) { $data -join ', ' } else { '-' })")
    }
    @("Policy and zone scope on this server are the same, but not applied: $($Decision.Policy) -> $($scopes -join ', ')",
        'The DNS Server service has probably not loaded the zone scope that came by AD replication. Restart the DNS Server service on this server (Restart-Service DNS) and run the check again.')
}

# Does a server apply its own Split DNS policies? Queries from this computer to the server, compared with what the
# server's own policies, client networks and zone scopes give for this computer's address. Used after a policy is
# copied: on DCs where the zone scope came by AD replication the service applied a new policy only after a restart.
# $Policy limits the check to names in the scopes of that policy. Check:
#   Policy works        every query asked was answered as the policies say;
#   Partly verified     some answers matched, the rest got no answer or could not be predicted;
#   Policy not applied  the server holds the same policy and scope but answers otherwise: a restart of the service helps;
#   Answer differs      another answer for another reason (the hint names it): a restart does not help;
#   Server returned an error  SERVFAIL: a failure of the server, not of the policy;
#   Not verified        nothing could be compared from this computer.
# Matched and Asked give the coverage: how many of the queries sent were answered as expected.
function Test-SplitPolicyEffect([string]$Server, [string]$ZoneName, [hashtable]$ServerArgs, [string]$Policy = '', [int]$NameLimit = 3) {
    $result = { param($check, $lines, $matched = 0, $asked = 0)
        [pscustomobject]@{ Server = $Server; Check = $check; Matched = $matched; Asked = $asked; 'Check details' = (@($lines) -join "`n") } }
    $zonePolicies = @(Get-DnsServerQueryResolutionPolicy @ServerArgs -ZoneName $ZoneName -ErrorAction Stop)
    $serverPolicies = @(Get-DnsServerQueryResolutionPolicy @ServerArgs -ErrorAction SilentlyContinue)
    $networks = @{}
    foreach ($network in @(Get-DnsServerClientSubnet @ServerArgs -ErrorAction SilentlyContinue)) { $networks[[string]$network.Name] = $network }
    $scopes = @(Get-DnsServerZoneScope @ServerArgs -ZoneName $ZoneName -ErrorAction Stop | ForEach-Object { [string]$_.ZoneScope } | Where-Object { $_ -and $_ -ne $ZoneName })
    if ($Policy) {
        $chosen = @($zonePolicies | Where-Object { [string]$_.Name -eq $Policy })
        if (-not $chosen.Count) { return & $result 'Not verified' @("Policy is not on this server: $Policy") }
        $scopes = @($scopes | Where-Object { $_ -in @($chosen[0].Content | ForEach-Object { [string]$_.ScopeName }) })
    }
    if (-not $scopes.Count) { return & $result 'Not verified' @('No zone scope of the policies to ask for.') }
    $address = @(try { [Net.Dns]::GetHostAddresses($Server) | Sort-Object { $_.AddressFamily -ne 'InterNetwork' } | ForEach-Object IPAddressToString } catch { })
    if (-not $address.Count) { return & $result 'Not verified' @("The server name could not be resolved: $Server") }
    $local = try { Get-AuditSourceAddress $address[0] } catch { '' }
    if (-not $local) { return & $result 'Not verified' @("No route from this computer to the server: $($address[0])") }
    $tests = @()
    $keys = @{}
    foreach ($scope in $scopes) {
        foreach ($record in @(Get-DnsServerResourceRecord @ServerArgs -ZoneName $ZoneName -ZoneScope $scope -ErrorAction SilentlyContinue |
            Where-Object { [string]$_.RecordType -in @('A', 'AAAA', 'CNAME', 'MX', 'SRV', 'TXT') })) {
            $owner = ([string]$record.HostName).TrimEnd('.')
            $fqdn = if ($owner -in @('', '@')) { $ZoneName } elseif ($owner.EndsWith(".$ZoneName", [StringComparison]::OrdinalIgnoreCase)) { $owner } else { "$owner.$ZoneName" }
            $key = "$($fqdn.ToLowerInvariant())|$($record.RecordType)"
            if (-not $keys.ContainsKey($key)) { $keys[$key] = $true; $tests += [pscustomobject]@{ Name = $fqdn; Type = [string]$record.RecordType } }
        }
    }
    $tests = @($tests | Sort-Object Name, Type | Select-Object -First $NameLimit)
    if (-not $tests.Count) { return & $result 'Not verified' @("No records in the zone scopes: $($scopes -join ', ')") }
    $policies = @(@($serverPolicies | Where-Object { $_ -and $_.IsEnabled -ne $false -and [string]$_.IsEnabled -ne 'False' -and [string]$_.AppliesOn -notmatch 'Recursion' } | Sort-Object ProcessingOrder) +
        @($zonePolicies | Where-Object { $_ -and $_.IsEnabled -ne $false -and [string]$_.IsEnabled -ne 'False' } | Sort-Object ProcessingOrder))
    $clock = (Get-Date).TimeOfDay
    $lines = @("Server: $Server ($($address[0]))", "Client address: $local")
    $worked = 0; $failed = 0; $errors = 0; $silent = 0; $outside = 0; $unknown = 0; $asked = 0; $hint = @(); $stale = $false
    foreach ($test in $tests) {
        $request = @{ Name = $test.Name; Type = $test.Type; Time = (New-TimeSpan -Hours $clock.Hours -Minutes $clock.Minutes); Address = [ipaddress]$local; Transport = 'UDP'
            Protocol = $(if (([ipaddress]$local).AddressFamily -eq 'InterNetwork') { 'IPv4' } else { 'IPv6' }) }
        $decision = Get-AuditPolicyDecision $policies $request $networks $ZoneName
        if ($decision.State -eq 'Unknown') { $unknown++; $lines += "Answer could not be predicted: $($test.Name) $($test.Type)"; continue }
        if ($decision.State -eq 'Default' -or ($Policy -and $decision.Policy -ne $Policy)) {
            $outside++; $lines += "This computer is not a client of the policy: $($test.Name) $($test.Type) -> $(Format-AuditDecisionPolicy $decision)"; continue
        }
        $scopeData = Get-AuditScopeData $ServerArgs $ZoneName @(@($ZoneName) + @($decision.Scopes)) $test.Name $test.Type
        if ($scopeData.Errors.Count) { $unknown++; $lines += @("Answer could not be predicted: $($test.Name) $($test.Type)") + $scopeData.Errors; continue }
        $expected = Get-AuditExpectedAnswer $decision $scopeData.Data $scopeData.Cname
        $actual = Invoke-AuditSplitQueryOnce $address[0] $test.Name $test.Type
        $asked++
        $verdict = Test-AuditSplitAnswer $expected $actual
        $lines += @("Name: $($test.Name) $($test.Type)", "Policy: $(Format-AuditDecisionPolicy $decision)", "Expected scope: $(Format-AuditDecisionScope $decision)",
            "Expected answer: $(Format-AuditExpected $expected)", "Actual answer: $(if ($actual.Data) { $actual.Data } else { $actual.Code })")
        switch ($verdict) {
            'Matches' { $worked++ }
            'Differs' {
                $failed++
                $found = @(Get-AuditSplitDiffersHint $ZoneName $test.Name $test.Type $decision $expected $ServerArgs)
                # Only "same policy and scope, not applied" points to a service that has not loaded them.
                if (@($found | Where-Object { $_ -like 'Policy and zone scope on this server are the same, but not applied:*' }).Count) { $stale = $true }
                $hint += @($found | Where-Object { $_ -notin $hint })
            }
            'ServerError' { $errors++; $lines += "Server error: $($actual.Code)$(if ($actual.Error) { ' - ' + $actual.Error })" }
            default { $silent++; if ($actual.Error) { $lines += "Query failed: $($actual.Error)" } }
        }
    }
    $coverage = @("Queries sent: $asked", "Answers matched: $worked")
    if ($failed) { $coverage += "Answers differ: $failed" }
    if ($errors) { $coverage += "Server errors: $errors" }
    if ($silent) { $coverage += "No answer: $silent" }
    if ($unknown) { $coverage += "Answers not predicted: $unknown" }
    if ($outside) { $coverage += "Names not for this computer: $outside" }
    $lines = @($lines[0], $lines[1]) + $coverage + @($lines | Select-Object -Skip 2)
    if ($stale) { return & $result 'Policy not applied' ($lines + $hint) $worked $asked }
    if ($failed) { return & $result 'Answer differs' ($lines + $hint + 'A restart of the DNS Server service does not fix this: correct the policy, scope or records named above.') $worked $asked }
    if ($errors) { return & $result 'Server returned an error' ($lines + 'Check the zone and the DNS Server event log on this server.') $worked $asked }
    if ($worked -and $worked -eq $asked -and -not $unknown) { return & $result 'Policy works' $lines $worked $asked }
    if ($worked) { return & $result 'Partly verified' $lines $worked $asked }
    if ($outside -and -not $unknown -and -not $silent) {
        $lines += 'The check needs a client from the networks of the policy: run it from such a computer, or ask a client there (nslookup <name> <server>).'
    }
    & $result 'Not verified' $lines $worked $asked
}

# Restart of the DNS Server service through the CIM session of the target, then a wait until it answers RPC again.
# With $Server and $ZoneName it also waits until the server answers the SOA of the zone over DNS: only then do its clients get answers again.
function Restart-DnsServerServiceOnTarget([hashtable]$ServerArgs, [int]$TimeoutSec = 90, [string]$Server = '', [string]$ZoneName = '') {
    if (-not $ServerArgs.CimSession) { throw 'A CIM session to the server is required to restart the DNS Server service.' }
    $service = Get-CimInstance -CimSession $ServerArgs.CimSession -ClassName Win32_Service -Filter "Name='DNS'" -ErrorAction Stop
    if (-not $service) { throw 'The DNS Server service was not found on the server.' }
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $wait = {
        param($state)
        while ((Get-Date) -lt $deadline) {
            $current = Get-CimInstance -CimSession $ServerArgs.CimSession -ClassName Win32_Service -Filter "Name='DNS'" -ErrorAction Stop
            if ([string]$current.State -eq $state) { return }
            Start-Sleep -Milliseconds 700
        }
        throw "The DNS Server service did not reach the state in time: $state"
    }
    if ([string]$service.State -ne 'Stopped') {
        $stop = Invoke-CimMethod -InputObject $service -MethodName StopService -ErrorAction Stop
        if ($stop.ReturnValue -notin @(0, 5)) { throw "The DNS Server service could not be stopped: Win32_Service error $($stop.ReturnValue)" }
        & $wait 'Stopped'
    }
    $service = Get-CimInstance -CimSession $ServerArgs.CimSession -ClassName Win32_Service -Filter "Name='DNS'" -ErrorAction Stop
    $start = Invoke-CimMethod -InputObject $service -MethodName StartService -ErrorAction Stop
    if ($start.ReturnValue -notin @(0, 10)) { throw "The DNS Server service could not be started: Win32_Service error $($start.ReturnValue)" }
    & $wait 'Running'
    # the service loads its zones from AD after it starts: wait until it answers management calls
    $managed = $false
    while ((Get-Date) -lt $deadline) {
        try { $null = Get-DnsServerSetting -CimSession $ServerArgs.CimSession -ErrorAction Stop; $managed = $true; break }
        catch { Start-Sleep -Seconds 2 }
    }
    if (-not $managed) { throw 'The DNS Server service started but does not answer yet.' }
    if (-not $Server -or -not $ZoneName) { Start-Sleep -Seconds 3; return }
    while ((Get-Date) -lt $deadline) {
        try {
            $soa = @(Resolve-DnsName -Name "$($ZoneName.TrimEnd('.'))." -Type SOA -Server $Server -DnsOnly -NoRecursion -NoHostsFile -QuickTimeout -ErrorAction Stop |
                Where-Object { [string]$_.Type -eq 'SOA' })
            if ($soa.Count) { return }
        }
        catch { }
        Start-Sleep -Seconds 2
    }
    throw "The DNS Server service started but does not answer DNS queries for the zone yet: $ZoneName"
}

function Write-AuditSplitControl([string]$ZoneName, [string]$Source, $ServerPolicies, $ZonePolicies, [hashtable]$Networks, [string[]]$ZoneScopes,
    $Endpoints, [int]$NameLimit = 8) {
    $serverArgs = Get-AuditServerArgs
    $scopes = @($ZoneScopes | Where-Object { $_ -and $_ -ne $ZoneName })
    if (-not $scopes.Count) { return }
    # names with records in a non-default scope
    $tests = @()
    $keys = @{}
    foreach ($scope in $scopes) {
        foreach ($record in @(Get-DnsServerResourceRecord @serverArgs -ZoneName $ZoneName -ZoneScope $scope -ErrorAction SilentlyContinue |
            Where-Object { [string]$_.RecordType -in @('A', 'AAAA', 'CNAME', 'MX', 'SRV', 'TXT') })) {
            $owner = ([string]$record.HostName).TrimEnd('.')
            $fqdn = if ($owner -in @('', '@')) { $ZoneName } elseif ($owner.EndsWith(".$ZoneName", [StringComparison]::OrdinalIgnoreCase)) { $owner } else { "$owner.$ZoneName" }
            $key = "$($fqdn.ToLowerInvariant())|$($record.RecordType)"
            if (-not $keys.ContainsKey($key)) { $keys[$key] = $true; $tests += [pscustomobject]@{ Name = $fqdn; Type = [string]$record.RecordType } }
        }
    }
    $skipped = [Math]::Max(0, $tests.Count - $NameLimit)
    $tests = @($tests | Sort-Object Name, Type | Select-Object -First $NameLimit)
    if (-not $tests.Count) { return }
    $policies = @(@($ServerPolicies | Where-Object { $_ -and $_.IsEnabled -ne $false -and [string]$_.IsEnabled -ne 'False' -and [string]$_.AppliesOn -notmatch 'Recursion' } | Sort-Object ProcessingOrder) +
        @($ZonePolicies | Where-Object { $_ -and $_.IsEnabled -ne $false -and [string]$_.IsEnabled -ne 'False' } | Sort-Object ProcessingOrder))
    # client networks the zone policies look at, each with a sample address, plus clients outside all of them
    $networkNames = @($ZonePolicies | ForEach-Object { @($_.Criteria | Where-Object { [string]$_.CriteriaType -eq 'ClientSubnet' }) } |
        ForEach-Object { @($_.Criteria) -join ';' -split '[;,]' } | ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and $_ -notin @('EQ', 'NE') -and $Networks.ContainsKey($_) } | Sort-Object -Unique)
    $samples = @(foreach ($name in $networkNames) {
        $prefix = @(@($Networks[$name].IPv4Subnet) + @($Networks[$name].IPv6Subnet) | Where-Object { $_ } | ForEach-Object { Get-AuditPrefix ([string]$_) } | Where-Object { $_ })
        if ($prefix.Count) { [pscustomobject]@{ Network = $name; Address = Get-AuditPrefixSample $prefix[0] } }
    })
    $samples += [pscustomobject]@{ Network = 'Other clients'; Address = '192.0.2.1' }
    $clock = (Get-Date).TimeOfDay
    $time = New-TimeSpan -Hours $clock.Hours -Minutes $clock.Minutes
    # servers to ask: the audited server and the zone NS
    $servers = @()
    $own = @(try { [Net.Dns]::GetHostAddresses($Source) | Where-Object { $_.AddressFamily -eq 'InterNetwork' -and -not [ipaddress]::IsLoopback($_) } | ForEach-Object IPAddressToString } catch { })
    if ($own.Count) { $servers += [pscustomobject]@{ Host = $Source; Address = $own[0] } }
    $servers += @($Endpoints | Where-Object { $_.Address -and $_.Address -notin $own } | ForEach-Object { [pscustomobject]@{ Host = $_.Host; Address = $_.Address } })
    foreach ($test in $tests) {
        $read = Get-AuditScopeData $serverArgs $ZoneName @(@($ZoneName) + $scopes) $test.Name $test.Type
        $scopeData = $read.Data
        $tested = @{}
        foreach ($server in $servers) {
            $local = try { Get-AuditSourceAddress $server.Address } catch { '' }
            if (-not $local) { continue }
            $request = @{ Name = $test.Name; Type = $test.Type; Time = $time; Address = [ipaddress]$local; Transport = 'UDP'
                Protocol = $(if (([ipaddress]$local).AddressFamily -eq 'InterNetwork') { 'IPv4' } else { 'IPv6' }) }
            $decision = Get-AuditPolicyDecision $policies $request $Networks $ZoneName
            $inNetworks = @($networkNames | Where-Object { Test-DnsPolicyValue 'ClientSubnet' $_ $request $Networks })
            $network = if ($inNetworks.Count) { $inNetworks -join ', ' } else { 'Other clients' }
            foreach ($n in $inNetworks) { $tested[$n] = $true }
            if (-not $inNetworks.Count) { $tested['Other clients'] = $true }
            $expected = Get-AuditExpectedAnswer $decision $scopeData $read.Cname
            $actual = Invoke-AuditSplitQuery $server.Address $test.Name $test.Type
            # records that could not be read give no model: "no records" would be a guess
            $result = if ($decision.State -eq 'Unknown' -or $read.Errors.Count) { 'Unknown' } else { Test-AuditSplitAnswer $expected $actual }
            $lines = @("Server: $($server.Host) ($($server.Address))", "Network: $network", "Client address: $local",
                "Expected scope: $(Format-AuditDecisionScope $decision)", "Policy: $(Format-AuditDecisionPolicy $decision)",
                "Expected answer: $(Format-AuditExpected $expected)", "Actual answer: $(if ($actual.Data) { $actual.Data } else { '-' })",
                "TTL: $(if ($actual.Ttl) { $actual.Ttl } else { '-' })", "Response code: $($actual.Code)")
            $other = @($scopeData.Keys | Where-Object { $actual.Data -and $scopeData[$_] -eq $actual.Data -and $_ -notin @($decision.Scopes) } | Sort-Object)
            if ($result -eq 'Differs' -and $other.Count) { $lines += "The answer is the one of scope: $($other -join ', ')" }
            $hint = @()
            if ($result -eq 'Differs') {
                $session = $null
                try {
                    $isSource = $server.Host.TrimEnd('.') -eq $Source.TrimEnd('.') -or $server.Address -in $own
                    $hostArgs = if ($isSource) { $serverArgs }
                    else {
                        # no WinRM session (rights, firewall): the DNS cmdlets can still reach the server by name
                        try { $session = Open-PeerSession $server.Host; @{ CimSession = $session } } catch { @{ ComputerName = $server.Host } }
                    }
                    $hint = @(Get-AuditSplitDiffersHint $ZoneName $test.Name $test.Type $decision $expected $hostArgs)
                }
                catch { $hint = @("The policies of this server could not be read: $($_.Exception.Message)") }
                finally { if ($session) { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue } }
            }
            $object = "$($test.Name) $($test.Type) · $($server.Host)"
            switch ($result) {
                'Matches' { New-DnsAuditFinding 'Information' 'Split DNS answer matches the policy' $object ($lines -join "`n") }
                'Differs' { New-DnsAuditFinding 'Warning' 'Split DNS answer differs from the policy' $object (($lines + 'Clients of this network get another answer from this server than the policies of the audited server give.' + $hint) -join "`n") }
                'ServerError' { New-DnsAuditFinding 'Warning' 'Server returned an error to a Split DNS query' $object (($lines + 'The server failed to answer (SERVFAIL): check the zone and the event log of this server. This is not a policy that is not applied.') -join "`n") }
                'Unknown' {
                    $why = if ($read.Errors.Count) { $read.Errors } else { @('A policy criterion (time of day, server interface) could not be evaluated here.') }
                    New-DnsAuditFinding 'Not verified' 'Split DNS answer could not be predicted' $object (($lines + $why) -join "`n")
                }
                default { New-DnsAuditFinding 'Not verified' 'Split DNS control query failed' $object (($lines + $actual.Error) -join "`n") }
            }
        }
        # records that could not be read give no model for the other networks either (already reported above)
        foreach ($sample in @($samples | Where-Object { -not $tested.ContainsKey($_.Network) -and -not $read.Errors.Count })) {
            $request = @{ Name = $test.Name; Type = $test.Type; Time = $time; Address = [ipaddress]$sample.Address; Transport = 'UDP'
                Protocol = $(if (([ipaddress]$sample.Address).AddressFamily -eq 'InterNetwork') { 'IPv4' } else { 'IPv6' }) }
            $decision = Get-AuditPolicyDecision $policies $request $Networks $ZoneName
            $expected = Get-AuditExpectedAnswer $decision $scopeData $read.Cname
            New-DnsAuditFinding 'Information' 'Split DNS answer: only simulation' "$($test.Name) $($test.Type) · $($sample.Network)" ((@(
                "Network: $($sample.Network)", "Client address: $($sample.Address)", "Expected scope: $(Format-AuditDecisionScope $decision)",
                "Policy: $(Format-AuditDecisionPolicy $decision)", "Expected answer: $(Format-AuditExpected $expected)",
                'A query from this network cannot be sent from this computer; the answer is predicted from the policies of the audited server.')) -join "`n")
        }
    }
    if ($skipped) { New-DnsAuditFinding 'Information' 'Split DNS control queries limited' $ZoneName "Names not checked: $skipped" }
}

# ---- Split DNS across servers --------------------------------------------------------------------------------
# Policies, client subnets, zone scopes and records of a Split DNS zone on every server that serves it: the zone NS,
# the domain controllers that hold the AD zone and servers named in the audit dialog. Each finding opens the
# zone comparison page ("Replication") on double-click.
function New-AuditCompareFinding([string]$Severity, [string]$Check, [string]$Object, [string]$Details) {
    $row = New-DnsAuditFinding $Severity $Check $Object $Details
    $row | Add-Member -NotePropertyName OpenPage -NotePropertyValue 'Replication'
    $row
}

function Compare-AuditZonePolicies($SourceRules, $PeerRules, [string]$Peer) {
    $source = @{}; foreach ($r in @($SourceRules | Where-Object { $_ })) { $source[[string]$r.Name] = $r }
    $other = @{}; foreach ($r in @($PeerRules | Where-Object { $_ })) { $other[[string]$r.Name] = $r }
    foreach ($name in @(@($source.Keys) + @($other.Keys) | Sort-Object -Unique)) {
        if (-not $other.ContainsKey($name)) {
            New-AuditCompareFinding 'Warning' 'Policy is missing on a server' "$name · $Peer" ("Server: $Peer`nPolicy: $name`nCriteria: $(Format-AuditPolicyCriteria $source[$name] $null)`nClients that ask this server do not get the policy.")
            continue
        }
        if (-not $source.ContainsKey($name)) {
            New-AuditCompareFinding 'Warning' 'Policy exists only on another server' "$name · $Peer" ("Server: $Peer`nPolicy: $name`nCriteria: $(Format-AuditPolicyCriteria $other[$name] $null)")
            continue
        }
        $a = Get-PolicyValues $source[$name]
        $b = Get-PolicyValues $other[$name]
        $diff = @(foreach ($key in @($a.Keys)) { if ([string]$a[$key] -ne [string]$b[$key]) { "${key}: $($a[$key]) -> $($b[$key])" } })
        if (-not $diff.Count) { continue }
        $check = if ($diff.Count -eq 1 -and $diff[0] -like 'Order:*') { 'Policy processing order differs between servers' } else { 'Policy differs between servers' }
        New-AuditCompareFinding 'Warning' $check "$name · $Peer" ((@("Server: $Peer", "Policy: $name", 'Audited server -> other server:') + $diff) -join "`n")
    }
}

# Findings for one peer from what was read there (testable without servers).
function Get-AuditPeerSplitFindings([string]$Peer, $SourceRules, $PeerRules, $NetworkChecks, $RecordDifferences, [bool]$BothInAd) {
    $rows = @(Compare-AuditZonePolicies $SourceRules $PeerRules $Peer)
    foreach ($n in @($NetworkChecks | Where-Object { $_ })) {
        $text = "Server: $Peer`nClient subnet: $($n.Network)`nAudited server: $($n.'Source CIDRs')`nOther server: $($n.'NS CIDRs')`nPolicies here: $($n.'Source policies')`nPolicies there: $($n.'NS policies')"
        switch ($n.Status) {
            'Missing on NS' { $rows += New-AuditCompareFinding 'Warning' 'Client subnet is missing on a server' "$($n.Network) · $Peer" $text }
            'Different' { $rows += New-AuditCompareFinding 'Warning' 'Client subnet CIDRs differ between servers' "$($n.Network) · $Peer" $text }
            'Missing on source' { $rows += New-AuditCompareFinding 'Review' 'Client subnet exists only on another server' "$($n.Network) · $Peer" $text }
        }
    }
    # Apex NS of two AD copies (each DC adds its own NS on load) is replication in progress, not a finding.
    $differences = @($RecordDifferences | Where-Object { $_ -and $_.Status -ne 'NS replicating' })
    foreach ($scopeRow in @($differences | Where-Object { -not $_.Type })) {
        if ($scopeRow.Status -eq 'Missing scope on NS') { $rows += New-AuditCompareFinding 'Warning' 'Zone scope is missing on a server' "$($scopeRow.Scope) · $Peer" "Server: $Peer`nZone scope: $($scopeRow.Scope)" }
        else { $rows += New-AuditCompareFinding 'Review' 'Zone scope exists only on another server' "$($scopeRow.Scope) · $Peer" "Server: $Peer`nZone scope: $($scopeRow.Scope)" }
    }
    foreach ($group in @($differences | Where-Object { $_.Type } | Group-Object Scope)) {
        $examples = @($group.Group | Select-Object -First 8 | ForEach-Object { "$($_.Status): $($_.Name) $($_.Type) $($_.'Source data') -> $($_.'NS data')" })
        $lines = @("Server: $Peer", "Zone scope: $($group.Name)", "Differences: $($group.Count)") + $examples
        if ($BothInAd) { $lines += 'Both copies are stored in AD: the difference may be replication that has not finished yet.' }
        $rows += New-AuditCompareFinding $(if ($BothInAd) { 'Review' } else { 'Warning' }) 'Records of a zone scope differ between servers' "$($group.Name) · $Peer" ($lines -join "`n")
    }
    if (-not $rows.Count) { $rows += New-AuditCompareFinding 'Information' 'Split DNS configuration matches on server' $Peer "Server: $Peer`nPolicies, client subnets, zone scopes and records match." }
    $rows
}

function Write-AuditSplitConsistency([string]$ZoneName, [string]$Source, $Hosted, [int]$Limit = 25) {
    $serverArgs = Get-AuditServerArgs
    $sourceRules = @(Get-DnsServerQueryResolutionPolicy @serverArgs -ZoneName $ZoneName -ErrorAction SilentlyContinue)
    $baseline = Get-ZoneSnapshot $Target -IncludeDisplayData
    if (-not $sourceRules.Count -and $baseline.Scopes.Count -le 1) { return }
    $peers = [ordered]@{}
    foreach ($name in @(Get-SnapshotPeers $baseline $Source)) { $peers[([string]$name).ToLowerInvariant()] = 'NS' }
    foreach ($name in @(([string]$AuditCompareServers) -split '[,;\s]+' | Where-Object { $_ })) {
        $key = $name.Trim().TrimEnd('.').ToLowerInvariant()
        if (-not $peers.Contains($key)) { $peers[$key] = 'Selected' }
    }
    if ($Hosted.IsDsIntegrated) {
        try {
            $directory = if ($AuditDirectoryServer) { $AuditDirectoryServer } else { $Source }
            foreach ($dc in @([SplitDns.AdReplication]::ReadForestControllers($directory, $Credential))) {
                $key = ([string]$dc).TrimEnd('.').ToLowerInvariant()
                if ($key -and -not $peers.Contains($key)) { $peers[$key] = 'DC' }
            }
        }
        catch { New-DnsAuditFinding 'Not verified' 'Domain controllers for the Split DNS comparison' $ZoneName $_.Exception.Message }
    }
    $self = $Source.TrimEnd('.').ToLowerInvariant()
    $compared = 0
    foreach ($peer in @($peers.Keys)) {
        if ($peer -eq $self -or (-not $self.Contains('.') -and $peer.Split('.')[0] -eq $self) -or (-not $peer.Contains('.') -and $self.Split('.')[0] -eq $peer)) { continue }
        if ($compared -ge $Limit) {
            New-DnsAuditFinding 'Information' 'Split DNS comparison limited' $ZoneName "Servers not compared: $(@($peers.Keys).Count - $compared)"
            break
        }
        $session = $null
        try {
            $session = Open-PeerSession $peer
            # A refused read is not a missing zone: only "not found" means the server does not hold it (other errors go to the catch below).
            $peerZone = try { Get-DnsServerZone -CimSession $session -Name $ZoneName -ErrorAction Stop } catch { if (Test-AuditNotFound $_) { $null } else { throw } }
            if (-not $peerZone -or [string]$peerZone.ZoneType -notin @('Primary', 'Secondary')) {
                # a DC of another domain does not hold this AD zone: nothing to compare
                if ($peers[$peer] -eq 'NS') { New-AuditCompareFinding 'Warning' 'Zone is missing on a server that should serve it' $peer "Server: $peer`nListed as: $($peers[$peer])" }
                # A server picked for comparison may be only a resolver: its answers are checked by the resolver test.
                elseif ($peers[$peer] -eq 'Selected') { New-AuditCompareFinding 'Information' 'Selected server does not hold the zone' $peer "Server: $peer`nListed as: $($peers[$peer])`nThe server does not hold the zone: only its answers as a resolver are checked." }
                continue
            }
            $compared++
            $peerTarget = @{ CimSession = $session; ZoneName = $ZoneName }
            $peerRules = @(Get-DnsServerQueryResolutionPolicy -CimSession $session -ZoneName $ZoneName -ErrorAction Stop)
            $networks = @(Compare-ZoneNetworks $Target $peerTarget $sourceRules $peerRules)
            $replica = Get-ZoneSnapshot $peerTarget -IncludeDisplayData
            $bothInAd = [bool]($Hosted.IsDsIntegrated -and $peerZone.IsDsIntegrated)
            $records = @(Compare-SnapshotRecords $baseline $replica -IgnoreSoa -AdApexNs:$bothInAd)
            Get-AuditPeerSplitFindings $peer $sourceRules $peerRules $networks $records $bothInAd
        }
        catch { New-AuditCompareFinding 'Not verified' 'Server could not be compared' $peer "Server: $peer`n$($_.Exception.Message)" }
        finally { if ($session) { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue } }
    }
}

# ---- Delegation seen from the parent and from the zone -------------------------------------------------------
# Parent on the audited server (Get-DnsServerZoneDelegation) or, for a public zone, a referral from a parent NS.
function Get-AuditDelegationView([string]$ZoneName, [string]$Source, $PublicResolver) {
    $serverArgs = Get-AuditServerArgs
    $labels = $ZoneName.TrimEnd('.').Split('.')
    for ($i = 1; $i -lt $labels.Count; $i++) {
        $parent = $labels[$i..($labels.Count - 1)] -join '.'
        $zone = Get-DnsServerZone @serverArgs -Name $parent -ErrorAction SilentlyContinue
        if (-not $zone -or [string]$zone.ZoneType -notin @('Primary', 'Secondary')) { continue }
        $child = $labels[0..($i - 1)] -join '.'
        $items = @(Get-DnsServerZoneDelegation @serverArgs -Name $parent -ChildZoneName $child -ErrorAction SilentlyContinue)
        $glue = @{}
        $ns = @(foreach ($item in $items) {
            $nsName = ([string]$item.NameServer.RecordData.NameServer).TrimEnd('.').ToLowerInvariant()
            if (-not $nsName) { continue }
            $ips = @($item.IPAddress | Where-Object { $_ } | ForEach-Object { [string]$_.RecordData.IPv4Address + [string]$_.RecordData.IPv6Address } | Where-Object { $_ })
            if ($ips.Count) { $glue[$nsName] = @($ips | ForEach-Object { ([ipaddress]$_).IPAddressToString }) }
            $nsName
        })
        return [pscustomobject]@{ Parent = $parent; Kind = 'Local'; From = "$Source (zone $parent)"; Found = [bool]$ns.Count; Ns = @($ns | Sort-Object -Unique); Glue = $glue }
    }
    if (-not $PublicResolver -or (Test-AuditInternalZone $ZoneName)) { return $null }
    for ($i = 1; $i -lt $labels.Count; $i++) {
        $parent = $labels[$i..($labels.Count - 1)] -join '.'
        $parentNs = @(try { Resolve-DnsName -Name "$parent." -Type NS -Server ([string]$PublicResolver) -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop |
            Where-Object { [string]$_.Section -eq 'Answer' -and [string]$_.Type -eq 'NS' } | ForEach-Object { ([string]$_.NameHost).TrimEnd('.') } } catch { })
        if (-not $parentNs.Count) { continue }
        foreach ($server in ($parentNs | Sort-Object)) {
            $address = @(Get-AuditHostAddresses $server ([string]$PublicResolver) | Where-Object { $_ -notmatch ':' } | Select-Object -First 1)
            if (-not $address.Count) { continue }
            try {
                $answer = @(Resolve-DnsName -Name "$ZoneName." -Type NS -Server $address[0] -DnsOnly -NoHostsFile -NoRecursion -QuickTimeout -ErrorAction Stop)
            }
            catch { continue }
            $glue = @{}
            foreach ($a in @($answer | Where-Object { [string]$_.Section -eq 'Additional' -and [string]$_.Type -in @('A', 'AAAA') })) {
                $key = ([string]$a.Name).TrimEnd('.').ToLowerInvariant()
                $glue[$key] = @(@($glue[$key] | Where-Object { $_ }) + ([ipaddress]$a.IPAddress).IPAddressToString)
            }
            $ns = @($answer | Where-Object { [string]$_.Type -eq 'NS' -and ([string]$_.Name).TrimEnd('.') -eq $ZoneName.TrimEnd('.') } |
                ForEach-Object { ([string]$_.NameHost).TrimEnd('.').ToLowerInvariant() } | Sort-Object -Unique)
            return [pscustomobject]@{ Parent = $parent; Kind = 'Public'; From = "$server ($($address[0]))"; Found = [bool]$ns.Count; Ns = $ns; Glue = $glue }
        }
        return $null
    }
    return $null
}

# $Current: NS name -> its addresses now; $Probes: NS name -> Get-AuditNsProbe result for NS listed only in the parent.
function Get-AuditDelegationFindings($View, [string[]]$ApexNames, [hashtable]$Current, [hashtable]$Probes, [string]$ZoneName) {
    if (-not $View) { return }
    if (-not $View.Found) {
        if ($View.Kind -eq 'Public') {
            # an internal zone for a public name (Split DNS override) is not delegated on the internet, and need not be
            return New-DnsAuditFinding 'Information' 'Zone is not delegated in the public parent' $View.Parent "Parent zone: $($View.Parent)`nRead from: $($View.From)`nOn the internet the name belongs to the parent zone; this server holds an internal zone for it."
        }
        return New-DnsAuditFinding 'Review' 'Parent zone has no delegation for this zone' $View.Parent "Parent zone: $($View.Parent)`nRead from: $($View.From)"
    }
    $zoneNs = @($ApexNames | ForEach-Object { ([string]$_).TrimEnd('.').ToLowerInvariant() } | Sort-Object -Unique)
    $parentOnly = @($View.Ns | Where-Object { $_ -notin $zoneNs })
    $zoneOnly = @($zoneNs | Where-Object { $_ -notin $View.Ns })
    $rows = @()
    $head = "Parent zone: $($View.Parent)`nRead from: $($View.From)"
    if ($parentOnly.Count -or $zoneOnly.Count) {
        $rows += New-DnsAuditFinding 'Warning' 'Delegation NS differ from the zone NS' $ZoneName ("$head`nNS in the parent: $($View.Ns -join ', ')`nNS in the zone: $($zoneNs -join ', ')" +
            $(if ($parentOnly.Count) { "`nOnly in the parent: $($parentOnly -join ', ')" }) + $(if ($zoneOnly.Count) { "`nOnly in the zone: $($zoneOnly -join ', ')" }))
    }
    foreach ($ns in $View.Ns) {
        $glue = @($View.Glue[$ns] | Where-Object { $_ })
        $now = @($Current[$ns] | Where-Object { $_ })
        $inZone = $ns -eq $ZoneName.ToLowerInvariant() -or $ns.EndsWith('.' + $ZoneName.ToLowerInvariant())
        if ($inZone -and -not $glue.Count) {
            $rows += New-DnsAuditFinding 'Warning' 'In-zone name server has no glue in the parent' $ns "$head`nName server: $ns`nResolvers cannot find the address of a name server that lies inside the zone it serves."
        }
        $old = @($glue | Where-Object { $now.Count -and $_ -notin $now })
        if ($old.Count) {
            $rows += New-DnsAuditFinding 'Warning' 'Parent has an old address of a name server' $ns "$head`nName server: $ns`nAddress in the parent: $($glue -join ', ')`nAddress now: $($now -join ', ')"
        }
        if ($Probes.ContainsKey($ns)) {
            $probe = $Probes[$ns]
            if ($probe.Status -eq 'Unreached') { $rows += New-DnsAuditFinding 'Not verified' 'Delegated name server could not be checked from this computer' $ns "$head`nName server: $ns`n$($probe.Details)" }
            elseif ($probe.Status -ne 'Confirmed') { $rows += New-DnsAuditFinding 'Warning' 'Delegated name server does not answer for the zone' $ns "$head`nName server: $ns`n$($probe.Details)`nA lame delegation: resolvers that pick this server get no answer." }
        }
    }
    if (-not $rows.Count) { $rows += New-DnsAuditFinding 'Information' 'Delegation matches the zone' $ZoneName "$head`nNS: $($View.Ns -join ', ')" }
    $rows
}

function Write-AuditDelegation([string]$ZoneName, [string]$Source, [string[]]$ApexNames) {
    try {
        $view = Get-AuditDelegationView $ZoneName $Source $publicResolver
        if (-not $view) { return }
        $current = @{}
        $probes = @{}
        foreach ($ns in @($view.Ns)) {
            $current[$ns] = @(Resolve-AuditNsAddresses $ns $Source $publicResolver | ForEach-Object { ([ipaddress]$_).IPAddressToString })
            if ($ns -notin @($ApexNames | ForEach-Object { ([string]$_).TrimEnd('.').ToLowerInvariant() })) { $probes[$ns] = Get-AuditNsProbe $ZoneName $ns $Source $publicResolver }
        }
        Get-AuditDelegationFindings $view $ApexNames $current $probes $ZoneName
    }
    catch { New-DnsAuditFinding 'Not verified' 'Delegation from the parent zone' $ZoneName $_.Exception.Message }
}

# ---- DNSSEC on every name server -----------------------------------------------------------------------------
function Get-AuditDnsSecNsView([string]$ZoneName, [string]$HostName, [string]$Address) {
    $view = [pscustomobject]@{ Host = $HostName; Address = $Address; State = 'OK'; Tags = @(); Expires = $null; Error = '' }
    try {
        $keys = @(Resolve-DnsName -Name "$ZoneName." -Type DNSKEY -Server $Address -DnsOnly -NoHostsFile -NoRecursion -DnssecOk -QuickTimeout -ErrorAction Stop)
        $soa = @(Resolve-DnsName -Name "$ZoneName." -Type SOA -Server $Address -DnsOnly -NoHostsFile -NoRecursion -DnssecOk -QuickTimeout -ErrorAction Stop)
        $view.Tags = @($keys | Where-Object { [string]$_.Type -eq 'DNSKEY' } | ForEach-Object { Get-DnsSecKeyTag ([int]$_.Flags) ([int]$_.Algorithm) ([byte[]]$_.Key) } | Sort-Object -Unique)
        $view.Expires = @(@($keys) + @($soa) | Where-Object { [string]$_.Type -eq 'RRSIG' -and $_.Expiration } |
            ForEach-Object { [datetime]::SpecifyKind([datetime]$_.Expiration, 'Utc').ToLocalTime() } | Sort-Object | Select-Object -First 1)[0]
    }
    catch { $view.State = 'NoAnswer'; $view.Error = $_.Exception.Message }
    $view
}

function Get-AuditDnsSecNsFindings($Views, [int[]]$LocalTags, [bool]$CompareKeys, [datetime]$Now = [datetime]::Now) {
    foreach ($v in @($Views | Where-Object { $_ })) {
        $object = "$($v.Host) ($($v.Address))"
        if ($v.State -ne 'OK') { New-DnsAuditFinding 'Not verified' 'Name server did not answer DNSSEC queries' $object $v.Error; continue }
        $lines = @("Name server: $object", "Key tags: $(if ($v.Tags.Count) { $v.Tags -join ', ' } else { '-' })")
        if ($CompareKeys -and $LocalTags.Count) {
            $missing = @($LocalTags | Where-Object { $_ -notin $v.Tags })
            $extra = @($v.Tags | Where-Object { $_ -notin $LocalTags })
            $lines2 = $lines + "Key tags on the audited server: $($LocalTags -join ', ')"
            if ($missing.Count -and $extra.Count) { New-DnsAuditFinding 'Critical' 'Name server serves other DNSKEY records than this server' $object ($lines2 -join "`n") }
            elseif ($missing.Count) { New-DnsAuditFinding 'Warning' 'New DNSKEY is not yet on every name server' $object (($lines2 + "Missing here: $($missing -join ', ')" + 'Do not start signing with the new key or change the DS before every name server has it.') -join "`n") }
            elseif ($extra.Count) { New-DnsAuditFinding 'Review' 'Name server still serves a removed DNSKEY' $object (($lines2 + "Only here: $($extra -join ', ')") -join "`n") }
        }
        if (-not $v.Expires) {
            New-DnsAuditFinding 'Warning' 'Name server returns no DNSSEC signatures' $object (($lines + 'The zone is signed, but this server answers without RRSIG: it may hold an unsigned copy.') -join "`n")
            continue
        }
        $left = $v.Expires - $Now
        $lines += "Nearest signature expiry: $($v.Expires.ToString('yyyy-MM-dd HH:mm'))", "Time left (d.hh:mm): $(Format-AuditDuration $left)"
        if ($left -le [TimeSpan]::Zero) { New-DnsAuditFinding 'Critical' 'Signatures on a name server have expired' $object ($lines -join "`n") }
        elseif ($left.TotalDays -lt 3) { New-DnsAuditFinding 'Warning' 'Signatures on a name server expire in less than 3 days' $object ($lines -join "`n") }
        else { New-DnsAuditFinding 'Information' 'DNSSEC on a name server' $object ($lines -join "`n") }
    }
}

function Write-AuditDnsSecNs([string]$ZoneName, $Hosted, [string]$Source, [string[]]$ApexNames) {
    if (-not $Hosted.IsSigned -or $ZoneName -eq 'TrustAnchors') { return }
    try {
        $serverArgs = Get-AuditServerArgs
        $localTags = @(Get-DnsServerResourceRecord @serverArgs -ZoneName $ZoneName -Name '@' -RRType DnsKey -ErrorAction Stop | ForEach-Object {
            Get-DnsSecKeyTag ([int]$_.RecordData.KeyFlags) (Get-DnsSecAlgorithmNumber $_.RecordData.CryptoAlgorithm) ([Convert]::FromBase64String([string]$_.RecordData.Base64Data))
        } | Sort-Object -Unique)
        $views = @()
        $own = @(try { [Net.Dns]::GetHostAddresses($Source) | Where-Object { $_.AddressFamily -eq 'InterNetwork' -and -not [ipaddress]::IsLoopback($_) } | ForEach-Object IPAddressToString } catch { })
        if ($own.Count) { $views += Get-AuditDnsSecNsView $ZoneName $Source $own[0] }
        foreach ($ns in @($ApexNames | Sort-Object -Unique)) {
            foreach ($address in @(Resolve-AuditNsAddresses $ns $Source $publicResolver | Where-Object { $_ -notmatch ':' -and $_ -notin $own })) {
                $views += Get-AuditDnsSecNsView $ZoneName $ns $address
            }
        }
        # a public primary zone already compares the keys of its public NS in the DNSSEC check above
        $compare = -not ($Hosted.ZoneType -eq 'Primary' -and $publicResolver -and -not (Test-AuditInternalZone $ZoneName))
        Get-AuditDnsSecNsFindings $views $localTags $compare
    }
    catch { New-DnsAuditFinding 'Not verified' 'DNSSEC on the name servers' $ZoneName $_.Exception.Message }
}

# ---- DNS Server event log: errors in the audit --------------------------------------------------------------
# 2 = server started (only to tell a 4013 at startup from a repeated one), 4013 = waiting for AD, 4015 = error from AD,
# 6527 = secondary zone expired, 6702 = server updated its own host records.
$script:AuditLogIds = @(2, 4013, 4015, 4515, 6527, 6702)

function Read-AuditDnsEvents([int]$Days, [int[]]$Ids = $script:AuditLogIds, [string]$LogName = 'DNS Server') {
    $remote = @{}
    if ($Computer) { $remote.ComputerName = $Computer }
    if ($Computer -and $Credential) { $remote.Credential = $Credential }
    $result = [pscustomobject]@{ Log = $LogName; State = 'Read'; Error = ''; Events = @() }
    try {
        $info = Get-WinEvent @remote -ListLog $LogName -ErrorAction Stop
        if (-not $info.IsEnabled) { $result.State = 'Disabled'; return $result }
    }
    catch { $result.Error = $_.Exception.Message }   # log properties may need more rights than its events: still try to read them
    try {
        $filter = @{ LogName = $LogName; StartTime = (Get-Date).AddDays(-$Days); ID = $Ids }
        $result.Events = @(Get-WinEvent @remote -FilterHashtable $filter -MaxEvents 5000 -ErrorAction Stop | ForEach-Object {
            $zoneName = ''
            if ($_.Id -in @(6527, 4515) -and $_.Properties.Count) { $zoneName = ([string]$_.Properties[0].Value).TrimEnd('.') }
            [pscustomobject]@{ Id = [int]$_.Id; Time = $_.TimeCreated; Zone = $zoneName; Message = [string]$_.Message
                RecordId = $_.RecordId }
        })
        if ($result.Events.Count) { $result.Error = '' }
        elseif ($result.Error) { $result.State = 'Failed' }
        else { $result.State = 'NoEvents' }
    }
    catch {
        # Without rights a remote query answers "no events found" instead of "access denied": an empty answer counts
        # only when the log itself could be read.
        if (($_.FullyQualifiedErrorId -split ',')[0] -eq 'NoMatchingEventsFound' -and -not $result.Error) { $result.State = 'NoEvents' }
        else { $result.State = 'Failed'; $result.Error = (@($result.Error, $_.Exception.Message) | Where-Object { $_ } | Select-Object -Unique) -join "`n" }
    }
    return $result
}

# 4015 carries the AD error as "0000XXXX: ..." in the extended information: tell a lost DC connection from AD rights.
function Get-AuditAdErrorCause([string]$Message) {
    $code = ''
    $match = [regex]::Match($Message, '\b([0-9A-Fa-f]{8}):')
    if ($match.Success) { $code = $match.Groups[1].Value.ToUpperInvariant() }
    $cause = 'Other AD error'
    if ($code -in @('0000203A', '0000051F', '00000035', '000006BA', '000006D9') -or
        $Message -match 'not operational|server is unavailable|RPC server|cannot contact|не работает|недоступен') { $cause = 'Connection to a domain controller' }
    elseif ($code -in @('00000005', '00002098', '0000052E', '00002105') -or
        $Message -match 'Access is denied|INSUFF_ACCESS|insufficient access|Отказано в доступе|недостаточно прав') { $cause = 'Permissions in Active Directory' }
    return [pscustomobject]@{ Code = $code; Cause = $cause }
}

# Period for event log checks from the audit dialog: 0 turns them off, empty means 7 days.
function Get-AuditLogDays {
    $days = 7
    $text = [string](Get-Variable -Name AuditLogDays -ValueOnly -ErrorAction SilentlyContinue)
    if ($text.Trim()) { if (-not [int]::TryParse($text.Trim(), [ref]$days) -or $days -lt 0 -or $days -gt 365) { $days = 7 } }
    return $days
}

function Format-AuditEventTime($Time) { if ($Time -is [datetime]) { $Time.ToString('yyyy-MM-dd HH:mm') } else { '' } }

# Event 6527 (secondary zone expired) is history: the zone may have loaded again or may be gone since. $Zones is the
# zone list of the server ($null when it could not be read: the event stays Critical). Returns Severity, Check and Lines.
function Get-AuditExpiredZoneState([string]$ZoneName, $LastEvent, $Zones) {
    $critical = [pscustomobject]@{ Severity = 'Critical'; Check = 'Secondary zone expired'
        Lines = @('The zone stopped answering because no transfer or SOA check succeeded before Expire.') }
    if ($null -eq $Zones -or -not ($LastEvent -is [datetime])) { return $critical }
    $zone = @($Zones | Where-Object { ([string]$_.ZoneName).TrimEnd('.') -eq $ZoneName }) | Select-Object -First 1
    if (-not $zone) {
        return [pscustomobject]@{ Severity = 'Information'; Check = 'Secondary zone expired earlier'
            Lines = @('The zone is no longer hosted on this server.') }
    }
    if ([string]$zone.ZoneType -ne 'Secondary') {
        return [pscustomobject]@{ Severity = 'Information'; Check = 'Secondary zone expired earlier'
            Lines = @("The zone is no longer a secondary on this server (now: $($zone.ZoneType)).") }
    }
    $contact = @($zone.LastSuccessfulSoaCheck, $zone.LastSuccessfulZoneTransfer | Where-Object { $_ -is [datetime] -and $_.Year -gt 1970 } |
        ForEach-Object { if ($_.Kind -eq 'Utc') { $_.ToLocalTime() } else { $_ } } | Sort-Object -Descending) | Select-Object -First 1
    # A successful SOA check proves contact with the master, not that the zone answers: a paused or shut down zone does not.
    if ($contact -and $contact -gt $LastEvent -and -not $zone.IsShutdown -and -not $zone.IsPaused) {
        return [pscustomobject]@{ Severity = 'Information'; Check = 'Secondary zone expired earlier'
            Lines = @("Last contact with the master: $(Format-AuditEventTime $contact)",
                'The zone got data from the master after the last event and answers again. The current margin is in the zone check.') }
    }
    $critical.Lines += "Last contact with the master: $(if ($contact) { Format-AuditEventTime $contact } else { 'never' })"
    if ($zone.IsPaused) { $critical.Lines += 'The zone is paused: it does not answer until it is resumed.' }
    elseif ($zone.IsShutdown) { $critical.Lines += 'The zone is shut down: it does not answer.' }
    return $critical
}

function Get-AuditDnsLogFindings($Read, [string]$Source, [int]$Days, $Zones = $null) {
    if ($Read.State -eq 'Failed') {
        return New-DnsAuditFinding 'Not verified' 'Event log could not be read' $Source ("Log: {0}`n{1}" -f $Read.Log, $Read.Error)
    }
    if ($Read.State -eq 'Disabled') {
        return New-DnsAuditFinding 'Review' 'Event log is disabled' $Source ("Log: {0}`nErrors of the DNS server are not recorded." -f $Read.Log)
    }
    $events = @($Read.Events | Where-Object { $_.Id -ne 2 })
    if (-not $events.Count) {
        return New-DnsAuditFinding 'Information' 'No errors in event logs for the period' $Source ("Log: {0}`nPeriod (days): {1}" -f $Read.Log, $Days)
    }
    $starts = @($Read.Events | Where-Object { $_.Id -eq 2 } | ForEach-Object { $_.Time })
    foreach ($group in ($events | Group-Object { '{0}|{1}' -f $_.Id, $_.Zone } | Sort-Object Name)) {
        $items = @($group.Group | Sort-Object Time)
        $id = $items[0].Id
        $zoneName = $items[0].Zone
        $lines = @("Event ID: $id", "Events: $($items.Count)", "First: $(Format-AuditEventTime $items[0].Time)", "Last: $(Format-AuditEventTime $items[-1].Time)")
        $severity = 'Warning'
        $check = 'Errors in event logs'
        switch ($id) {
            4013 {
                # After a restart a DC waits for the first AD sync once; repeats outside startup mean AD replication trouble.
                $outsideStart = @($items | Where-Object { $t = $_.Time
                    -not @($starts | Where-Object { $t -ge $_ -and ($t - $_) -le [TimeSpan]::FromMinutes(30) }).Count })
                if ($outsideStart.Count -le 1 -and $items.Count -le 2) {
                    $severity = 'Information'; $check = 'DNS server waited for AD at startup'
                }
                else {
                    $check = 'DNS server repeatedly waits for AD'
                    $lines += 'The server answers slowly or not at all while it waits for AD. Check AD replication and the DC this server syncs with.'
                }
            }
            4015 {
                $check = 'DNS server gets errors from AD'
                $causes = @($items | ForEach-Object { Get-AuditAdErrorCause $_.Message })
                $codes = @($causes | Where-Object Code | ForEach-Object Code | Sort-Object -Unique)
                if ($codes.Count) { $lines += "Error code: $($codes -join ', ')" }
                $lines += "Cause: $((@($causes | ForEach-Object Cause | Sort-Object -Unique)) -join '; ')"
            }
            6527 {
                $state = Get-AuditExpiredZoneState $zoneName $items[-1].Time $Zones
                $severity = $state.Severity; $check = $state.Check
                $lines += $state.Lines
            }
            4515 {
                $check = 'Zone found in several AD partitions (event 4515)'
                $lines += 'The server loaded one copy and ignores the other. Find both copies in the server summary and delete the stale one.'
            }
            6702 {
                $severity = 'Information'; $check = 'DNS server updated its own host records'
            }
        }
        $lines += "Record IDs: $((@($items | Select-Object -Last 5 | ForEach-Object RecordId)) -join ', ')"
        $text = ($items[-1].Message -replace '\s+', ' ').Trim()
        if ($text.Length -gt 300) { $text = $text.Substring(0, 300) + '...' }
        if ($text) { $lines += "Last event: $text" }
        $object = if ($zoneName) { $zoneName } else { $Source }
        New-DnsAuditFinding $severity $check $object ($lines -join "`n")
    }
}

function Get-AuditSecondaryZoneRow([string]$Address, [string]$Source, $Probe, [string]$Action = 'Read', [string]$DnsHost) {
    $severity = if ($Probe.Status -eq 'Confirmed') { 'Information' } else { 'Review' }
    $check = switch ($Probe.Status) {
        'Confirmed' { 'Secondary DNS returned zone SOA' }
        'NoResponse' { 'Secondary DNS did not respond over TCP' }
        'Pending' { 'Secondary DNS query is pending' }
        'NoSoa' { 'Secondary DNS responded without confirming zone SOA' }
        default { 'Secondary DNS SOA check' }
    }
    if ($Probe.Status -eq 'NotVerified') { $severity = 'Not verified' }
    $row = New-DnsAuditFinding $severity $check $Address $Probe.Details
    $row | Add-Member -NotePropertyMembers @{
        SecondaryAddress = $Address; SecondaryHost = ''; SecondaryState = ''; CanTransfer = $false
        SoaConfirmed = $Probe.Status -eq 'Confirmed'; SecondaryMasters = ''; TransferAttempt = ''; TransferSuccess = ''; TransferCode = ''; TransferState = ''
    }
    $session = $null
    try {
        $row.SecondaryHost = if ($DnsHost) { $DnsHost } else { Get-AuditSecondaryHost $Address $Source }
        if ($Action -eq 'Sync' -and $Name -ne $row.SecondaryHost) {
            throw 'The Kerberos name for this secondary changed. Run the audit again.'
        }
        $session = Open-PeerSession $row.SecondaryHost
        $secondary = Get-DnsServerZone -CimSession $session | Where-Object ZoneName -eq $Zone | Select-Object -First 1
        if (-not $secondary) {
            $row.SecondaryState = 'Zone is not configured on this server'
            $row.Severity = 'Review'
        }
        elseif ($secondary.ZoneType -ne 'Secondary') { $row.SecondaryState = 'Zone exists but is not secondary' }
        else { Set-AuditSecondaryState $row $secondary $Probe.Status }
        if ($Action -eq 'Sync') {
            if (-not $row.CanTransfer) { throw 'Full transfer is no longer available for this secondary zone. Recheck its state.' }
            Start-DnsServerZoneTransfer -CimSession $session -Name $Zone -FullTransfer | Out-Null
        }
    }
    catch {
        if ($Action -eq 'Sync') { throw }
        if (-not $session -and $row.SecondaryHost -and (Test-AuditOutsideForest $row.SecondaryHost $Source)) {
            # Another forest or an external server: no Kerberos from here. The SOA probe above is the check that applies.
            $row.SecondaryState = 'Secondary is outside this AD forest: its zone settings are checked on that server'
        }
        else {
            if ($row.Severity -eq 'Information') { $row.Severity = 'Not verified' }
            $row.SecondaryState = 'Secondary zone configuration could not be verified'
            $row.Details = (@($row.Details, $_.Exception.Message) | Where-Object { $_ }) -join [Environment]::NewLine
        }
    }
    finally { if ($session) { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue } }
    if ($Action -ne 'Sync') { return $row }
}

function Get-AuditNsEndpoints($ApexNames, [string]$Source) {
    $sourceName = $Source.TrimEnd('.')
    $sourceAddresses = @(try { [Net.Dns]::GetHostAddresses($sourceName) | ForEach-Object IPAddressToString } catch {})
    foreach ($hostName in ($ApexNames | Sort-Object -Unique)) {
        if ($hostName -eq $sourceName -or (-not $sourceName.Contains('.') -and $hostName.Split('.')[0] -eq $sourceName)) { continue }
        $addresses = @(foreach ($type in @('A','AAAA')) {
            try {
                Resolve-DnsName -Name "$hostName." -Server $Source -Type $type -DnsOnly -NoHostsFile -QuickTimeout |
                    Where-Object { $_.Section -eq 'Answer' -and $_.Type -eq $type -and $_.IPAddress } |
                    ForEach-Object { ([ipaddress]$_.IPAddress).ToString() }
            }
            catch {
                if ((Get-DnsQueryErrorId $_) -notin @('RCODE_NAME_ERROR','DNS_INFO_NO_RECORDS')) {
                    [pscustomobject]@{ Host = $hostName; Address = ''; Error = $_.Exception.Message }
                }
            }
        })
        $addresses | Where-Object { $_ -isnot [string] }
        $ips = @($addresses | Where-Object { $_ -is [string] } | Sort-Object -Unique)
        if (-not $addresses.Count) {
            [pscustomobject]@{ Host = $hostName; Address = ''; Error = 'NS hostname has no A or AAAA address' }
        }
        foreach ($address in $ips) {
            if ($address -notin $sourceAddresses) {
                [pscustomobject]@{ Host = $hostName; Address = $address; Error = '' }
            }
        }
    }
}

# Asks $Server for a full zone transfer (AXFR over TCP) and reads only the first message: Allowed (answer with records),
# Refused (REFUSED/NOTAUTH or the server closed the connection), NoResponse, or Error. IXFR is allowed or refused by the
# same zone setting on Windows, so one AXFR probe answers for both.
function Test-AuditZoneTransfer([string]$Server, [string]$ZoneName, [int]$TimeoutMs = 4000) {
    $client = New-Object Net.Sockets.TcpClient
    try {
        $connect = $client.BeginConnect($Server, 53, $null, $null)
        if (-not $connect.AsyncWaitHandle.WaitOne($TimeoutMs) -or -not $client.Connected) { return [pscustomobject]@{ Status = 'NoResponse'; Rcode = -1; Answers = 0 } }
        $client.EndConnect($connect)
        $stream = $client.GetStream()
        $stream.ReadTimeout = $TimeoutMs
        $query = New-Object Collections.Generic.List[byte]
        $id = Get-Random -Minimum 1 -Maximum 65535
        $query.AddRange([byte[]]@([byte]($id -shr 8), [byte]($id -band 255), 0, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        foreach ($label in ($ZoneName.TrimEnd('.') -split '\.' | Where-Object { $_ })) {
            $bytes = [Text.Encoding]::ASCII.GetBytes((New-Object Globalization.IdnMapping).GetAscii($label))
            $query.Add([byte]$bytes.Length); $query.AddRange($bytes)
        }
        $query.AddRange([byte[]]@(0, 0, 252, 0, 1))
        $packet = [byte[]](@([byte]($query.Count -shr 8), [byte]($query.Count -band 255)) + $query.ToArray())
        $stream.Write($packet, 0, $packet.Length)
        $header = New-Object byte[] 14
        $read = 0
        try {
            while ($read -lt 14) {
                $n = $stream.Read($header, $read, 14 - $read)
                if ($n -le 0) { break }
                $read += $n
            }
        }
        catch { if (-not $read) { return [pscustomobject]@{ Status = 'NoResponse'; Rcode = -1; Answers = 0 } } }
        if ($read -lt 14) { return [pscustomobject]@{ Status = 'Refused'; Rcode = -1; Answers = 0 } }
        $rcode = $header[5] -band 15
        $answers = ($header[8] -shl 8) + $header[9]
        $status = if ($rcode -eq 0 -and $answers -gt 0) { 'Allowed' } elseif ($rcode -in @(5, 9)) { 'Refused' } else { 'Error' }
        [pscustomobject]@{ Status = $status; Rcode = $rcode; Answers = $answers }
    }
    catch { [pscustomobject]@{ Status = 'NoResponse'; Rcode = -1; Answers = 0 } }
    finally { $client.Close() }
}

# Zone transfer settings of an AD-integrated primary zone. Domain controllers get the zone through AD replication, so
# AXFR/IXFR is needed only for secondary copies on servers that are not DCs of the replication scope.
# $DcAddresses: addresses of forest DCs; $Probe: result of Test-AuditZoneTransfer from this computer;
# $LocalAddresses: addresses of this computer. Returns Severity, Check, Details.
function Get-AuditAdTransferFindings($Hosted, [string[]]$DcAddresses, $Probe, [string[]]$LocalAddresses) {
    $mode = [string]$Hosted.SecureSecondaries
    $list = @($Hosted.SecondaryServers | ForEach-Object { [string]$_ } | Where-Object { $_ } | Sort-Object -Unique)
    switch ($mode) {
        'NoTransfer' { [pscustomobject]@{ Severity = 'Information'; Check = 'AD zone transfers are disabled'; Details = 'The zone reaches domain controllers through AD replication only.' } }
        'TransferAnyServer' {
            [pscustomobject]@{ Severity = 'Critical'; Check = 'AD zone can be transferred by any host'; Details = (
                "Anyone who reaches the server can download every host, domain controller and service record of the zone (AXFR/IXFR).`nSet transfers to No or to listed servers only.") }
        }
        'TransferToZoneNameServer' {
            [pscustomobject]@{ Severity = 'Review'; Check = 'AD zone is transferred to every NS'; Details = (
                "Domain controllers already get the zone through AD replication. Every NS record, including stale or external ones, becomes a transfer target.`nUse No transfers, or Only to listed servers with the secondaries that are not domain controllers.") }
        }
        'TransferToSecureServers' {
            $dcs = @($list | Where-Object { $_ -in $DcAddresses })
            $others = @($list | Where-Object { $_ -notin $DcAddresses })
            if ($dcs.Count) {
                [pscustomobject]@{ Severity = 'Review'; Check = 'Transfer list of an AD zone contains domain controllers'; Details = (
                    "Addresses: $($dcs -join ', ')`nThese DCs receive the zone through AD replication; a transfer permission for them is not needed. Remove them unless they hold a separate secondary copy.") }
            }
            $text = if ($others.Count) { 'Secondaries: ' + ($others -join ', ') } else { 'Secondaries: -' }
            [pscustomobject]@{ Severity = 'Information'; Check = 'AD zone is transferred to listed servers'; Details = $text }
        }
    }
    if ($Probe -and $Probe.Status -eq 'Allowed') {
        $listed = @($LocalAddresses | Where-Object { $_ -in $list }).Count -gt 0
        $severity = if ($listed -or ($mode -eq 'TransferToZoneNameServer')) { 'Review' } else { 'Critical' }
        [pscustomobject]@{ Severity = $severity; Check = 'Zone transfer works from this computer'; Details = (
            "AXFR returned the zone to $($LocalAddresses -join ', ').`nOnly secondary DNS servers should be able to download the zone.") }
    }
    elseif ($Probe -and $Probe.Status -eq 'Refused') {
        [pscustomobject]@{ Severity = 'Information'; Check = 'Zone transfer is refused for this computer'; Details = 'AXFR request was refused.' }
    }
}

# AD-integrated primary zone: transfer settings and a real AXFR attempt from this computer.
function Write-AuditAdTransfer($Hosted, [string]$Source) {
    if ($Hosted.ZoneType -ne 'Primary' -or -not $Hosted.IsDsIntegrated -or $Zone -eq 'TrustAnchors') { return }
    $dcAddresses = @()
    try {
        $directoryServer = if ($AuditDirectoryServer) { $AuditDirectoryServer } else { $Source }
        $controllers = @([SplitDns.AdReplication]::ReadForestControllers($directoryServer, $Credential))
        $dcAddresses = @(foreach ($controller in $controllers) {
            try { [Net.Dns]::GetHostAddresses([string]$controller) | ForEach-Object { $_.IPAddressToString } } catch { }
        })
    }
    catch { }
    $local = @(try { [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object { $_.GetIPProperties().UnicastAddresses } |
        ForEach-Object { $_.Address } | Where-Object { -not [ipaddress]::IsLoopback($_) -and -not $_.IsIPv6LinkLocal } | ForEach-Object { $_.ToString() } } catch { })
    $server = @(try { [Net.Dns]::GetHostAddresses($Source.TrimEnd('.')) | Where-Object AddressFamily -eq 'InterNetwork' | ForEach-Object { $_.IPAddressToString } } catch { }) | Select-Object -First 1
    $probe = if ($server) { Test-AuditZoneTransfer $server $Zone } else { $null }
    foreach ($finding in (Get-AuditAdTransferFindings $Hosted $dcAddresses $probe $local)) {
        New-DnsAuditFinding $finding.Severity $finding.Check $Zone $finding.Details
    }
}

function Write-AuditTransferFindings($Hosted, $ApexNames, [string]$Source) {
    if ($Hosted.ZoneType -ne 'Primary') { return }
    $mode = $Hosted.SecureSecondaries
    if ($mode -eq 'TransferAnyServer' -and -not $Hosted.IsDsIntegrated) {
        New-DnsAuditFinding 'Warning' 'Zone transfer allowed to any server' $Zone ''
    }
    $secondaries = @($Hosted.SecondaryServers | ForEach-Object { [string]$_ } | Where-Object { $_ })
    $nsEndpoints = @()
    $complete = $true
    # NS addresses are also used to name secondaries that have no PTR (Kerberos needs a host name)
    if ($ApexNames.Count) { $nsEndpoints = @(Get-AuditNsEndpoints $ApexNames $Source) }
    if ($mode -eq 'TransferToZoneNameServer' -or $Hosted.Notify -eq 'Notify') {
        $resolutionErrors = @($nsEndpoints | Where-Object Error)
        $complete = $ApexNames.Count -gt 0 -and $resolutionErrors.Count -eq 0
        foreach ($entry in $resolutionErrors) {
            New-DnsAuditFinding 'Not verified' 'Zone NS address could not be verified' $entry.Host $entry.Error
        }
        if (-not $ApexNames.Count) {
            New-DnsAuditFinding 'Not verified' 'Zone apex has no usable NS records' $Zone ''
        }
    }
    $resolved = @($nsEndpoints | Where-Object Address | Group-Object Address | ForEach-Object {
        $_.Group | Sort-Object Host | Select-Object -First 1
    })
    $targets = if ($mode -eq 'TransferToZoneNameServer') { $resolved }
        elseif ($mode -eq 'TransferToSecureServers') {
            # the audited server itself is often in its own list; it is not a secondary of itself
            $selfAddresses = @(try { [Net.Dns]::GetHostAddresses($Source.TrimEnd('.')) | ForEach-Object IPAddressToString } catch {})
            $secondaries | Sort-Object -Unique | Where-Object { $_ -notin $selfAddresses } | ForEach-Object {
                $address = $_
                $nsHost = @($resolved | Where-Object Address -eq $address | ForEach-Object Host) | Select-Object -First 1
                [pscustomobject]@{ Address = $address; Host = [string]$nsHost }
            }
        }
    # Not $target: PowerShell names are case-insensitive, and called functions read $Target (the audited server).
    foreach ($secondaryEndpoint in $targets) {
        $probe = Get-AuditDnsEndpointResult $Zone $secondaryEndpoint.Address $true
        Get-AuditSecondaryZoneRow $secondaryEndpoint.Address $Source $probe -DnsHost $secondaryEndpoint.Host
    }
    if ($Hosted.Notify -notin @('Notify','NotifyServers')) { return }
    $allowed = if ($mode -eq 'TransferToZoneNameServer') { $resolved.Address } else { $secondaries }
    $recipients = if ($Hosted.Notify -eq 'Notify') { $resolved }
        else {
            $Hosted.NotifyServers | ForEach-Object { [string]$_ } | Where-Object { $_ } | Sort-Object -Unique |
                ForEach-Object { [pscustomobject]@{ Address = $_; Host = '' } }
        }
    # AD-integrated zone with NOTIFY to its NS (Windows default): the DCs get the zone by AD replication,
    # so an NS recipient that is not in the transfer list is expected, not a finding
    $adDefaultNotify = ($Hosted.IsDsIntegrated -or $Zone -eq 'TrustAnchors') -and $Hosted.Notify -eq 'Notify'
    foreach ($recipient in $recipients) {
        $address = $recipient.Address
        $label = if ($recipient.Host) { "$($recipient.Host) ($address)" } else { $address }
        if (-not $adDefaultNotify -and ($mode -eq 'NoTransfer' -or
            ($mode -in @('TransferToSecureServers','TransferToZoneNameServer') -and $complete -and $address -notin $allowed))) {
            New-DnsAuditFinding 'Review' 'NOTIFY recipient is outside the allowed secondary list' $label ''
        }
        $problem = Get-AuditDnsEndpointProblem $Zone $address $false
        if ($problem) { New-DnsAuditFinding 'Review' 'NOTIFY recipient did not confirm zone' $label $problem }
    }
    if (-not $complete -and $Hosted.Notify -eq 'NotifyServers') {
        New-DnsAuditFinding 'Not verified' 'NOTIFY recipient comparison incomplete' $Zone ''
    }
}

# ---- Active DNS tests. Resolve-DnsName hides the TC flag, the SOA of a negative answer and EDE codes, ----
# ---- so these tests use their own small DNS client over UDP and TCP sockets.                          ----
$script:AuditDnsTypes = @{ A = 1; NS = 2; CNAME = 5; SOA = 6; NULL = 10; PTR = 12; HINFO = 13; MX = 15; TXT = 16; AAAA = 28; SRV = 33
    NAPTR = 35; DS = 43; RRSIG = 46; NSEC = 47; DNSKEY = 48; CAA = 257; ANY = 255 }
$script:AuditDnsRcodes = @{ 0 = 'NOERROR'; 1 = 'FORMERR'; 2 = 'SERVFAIL'; 3 = 'NXDOMAIN'; 4 = 'NOTIMP'; 5 = 'REFUSED'; 9 = 'NOTAUTH'; 16 = 'BADVERS' }
$script:AuditUdpSize = 1232

function Get-AuditDnsTypeName([int]$Type) {
    foreach ($key in $script:AuditDnsTypes.Keys) { if ($script:AuditDnsTypes[$key] -eq $Type) { return $key } }
    "TYPE$Type"
}

function Get-AuditWord([byte[]]$Data, [int]$Offset) { ([int]$Data[$Offset] -shl 8) -bor $Data[$Offset + 1] }
function Get-AuditLong([byte[]]$Data, [int]$Offset) { ([long](Get-AuditWord $Data $Offset) -shl 16) -bor (Get-AuditWord $Data ($Offset + 2)) }

function New-AuditDnsQuery([string]$Name, [int]$Type, [int]$Id, [bool]$Recurse, [int]$UdpSize, [bool]$Dnssec) {
    $bytes = New-Object 'System.Collections.Generic.List[byte]'
    $words = @($Id, $(if ($Recurse) { 0x0100 } else { 0 }), 1, 0, 0, $(if ($UdpSize -gt 0) { 1 } else { 0 }))
    foreach ($word in $words) { $bytes.Add([byte](($word -shr 8) -band 0xFF)); $bytes.Add([byte]($word -band 0xFF)) }
    foreach ($label in @($Name.TrimEnd('.') -split '\.' | Where-Object { $_ })) {
        $ascii = [Text.Encoding]::ASCII.GetBytes($label)
        if ($ascii.Length -gt 63) { throw "DNS label is longer than 63 characters: $label" }
        $bytes.Add([byte]$ascii.Length)
        $bytes.AddRange($ascii)
    }
    $bytes.Add(0)
    foreach ($word in @($Type, 1)) { $bytes.Add([byte](($word -shr 8) -band 0xFF)); $bytes.Add([byte]($word -band 0xFF)) }
    if ($UdpSize -gt 0) {
        # OPT pseudo-record (EDNS0): root owner, type 41, class = UDP payload size, DO bit when DNSSEC records are wanted.
        foreach ($value in @(0, 0, 41, (($UdpSize -shr 8) -band 0xFF), ($UdpSize -band 0xFF), 0, 0, $(if ($Dnssec) { 0x80 } else { 0 }), 0, 0, 0)) {
            $bytes.Add([byte]$value)
        }
    }
    , $bytes.ToArray()
}

# Returns the name and the offset after it; follows compression pointers.
function Read-AuditDnsName([byte[]]$Data, [int]$Offset) {
    $labels = @()
    $end = -1
    $jumps = 0
    while ($true) {
        if ($Offset -ge $Data.Length -or $jumps -gt 64) { throw 'Malformed DNS name in the answer' }
        $length = [int]$Data[$Offset]
        if ($length -eq 0) { $Offset++; break }
        if (($length -band 0xC0) -eq 0xC0) {
            if ($end -lt 0) { $end = $Offset + 2 }
            $Offset = (($length -band 0x3F) -shl 8) -bor $Data[$Offset + 1]
            $jumps++
            continue
        }
        if ($Offset + 1 + $length -gt $Data.Length) { throw 'Malformed DNS name in the answer' }
        $labels += [Text.Encoding]::ASCII.GetString($Data, $Offset + 1, $length)
        $Offset += 1 + $length
    }
    if ($end -lt 0) { $end = $Offset }
    [pscustomobject]@{ Name = ($labels -join '.'); Next = $end }
}

function Format-AuditDnsRdata([byte[]]$Data, [int]$Offset, [int]$Length, [int]$Type) {
    switch ($Type) {
        1 { if ($Length -eq 4) { return (New-Object Net.IPAddress (, [byte[]]$Data[$Offset..($Offset + 3)])).ToString() } }
        28 { if ($Length -eq 16) { return (New-Object Net.IPAddress (, [byte[]]$Data[$Offset..($Offset + 15)])).ToString() } }
        { $_ -in @(2, 5, 12) } { return (Read-AuditDnsName $Data $Offset).Name }
        15 { return "$(Get-AuditWord $Data $Offset) $((Read-AuditDnsName $Data ($Offset + 2)).Name)" }
        33 { return "$(Get-AuditWord $Data $Offset) $(Get-AuditWord $Data ($Offset + 2)) $(Get-AuditWord $Data ($Offset + 4)) $((Read-AuditDnsName $Data ($Offset + 6)).Name)" }
        16 {
            $parts = @()
            $position = $Offset
            while ($position -lt $Offset + $Length) {
                $size = [int]$Data[$position]
                $parts += [Text.Encoding]::UTF8.GetString($Data, $position + 1, [Math]::Min($size, $Offset + $Length - $position - 1))
                $position += 1 + $size
            }
            return ($parts -join '')
        }
    }
    "($Length bytes)"
}

function ConvertFrom-AuditDnsMessage([byte[]]$Data) {
    if ($Data.Length -lt 12) { throw 'The DNS answer is shorter than its header' }
    $flags = Get-AuditWord $Data 2
    $counts = @(4, 6, 8, 10 | ForEach-Object { Get-AuditWord $Data $_ })
    $offset = 12
    for ($i = 0; $i -lt $counts[0]; $i++) { $offset = (Read-AuditDnsName $Data $offset).Next + 4 }
    $sections = [ordered]@{ Answer = @(); Authority = @(); Additional = @() }
    $udpSize = 0
    $extended = 0
    $ede = @()
    $complete = $true
    $index = 1
    foreach ($section in @('Answer', 'Authority', 'Additional')) {
        for ($i = 0; $i -lt $counts[$index]; $i++) {
            try {
                $owner = Read-AuditDnsName $Data $offset
                $position = $owner.Next
                if ($position + 10 -gt $Data.Length) { throw 'Truncated record' }
                $type = Get-AuditWord $Data $position
                $class = Get-AuditWord $Data ($position + 2)
                $ttl = Get-AuditLong $Data ($position + 4)
                $length = Get-AuditWord $Data ($position + 8)
                $start = $position + 10
                if ($start + $length -gt $Data.Length) { throw 'Truncated record' }
            }
            catch {
                # A truncated (TC) answer may end in the middle of a record.
                $complete = $false
                break
            }
            if ($type -eq 41) {
                $udpSize = $class
                $extended = [int](($ttl -shr 24) -band 0xFF)
                $option = $start
                while ($option + 4 -le $start + $length) {
                    $code = Get-AuditWord $Data $option
                    $size = Get-AuditWord $Data ($option + 2)
                    if ($code -eq 15 -and $size -ge 2) {
                        $text = if ($size -gt 2) { [Text.Encoding]::UTF8.GetString($Data, $option + 6, $size - 2) } else { '' }
                        $ede += [pscustomobject]@{ Code = Get-AuditWord $Data ($option + 4); Text = $text }
                    }
                    $option += 4 + $size
                }
            }
            else {
                $record = [pscustomobject]@{ Name = $owner.Name; Type = Get-AuditDnsTypeName $type; Ttl = $ttl; Data = ''; Soa = $null }
                if ($type -eq 6) {
                    $mname = Read-AuditDnsName $Data $start
                    $rname = Read-AuditDnsName $Data $mname.Next
                    $p = $rname.Next
                    $record.Soa = [pscustomobject]@{ MName = $mname.Name; Serial = Get-AuditLong $Data $p; Minimum = Get-AuditLong $Data ($p + 16) }
                    $record.Data = "$($mname.Name) $($rname.Name) $($record.Soa.Serial)"
                }
                else { $record.Data = Format-AuditDnsRdata $Data $start $length $type }
                $sections[$section] += $record
            }
            $offset = $start + $length
        }
        if (-not $complete) { break }
        $index++
    }
    $rcode = ($flags -band 0xF) -bor ($extended -shl 4)
    [pscustomobject]@{
        Id = Get-AuditWord $Data 0
        Rcode = if ($script:AuditDnsRcodes.ContainsKey($rcode)) { $script:AuditDnsRcodes[$rcode] } else { "RCODE$rcode" }
        Aa = [bool]($flags -band 0x0400); Tc = [bool]($flags -band 0x0200); Ra = [bool]($flags -band 0x0080); Ad = [bool]($flags -band 0x0020)
        Answer = $sections.Answer; Authority = $sections.Authority; Additional = $sections.Additional
        UdpSize = $udpSize; Ede = $ede; Complete = $complete
    }
}

function Receive-AuditExact($Socket, [int]$Count) {
    $buffer = New-Object byte[] $Count
    $received = 0
    while ($received -lt $Count) {
        $read = $Socket.Receive($buffer, $received, $Count - $received, [Net.Sockets.SocketFlags]::None)
        if ($read -le 0) { throw 'The server closed the TCP connection' }
        $received += $read
    }
    , $buffer
}

# One DNS exchange. Status: Answered, Timeout, Refused (port closed), NoRoute (no route from this computer) or Error.
function Invoke-AuditDnsExchange([string]$Server, [string]$Name, [string]$Type, [switch]$Tcp, [bool]$Recurse = $false,
    [int]$UdpSize = $script:AuditUdpSize, [int]$TimeoutMs = 3000, [bool]$Dnssec = $false) {
    $typeValue = if ($script:AuditDnsTypes.ContainsKey($Type)) { $script:AuditDnsTypes[$Type] } elseif ($Type -match '^TYPE(\d+)$') { [int]$Matches[1] } else { throw "Unknown record type: $Type" }
    $address = [ipaddress]$Server
    $id = Get-Random -Minimum 1 -Maximum 65535
    $query = New-AuditDnsQuery $Name $typeValue $id $Recurse $UdpSize $Dnssec
    $result = [pscustomobject]@{
        Server = $address.ToString(); Name = $Name; Type = $Type; Transport = $(if ($Tcp) { 'TCP' } else { 'UDP' })
        Family = $(if ($address.AddressFamily -eq 'InterNetworkV6') { 'IPv6' } else { 'IPv4' }); Recurse = $Recurse
        Source = ''; Status = 'Error'; Error = ''; Ms = 0; Size = 0; Message = $null
    }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $socket = $null
    try {
        if ($Tcp) {
            $socket = New-Object Net.Sockets.Socket($address.AddressFamily, [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
            $socket.ReceiveTimeout = $TimeoutMs
            $socket.SendTimeout = $TimeoutMs
            $connect = $socket.BeginConnect($address, 53, $null, $null)
            if (-not $connect.AsyncWaitHandle.WaitOne($TimeoutMs)) { throw (New-Object TimeoutException 'TCP connection timed out') }
            $socket.EndConnect($connect)
            $result.Source = $socket.LocalEndPoint.Address.ToString()
            $frame = New-Object byte[] ($query.Length + 2)
            $frame[0] = [byte](($query.Length -shr 8) -band 0xFF)
            $frame[1] = [byte]($query.Length -band 0xFF)
            [Array]::Copy($query, 0, $frame, 2, $query.Length)
            [void]$socket.Send($frame)
            $head = Receive-AuditExact $socket 2
            $answer = Receive-AuditExact $socket ((([int]$head[0]) -shl 8) -bor $head[1])
        }
        else {
            $socket = New-Object Net.Sockets.Socket($address.AddressFamily, [Net.Sockets.SocketType]::Dgram, [Net.Sockets.ProtocolType]::Udp)
            $socket.ReceiveTimeout = $TimeoutMs
            $socket.Connect($address, 53)
            $result.Source = $socket.LocalEndPoint.Address.ToString()
            [void]$socket.Send($query)
            $buffer = New-Object byte[] 65535
            do {
                $left = $TimeoutMs - [int]$watch.ElapsedMilliseconds
                if ($left -le 0) { throw (New-Object TimeoutException 'No answer over UDP') }
                $socket.ReceiveTimeout = $left
                $read = $socket.Receive($buffer)
                $answer = New-Object byte[] $read
                [Array]::Copy($buffer, $answer, $read)
            } while ($read -lt 2 -or (Get-AuditWord $answer 0) -ne $id)
        }
        $result.Ms = [int]$watch.ElapsedMilliseconds
        $result.Size = $answer.Length
        $result.Message = ConvertFrom-AuditDnsMessage $answer
        $result.Status = 'Answered'
    }
    catch {
        $result.Ms = [int]$watch.ElapsedMilliseconds
        $error0 = $_.Exception
        while ($error0.InnerException -and $error0 -isnot [Net.Sockets.SocketException] -and $error0 -isnot [TimeoutException]) { $error0 = $error0.InnerException }
        $result.Error = $error0.Message
        $result.Status = if ($error0 -is [TimeoutException]) { 'Timeout' }
            elseif ($error0 -is [Net.Sockets.SocketException]) {
                switch ([string]$error0.SocketErrorCode) {
                    'TimedOut' { 'Timeout' }
                    { $_ -in @('ConnectionRefused', 'ConnectionReset') } { 'Refused' }
                    { $_ -in @('NetworkUnreachable', 'HostUnreachable', 'AddressFamilyNotSupported', 'AddressNotAvailable') } { 'NoRoute' }
                    default { 'Error' }
                }
            }
            else { 'Error' }
    }
    finally { if ($socket) { $socket.Close() } }
    $result
}

# UDP first, TCP again when the answer is truncated, as a resolver does.
function Invoke-AuditDnsQuery([string]$Server, [string]$Name, [string]$Type, [bool]$Recurse = $false, [int]$TimeoutMs = 3000) {
    $result = Invoke-AuditDnsExchange $Server $Name $Type -Recurse $Recurse -TimeoutMs $TimeoutMs
    if ($result.Status -eq 'Answered' -and $result.Message.Tc) { $result = Invoke-AuditDnsExchange $Server $Name $Type -Tcp -Recurse $Recurse -TimeoutMs $TimeoutMs }
    # Every control query of the run goes to the baseline the dialog can save.
    Add-AuditBaselineEntry 'Client' $Server $Name $Type $Recurse (ConvertTo-AuditBaselineAnswer $result $Type)
    $result
}

function Format-AuditDnsResult($Result) {
    if (-not $Result) { return 'not sent' }
    if ($Result.Status -ne 'Answered') {
        $state = switch ($Result.Status) { 'Timeout' { 'no answer (timeout)' } 'Refused' { 'port closed' } 'NoRoute' { 'no route from this computer' } default { 'error' } }
        return "$state, $($Result.Ms) ms$(if ($Result.Error -and $Result.Status -ne 'Timeout') { " ($($Result.Error))" })"
    }
    $m = $Result.Message
    $flags = @(@('Aa', 'Tc', 'Ra', 'Ad') | Where-Object { $m.$_ } | ForEach-Object { $_.ToUpperInvariant() })
    $text = "$($m.Rcode), records $(@($m.Answer).Count), $($Result.Size) bytes, $($Result.Ms) ms"
    if ($flags.Count) { $text += ", flags $($flags -join ' ')" }
    $soa = @($m.Authority | Where-Object Type -eq 'SOA' | Select-Object -First 1)
    if ($soa.Count -and -not @($m.Answer).Count) { $text += ", SOA TTL $($soa[0].Ttl) s" }
    if (@($m.Ede).Count) { $text += ', EDE ' + (@($m.Ede | ForEach-Object { if ($_.Text) { "$($_.Code) $($_.Text)" } else { [string]$_.Code } }) -join '; ') }
    $text
}

function Format-AuditTestHead([string]$Local, [string]$ServerName, $Result, [string]$Query) {
    $address = if ($Result) { $Result.Server } else { '' }
    # A label like "name (10.0.0.1)" or "Resolver of this computer 10.0.0.1" already names the address.
    $named = $ServerName -and $address -and ($ServerName -eq $address -or $ServerName -match "(^|[\s(])$([regex]::Escape($address))(\)|$)")
    $server = if ($ServerName -and $address -and -not $named) { "$ServerName ($address)" } elseif ($ServerName) { $ServerName } else { $address }
    $from = if ($Result -and $Result.Source) { "$Local ($($Result.Source))" } else { $Local }
    "From: $from`nServer: $server`nQuery: $Query"
}

function Get-AuditLocalName { if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { [Net.Dns]::GetHostName() } }

# --- Test 1: a large answer over UDP and TCP ---

# The largest RRset of the zone by estimated wire size, to see whether the server truncates it over UDP and answers over TCP.
function Get-AuditLargeRrset($Records, [string]$ZoneName) {
    $sets = @{}
    foreach ($record in $Records) {
        $type = [string]$record.RecordType
        if ($type -in @('SOA', 'RRSIG', 'NSEC', 'NSEC3', 'NSEC3PARAM') -or -not $script:AuditDnsTypes.ContainsKey($type)) { continue }
        $hostName = [string]$record.HostName
        if ($hostName -like '*`**') { continue }
        $owner = if ($hostName -eq '@' -or -not $hostName) { $ZoneName } else { "$hostName.$ZoneName" }
        $data = $record.RecordData
        $rdata = switch ($type) {
            'A' { 4 }
            'AAAA' { 16 }
            'TXT' { $text = @($data.DescriptiveText) -join ''; $text.Length + [Math]::Ceiling($text.Length / 255) + 1 }
            'SRV' { 8 + ([string]$data.DomainName).Length }
            'MX' { 4 + ([string]$data.MailExchange).Length }
            'CNAME' { 2 + ([string]$data.HostNameAlias).Length }
            'NS' { 2 + ([string]$data.NameServer).Length }
            'PTR' { 2 + ([string]$data.PtrDomainName).Length }
            'DNSKEY' { 4 + [int]([Math]::Floor(([string]$data.Base64Data).Length * 3 / 4)) }
            default { 40 }
        }
        $key = "$($owner.ToLowerInvariant())|$type"
        if (-not $sets.ContainsKey($key)) { $sets[$key] = [pscustomobject]@{ Name = $owner; Type = $type; Count = 0; Estimate = 17 + $owner.Length } }
        $sets[$key].Count++
        # Compressed owner name (2) + type, class, TTL, length (10) + data.
        $sets[$key].Estimate += 12 + $rdata
    }
    $sets.Values | Sort-Object Estimate -Descending | Select-Object -First 1
}

function Get-AuditLargeAnswerFinding($Rrset, [string]$Local, [string]$ServerName, $Udp, $Tcp, $Small, $Plain) {
    $check = 'Active test: large answer over UDP and TCP'
    $object = "$ServerName ($($Udp.Family))"
    $needsTcp = $Rrset.Estimate -gt $script:AuditUdpSize
    $expected = if ($needsTcp) { "about $($Rrset.Estimate) bytes, more than the UDP buffer of $($script:AuditUdpSize): TC over UDP, then the whole answer over TCP" }
        else { "about $($Rrset.Estimate) bytes, fits into $($script:AuditUdpSize): the whole answer over UDP and over TCP" }
    $lines = @((Format-AuditTestHead $Local $ServerName $Udp "$($Rrset.Name) $($Rrset.Type) ($($Rrset.Count) records), EDNS buffer $($script:AuditUdpSize), no recursion"),
        "Expected: $expected", "UDP: $(Format-AuditDnsResult $Udp)", "TCP: $(Format-AuditDnsResult $Tcp)")
    if ($Plain) { $lines += "UDP without EDNS (512 bytes): $(Format-AuditDnsResult $Plain)" }
    if ($Udp.Status -eq 'NoRoute') { return New-DnsAuditFinding 'Not verified' $check $object (($lines + "This computer has no $($Udp.Family) route to the server.") -join "`n") }
    $tcpOk = $Tcp -and $Tcp.Status -eq 'Answered' -and $Tcp.Message.Rcode -eq 'NOERROR' -and -not $Tcp.Message.Tc
    if ($Udp.Status -ne 'Answered') {
        if ($Small -and $Small.Status -eq 'Answered') {
            return New-DnsAuditFinding 'Warning' 'Active test: large UDP answer does not arrive' $object (($lines + "Small UDP answer (SOA): $(Format-AuditDnsResult $Small)" +
                'Small answers arrive and large ones do not: fragmented UDP packets are dropped or a firewall limits the DNS packet size.') -join "`n")
        }
        if ($tcpOk) { return New-DnsAuditFinding 'Warning' 'Active test: server does not answer over UDP' $object ($lines -join "`n") }
        return New-DnsAuditFinding 'Not verified' 'Active test: server does not answer from this computer' $object ($lines -join "`n")
    }
    $udpMessage = $Udp.Message
    if ($udpMessage.Rcode -ne 'NOERROR') {
        return New-DnsAuditFinding 'Review' 'Active test: unexpected response code' $object (($lines + 'A policy or the server refused the name; the test proves nothing about the size.') -join "`n")
    }
    if ($udpMessage.Tc) {
        if ($tcpOk) {
            return New-DnsAuditFinding 'Information' $check $object (($lines + 'Result: truncated over UDP, complete over TCP, as expected.') -join "`n")
        }
        return New-DnsAuditFinding 'Warning' 'Active test: TCP retry fails after a truncated answer' $object (($lines +
            'Clients get a truncated answer and cannot fetch the whole one: TCP port 53 is closed or filtered.') -join "`n")
    }
    if (-not $tcpOk) {
        return New-DnsAuditFinding 'Warning' 'Active test: server does not answer over TCP' $object (($lines +
            'DNS over TCP is required (RFC 7766): large answers, DNSSEC and zone transfers depend on it.') -join "`n")
    }
    if ($Plain -and $Plain.Status -eq 'Answered' -and -not $Plain.Message.Tc -and @($Plain.Message.Answer).Count -lt @($Tcp.Message.Answer).Count) {
        return New-DnsAuditFinding 'Warning' 'Active test: answer shortened without the TC flag' $object (($lines +
            'A client without EDNS got part of the records and no TC flag, so it does not retry over TCP.') -join "`n")
    }
    if (@($udpMessage.Answer).Count -ne @($Tcp.Message.Answer).Count) {
        return New-DnsAuditFinding 'Review' 'Active test: UDP and TCP answers differ' $object ($lines -join "`n")
    }
    $note = if ($needsTcp) { 'The answer came over UDP without TC: the estimate was too high or the answer was shortened by a policy.' } else { 'Result: complete over UDP and over TCP.' }
    New-DnsAuditFinding 'Information' $check $object (($lines + $note) -join "`n")
}

# --- Test 2: NXDOMAIN and NODATA with the negative TTL ---

function Get-AuditNegativeFinding([string]$Kind, [string]$Role, [string]$Local, [string]$ServerName, [string]$Query, $Result, [int]$ExpectedTtl, [string]$ZoneName) {
    $check = if ($Kind -eq 'NXDOMAIN') { 'Active test: NXDOMAIN answer' } else { 'Active test: NODATA answer' }
    $code = if ($Kind -eq 'NXDOMAIN') { 'NXDOMAIN' } else { 'NOERROR' }
    $object = "$ServerName ($(if ($Result) { $Result.Family }))"
    $expected = if ($Role -eq 'Resolver') { "$code without records, SOA in the authority section with TTL at most $ExpectedTtl s" }
        else { "$code without records, AA flag, SOA in the authority section with TTL $ExpectedTtl s" }
    $roleText = if ($Role -eq 'Resolver') { 'resolver, recursion' } else { 'authoritative, no recursion' }
    $lines = @((Format-AuditTestHead $Local $ServerName $Result "$Query ($roleText)"), "Expected: $expected", "Result: $(Format-AuditDnsResult $Result)")
    $text = { param($extra) (@($lines) + @($extra | Where-Object { $_ })) -join "`n" }
    if ($Result.Status -ne 'Answered') {
        return New-DnsAuditFinding 'Not verified' 'Active test: negative answer could not be checked' $object (& $text $null)
    }
    $m = $Result.Message
    if ($m.Rcode -eq 'REFUSED' -and $Role -eq 'Resolver') {
        return New-DnsAuditFinding 'Not verified' 'Active test: negative answer could not be checked' $object (& $text 'The resolver refused the query from this computer.')
    }
    if ($m.Rcode -ne $code -or @($m.Answer).Count) {
        $why = if ($Kind -eq 'NXDOMAIN' -and $m.Rcode -eq 'NOERROR' -and @($m.Answer).Count) { 'A non-existent name got an answer: NXDOMAIN rewriting by the resolver, or a wildcard.' }
            elseif ($Kind -eq 'NODATA' -and $m.Rcode -eq 'NXDOMAIN') { 'NXDOMAIN for an existing name tells clients that no record of any type exists there.' }
            else { '' }
        return New-DnsAuditFinding 'Warning' 'Active test: wrong negative answer' $object (& $text $why)
    }
    $soa = @($m.Authority | Where-Object Type -eq 'SOA' | Select-Object -First 1)
    if (-not $soa.Count) {
        $severity = if ($Role -eq 'Resolver') { 'Review' } else { 'Warning' }
        return New-DnsAuditFinding $severity 'Active test: negative answer without SOA' $object (& $text 'Without the SOA resolvers cannot cache the negative answer (RFC 2308) and ask again every time.')
    }
    $ttl = [long]$soa[0].Ttl
    if ($Role -ne 'Resolver') {
        if (-not $m.Aa) { return New-DnsAuditFinding 'Warning' 'Active test: negative answer is not authoritative' $object (& $text 'The server answered without the AA flag: it does not hold the zone or answers from its cache.') }
        if ($ttl -ne $ExpectedTtl) {
            return New-DnsAuditFinding 'Review' 'Active test: negative TTL differs from the zone SOA' $object (& $text 'The negative TTL is the smaller of the SOA TTL and the SOA Minimum (RFC 2308).')
        }
    }
    elseif ($ZoneName -and $soa[0].Name.TrimEnd('.') -ne $ZoneName.TrimEnd('.')) {
        return New-DnsAuditFinding 'Information' $check $object (& $text "The SOA belongs to $($soa[0].Name): this resolver sees another zone (for example the public parent), so its TTL is not compared.")
    }
    elseif ($ttl -gt $ExpectedTtl) {
        return New-DnsAuditFinding 'Review' 'Active test: resolver keeps negative answers longer than the zone' $object (& $text $null)
    }
    New-DnsAuditFinding 'Information' $check $object (& $text $null)
}

function Get-AuditClientResolvers {
    @(try {
        Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object ServerAddresses |
            Where-Object { $_ -and $_ -notlike 'fec0:*' } | ForEach-Object { ([ipaddress]$_).ToString() }
    } catch { }) | Sort-Object -Unique
}

function Get-AuditZoneEndpoints([string]$Source, [string[]]$ApexNames) {
    $own = @(try { [Net.Dns]::GetHostAddresses($Source.TrimEnd('.')) } catch { }) |
        Where-Object { -not $_.IsIPv6LinkLocal -and -not [Net.IPAddress]::IsLoopback($_) } | ForEach-Object { $_.ToString() } | Sort-Object -Unique
    foreach ($address in $own) { [pscustomobject]@{ Host = $Source; Address = $address } }
    if ($ApexNames) {
        Get-AuditNsEndpoints $ApexNames $Source | Where-Object { $_.Address -and $_.Address -notin $own } |
            ForEach-Object { [pscustomobject]@{ Host = $_.Host; Address = $_.Address } }
    }
}

function Write-AuditActiveZoneTests([string]$ZoneName, [string]$Source, $Records, [string[]]$ApexNames, [int]$Limit = 12) {
    $local = Get-AuditLocalName
    $endpoints = @(Get-AuditZoneEndpoints $Source $ApexNames | Select-Object -First $Limit)
    if (-not $endpoints.Count) {
        New-DnsAuditFinding 'Not verified' 'Active test: no server address to query' $ZoneName "Server: $Source"
        return
    }
    $soaRecord = @($Records | Where-Object { [string]$_.RecordType -eq 'SOA' } | Select-Object -First 1)
    $expectedTtl = -1
    if ($soaRecord.Count) {
        $expectedTtl = [int][Math]::Min($soaRecord[0].TimeToLive.TotalSeconds, $soaRecord[0].RecordData.MinimumTimeToLive.TotalSeconds)
    }
    $large = Get-AuditLargeRrset $Records $ZoneName
    $nxName = "nx-audit-$([guid]::NewGuid().ToString('N').Substring(0, 8)).$ZoneName"
    $wildcard = @($Records | Where-Object { [string]$_.HostName -eq '*' }).Count -gt 0
    $apexTypes = @($Records | Where-Object { [string]$_.HostName -eq '@' } | ForEach-Object { [string]$_.RecordType })
    $nodataType = @('HINFO', 'NAPTR', 'CAA', 'NULL') | Where-Object { $_ -notin $apexTypes } | Select-Object -First 1
    foreach ($endpoint in $endpoints) {
        if ($large) {
            $udp = Invoke-AuditDnsExchange $endpoint.Address $large.Name $large.Type
            if ($udp.Status -ne 'NoRoute') {
                $tcp = Invoke-AuditDnsExchange $endpoint.Address $large.Name $large.Type -Tcp
                $small = if ($udp.Status -ne 'Answered') { Invoke-AuditDnsExchange $endpoint.Address $ZoneName 'SOA' } else { $null }
                # Without EDNS a client accepts 512 bytes: a larger answer must come with TC.
                $plain = if ($udp.Status -eq 'Answered' -and $udp.Size -gt 512) { Invoke-AuditDnsExchange $endpoint.Address $large.Name $large.Type -UdpSize 0 } else { $null }
                Get-AuditLargeAnswerFinding $large $local $endpoint.Host $udp $tcp $small $plain
            }
            else { Get-AuditLargeAnswerFinding $large $local $endpoint.Host $udp $null $null }
            if ($udp.Status -eq 'NoRoute') { continue }
        }
        if ($expectedTtl -lt 0) { continue }
        if ($wildcard) {
            New-DnsAuditFinding 'Information' 'Active test: NXDOMAIN answer' $endpoint.Host 'The zone has a wildcard (*) at the apex: every name below it exists, NXDOMAIN is not tested.'
        }
        else {
            $result = Invoke-AuditDnsQuery $endpoint.Address $nxName 'A'
            Get-AuditNegativeFinding 'NXDOMAIN' 'Authoritative' $local $endpoint.Host "$nxName A" $result $expectedTtl
        }
        if ($nodataType) {
            $result = Invoke-AuditDnsQuery $endpoint.Address $ZoneName $nodataType
            Get-AuditNegativeFinding 'NODATA' 'Authoritative' $local $endpoint.Host "$ZoneName $nodataType" $result $expectedTtl
        }
    }
    if ($expectedTtl -lt 0) { return }
    # Resolvers: the ones this computer uses and, for a public zone, the public resolver from the settings.
    $resolvers = [ordered]@{}
    foreach ($address in (Get-AuditClientResolvers)) { $resolvers[$address] = 'Resolver of this computer' }
    if ($AuditPublicResolver -and -not (Test-AuditInternalZone $ZoneName)) { $resolvers[[string]$AuditPublicResolver] = 'Public resolver' }
    foreach ($address in @($resolvers.Keys)) {
        $name = "$($resolvers[$address]) $address"
        if (-not $wildcard) {
            $result = Invoke-AuditDnsQuery $address $nxName 'A' -Recurse $true -TimeoutMs 5000
            Get-AuditNegativeFinding 'NXDOMAIN' 'Resolver' $local $name "$nxName A" $result $expectedTtl $ZoneName
        }
        if ($nodataType) {
            $result = Invoke-AuditDnsQuery $address $ZoneName $nodataType -Recurse $true -TimeoutMs 5000
            Get-AuditNegativeFinding 'NODATA' 'Resolver' $local $name "$ZoneName $nodataType" $result $expectedTtl $ZoneName
        }
    }
}

# --- Test 3: conditional forwarders through the DNS server of every site ---

function Get-AuditForwarderFinding([string]$ZoneName, [string[]]$Masters, $Reference, [string]$Local, [string]$ServerName, $Result, $Alive, [string]$Kind = 'Forwarder') {
    # The row belongs to the forwarded or secondary zone being tested (New-DnsAuditFinding reads $Zone).
    $Zone = $ZoneName
    $object = "$ServerName / $ZoneName"
    $expectedText = if ($Reference) { "SOA of $ZoneName as the masters give it: primary $($Reference.MName), serial $($Reference.Serial)" }
        else { "SOA of $ZoneName (masters $($Masters -join ', ') did not answer this computer)" }
    $answerSoa = @(if ($Result.Status -eq 'Answered') { @($Result.Message.Answer | Where-Object { $_.Type -eq 'SOA' -and $_.Name.TrimEnd('.') -eq $ZoneName.TrimEnd('.') } | Select-Object -First 1) })
    $resultText = Format-AuditDnsResult $Result
    if ($answerSoa.Count) { $resultText += ", primary $($answerSoa[0].Soa.MName), serial $($answerSoa[0].Soa.Serial)" }
    $lines = @((Format-AuditTestHead $Local $ServerName $Result "$ZoneName SOA (recursion)"), "Zone on the audited server: $(if ($Kind -eq 'Secondary') { 'secondary zone' } else { 'conditional forwarder' })", "Masters: $($Masters -join ', ')", "Expected: $expectedText", "Result: $resultText")
    $text = { param($extra) (@($lines) + @($extra | Where-Object { $_ })) -join "`n" }
    if ($Result.Status -ne 'Answered') {
        if ($Alive -and $Alive.Status -eq 'Answered') {
            return New-DnsAuditFinding 'Warning' 'Active test: zone does not resolve through the site server' $object (& $text 'The server answers other queries but not for this zone: its forwarder or the masters do not answer it.')
        }
        return New-DnsAuditFinding 'Not verified' 'Active test: site DNS server could not be queried' $object (& $text $null)
    }
    switch ($Result.Message.Rcode) {
        'REFUSED' { return New-DnsAuditFinding 'Not verified' 'Active test: server refuses recursion for this computer' $object (& $text $null) }
        'NXDOMAIN' { return New-DnsAuditFinding 'Warning' 'Active test: site server does not know the zone' $object (& $text 'NXDOMAIN: the server sent the query to the internet, not to the masters. It has neither a conditional forwarder nor a copy of the zone (a forwarder is stored per server unless it is in AD).') }
        'SERVFAIL' { return New-DnsAuditFinding 'Warning' 'Active test: zone does not resolve through the site server' $object (& $text 'SERVFAIL: the server could not get an answer from the masters.') }
    }
    if (-not $answerSoa.Count) {
        return New-DnsAuditFinding 'Review' 'Active test: unexpected answer for a forwarded zone' $object (& $text $null)
    }
    if ($Reference -and $answerSoa[0].Soa.MName.TrimEnd('.') -ne $Reference.MName.TrimEnd('.')) {
        return New-DnsAuditFinding 'Warning' 'Active test: server answers from another copy of the zone' $object (& $text 'The primary server name differs: the answer comes from another zone with the same name (a public copy or a local zone).')
    }
    New-DnsAuditFinding 'Information' 'Active test: zone resolves through the site server' $object (& $text $null)
}

function Get-AuditSiteServers([string]$Source, [int]$Limit = 30) {
    $servers = [ordered]@{}
    $servers[$Source.TrimEnd('.').ToLowerInvariant()] = $true
    foreach ($name in @(([string]$AuditCompareServers) -split '[,;\s]+' | Where-Object { $_ })) { $servers[$name.Trim().TrimEnd('.').ToLowerInvariant()] = $true }
    try {
        $directory = if ($AuditDirectoryServer) { $AuditDirectoryServer } else { $Source }
        foreach ($dc in @([SplitDns.AdReplication]::ReadForestControllers($directory, $Credential))) {
            $key = ([string]$dc).TrimEnd('.').ToLowerInvariant()
            $short = $key.Split('.')[0]
            if ($key -and -not $servers.Contains($key) -and -not $servers.Contains($short)) { $servers[$key] = $true }
        }
    }
    catch { New-DnsAuditFinding 'Not verified' 'Domain controllers for the active tests' $Source $_.Exception.Message }
    foreach ($name in @($servers.Keys | Select-Object -First $Limit)) {
        $address = $null
        if (-not [Net.IPAddress]::TryParse($name, [ref]$address)) {
            $address = @(try { [Net.Dns]::GetHostAddresses($name) } catch { }) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
        }
        [pscustomobject]@{ Host = $name; Address = $(if ($address) { $address.ToString() } else { '' }) }
    }
}

function Write-AuditForwarderTests([string]$Source, [int]$ZoneLimit = 25) {
    $serverArgs = Get-AuditServerArgs
    # Zones this server takes from elsewhere: conditional forwarders and secondaries outside AD. A site server must resolve them too.
    $forwarders = @(Get-DnsServerZone @serverArgs | Where-Object { $_.ZoneType -in @('Forwarder', 'Secondary') -and -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' } |
        Sort-Object ZoneName | Select-Object -First $ZoneLimit)
    if (-not $forwarders.Count) { return }
    $local = Get-AuditLocalName
    $sites = @(Get-AuditSiteServers $Source)
    $alive = @{}
    foreach ($site in $sites) {
        if (-not $site.Address) { New-DnsAuditFinding 'Not verified' 'Active test: site DNS server could not be queried' $site.Host 'The name does not resolve from this computer.'; continue }
        # A query for the root NS without recursion is answered from root hints: it shows that the server answers at all.
        $alive[$site.Host] = Invoke-AuditDnsExchange $site.Address '.' 'NS' -TimeoutMs 2000
    }
    foreach ($zone in $forwarders) {
        $masters = @($zone.MasterServers | ForEach-Object { [string]$_ } | Where-Object { $_ })
        $reference = $null
        $sources = @($masters)
        if ($zone.ZoneType -eq 'Secondary') { $own = @($sites | Where-Object Host -eq $Source.TrimEnd('.').ToLowerInvariant() | ForEach-Object Address); $sources = $own + $masters }
        foreach ($master in $sources) {
            $direct = Invoke-AuditDnsQuery $master $zone.ZoneName 'SOA' -TimeoutMs 2500
            $soa = @(if ($direct.Status -eq 'Answered') { $direct.Message.Answer | Where-Object Type -eq 'SOA' | Select-Object -First 1 })
            if ($soa.Count) { $reference = $soa[0].Soa; break }
        }
        foreach ($site in $sites) {
            if (-not $site.Address) { continue }
            if ($alive[$site.Host].Status -ne 'Answered') {
                if ($zone -eq $forwarders[0]) {
                    New-DnsAuditFinding 'Not verified' 'Active test: site DNS server could not be queried' $site.Host ((Format-AuditTestHead $local $site.Host $alive[$site.Host] '. NS') + "`nResult: $(Format-AuditDnsResult $alive[$site.Host])")
                }
                continue
            }
            $result = Invoke-AuditDnsQuery $site.Address $zone.ZoneName 'SOA' -Recurse $true -TimeoutMs 6000
            Get-AuditForwarderFinding $zone.ZoneName $masters $reference $local $site.Host $result $alive[$site.Host] ([string]$zone.ZoneType)
        }
    }
}

# ---- Mail DNS: MX and their addresses, null MX (RFC 7505), SPF (RFC 7208), DMARC (RFC 7489), DKIM (RFC 6376, 8301). ----
# Names inside the zone are asked from the audited server without recursion; names outside it (SPF include, MX of a
# provider) from the public resolver of the settings, or from the audited server with recursion when there is none.
$script:AuditMailContext = @{ Zone = ''; Server = ''; Resolver = ''; Cache = @{} }

function Set-AuditMailContext([string]$ZoneName, [string]$Server, [string]$Resolver) {
    $script:AuditMailContext = @{ Zone = $ZoneName.TrimEnd('.').ToLowerInvariant(); Server = $Server; Resolver = $Resolver; Cache = @{} }
}

# Result: Name, Type, Server, Status, Rcode, Records (data of the asked type), Cname, Text (for the report), Source.
function Invoke-AuditMailLookup([string]$Name, [string]$Type) {
    $context = $script:AuditMailContext
    $name = $Name.TrimEnd('.').ToLowerInvariant()
    $key = "$name|$Type"
    if ($context.Cache.ContainsKey($key)) { return $context.Cache[$key] }
    $inZone = $context.Zone -and ($name -eq $context.Zone -or $name.EndsWith(".$($context.Zone)"))
    # An internal name (.lan, .local, private reverse zones) never goes to the public resolver, even when it lies outside the audited zone.
    $server = if ($inZone -or (Test-AuditInternalZone $name) -or -not $context.Resolver) { $context.Server } else { $context.Resolver }
    $result = Invoke-AuditDnsQuery $server $name $Type -Recurse (-not $inZone) -TimeoutMs 4000
    $records = @()
    $cname = ''
    $rcode = ''
    if ($result.Status -eq 'Answered') {
        $rcode = $result.Message.Rcode
        $records = @($result.Message.Answer | Where-Object Type -eq $Type | ForEach-Object Data)
        $cname = (@($result.Message.Answer | Where-Object Type -eq 'CNAME' | ForEach-Object Data) | Select-Object -First 1)
        if ($inZone -and $cname -and -not $records.Count) {
            # The target of an in-zone CNAME may be outside the zone: ask it with recursion.
            $result = Invoke-AuditDnsQuery $server $name $Type -Recurse $true -TimeoutMs 4000
            if ($result.Status -eq 'Answered') { $records = @($result.Message.Answer | Where-Object Type -eq $Type | ForEach-Object Data) }
        }
    }
    $lookup = [pscustomobject]@{ Name = $name; Type = $Type; Server = $server; Status = $result.Status; Rcode = $rcode; Records = $records
        Cname = [string]$cname; Text = (Format-AuditDnsResult $result); Source = $result.Source }
    $context.Cache[$key] = $lookup
    $lookup
}

# Answered with NOERROR or NXDOMAIN: the answer says something about the records. REFUSED, SERVFAIL or no answer do not.
function Test-AuditLookupOk($Lookup) { $Lookup -and $Lookup.Status -eq 'Answered' -and $Lookup.Rcode -in @('NOERROR', 'NXDOMAIN') }

function Format-AuditMailHead([string]$Local, $Lookup, [string]$Query) {
    $from = if ($Lookup.Source) { "$Local ($($Lookup.Source))" } else { $Local }
    "From: $from`nServer: $($Lookup.Server)`nQuery: $Query"
}

function Get-AuditTxtStartingWith($Lookup, [string]$Prefix) {
    @($Lookup.Records | Where-Object { $_ -match ('^\s*' + [regex]::Escape($Prefix) + '(\s|;|$)') })
}

# SPF walk with the RFC 7208 limits: at most 10 terms that cause DNS lookups, at most 2 void lookups.
function Measure-AuditSpf([string]$Domain, [int]$Depth, [hashtable]$State) {
    if ($Depth -gt 10 -or $State.Seen.ContainsKey($Domain)) { if ($Depth -gt 10) { $State.Errors += 'SPF includes are nested deeper than 10 levels' }; return }
    $State.Seen[$Domain] = $true
    $lookup = Invoke-AuditMailLookup $Domain 'TXT'
    if (-not (Test-AuditLookupOk $lookup)) { $State.Errors += "${Domain}: no answer ($($lookup.Text))"; $State.Failed = $Depth -eq 0; return }
    $records = @(Get-AuditTxtStartingWith $lookup 'v=spf1')
    if (-not $records.Count) {
        if ($Depth -gt 0) {
            $State.Void++
            $State.Errors += "${Domain}: no SPF record (the include or redirect fails)"
        }
        return
    }
    if ($records.Count -gt 1) { $State.Errors += "${Domain}: $($records.Count) SPF records (only one is allowed)"; return }
    if ($Depth -eq 0) { $State.Record = $records[0] }
    foreach ($term in @(($records[0] -split '\s+') | Select-Object -Skip 1 | Where-Object { $_ })) {
        if ($term -match '^([+\-~?]?)(all|include|a|mx|ptr|ip4|ip6|exists)(?:([:/])(.*))?$') {
            $qualifier = if ($Matches[1]) { $Matches[1] } else { '+' }
            $mechanism = $Matches[2].ToLowerInvariant()
            $argument = if ($Matches[3] -eq ':') { $Matches[4] } else { '' }
            switch ($mechanism) {
                'all' { if ($Depth -eq 0) { $State.All = $qualifier } }
                'include' {
                    $State.Lookups++
                    if ($argument -and $argument -notmatch '%') { Measure-AuditSpf $argument.TrimEnd('.').ToLowerInvariant() ($Depth + 1) $State }
                }
                'ptr' { $State.Lookups++; $State.Ptr = $true }
                { $_ -in @('a', 'mx', 'exists') } { $State.Lookups++ }
                { $_ -in @('ip4', 'ip6') } {
                    $address = $null
                    if (-not [Net.IPAddress]::TryParse(($argument -split '/')[0], [ref]$address)) { $State.Errors += "${Domain}: wrong address in $term" }
                }
            }
        }
        elseif ($term -match '^redirect=(.+)$') {
            $State.Lookups++
            if ($Depth -eq 0) { $State.Redirect = $true }
            if ($Matches[1] -notmatch '%') { Measure-AuditSpf $Matches[1].TrimEnd('.').ToLowerInvariant() ($Depth + 1) $State }
        }
        elseif ($term -notmatch '^[A-Za-z][A-Za-z0-9_.-]*=') { $State.Errors += "${Domain}: unknown term $term" }
    }
}

function Get-AuditSpfFinding([string]$ZoneName, [string]$Local, $Lookup, [hashtable]$State, [string]$MailState) {
    $head = Format-AuditMailHead $Local $Lookup "$ZoneName TXT"
    if (-not $State.Record) {
        if (-not (Test-AuditLookupOk $Lookup)) { return New-DnsAuditFinding 'Not verified' 'Mail DNS: SPF' $ZoneName "$head`nResult: $($Lookup.Text)" }
        $multiple = @(Get-AuditTxtStartingWith $Lookup 'v=spf1').Count -gt 1
        if ($multiple) { return New-DnsAuditFinding 'Warning' 'Mail DNS: SPF record has errors' $ZoneName "$head`n$($State.Errors -join "`n")`nReceivers treat more than one SPF record as an error (permerror)." }
        $severity = if ($MailState -eq 'Accepts') { 'Warning' } else { 'Review' }
        return New-DnsAuditFinding $severity 'Mail DNS: no SPF record' $ZoneName "$head`nExpected: one TXT record v=spf1 ...`nFor a domain that sends no mail: v=spf1 -all"
    }
    $lines = @($head, "SPF: $($State.Record)", "DNS lookups: $($State.Lookups) of 10", "Void lookups: $($State.Void) of 2")
    if ($State.Errors.Count) { return New-DnsAuditFinding 'Warning' 'Mail DNS: SPF record has errors' $ZoneName (($lines + $State.Errors + 'Receivers treat these errors as permerror: SPF fails for every message.') -join "`n") }
    if ($State.Lookups -gt 10) { return New-DnsAuditFinding 'Warning' 'Mail DNS: SPF needs more than 10 DNS lookups' $ZoneName (($lines + 'Receivers stop at 10 lookups with permerror: replace includes with ip4/ip6 or flatten them.') -join "`n") }
    if ($State.Void -gt 2) { return New-DnsAuditFinding 'Warning' 'Mail DNS: SPF has more than 2 void lookups' $ZoneName ($lines -join "`n") }
    if ($State.All -eq '+') { return New-DnsAuditFinding 'Critical' 'Mail DNS: SPF allows any sender' $ZoneName (($lines + '+all lets any server send mail for the domain.') -join "`n") }
    if ($MailState -eq 'Null' -and ($State.All -ne '-' -or $State.Lookups -gt 0)) {
        return New-DnsAuditFinding 'Review' 'Mail DNS: SPF of a domain without mail should be v=spf1 -all' $ZoneName ($lines -join "`n")
    }
    if (-not $State.Redirect -and $State.All -notin @('-', '~')) {
        return New-DnsAuditFinding 'Review' 'Mail DNS: SPF does not end with -all or ~all' $ZoneName (($lines + "Mechanism all: $(if ($State.All) { $State.All + 'all' } else { 'none' })") -join "`n")
    }
    if ($State.Ptr) { return New-DnsAuditFinding 'Review' 'Mail DNS: SPF uses the ptr mechanism' $ZoneName (($lines + 'ptr is slow and not recommended (RFC 7208 5.5).') -join "`n") }
    New-DnsAuditFinding 'Information' 'Mail DNS: SPF' $ZoneName ($lines -join "`n")
}

# MailState: Accepts (MX with hosts), Null (only MX 0 .), None (no MX), Unknown (no answer).
function Get-AuditMxFindings([string]$ZoneName, [string]$Local, $Mx, [hashtable]$Targets, [bool]$PublicZone) {
    $head = Format-AuditMailHead $Local $Mx "$ZoneName MX"
    if ($Mx.Status -ne 'Answered' -or $Mx.Rcode -notin @('NOERROR', 'NXDOMAIN')) {
        return New-DnsAuditFinding 'Not verified' 'Mail DNS: MX' $ZoneName "$head`nResult: $($Mx.Text)"
    }
    $entries = @($Mx.Records | ForEach-Object { $parts = ([string]$_).Split(' ', 2); [pscustomobject]@{ Preference = [int]$parts[0]; Host = ([string]$parts[1]).Trim().TrimEnd('.') } })
    if (-not $entries.Count) {
        return New-DnsAuditFinding 'Information' 'Mail DNS: no MX records' $ZoneName "$head`nResult: $($Mx.Text)`nSenders deliver to the A/AAAA of the domain itself (implicit MX, RFC 5321). A domain that takes no mail should publish MX 0 . (RFC 7505)."
    }
    $nullMx = @($entries | Where-Object { -not $_.Host })
    if ($nullMx.Count) {
        if ($entries.Count -gt 1) {
            return New-DnsAuditFinding 'Warning' 'Mail DNS: null MX together with other MX records' $ZoneName "$head`nMX: $($Mx.Records -join '; ')`nMX 0 . must be the only MX record (RFC 7505)."
        }
        return New-DnsAuditFinding 'Information' 'Mail DNS: domain does not accept mail (null MX)' $ZoneName "$head`nMX: 0 .`nRFC 7505: senders reject mail to this domain at once."
    }
    foreach ($entry in ($entries | Sort-Object Preference, Host)) {
        $target = $Targets[$entry.Host.ToLowerInvariant()]
        $addresses = @(@($target.A.Records) + @($target.AAAA.Records) | Where-Object { $_ })
        $lines = @((Format-AuditMailHead $Local $target.A "$($entry.Host) A/AAAA"), "MX: $($entry.Preference) $($entry.Host)",
            "Addresses: $(if ($addresses.Count) { $addresses -join ', ' } else { 'none' })", "A: $($target.A.Text)", "AAAA: $($target.AAAA.Text)")
        if ($target.A.Cname -or $target.AAAA.Cname) {
            New-DnsAuditFinding 'Warning' 'Mail DNS: MX target is a CNAME' "$ZoneName MX $($entry.Host)" (($lines + "CNAME: $($target.A.Cname)$($target.AAAA.Cname)" + 'An MX must name a host with A/AAAA, not an alias (RFC 2181 10.3, RFC 5321 5.1).') -join "`n")
        }
        elseif (-not $addresses.Count) {
            $severity = if (-not (Test-AuditLookupOk $target.A) -and -not (Test-AuditLookupOk $target.AAAA)) { 'Not verified' } else { 'Warning' }
            New-DnsAuditFinding $severity 'Mail DNS: MX target has no address' "$ZoneName MX $($entry.Host)" (($lines + 'Senders cannot deliver to this MX.') -join "`n")
        }
        elseif ($PublicZone -and @($addresses | Where-Object { -not (Test-AuditPublicAddress $_) }).Count) {
            New-DnsAuditFinding 'Review' 'Mail DNS: MX target has a private address' "$ZoneName MX $($entry.Host)" (($lines + 'Senders on the internet cannot reach a private address.') -join "`n")
        }
        else { New-DnsAuditFinding 'Information' 'Mail DNS: MX target' "$ZoneName MX $($entry.Host)" ($lines -join "`n") }
    }
}

function ConvertFrom-AuditTagList([string]$Text) {
    $tags = [ordered]@{}
    foreach ($part in ($Text -split ';')) {
        $pair = $part.Split('=', 2)
        if ($pair.Count -eq 2 -and $pair[0].Trim()) { $tags[$pair[0].Trim().ToLowerInvariant()] = $pair[1].Trim() }
    }
    $tags
}

function Get-AuditDmarcFindings([string]$ZoneName, [string]$Local, $Lookup, $OrgLookup, [string]$OrgDomain, [string]$MailState) {
    $head = Format-AuditMailHead $Local $Lookup "_dmarc.$ZoneName TXT"
    if (-not (Test-AuditLookupOk $Lookup)) { return New-DnsAuditFinding 'Not verified' 'Mail DNS: DMARC' $ZoneName "$head`nResult: $($Lookup.Text)" }
    $records = @(Get-AuditTxtStartingWith $Lookup 'v=DMARC1')
    if ($records.Count -gt 1) {
        return New-DnsAuditFinding 'Warning' 'Mail DNS: more than one DMARC record' $ZoneName "$head`nDMARC: $($records -join ' | ')`nReceivers ignore DMARC when there is more than one record."
    }
    if (-not $records.Count) {
        if ((Test-AuditLookupOk $OrgLookup) -and @(Get-AuditTxtStartingWith $OrgLookup 'v=DMARC1').Count -eq 1) {
            $org = ConvertFrom-AuditTagList @(Get-AuditTxtStartingWith $OrgLookup 'v=DMARC1')[0]
            $policy = if ($org.Contains('sp')) { $org['sp'] } else { $org['p'] }
            return New-DnsAuditFinding 'Information' 'Mail DNS: DMARC inherited from the organizational domain' $ZoneName "$head`nOrganizational domain: $OrgDomain`nDMARC: $(@(Get-AuditTxtStartingWith $OrgLookup 'v=DMARC1')[0])`nPolicy for subdomains: $policy"
        }
        $severity = if ($MailState -eq 'Accepts') { 'Warning' } else { 'Review' }
        return New-DnsAuditFinding $severity 'Mail DNS: no DMARC record' $ZoneName "$head`nResult: $($Lookup.Text)`nExpected: v=DMARC1; p=quarantine or p=reject; rua=mailto:...`nWithout DMARC anyone can send mail with this domain in From."
    }
    $tags = ConvertFrom-AuditTagList $records[0]
    $lines = @($head, "DMARC: $($records[0])")
    $problems = @()
    if (@($tags.Keys)[0] -ne 'v') { $problems += 'v=DMARC1 must be the first tag' }
    if ($tags['p'] -notin @('none', 'quarantine', 'reject')) { $problems += "p must be none, quarantine or reject (now: $($tags['p']))" }
    if ($tags.Contains('sp') -and $tags['sp'] -notin @('none', 'quarantine', 'reject')) { $problems += "sp must be none, quarantine or reject (now: $($tags['sp']))" }
    $pct = 100
    if ($tags.Contains('pct') -and -not [int]::TryParse($tags['pct'], [ref]$pct)) { $problems += "pct is not a number: $($tags['pct'])" }
    $findings = @()
    if ($problems.Count) { return New-DnsAuditFinding 'Warning' 'Mail DNS: DMARC record has errors' $ZoneName (($lines + $problems) -join "`n") }
    foreach ($tag in @('rua', 'ruf')) {
        if (-not $tags.Contains($tag)) { continue }
        foreach ($uri in ($tags[$tag] -split ',')) {
            if ($uri.Trim() -notmatch '^mailto:[^@\s]+@([^!\s]+)') { $findings += New-DnsAuditFinding 'Warning' 'Mail DNS: DMARC record has errors' $ZoneName (($lines + "Wrong report address in ${tag}: $uri") -join "`n"); continue }
            $reportDomain = $Matches[1].TrimEnd('.').ToLowerInvariant()
            $zone = $ZoneName.TrimEnd('.').ToLowerInvariant()
            if ($reportDomain -eq $zone -or $reportDomain.EndsWith(".$zone") -or $zone.EndsWith(".$reportDomain") -or ($OrgDomain -and $reportDomain.EndsWith($OrgDomain))) { continue }
            $authName = "$zone._report._dmarc.$reportDomain"
            $auth = Invoke-AuditMailLookup $authName 'TXT'
            if ((Test-AuditLookupOk $auth) -and -not @(Get-AuditTxtStartingWith $auth 'v=DMARC1').Count) {
                $findings += New-DnsAuditFinding 'Review' 'Mail DNS: external DMARC report address is not authorized' $ZoneName (($lines + "Report address: $uri" + "Authorization record: $authName TXT" + "Result: $($auth.Text)" + 'Receivers do not send reports to another domain without this record (RFC 7489 7.1).') -join "`n")
            }
        }
    }
    $findings
    if ($tags['p'] -eq 'none') { return New-DnsAuditFinding 'Review' 'Mail DNS: DMARC policy is none (monitoring only)' $ZoneName (($lines + 'Forged mail is delivered; p=none only collects reports.') -join "`n") }
    if ($pct -lt 100) { return New-DnsAuditFinding 'Review' 'Mail DNS: DMARC policy applies to part of the mail' $ZoneName (($lines + "pct=$pct") -join "`n") }
    if (-not $tags.Contains('rua')) { return New-DnsAuditFinding 'Information' 'Mail DNS: DMARC' $ZoneName (($lines + 'No rua: nobody receives aggregate reports.') -join "`n") }
    New-DnsAuditFinding 'Information' 'Mail DNS: DMARC' $ZoneName ($lines -join "`n")
}

function Read-AuditDerHeader([byte[]]$Der, [int]$Offset) {
    if ($Offset + 2 -gt $Der.Length) { throw 'Short DER data' }
    $length = [int]$Der[$Offset + 1]
    $start = $Offset + 2
    if ($length -band 0x80) {
        $count = $length -band 0x7F
        $length = 0
        for ($i = 0; $i -lt $count; $i++) { $length = ($length -shl 8) -bor $Der[$start + $i] }
        $start += $count
    }
    [pscustomobject]@{ Tag = [int]$Der[$Offset]; Start = $start; Length = $length; Next = $start + $length }
}

# RSA modulus length from a DKIM p= value: SubjectPublicKeyInfo (usual) or a bare RSAPublicKey.
function Get-AuditRsaKeyBits([byte[]]$Der) {
    $outer = Read-AuditDerHeader $Der 0
    if ($outer.Tag -ne 0x30) { throw 'The key is not a DER sequence' }
    $item = Read-AuditDerHeader $Der $outer.Start
    if ($item.Tag -eq 0x30) {
        $bits = Read-AuditDerHeader $Der $item.Next
        if ($bits.Tag -ne 0x03) { throw 'No public key in the record' }
        $key = Read-AuditDerHeader $Der ($bits.Start + 1)
        $item = Read-AuditDerHeader $Der $key.Start
    }
    if ($item.Tag -ne 0x02) { throw 'No RSA modulus in the key' }
    $position = $item.Start
    $length = $item.Length
    while ($length -gt 0 -and $Der[$position] -eq 0) { $position++; $length-- }
    if ($length -le 0) { return 0 }
    $top = [int]$Der[$position]
    $topBits = 0
    while ($top -gt 0) { $topBits++; $top = $top -shr 1 }
    ($length - 1) * 8 + $topBits
}

function Get-AuditDkimFinding([string]$ZoneName, [string]$Selector, [string]$Local, $Lookup, [bool]$Published = $true) {
    $name = "$Selector._domainkey.$ZoneName"
    $object = "$ZoneName DKIM $Selector"
    $head = Format-AuditMailHead $Local $Lookup "$name TXT"
    if (-not (Test-AuditLookupOk $Lookup)) { return New-DnsAuditFinding 'Not verified' 'Mail DNS: DKIM' $object "$head`nResult: $($Lookup.Text)" }
    $records = @($Lookup.Records | Where-Object { $_ -match '(^|;)\s*p=' })
    if (-not $records.Count) {
        # A selector only from the settings list may simply not be used by this domain.
        $severity = if ($Published) { 'Warning' } else { 'Review' }
        return New-DnsAuditFinding $severity 'Mail DNS: DKIM selector not found' $object "$head`nResult: $($Lookup.Text)`nMail signed with this selector fails DKIM."
    }
    if ($records.Count -gt 1) { return New-DnsAuditFinding 'Warning' 'Mail DNS: DKIM record has errors' $object "$head`nThe selector has $($records.Count) key records; only one is allowed." }
    $tags = ConvertFrom-AuditTagList $records[0]
    $lines = @($head)
    if ($Lookup.Cname) { $lines += "CNAME: $($Lookup.Cname)" }
    $keyText = ($tags['p'] -replace '\s', '')
    if (-not $keyText) { return New-DnsAuditFinding 'Review' 'Mail DNS: DKIM key is revoked (empty p=)' $object (($lines + 'Signatures with this selector are rejected. Remove the selector when it is no longer used.') -join "`n") }
    $type = if ($tags.Contains('k')) { $tags['k'].ToLowerInvariant() } else { 'rsa' }
    $notes = @()
    if ($tags.Contains('t') -and ($tags['t'] -split ':') -contains 'y') { $notes += 'Test mode (t=y): receivers may ignore the result.' }
    if ($tags.Contains('h') -and ($tags['h'] -split ':' | ForEach-Object { $_.Trim().ToLowerInvariant() }) -notcontains 'sha256') {
        return New-DnsAuditFinding 'Warning' 'Mail DNS: DKIM record has errors' $object (($lines + "h=$($tags['h'])" + 'Only SHA-1 is allowed: verifiers reject rsa-sha1 (RFC 8301).') -join "`n")
    }
    if ($type -eq 'ed25519') { return New-DnsAuditFinding 'Information' 'Mail DNS: DKIM key' $object (($lines + 'Key: Ed25519' + $notes) -join "`n") }
    if ($type -ne 'rsa') { return New-DnsAuditFinding 'Warning' 'Mail DNS: DKIM record has errors' $object (($lines + "Unknown key type k=$type") -join "`n") }
    try { $bits = Get-AuditRsaKeyBits ([Convert]::FromBase64String($keyText)) }
    catch {
        return New-DnsAuditFinding 'Warning' 'Mail DNS: DKIM key is damaged or cut off' $object (($lines + "Key length: $($keyText.Length) characters" + $_.Exception.InnerException.Message +
            'Mail signed with this selector fails DKIM. A long key must be split into several strings of one TXT record, not shortened.') -join "`n")
    }
    $lines += "Key: RSA $bits bits"
    if ($bits -lt 1024) { return New-DnsAuditFinding 'Critical' 'Mail DNS: DKIM key is too short' $object (($lines + 'Verifiers reject keys shorter than 1024 bits (RFC 8301).') -join "`n") }
    if ($bits -lt 2048) { return New-DnsAuditFinding 'Review' 'Mail DNS: DKIM key is shorter than 2048 bits' $object (($lines + $notes + 'RFC 8301 allows 1024 bits; 2048 is recommended.') -join "`n") }
    $severity = if ($notes.Count) { 'Review' } else { 'Information' }
    New-DnsAuditFinding $severity 'Mail DNS: DKIM key' $object (($lines + $notes) -join "`n")
}

# Common DKIM selector names, tried at the full level: Microsoft 365, Google, Yandex, Mail.ru, Mailchimp/Mandrill, SendGrid, Zoho...
$script:AuditCommonDkimSelectors = @('default', 'selector1', 'selector2', 'google', 'mail', 'mailru', 'dkim', 'k1', 'k2', 's1', 's2',
    'smtp', 'mx', 'key1', 'key2', 'sig1', 'mandrill', 'zoho', 'everlytic', 'mxvault')

# "sel1 sel2; example.com: sel3 sel4; example.org=sel5" -> Domain: selectors named for $ZoneName (or its parent), Any: for every domain.
function Get-AuditDkimSelectorList([string]$ZoneName, [string]$Text) {
    $zone = $ZoneName.TrimEnd('.').ToLowerInvariant()
    $domain = @(); $any = @()
    foreach ($entry in @($Text -split '[;\r\n]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        if ($entry -match '^\s*([A-Za-z0-9_.-]+\.[A-Za-z0-9_-]+)\s*[:=]\s*(.*)$') {
            $owner = $Matches[1].TrimEnd('.').ToLowerInvariant()
            if ($zone -eq $owner) { $domain += @($Matches[2] -split '[,\s]+' | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() }) }
        }
        else { $any += @($entry -split '[,\s]+' | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() }) }
    }
    [pscustomobject]@{ Domain = @($domain | Select-Object -Unique); Any = @($any | Select-Object -Unique) }
}

function Write-AuditMailDns([string]$ZoneName, [string]$Source, $Records) {
    $zone = $ZoneName.TrimEnd('.').ToLowerInvariant()
    $apex = @($Records | Where-Object { [string]$_.HostName -eq '@' })
    $hasMail = @($apex | Where-Object { [string]$_.RecordType -eq 'MX' -or ([string]$_.RecordType -eq 'TXT' -and (@($_.RecordData.DescriptiveText) -join '') -match '^\s*v=spf1') }).Count -gt 0 -or
        @($Records | Where-Object { [string]$_.HostName -eq '_dmarc' -or [string]$_.HostName -like '*._domainkey' }).Count -gt 0
    $public = -not (Test-AuditInternalZone $zone)
    # Selectors published in the zone, then the ones from the settings.
    $published = @($Records | Where-Object { [string]$_.HostName -like '*._domainkey' } | ForEach-Object { ([string]$_.HostName -replace '\._domainkey$', '').ToLowerInvariant() } | Sort-Object -Unique)
    $list = Get-AuditDkimSelectorList $zone ([string]$AuditDkimSelectors)
    # Selectors named for this domain are reported even when missing; the ones for every domain and the common
    # names tried at the full level only when the domain publishes them.
    $listed = @($list.Domain)
    $optional = @(@($list.Any) + @(if ($AuditDkimProbe -eq 'True') { $script:AuditCommonDkimSelectors }) | Where-Object { $_ -notin $published -and $_ -notin $listed } | Select-Object -Unique)
    $selectors = @($published + $listed | Select-Object -Unique)
    if (-not $hasMail -and -not $public) { return }
    $server = @(Get-AuditZoneEndpoints $Source @() | Where-Object { ([ipaddress]$_.Address).AddressFamily -eq 'InterNetwork' } | Select-Object -First 1)
    if (-not $server.Count) { New-DnsAuditFinding 'Not verified' 'Mail DNS' $zone "The address of $Source does not resolve from this computer."; return }
    Set-AuditMailContext $zone $server[0].Address ([string]$AuditPublicResolver)
    $local = Get-AuditLocalName
    $mx = Invoke-AuditMailLookup $zone 'MX'
    $targets = @{}
    foreach ($data in @($mx.Records)) {
        $hostName = ([string]([string]$data).Split(' ', 2)[1]).Trim().TrimEnd('.').ToLowerInvariant()
        if ($hostName -and -not $targets.ContainsKey($hostName)) { $targets[$hostName] = @{ A = Invoke-AuditMailLookup $hostName 'A'; AAAA = Invoke-AuditMailLookup $hostName 'AAAA' } }
    }
    $mailState = if (-not (Test-AuditLookupOk $mx)) { 'Unknown' } elseif ($targets.Count) { 'Accepts' } elseif (@($mx.Records).Count) { 'Null' } else { 'None' }
    $txt = Invoke-AuditMailLookup $zone 'TXT'
    $dmarc = Invoke-AuditMailLookup "_dmarc.$zone" 'TXT'
    $labels = $zone.Split('.')
    $orgDomain = if ($labels.Count -gt 2) { ($labels[-2..-1]) -join '.' } else { '' }
    $nothing = $mailState -eq 'None' -and -not @(Get-AuditTxtStartingWith $txt 'v=spf1').Count -and -not @(Get-AuditTxtStartingWith $dmarc 'v=DMARC1').Count
    if ($mailState -eq 'Unknown') {
        New-DnsAuditFinding 'Not verified' 'Mail DNS' $zone ((Format-AuditMailHead $local $mx "$zone MX") + "`nResult: $($mx.Text)`nThe server did not answer for the zone; mail records were not checked.")
        return
    }
    foreach ($selector in $optional) {
        $lookup = Invoke-AuditMailLookup "$selector._domainkey.$zone" 'TXT'
        if ((Test-AuditLookupOk $lookup) -and @($lookup.Records | Where-Object { $_ -match '(^|;)\s*p=' }).Count) { $selectors += $selector }
    }
    if ($nothing -and -not $selectors.Count) {
        if ($public -and $orgDomain -eq '') {
            New-DnsAuditFinding 'Review' 'Mail DNS: domain without mail protection' $zone ((Format-AuditMailHead $local $mx "$zone MX, TXT, _dmarc TXT") +
                "`nResult: no MX, SPF or DMARC`nIf the domain sends and receives no mail, publish MX 0 ., v=spf1 -all and v=DMARC1; p=reject so that nobody can use it in From.")
        }
        return
    }
    Get-AuditMxFindings $zone $local $mx $targets $public
    $state = @{ Lookups = 0; Void = 0; Errors = @(); Seen = @{}; Record = ''; All = ''; Redirect = $false; Ptr = $false }
    Measure-AuditSpf $zone 0 $state
    Get-AuditSpfFinding $zone $local $txt $state $mailState
    $orgLookup = if ($orgDomain -and -not @(Get-AuditTxtStartingWith $dmarc 'v=DMARC1').Count) { Invoke-AuditMailLookup "_dmarc.$orgDomain" 'TXT' } else { $null }
    Get-AuditDmarcFindings $zone $local $dmarc $orgLookup $orgDomain $mailState
    foreach ($selector in $selectors) { Get-AuditDkimFinding $zone $selector $local (Invoke-AuditMailLookup "$selector._domainkey.$zone" 'TXT') ($selector -in $published) }
}

# ---- Service checks: does the service answer at every address DNS returns? DNS, connection and TLS errors apart. ----

function ConvertFrom-AuditServiceList([string]$Text) {
    foreach ($item in @($Text -split '[,;\s]+' | Where-Object { $_ })) {
        if ($item -notmatch '^(?:(https?)://)?([A-Za-z0-9_.-]+)(?::(\d{1,5}))?/?$') {
            [pscustomobject]@{ Host = $item; Port = 0; Tls = $false; Error = 'Use name:port or https://name' }
            continue
        }
        $scheme = $Matches[1]
        $port = if ($Matches[3]) { [int]$Matches[3] } elseif ($scheme -eq 'http') { 80 } else { 443 }
        $tls = $scheme -eq 'https' -or ($scheme -ne 'http' -and $port -in @(443, 465, 636, 853, 993, 995, 3269, 8443))
        [pscustomobject]@{ Host = $Matches[2].TrimEnd('.').ToLowerInvariant(); Port = $port; Tls = $tls; Error = '' }
    }
}

function Invoke-AuditServiceProbe([string]$Address, [int]$Port, [string]$HostName, [bool]$Tls, [int]$TimeoutMs = 4000) {
    $ip = [ipaddress]$Address
    $probe = [pscustomobject]@{ Address = $ip.ToString(); Family = $(if ($ip.AddressFamily -eq 'InterNetworkV6') { 'IPv6' } else { 'IPv4' }); Source = ''
        Connect = 'Error'; ConnectMs = 0; ConnectError = ''; Tls = ''; TlsError = ''; Protocol = ''; Subject = ''; Issuer = ''; NotAfter = $null; PolicyErrors = '' }
    $socket = New-Object Net.Sockets.Socket($ip.AddressFamily, [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        try {
            $connect = $socket.BeginConnect($ip, $Port, $null, $null)
            if (-not $connect.AsyncWaitHandle.WaitOne($TimeoutMs)) { throw (New-Object TimeoutException 'TCP connection timed out') }
            $socket.EndConnect($connect)
            $probe.Connect = 'OK'
            $probe.ConnectMs = [int]$watch.ElapsedMilliseconds
            $probe.Source = $socket.LocalEndPoint.Address.ToString()
        }
        catch {
            $failure = $_.Exception
            while ($failure.InnerException -and $failure -isnot [Net.Sockets.SocketException] -and $failure -isnot [TimeoutException]) { $failure = $failure.InnerException }
            $probe.ConnectMs = [int]$watch.ElapsedMilliseconds
            $probe.ConnectError = $failure.Message
            $probe.Connect = if ($failure -is [TimeoutException]) { 'Timeout' }
                elseif ($failure -is [Net.Sockets.SocketException]) {
                    switch ([string]$failure.SocketErrorCode) {
                        'TimedOut' { 'Timeout' }
                        'ConnectionRefused' { 'Refused' }
                        { $_ -in @('NetworkUnreachable', 'HostUnreachable', 'AddressFamilyNotSupported', 'AddressNotAvailable') } { 'NoRoute' }
                        default { 'Error' }
                    }
                }
                else { 'Error' }
            return $probe
        }
        if (-not $Tls) { return $probe }
        $script:AuditTlsState = @{ Errors = 'None'; Certificate = $null }
        $callback = [Net.Security.RemoteCertificateValidationCallback] {
            param($sender, $certificate, $chain, $errors)
            $script:AuditTlsState.Errors = [string]$errors
            if ($certificate) { $script:AuditTlsState.Certificate = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $certificate }
            $true
        }
        $stream = New-Object Net.Sockets.NetworkStream($socket, $false)
        $stream.ReadTimeout = $TimeoutMs
        $stream.WriteTimeout = $TimeoutMs
        $ssl = New-Object Net.Security.SslStream($stream, $false, $callback)
        try {
            # 0 = the protocols the operating system allows (.NET 4.7 and later).
            try { $ssl.AuthenticateAsClient($HostName, $null, [Security.Authentication.SslProtocols]0, $false) }
            catch [ArgumentException] { $ssl.AuthenticateAsClient($HostName, $null, [Security.Authentication.SslProtocols]::Tls12, $false) }
            $probe.Protocol = [string]$ssl.SslProtocol
            $probe.Tls = 'OK'
        }
        catch {
            $failure = $_.Exception
            while ($failure.InnerException) { $failure = $failure.InnerException }
            $probe.Tls = 'Failed'
            $probe.TlsError = $failure.Message
        }
        finally { $ssl.Dispose() }
        $certificate = $script:AuditTlsState.Certificate
        if ($certificate) {
            $probe.Subject = $certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
            $probe.Issuer = $certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $true)
            $probe.NotAfter = $certificate.NotAfter
        }
        $probe.PolicyErrors = $script:AuditTlsState.Errors
        if ($probe.Tls -eq 'OK' -and $probe.PolicyErrors -ne 'None') { $probe.Tls = 'Untrusted' }
        $probe
    }
    finally { $socket.Close() }
}

function Format-AuditServiceProbe($Probe) {
    $text = switch ($Probe.Connect) {
        'OK' { "TCP connected in $($Probe.ConnectMs) ms" }
        'Timeout' { "TCP: no answer ($($Probe.ConnectMs) ms)" }
        'Refused' { 'TCP: connection refused (port closed)' }
        'NoRoute' { 'TCP: no route from this computer' }
        default { "TCP: $($Probe.ConnectError)" }
    }
    if ($Probe.Tls) {
        $text += switch ($Probe.Tls) {
            'OK' { "; TLS $($Probe.Protocol)" }
            'Untrusted' { "; TLS $($Probe.Protocol), certificate errors: $($Probe.PolicyErrors)" }
            default { "; TLS failed: $($Probe.TlsError)" }
        }
        if ($Probe.Subject) { $text += "; certificate $($Probe.Subject), issuer $($Probe.Issuer), valid until $(Format-AuditEventTime $Probe.NotAfter)" }
    }
    $text
}

function Get-AuditServiceFindings($Service, [string]$Local, [string]$ServerName, $LookupA, $LookupAaaa, $Probes, [datetime]$Now = [datetime]::Now) {
    $object = "$($Service.Host):$($Service.Port)"
    $source = @($LookupA.Source, $LookupAaaa.Source) | Where-Object { $_ } | Select-Object -First 1
    $from = if ($source) { "$Local ($source)" } else { $Local }
    $head = @("From: $from", "DNS server: $ServerName", "Service: $object$(if ($Service.Tls) { ' (TLS)' })", "A: $($LookupA.Text)", "AAAA: $($LookupAaaa.Text)")
    $addresses = @(@($LookupA.Records) + @($LookupAaaa.Records) | Where-Object { $_ })
    if (-not $addresses.Count) {
        $failed = -not (Test-AuditLookupOk $LookupA) -and -not (Test-AuditLookupOk $LookupAaaa)
        $why = if ($failed -and $LookupA.Rcode -eq 'REFUSED') { 'The DNS server refused the query: it does not resolve names outside its zones for this computer.' } elseif ($failed) { 'The DNS server did not answer.' } elseif ($LookupA.Rcode -eq 'NXDOMAIN') { 'The name does not exist (NXDOMAIN).' } else { "The name has no A or AAAA ($($LookupA.Rcode))." }
        $severity = if ($failed) { 'Not verified' } else { 'Warning' }
        return New-DnsAuditFinding $severity 'Service check: DNS error' $object (($head + "Expected: at least one address`n$why") -join "`n")
    }
    $working = 0
    $tested = 0
    foreach ($probe in $Probes) {
        $lines = @("From: $(if ($probe.Source) { "$Local ($($probe.Source))" } else { $from })", "DNS server: $ServerName", "Service: $object", "Address: $($probe.Address) ($($probe.Family))",
            "Expected: TCP connection$(if ($Service.Tls) { ' and a trusted certificate for ' + $Service.Host })", "Result: $(Format-AuditServiceProbe $probe)")
        if ($probe.Connect -eq 'NoRoute') { New-DnsAuditFinding 'Not verified' 'Service check: address could not be tested' $object ($lines -join "`n"); continue }
        $tested++
        if ($probe.Connect -ne 'OK') { New-DnsAuditFinding 'Warning' 'Service check: connection error' $object ($lines -join "`n"); continue }
        if ($probe.Tls -eq 'Failed') { New-DnsAuditFinding 'Warning' 'Service check: TLS error' $object ($lines -join "`n"); continue }
        if ($probe.Tls -eq 'Untrusted') {
            $reasons = @()
            if ($probe.PolicyErrors -match 'RemoteCertificateNameMismatch') { $reasons += 'The certificate is not issued for this name.' }
            if ($probe.PolicyErrors -match 'RemoteCertificateChainErrors') { $reasons += 'The certificate chain is not trusted on this computer, or the certificate has expired.' }
            New-DnsAuditFinding 'Warning' 'Service check: TLS certificate error' $object (($lines + $reasons) -join "`n")
            continue
        }
        $working++
        if ($probe.NotAfter -is [datetime] -and ($probe.NotAfter - $Now).TotalDays -lt 14) {
            New-DnsAuditFinding 'Warning' 'Service check: certificate expires soon' $object ($lines -join "`n")
            continue
        }
        New-DnsAuditFinding 'Information' 'Service check: service is reachable' $object ($lines -join "`n")
    }
    if ($tested -gt 1 -and $working -gt 0 -and $working -lt $tested) {
        New-DnsAuditFinding 'Warning' 'Service check: only some addresses work' $object (($head + "Working addresses: $working of $tested" +
            'DNS returns all addresses in turn (round robin): some clients get a failing one.') -join "`n")
    }
}

function Write-AuditServiceChecks([string]$Source, [string]$List) {
    $services = @(ConvertFrom-AuditServiceList $List)
    if (-not $services.Count) { return }
    $server = @(Get-AuditZoneEndpoints $Source @() | Where-Object { ([ipaddress]$_.Address).AddressFamily -eq 'InterNetwork' } | Select-Object -First 1)
    if (-not $server.Count) { New-DnsAuditFinding 'Not verified' 'Service check: DNS error' $Source "The address of $Source does not resolve from this computer."; return }
    Set-AuditMailContext '' $server[0].Address $server[0].Address
    $local = Get-AuditLocalName
    foreach ($service in $services) {
        if ($service.Error) { New-DnsAuditFinding 'Not verified' 'Service check: wrong entry' $service.Host $service.Error; continue }
        $a = Invoke-AuditMailLookup $service.Host 'A'
        $aaaa = Invoke-AuditMailLookup $service.Host 'AAAA'
        $probes = @(foreach ($address in (@(@($a.Records) + @($aaaa.Records)) | Where-Object { $_ } | Sort-Object -Unique)) {
            Invoke-AuditServiceProbe $address $service.Port $service.Host $service.Tls
        })
        Get-AuditServiceFindings $service $local "$Source ($($server[0].Address))" $a $aaaa $probes
    }
}

# ---- Plausible but wrong answers: per-address NS state, wildcards, resolver and cache view ----

function Get-AuditAnswerSet($Result, [string[]]$Types = @('A', 'AAAA', 'CNAME')) {
    if (-not $Result -or $Result.Status -ne 'Answered') { return '' }
    ConvertTo-AuditAnswerText @($Result.Message.Answer | Where-Object { $_.Type -in $Types } | ForEach-Object Data)
}

# State of one address of a name server for the zone: OK (authoritative SOA) or what is wrong.
function Get-AuditNsAddressState($Result, [string]$ZoneName) {
    if ($Result.Status -eq 'NoRoute') { return 'NoRoute' }
    if ($Result.Status -ne 'Answered') { return 'NoAnswer' }
    $m = $Result.Message
    if ($m.Rcode -ne 'NOERROR') { return $m.Rcode }
    if (-not $m.Aa) { return 'NotAuthoritative' }
    if (-not @($m.Answer | Where-Object { $_.Type -eq 'SOA' -and $_.Name.TrimEnd('.') -eq $ZoneName.TrimEnd('.') }).Count) { return 'NoSoa' }
    'OK'
}

function Get-AuditNsAddressFinding([string]$ZoneName, [string]$NameServer, [string]$Local, $Results, $Reference, [bool]$CompareVersion) {
    $rows = @(foreach ($result in $Results) {
        $soa = @(if ($result.Status -eq 'Answered') { $result.Message.Answer | Where-Object Type -eq 'SOA' | Select-Object -First 1 })
        [pscustomobject]@{ Result = $result; State = (Get-AuditNsAddressState $result $ZoneName)
            Serial = $(if ($soa.Count) { $soa[0].Soa.Serial }); MName = $(if ($soa.Count) { $soa[0].Soa.MName.TrimEnd('.').ToLowerInvariant() }) }
    })
    $usable = @($rows | Where-Object State -ne 'NoRoute')
    $good = @($usable | Where-Object State -eq 'OK')
    $from = @($Results | Where-Object Source | Select-Object -First 1)
    $lines = @("From: $Local$(if ($from.Count) { " ($($from[0].Source))" })", "Name server: $NameServer", "Query: $ZoneName SOA (no recursion), every address")
    if ($Reference) { $lines += "Audited server: serial $($Reference.Serial), primary $($Reference.MName)" }
    $lines += 'Expected: the same authoritative SOA on every address'
    foreach ($row in $rows) {
        $state = if ($row.State -eq 'OK') { "serial $($row.Serial), primary $($row.MName)" } else { $row.State }
        $lines += "Address $($row.Result.Server) ($($row.Result.Family)): $state; $(Format-AuditDnsResult $row.Result)"
    }
    # Nothing answers: the NS probe of the audit already reports that.
    if (-not $good.Count) { return }
    if ($good.Count -lt $usable.Count) {
        return New-DnsAuditFinding 'Warning' 'Name server answers differently on its addresses' $NameServer (($lines +
            'Resolvers pick any address: some of them get a refusal or no zone. A summary "NS answers" hides this.') -join "`n")
    }
    if (@($good | ForEach-Object MName | Sort-Object -Unique).Count -gt 1) {
        return New-DnsAuditFinding 'Warning' 'Addresses of a name server return different zone copies' $NameServer (($lines + 'The primary server in the SOA differs: the addresses lead to different servers or zones.') -join "`n")
    }
    if (@($good | ForEach-Object Serial | Sort-Object -Unique).Count -gt 1) {
        return New-DnsAuditFinding 'Review' 'Addresses of a name server return different zone versions' $NameServer ($lines -join "`n")
    }
    if ($CompareVersion -and $Reference) {
        if ($good[0].MName -ne $Reference.MName.TrimEnd('.').ToLowerInvariant()) {
            return New-DnsAuditFinding 'Warning' 'Name server returns another copy of the zone' $NameServer (($lines + 'The primary server in the SOA differs from the audited server.') -join "`n")
        }
        if ([long]$good[0].Serial -lt [long]$Reference.Serial) {
            return New-DnsAuditFinding 'Review' 'Name server has an older version of the zone' $NameServer (($lines +
                'A change made on the primary has not reached this server yet: its clients still get the old records.') -join "`n")
        }
    }
    if ($usable.Count -gt 1) { New-DnsAuditFinding 'Information' 'Name server answers the same on all its addresses' $NameServer ($lines -join "`n") }
}

function Write-AuditNsAddressStates([string]$ZoneName, [string]$Source, [string[]]$ApexNames, $Hosted, $PublicResolver, [int]$Limit = 20) {
    $local = Get-AuditLocalName
    $own = @(Get-AuditZoneEndpoints $Source @() | Where-Object { ([ipaddress]$_.Address).AddressFamily -eq 'InterNetwork' } | Select-Object -First 1)
    $reference = $null
    if ($own.Count) {
        $answer = Invoke-AuditDnsExchange $own[0].Address $ZoneName 'SOA' -TimeoutMs 3000
        if ((Get-AuditNsAddressState $answer $ZoneName) -eq 'OK') { $reference = @($answer.Message.Answer | Where-Object Type -eq 'SOA')[0].Soa }
    }
    # Every copy of an AD zone has its own serial and names its own DC as primary: versions are comparable only for file zones.
    $compare = -not $Hosted.IsDsIntegrated
    foreach ($ns in @($ApexNames | Sort-Object -Unique | Select-Object -First $Limit)) {
        $addresses = @(Resolve-AuditNsAddresses $ns $Source $PublicResolver | Where-Object { -not ([ipaddress]$_).IsIPv6LinkLocal })
        if (-not $addresses.Count) { continue }
        $results = @(foreach ($address in $addresses) { Invoke-AuditDnsExchange $address $ZoneName 'SOA' -TimeoutMs 3000 })
        Get-AuditNsAddressFinding $ZoneName $ns $local $results $reference $compare
    }
}

# Policies of the audited server for the zone: Policies (in the order the server applies them), Networks, Scopes. $null without zone policies.
function Get-AuditPolicyContext([string]$ZoneName) {
    $serverArgs = Get-AuditServerArgs
    try {
        $zonePolicies = @(Get-DnsServerQueryResolutionPolicy @serverArgs -ZoneName $ZoneName -ErrorAction Stop)
        if (-not $zonePolicies.Count) { return $null }
        $serverPolicies = @(Get-DnsServerQueryResolutionPolicy @serverArgs -ErrorAction SilentlyContinue)
        $networks = @{}
        foreach ($subnet in @(Get-DnsServerClientSubnet @serverArgs -ErrorAction SilentlyContinue)) {
            $networks[[string]$subnet.Name] = [pscustomobject]@{ Name = [string]$subnet.Name
                IPv4Subnet = @($subnet.IPv4Subnet | ForEach-Object { [string]$_ }); IPv6Subnet = @($subnet.IPv6Subnet | ForEach-Object { [string]$_ }) }
        }
        $policies = @(@($serverPolicies | Where-Object { $_ -and $_.IsEnabled -ne $false -and [string]$_.IsEnabled -ne 'False' -and [string]$_.AppliesOn -notmatch 'Recursion' } | Sort-Object ProcessingOrder) +
            @($zonePolicies | Where-Object { $_ -and $_.IsEnabled -ne $false -and [string]$_.IsEnabled -ne 'False' } | Sort-Object ProcessingOrder))
        [pscustomobject]@{ Policies = $policies; Networks = $networks }
    }
    catch { $null }
}

function Get-AuditScopeFor($Context, [string]$ZoneName, [string]$Name, [string]$Type, [string]$Address) {
    if (-not $Context -or -not $Address) { return [pscustomobject]@{ Policy = ''; Action = 'Allow'; Scopes = @($ZoneName); State = 'Default' } }
    $clock = (Get-Date).TimeOfDay
    $ip = [ipaddress]$Address
    $request = @{ Name = $Name; Type = $Type; Time = (New-TimeSpan -Hours $clock.Hours -Minutes $clock.Minutes); Address = $ip; Transport = 'UDP'
        Protocol = $(if ($ip.AddressFamily -eq 'InterNetwork') { 'IPv4' } else { 'IPv6' }) }
    Get-AuditPolicyDecision $Context.Policies $request $Context.Networks $ZoneName
}

function Format-AuditScopeName([string]$Scope, [string]$ZoneName) { if ($Scope -eq $ZoneName) { 'default scope' } else { $Scope } }

# Records of every zone scope: @{ scope = records }. The default scope comes from the audit itself.
function Get-AuditScopeRecords([string]$ZoneName, $DefaultRecords) {
    $serverArgs = Get-AuditServerArgs
    $result = [ordered]@{ $ZoneName = @($DefaultRecords) }
    foreach ($scope in @(try { Get-DnsServerZoneScope @serverArgs -ZoneName $ZoneName -ErrorAction Stop | ForEach-Object { [string]$_.ZoneScope } } catch { })) {
        if (-not $scope -or $scope -eq $ZoneName) { continue }
        $result[$scope] = @(try { Get-DnsServerResourceRecord @serverArgs -ZoneName $ZoneName -ZoneScope $scope -ErrorAction Stop } catch { })
    }
    $result
}

function Get-AuditRecordText($Record) {
    $data = $Record.RecordData
    switch ([string]$Record.RecordType) {
        'A' { [string]$data.IPv4Address }
        'AAAA' { [string]$data.IPv6Address }
        'CNAME' { ([string]$data.HostNameAlias).TrimEnd('.') }
        default { '' }
    }
}

# Owner names (relative, lower case) and the empty non-terminals below a suffix: names that exist only because they have children.
function Get-AuditEmptyNodes($Records, [string]$Suffix, [int]$Limit = 3) {
    $owners = @{}
    foreach ($record in $Records) { $owners[([string]$record.HostName).ToLowerInvariant()] = $true }
    $empty = [ordered]@{}
    foreach ($owner in @($owners.Keys | Sort-Object)) {
        if ($owner -in @('@', '') -or $owner.StartsWith('*')) { continue }
        if ($Suffix -and -not $owner.EndsWith(".$Suffix")) { continue }
        $labels = $owner.Split('.')
        $stop = if ($Suffix) { $labels.Count - $Suffix.Split('.').Count } else { $labels.Count }
        for ($i = 1; $i -lt $stop; $i++) {
            $parent = ($labels[$i..($labels.Count - 1)]) -join '.'
            if (-not $owners.ContainsKey($parent) -and -not $empty.Contains($parent)) { $empty[$parent] = $owner }
        }
    }
    @($empty.Keys | Select-Object -First $Limit | ForEach-Object { [pscustomobject]@{ Node = $_; Child = $empty[$_] } })
}

function Get-AuditWildcardFinding([string]$ZoneName, [string]$Suffix, [string]$Local, [string]$ServerName, $ScopeWildcards, $Decision, $Result) {
    $owner = if ($Suffix) { "*.$Suffix.$ZoneName" } else { "*.$ZoneName" }
    $scope = @($Decision.Scopes)[0]
    $expectedSet = if ($ScopeWildcards.Contains($scope)) { $ScopeWildcards[$scope] } else { '' }
    $lines = @((Format-AuditTestHead $Local $ServerName $Result "$($Result.Name) A (no recursion)"),
        "Wildcard: $owner")
    foreach ($name in $ScopeWildcards.Keys) { $lines += "$(Format-AuditScopeName $name $ZoneName): $(if ($ScopeWildcards[$name]) { $ScopeWildcards[$name] } else { 'no wildcard, NXDOMAIN' })" }
    $lines += "Scope for this computer: $(Format-AuditScopeName $scope $ZoneName)$(if ($Decision.Policy) { " (policy $($Decision.Policy))" })"
    $lines += "Expected: $(if ($expectedSet) { $expectedSet } else { 'NXDOMAIN' })"
    $lines += "Result: $(Format-AuditDnsResult $Result)$(if (Get-AuditAnswerSet $Result) { ': ' + (Get-AuditAnswerSet $Result) })"
    if ($Result.Status -ne 'Answered') { return New-DnsAuditFinding 'Not verified' 'Wildcard answers missing names' $owner ($lines -join "`n") }
    $actual = Get-AuditAnswerSet $Result
    $agrees = if ($expectedSet) { $actual -eq $expectedSet } else { $Result.Message.Rcode -eq 'NXDOMAIN' }
    if ($Decision.State -ne 'Unknown' -and -not $agrees) {
        return New-DnsAuditFinding 'Warning' 'Wildcard answer differs from the expected scope' $owner ($lines -join "`n")
    }
    New-DnsAuditFinding 'Review' 'Wildcard answers missing names' $owner (($lines +
        'Every mistyped name below it gets this answer instead of NXDOMAIN (RFC 4592). Check that this is wanted in every scope.') -join "`n")
}

function Get-AuditEmptyNodeFinding([string]$ZoneName, [string]$Node, [string]$Child, [string]$Local, [string]$ServerName, $NodeResult, $BelowResult, [bool]$OwnWildcard) {
    $object = "$Node.$ZoneName"
    $expectBelow = if ($OwnWildcard) { "the answer of *.$Node.$ZoneName" } else { 'NXDOMAIN' }
    $lines = @((Format-AuditTestHead $Local $ServerName $NodeResult "$Node.$ZoneName A and $($BelowResult.Name) A (no recursion)"),
        "The node exists only through its child $Child.$ZoneName",
        "Expected: $Node.$ZoneName - NOERROR without records; a name below it - $expectBelow (RFC 4592 2.2.2)",
        "Node: $(Format-AuditDnsResult $NodeResult)$(if (Get-AuditAnswerSet $NodeResult) { ': ' + (Get-AuditAnswerSet $NodeResult) })",
        "Below: $(Format-AuditDnsResult $BelowResult)$(if (Get-AuditAnswerSet $BelowResult) { ': ' + (Get-AuditAnswerSet $BelowResult) })")
    if ($NodeResult.Status -ne 'Answered' -or $BelowResult.Status -ne 'Answered') { return New-DnsAuditFinding 'Not verified' 'Wildcard and an empty node' $object ($lines -join "`n") }
    $nodeOk = $NodeResult.Message.Rcode -eq 'NOERROR' -and -not @($NodeResult.Message.Answer).Count
    $belowOk = if ($OwnWildcard) { $true } else { $BelowResult.Message.Rcode -eq 'NXDOMAIN' }
    if (-not $nodeOk -or -not $belowOk) {
        return New-DnsAuditFinding 'Warning' 'Wildcard answers a name that exists only through its children' $object (($lines +
            'The server synthesizes the wildcard where the name already exists: clients get an address for a name that should have none.') -join "`n")
    }
    New-DnsAuditFinding 'Information' 'Wildcard and an empty node' $object ($lines -join "`n")
}

function Write-AuditWildcardTests([string]$ZoneName, [string]$Source, $ScopeRecords, $Context) {
    $suffixes = [ordered]@{}
    foreach ($scope in $ScopeRecords.Keys) {
        foreach ($record in @($ScopeRecords[$scope] | Where-Object { ([string]$_.HostName) -eq '*' -or ([string]$_.HostName) -like '`*.*' })) {
            $suffix = ([string]$record.HostName).Substring(1).TrimStart('.').ToLowerInvariant()
            if (-not $suffixes.Contains($suffix)) { $suffixes[$suffix] = $true }
        }
    }
    if (-not $suffixes.Count) { return }
    $own = @(Get-AuditZoneEndpoints $Source @() | Where-Object { ([ipaddress]$_.Address).AddressFamily -eq 'InterNetwork' } | Select-Object -First 1)
    if (-not $own.Count) { New-DnsAuditFinding 'Not verified' 'Wildcard answers missing names' $ZoneName "The address of $Source does not resolve from this computer."; return }
    $server = $own[0].Address
    $local = Get-AuditLocalName
    foreach ($suffix in $suffixes.Keys) {
        $wildcardName = if ($suffix) { "*.$suffix" } else { '*' }
        $scopeWildcards = [ordered]@{}
        foreach ($scope in $ScopeRecords.Keys) {
            $scopeWildcards[$scope] = ConvertTo-AuditAnswerText @($ScopeRecords[$scope] | Where-Object { ([string]$_.HostName).ToLowerInvariant() -eq $wildcardName -and [string]$_.RecordType -in @('A', 'AAAA', 'CNAME') } | ForEach-Object { Get-AuditRecordText $_ })
        }
        $base = if ($suffix) { "$suffix.$ZoneName" } else { $ZoneName }
        $name = "nx-audit-$([guid]::NewGuid().ToString('N').Substring(0, 8)).$base"
        $result = Invoke-AuditDnsQuery $server $name 'A'
        $decision = Get-AuditScopeFor $Context $ZoneName $name 'A' $result.Source
        Get-AuditWildcardFinding $ZoneName $suffix $local $Source $scopeWildcards $decision $result
        # Empty nodes of the scope this computer gets: the wildcard must not answer for them.
        $scope = @($decision.Scopes)[0]
        $records = if ($ScopeRecords.Contains($scope)) { $ScopeRecords[$scope] } else { $ScopeRecords[$ZoneName] }
        foreach ($node in (Get-AuditEmptyNodes $records $suffix)) {
            $ownWildcard = @($records | Where-Object { ([string]$_.HostName).ToLowerInvariant() -eq "*.$($node.Node)" }).Count -gt 0
            $nodeResult = Invoke-AuditDnsQuery $server "$($node.Node).$ZoneName" 'A'
            $below = Invoke-AuditDnsQuery $server "nx-audit-$([guid]::NewGuid().ToString('N').Substring(0, 6)).$($node.Node).$ZoneName" 'A'
            Get-AuditEmptyNodeFinding $ZoneName $node.Node $node.Child $local $Source $nodeResult $below $ownWildcard
        }
    }
}

# --- Resolver view: is the answer through a resolver the authoritative one? Cache (asked without recursion) and policy. ---

# Response code and record set: answers match only when both match (an empty NOERROR is not a SERVFAIL).
function Get-AuditAnswerKey($Result, [string[]]$Types) {
    if (-not $Result -or $Result.Status -ne 'Answered') { return '' }
    "$($Result.Message.Rcode): $(Get-AuditAnswerSet $Result $Types)"
}

# Key of the answer part that belongs to the zone. An authoritative server without recursion stops at a CNAME that leaves
# the zone; a resolver follows it and adds the records of the outside target. Those added records are not a difference.
function Get-AuditZonePartKey($Result, [string[]]$Types, [string]$ZoneName) {
    if (-not $Result -or $Result.Status -ne 'Answered') { return '' }
    $inZone = @($Result.Message.Answer | Where-Object { $_.Type -in $Types -and (Test-AuditInZone ([string]$_.Name).TrimEnd('.').ToLowerInvariant() $ZoneName) } | ForEach-Object Data)
    "$($Result.Message.Rcode): $(ConvertTo-AuditAnswerText $inZone)"
}

# True when the authoritative answer ends at a CNAME outside the zone and the other answer has the same records inside the zone.
function Test-AuditSameZonePart($Direct, $Other, [string[]]$Types, [string]$ZoneName) {
    if (-not $Direct -or $Direct.Status -ne 'Answered' -or -not $Other -or $Other.Status -ne 'Answered') { return $false }
    $cnames = @($Direct.Message.Answer | Where-Object { $_.Type -eq 'CNAME' })
    if (-not $cnames.Count) { return $false }
    $leaves = @($cnames | Where-Object { -not (Test-AuditInZone ([string]$_.Data).TrimEnd('.').ToLowerInvariant() $ZoneName) })
    if (-not $leaves.Count) { return $false }
    (Get-AuditZonePartKey $Direct $Types $ZoneName) -eq (Get-AuditZonePartKey $Other $Types $ZoneName)
}

function Get-AuditResolverFinding([string]$ZoneName, [string]$Name, [string]$Type, [string]$Local, [string]$ServerName, [string]$ResolverName, $Direct, $Snoop, $Recursive,
    $DirectDecision, $ResolverDecision, $ScopeAnswers, [bool]$Public = $false) {
    $object = "$ResolverName / $Name $Type"
    $types = @($Type, 'CNAME')
    $directSet = Get-AuditAnswerSet $Direct $types
    $directKey = Get-AuditAnswerKey $Direct $types
    $lines = @((Format-AuditTestHead $Local $ResolverName $(if ($Recursive) { $Recursive } else { $Snoop }) "$Name $Type"),
        "Authoritative: $ServerName, $(Format-AuditDnsResult $Direct)$(if ($directSet) { ': ' + $directSet })")
    if ($DirectDecision -and $DirectDecision.State -ne 'Default') { $lines += "Scope for this computer: $(Format-AuditScopeName @($DirectDecision.Scopes)[0] $ZoneName)" }
    $lines += 'Expected: the same response code and set of answers through the resolver (order ignored)'
    $outside = 'The alias leads outside the zone: the authoritative server returns only the alias, the resolver adds the target. The records of the zone are the same.'
    if ($Direct.Status -ne 'Answered' -or $Direct.Message.Rcode -notin @('NOERROR', 'NXDOMAIN')) {
        return New-DnsAuditFinding 'Not verified' 'Resolver answer compared with the authoritative one' $object (($lines + 'The authoritative server gave no answer to compare with.') -join "`n")
    }
    $codes = { param($Other) if ($Other.Message.Rcode -ne $Direct.Message.Rcode) { "Response codes differ: authoritative $($Direct.Message.Rcode), resolver $($Other.Message.Rcode)." } }
    # A scope explains an answer only when it is a NOERROR with exactly the records of that scope.
    $fromScope = { param($Other, $Decision) $Decision -and $Other.Message.Rcode -eq 'NOERROR' -and @($Decision.Scopes)[0] -ne @($DirectDecision.Scopes)[0] -and
        $ScopeAnswers[@($Decision.Scopes)[0]] -and $ScopeAnswers[@($Decision.Scopes)[0]] -eq (Get-AuditAnswerSet $Other $types) }
    $snoopSet = Get-AuditAnswerSet $Snoop $types
    if ($Snoop -and $Snoop.Status -eq 'Answered' -and $Snoop.Message.Aa) {
        $lines += "Without recursion: $(Format-AuditDnsResult $Snoop)$(if ($snoopSet) { ': ' + $snoopSet })"
        if ((Get-AuditAnswerKey $Snoop $types) -eq $directKey) { return New-DnsAuditFinding 'Information' 'Resolver answer compared with the authoritative one' $object (($lines + 'The resolver holds the zone itself and answers the same.') -join "`n") }
        return New-DnsAuditFinding 'Warning' 'Resolver answers from its own copy of the zone differently' $object (($lines + (& $codes $Snoop) +
            'The resolver holds the zone itself. Records or policies differ on it (policies are stored on each server).') -join "`n")
    }
    if ($snoopSet) {
        $ttl = @($Snoop.Message.Answer | ForEach-Object Ttl | Sort-Object | Select-Object -First 1)[0]
        $lines += "In the cache (no recursion): $snoopSet, TTL left $ttl s"
        if ((Get-AuditAnswerKey $Snoop $types) -eq $directKey) { return New-DnsAuditFinding 'Information' 'Resolver answer compared with the authoritative one' $object ($lines -join "`n") }
        if (Test-AuditSameZonePart $Direct $Snoop $types $ZoneName) { return New-DnsAuditFinding 'Information' 'Resolver answer compared with the authoritative one' $object (($lines + $outside) -join "`n") }
        if (& $fromScope $Snoop $ResolverDecision) {
            return New-DnsAuditFinding 'Warning' 'Policy evaluates the address of the resolver' $object (($lines +
                "Scope for the resolver address: $(Format-AuditScopeName @($ResolverDecision.Scopes)[0] $ZoneName)" +
                'The policy sees the resolver, not the client: every client behind this resolver gets the same answer.') -join "`n")
        }
        return New-DnsAuditFinding 'Warning' 'Resolver cache holds an old answer' $object (($lines + (& $codes $Snoop) +
            "The old answer stays until about $((Get-Date).AddSeconds([int]$ttl).ToString('HH:mm')); clients of this resolver get it until then.") -join "`n")
    }
    if (-not $Recursive -or $Recursive.Status -ne 'Answered') {
        return New-DnsAuditFinding 'Not verified' 'Resolver answer compared with the authoritative one' $object (($lines + "Through the resolver: $(Format-AuditDnsResult $Recursive)") -join "`n")
    }
    if ($Recursive.Message.Rcode -eq 'REFUSED') {
        return New-DnsAuditFinding 'Not verified' 'Resolver answer compared with the authoritative one' $object (($lines + 'The resolver refused the query from this computer.') -join "`n")
    }
    $recursiveSet = Get-AuditAnswerSet $Recursive $types
    $lines += "Through the resolver: $(Format-AuditDnsResult $Recursive)$(if ($recursiveSet) { ': ' + $recursiveSet })"
    if ((Get-AuditAnswerKey $Recursive $types) -eq $directKey) { return New-DnsAuditFinding 'Information' 'Resolver answer compared with the authoritative one' $object ($lines -join "`n") }
    if (Test-AuditSameZonePart $Direct $Recursive $types $ZoneName) { return New-DnsAuditFinding 'Information' 'Resolver answer compared with the authoritative one' $object (($lines + $outside) -join "`n") }
    if ($Public) {
        # The internet gets the view for clients outside every policy subnet, or the public copy of the zone.
        if (& $fromScope $Recursive $ResolverDecision) {
            return New-DnsAuditFinding 'Information' 'Resolver answer compared with the authoritative one' $object (($lines + "Scope for internet clients: $(Format-AuditScopeName @($ResolverDecision.Scopes)[0] $ZoneName)" + 'The internet gets its own answer, as the policies say.') -join "`n")
        }
        return New-DnsAuditFinding 'Review' 'Internet answer differs from the internal one' $object (($lines + (& $codes $Recursive) +
            'Expected for split DNS or an internal copy of a public name; check that the internet answer is the intended one.') -join "`n")
    }
    if (& $fromScope $Recursive $ResolverDecision) {
        return New-DnsAuditFinding 'Warning' 'Policy evaluates the address of the resolver' $object (($lines +
            "Scope for the resolver address: $(Format-AuditScopeName @($ResolverDecision.Scopes)[0] $ZoneName)" +
            'The policy sees the resolver, not the client: every client behind this resolver gets the same answer.') -join "`n")
    }
    New-DnsAuditFinding 'Warning' 'Answer through the resolver differs from the authoritative one' $object (($lines + (& $codes $Recursive) +
        'The resolver gets the name elsewhere (another copy of the zone, a forwarder or the internet view), or its cache was filled before a change.') -join "`n")
}

# Names to compare and the address types each has in any scope (A for a CNAME-only name).
function Get-AuditResolverTestNames([string]$ZoneName, $ScopeRecords, [int]$Limit = 5) {
    $names = [ordered]@{}
    $wanted = @('A', 'AAAA', 'CNAME')
    foreach ($scope in @($ScopeRecords.Keys | Where-Object { $_ -ne $ZoneName })) {
        foreach ($record in @($ScopeRecords[$scope] | Where-Object { [string]$_.RecordType -in $wanted })) {
            $names[([string]$record.HostName).ToLowerInvariant()] = $true
        }
    }
    $default = @($ScopeRecords[$ZoneName] | Where-Object { [string]$_.RecordType -in $wanted -and -not ([string]$_.HostName).StartsWith('*') -and ([string]$_.HostName) -notmatch '(^|\.)_' })
    foreach ($preferred in @('@', 'www', 'mail', 'autodiscover')) {
        if (@($default | Where-Object { ([string]$_.HostName).ToLowerInvariant() -eq $preferred }).Count) { $names[$preferred] = $true }
    }
    foreach ($record in ($default | Sort-Object HostName)) { if ($names.Count -ge $Limit) { break }; $names[([string]$record.HostName).ToLowerInvariant()] = $true }
    foreach ($relative in @($names.Keys | Select-Object -First $Limit)) {
        $present = @(foreach ($scope in $ScopeRecords.Keys) { $ScopeRecords[$scope] | Where-Object { ([string]$_.HostName).ToLowerInvariant() -eq $relative } | ForEach-Object { [string]$_.RecordType } })
        $types = @(@('A', 'AAAA') | Where-Object { $_ -in $present })
        if (-not $types.Count) { $types = @('A') }
        [pscustomobject]@{ Relative = $relative; Name = $(if ($relative -eq '@') { $ZoneName } else { "$relative.$ZoneName" }); Types = $types }
    }
}

function Write-AuditResolverTests([string]$ZoneName, [string]$Source, $ScopeRecords, $Context) {
    $own = @(Get-AuditZoneEndpoints $Source @() | Where-Object { ([ipaddress]$_.Address).AddressFamily -eq 'InterNetwork' })
    if (-not $own.Count) { return }
    $server = $own[0].Address
    $ownAddresses = @($own | ForEach-Object Address)
    $resolvers = [ordered]@{}
    foreach ($address in (Get-AuditClientResolvers)) { if ($address -notin $ownAddresses) { $resolvers[$address] = "Resolver of this computer $address" } }
    foreach ($name in @(([string]$AuditCompareServers) -split '[,;\s]+' | Where-Object { $_ })) {
        $ip = $null
        if (-not [Net.IPAddress]::TryParse($name, [ref]$ip)) { $ip = @(try { [Net.Dns]::GetHostAddresses($name) } catch { }) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1 }
        if ($ip -and $ip.ToString() -notin $ownAddresses -and -not $resolvers.Contains($ip.ToString())) { $resolvers[$ip.ToString()] = "$name ($ip)" }
    }
    if ($AuditPublicResolver -and -not (Test-AuditInternalZone $ZoneName)) { $resolvers[[string]$AuditPublicResolver] = "Public resolver $AuditPublicResolver" }
    if (-not $resolvers.Count) { return }
    $local = Get-AuditLocalName
    foreach ($test in (Get-AuditResolverTestNames $ZoneName $ScopeRecords)) {
        foreach ($type in $test.Types) {
            $scopeAnswers = @{}
            foreach ($scope in $ScopeRecords.Keys) {
                $scopeAnswers[$scope] = ConvertTo-AuditAnswerText @($ScopeRecords[$scope] | Where-Object { ([string]$_.HostName).ToLowerInvariant() -eq $test.Relative -and [string]$_.RecordType -in @($type, 'CNAME') } | ForEach-Object { Get-AuditRecordText $_ })
            }
            $direct = Invoke-AuditDnsQuery $server $test.Name $type
            $directDecision = Get-AuditScopeFor $Context $ZoneName $test.Name $type $direct.Source
            foreach ($address in $resolvers.Keys) {
                $snoop = Invoke-AuditDnsQuery $address $test.Name $type -TimeoutMs 3000
                $recursive = $null
                if (-not (Get-AuditAnswerSet $snoop @($type, 'CNAME')) -and -not ($snoop.Status -eq 'Answered' -and $snoop.Message.Aa)) {
                    $recursive = Invoke-AuditDnsQuery $address $test.Name $type -Recurse $true -TimeoutMs 5000
                }
                # Assumed: the resolver asks the authoritative server from the address this computer reaches it at.
                $public = $address -eq [string]$AuditPublicResolver
                $resolverDecision = if ($Context) { Get-AuditScopeFor $Context $ZoneName $test.Name $type $(if ($public) { '192.0.2.1' } else { $address }) } else { $null }
                Get-AuditResolverFinding $ZoneName $test.Name $type $local $Source $resolvers[$address] $direct $snoop $recursive $directDecision $resolverDecision $scopeAnswers $public
            }
        }
    }
}

# ---- CNAME chains: follow every alias to its final target in each zone scope ----

function Get-AuditFqdn([string]$HostName, [string]$ZoneName) {
    $hostName = $HostName.TrimEnd('.').ToLowerInvariant()
    $zone = $ZoneName.TrimEnd('.').ToLowerInvariant()
    if ($hostName -in @('@', '')) { return $zone }
    if ($hostName -eq $zone -or $hostName.EndsWith(".$zone")) { return $hostName }
    "$hostName.$zone"
}

# Index of one scope: fqdn -> @{ Cname = target or ''; Types = record types }.
function Get-AuditNameIndex($Records, [string]$ZoneName) {
    $index = @{}
    foreach ($record in $Records) {
        $fqdn = Get-AuditFqdn ([string]$record.HostName) $ZoneName
        if (-not $index.ContainsKey($fqdn)) { $index[$fqdn] = @{ Cname = ''; Types = @() } }
        $type = [string]$record.RecordType
        $index[$fqdn].Types += $type
        if ($type -eq 'CNAME') { $index[$fqdn].Cname = ([string]$record.RecordData.HostNameAlias).TrimEnd('.').ToLowerInvariant() }
    }
    $index
}

function Test-AuditInZone([string]$Name, [string]$ZoneName) {
    $zone = $ZoneName.TrimEnd('.').ToLowerInvariant()
    $Name -eq $zone -or $Name.EndsWith(".$zone")
}

# Follows a chain inside one scope. End: Address (the last name has data), Missing (no such name in the zone),
# Loop, External (the target is in another zone), TooLong.
function Get-AuditCnameChain([string]$Start, $Index, [string]$ZoneName, [int]$MaxLength = 10) {
    $path = @($Start)
    $name = $Start
    while ($true) {
        $node = $Index[$name]
        if (-not $node -or -not $node.Cname) {
            $end = if (-not $node -or -not @($node.Types | Where-Object { $_ -ne 'CNAME' }).Count) { 'Missing' } else { 'Address' }
            # A name that does not exist in the zone may still exist below a delegation or a wildcard: treated as missing here.
            return [pscustomobject]@{ Path = $path; End = $end; Last = $name }
        }
        $next = $node.Cname
        if ($next -in $path) { return [pscustomobject]@{ Path = $path + $next; End = 'Loop'; Last = $next } }
        $path += $next
        if (-not (Test-AuditInZone $next $ZoneName)) { return [pscustomobject]@{ Path = $path; End = 'External'; Last = $next } }
        if ($path.Count -gt $MaxLength) { return [pscustomobject]@{ Path = $path; End = 'TooLong'; Last = $next } }
        $name = $next
    }
}

function Format-AuditChain($Chain, [string]$Tail) {
    $text = ($Chain.Path -join ' -> ')
    if ($Tail) { $text += " -> $Tail" }
    $text
}

function Get-AuditCnameFindings([string]$ZoneName, $ScopeIndexes, $External, [int]$Limit = 200) {
    $rows = @()
    $checked = 0
    $longest = 0
    $starts = @{}
    foreach ($scope in $ScopeIndexes.Keys) {
        foreach ($name in @($ScopeIndexes[$scope].Keys | Where-Object { $ScopeIndexes[$scope][$_].Cname } | Sort-Object)) {
            if (-not $starts.ContainsKey($name)) { $starts[$name] = @() }
            $starts[$name] += $scope
        }
    }
    foreach ($start in @($starts.Keys | Sort-Object | Select-Object -First $Limit)) {
        $perScope = [ordered]@{}
        foreach ($scope in $starts[$start]) { $perScope[$scope] = Get-AuditCnameChain $start $ScopeIndexes[$scope] $ZoneName }
        foreach ($scope in $perScope.Keys) {
            $chain = $perScope[$scope]
            $checked++
            $longest = [Math]::Max($longest, $chain.Path.Count - 1)
            $label = Format-AuditScopeName $scope $ZoneName
            $object = "$start ($label)"
            switch ($chain.End) {
                'Loop' { $rows += New-DnsAuditFinding 'Warning' 'CNAME chain loops' $object "Scope: $label`nChain: $(Format-AuditChain $chain '')`nClients get no address: resolvers stop with SERVFAIL." }
                'TooLong' { $rows += New-DnsAuditFinding 'Review' 'CNAME chain is too long' $object "Scope: $label`nChain: $(Format-AuditChain $chain '...')`nEvery step costs a lookup; resolvers give up after about 8-16 steps." }
                'Missing' {
                    $elsewhere = @($ScopeIndexes.Keys | Where-Object { $_ -ne $scope -and $ScopeIndexes[$_].ContainsKey($chain.Last) -and @($ScopeIndexes[$_][$chain.Last].Types | Where-Object { $_ -ne 'CNAME' }).Count })
                    if ($elsewhere.Count) {
                        $rows += New-DnsAuditFinding 'Warning' 'CNAME chain breaks only in one scope' $object ("Scope: $label`nChain: $(Format-AuditChain $chain '(no such name in this scope)')`n" +
                            "The target exists in: $(@($elsewhere | ForEach-Object { Format-AuditScopeName $_ $ZoneName }) -join ', ')`nClients that get this scope receive NXDOMAIN or an empty answer.")
                    }
                    else {
                        $rows += New-DnsAuditFinding 'Warning' 'CNAME target does not exist' $object "Scope: $label`nChain: $(Format-AuditChain $chain '(no such name in the zone)')`nClients get NXDOMAIN or an empty answer for the alias."
                    }
                }
                'External' {
                    $answer = $External[$chain.Last]
                    if (-not $answer) { break }
                    $tail = if ($answer.Status -ne 'Answered') { "($(Format-AuditDnsResult $answer))" } else { $set = Get-AuditAnswerSet $answer; if ($set) { $set } else { $answer.Message.Rcode } }
                    if ($answer.Status -eq 'Answered' -and $answer.Message.Rcode -eq 'NXDOMAIN') {
                        $rows += New-DnsAuditFinding 'Warning' 'CNAME target does not exist' $object "Scope: $label`nChain: $(Format-AuditChain $chain $tail)`nResolved through: $($answer.Server)`nThe target outside the zone does not exist: clients get NXDOMAIN."
                    }
                    elseif ($answer.Status -eq 'Answered' -and $answer.Message.Rcode -eq 'NOERROR' -and -not (Get-AuditAnswerSet $answer)) {
                        $rows += New-DnsAuditFinding 'Review' 'CNAME target has no address' $object "Scope: $label`nChain: $(Format-AuditChain $chain $tail)`nResolved through: $($answer.Server)"
                    }
                    elseif ($answer.Status -ne 'Answered' -or $answer.Message.Rcode -ne 'NOERROR') {
                        $rows += New-DnsAuditFinding 'Not verified' 'CNAME target could not be resolved' $object "Scope: $label`nChain: $(Format-AuditChain $chain $tail)`nResolved through: $($answer.Server)"
                    }
                }
            }
        }
    }
    if ($checked) { $rows += New-DnsAuditFinding 'Information' 'CNAME chains' $ZoneName "Chains checked: $checked`nLongest chain: $longest" }
    $rows
}

function Write-AuditCnameChains([string]$ZoneName, [string]$Source, $ScopeRecords, [bool]$Resolve, [int]$ExternalLimit = 30) {
    $indexes = [ordered]@{}
    foreach ($scope in $ScopeRecords.Keys) { $indexes[$scope] = Get-AuditNameIndex $ScopeRecords[$scope] $ZoneName }
    $external = @{}
    if ($Resolve) {
        $own = @(Get-AuditZoneEndpoints $Source @() | Where-Object { ([ipaddress]$_.Address).AddressFamily -eq 'InterNetwork' } | Select-Object -First 1)
        if ($own.Count) {
            $targets = @(foreach ($scope in $indexes.Keys) {
                foreach ($name in @($indexes[$scope].Keys)) {
                    $chain = Get-AuditCnameChain $name $indexes[$scope] $ZoneName
                    if ($indexes[$scope][$name].Cname -and $chain.End -eq 'External') { $chain.Last }
                }
            }) | Sort-Object -Unique | Select-Object -First $ExternalLimit
            # Outside names are resolved by the audited server: internal targets never go to a public resolver.
            # A server with recursion disabled refuses names outside its zones: then the resolver of this computer answers.
            $fallback = @(Get-AuditClientResolvers | Where-Object { $_ -ne $own[0].Address } | Select-Object -First 1)
            foreach ($target in $targets) {
                $answer = Invoke-AuditDnsQuery $own[0].Address $target 'A' -Recurse $true -TimeoutMs 4000
                if ($fallback.Count -and $answer.Status -eq 'Answered' -and $answer.Message.Rcode -eq 'REFUSED') {
                    $answer = Invoke-AuditDnsQuery $fallback[0] $target 'A' -Recurse $true -TimeoutMs 4000
                }
                $external[$target] = $answer
            }
        }
    }
    Get-AuditCnameFindings $ZoneName $indexes $external
}

# ---- A series of queries to every NS address: lost answers and latency spread ----

function Get-AuditQuerySeriesFinding([string]$ZoneName, [string]$ServerName, [string]$Local, $Results) {
    $first = @($Results)[0]
    $object = "$ServerName ($($first.Server))"
    if ($first.Status -eq 'NoRoute') { return $null }
    $answered = @($Results | Where-Object { $_.Status -eq 'Answered' })
    $lost = @($Results).Count - $answered.Count
    $times = @($answered | ForEach-Object { [int]$_.Ms } | Sort-Object)
    $median = if ($times.Count) { $times[[int][Math]::Floor(($times.Count - 1) / 2)] } else { 0 }
    $p95 = if ($times.Count) { $times[[int][Math]::Min($times.Count - 1, [Math]::Ceiling($times.Count * 0.95) - 1)] } else { 0 }
    $max = if ($times.Count) { $times[-1] } else { 0 }
    $codes = @($answered | Group-Object { $_.Message.Rcode } | ForEach-Object { "$($_.Name) $($_.Count)" })
    $ede = @($answered | ForEach-Object { @($_.Message.Ede) } | Where-Object { $_ } | ForEach-Object { [string]$_.Code } | Sort-Object -Unique)
    $source = @($Results | Where-Object Source | Select-Object -First 1)
    $lines = @("From: $Local$(if ($source.Count) { " ($($source[0].Source))" })", "Server: $object", "Query: $ZoneName SOA over UDP, $(@($Results).Count) times",
        "Expected: every query answered, steady latency",
        "Answered: $($answered.Count) of $(@($Results).Count)", "Latency, ms: median $median, 95% $p95, max $max",
        "Response codes: $(if ($codes.Count) { $codes -join ', ' } else { 'none' })")
    if ($ede.Count) { $lines += "EDE codes: $($ede -join ', ')" }
    if (-not $answered.Count) { return New-DnsAuditFinding 'Not verified' 'Query series: no answers' $object ($lines -join "`n") }
    $share = $lost / @($Results).Count
    if ($share -ge 0.1) { return New-DnsAuditFinding 'Warning' 'Query series: answers are lost' $object (($lines + "Lost: $([Math]::Round($share * 100)) %" + 'Clients wait for the resolver timeout and retry: names resolve slowly or fail now and then.') -join "`n") }
    if ($lost -gt 0) { return New-DnsAuditFinding 'Review' 'Query series: some answers are lost' $object (($lines + "Lost: $lost") -join "`n") }
    if (@($answered | Where-Object { $_.Message.Rcode -ne 'NOERROR' }).Count) { return New-DnsAuditFinding 'Warning' 'Query series: the server sometimes fails' $object ($lines -join "`n") }
    if ($p95 -gt 500 -or ($p95 -gt 200 -and $p95 -gt 5 * [Math]::Max($median, 1))) { return New-DnsAuditFinding 'Review' 'Query series: latency varies' $object ($lines -join "`n") }
    New-DnsAuditFinding 'Information' 'Query series' $object ($lines -join "`n")
}

function Write-AuditQuerySeries([string]$ZoneName, $Endpoints, [int]$Count = 20, [int]$PauseMs = 50) {
    # One series per address and run: the same NS serves many zones. The console starts a new PowerShell for every zone,
    # so the list lives in the console process (AppDomain), keyed by the run id the audit dialog passes.
    $done = [AppDomain]::CurrentDomain.GetData('SplitDns.AuditSeriesDone')
    if (-not $done) {
        [AppDomain]::CurrentDomain.SetData('SplitDns.AuditSeriesDone', (New-Object 'System.Collections.Concurrent.ConcurrentDictionary[string,bool]'))
        $done = [AppDomain]::CurrentDomain.GetData('SplitDns.AuditSeriesDone')
    }
    $run = if ($AuditRunId) { $AuditRunId } else { "pid$PID-" + [datetime]::UtcNow.ToString('yyyyMMddHH') }
    $local = Get-AuditLocalName
    foreach ($endpoint in $Endpoints) {
        if (-not $done.TryAdd("$run|$($endpoint.Address)", $true)) { continue }
        $results = @()
        for ($i = 0; $i -lt $Count; $i++) {
            $result = Invoke-AuditDnsExchange $endpoint.Address $ZoneName 'SOA' -TimeoutMs 2000
            $results += $result
            if ($result.Status -eq 'NoRoute') { break }
            Start-Sleep -Milliseconds $PauseMs
        }
        Get-AuditQuerySeriesFinding $ZoneName $endpoint.Host $local $results
    }
}

# ---- Forwarding loops: DNS-A -> DNS-B -> DNS-A, for the server forwarders and for every conditional forwarder ----

# $Graph: node -> @{ State = Read | Unreadable | External; Forwarders = @(nodes); Conditional = @{ zone = @(nodes) }; Zones = @(hosted zones) }.
# Returns loops (paths that come back to a node) and the nodes where the chain could not be read further.
function Find-AuditForwardLoops($Graph, [string]$Start, [string]$ZoneName) {
    $loops = @()
    $unread = @{}
    $stack = New-Object System.Collections.Stack
    $stack.Push(@($Start))
    while ($stack.Count) {
        $path = @($stack.Pop())
        $node = $path[-1]
        $entry = $Graph[$node]
        if (-not $entry -or $entry.State -ne 'Read') {
            if (-not $entry -or $entry.State -eq 'Unreadable') { $unread[$node] = $true }
            continue
        }
        $next = if ($ZoneName) {
            # Like the DNS server: the longest hosted or conditional zone that contains the name wins (a parent suffix counts).
            $match = @(@($entry.Zones) + @($entry.Conditional.Keys) | Where-Object { $ZoneName -eq $_ -or $ZoneName.EndsWith(".$_") } |
                Sort-Object Length -Descending | Select-Object -First 1)
            if (-not $match.Count) { @($entry.Forwarders) }
            elseif (@($entry.Zones) -contains $match[0]) { @() }
            else { @($entry.Conditional[$match[0]]) }
        }
        else { @($entry.Forwarders) }
        foreach ($target in $next) {
            if ($target -eq $node) { continue }
            if ($target -in $path) { $loops += , @($path + $target); continue }
            if ($path.Count -lt 8) { $stack.Push(@($path + $target)) }
        }
    }
    [pscustomobject]@{ Loops = $loops; Unread = @($unread.Keys | Sort-Object) }
}

function Get-AuditForwardLoopFindings($Graph, [string]$Start, [string[]]$Zones) {
    $rows = @()
    $seen = @{}
    $unread = @{}
    foreach ($zone in @(@('') + @($Zones))) {
        $found = Find-AuditForwardLoops $Graph $Start $zone
        foreach ($node in $found.Unread) { $unread[$node] = $true }
        foreach ($loop in $found.Loops) {
            # The same cycle found from another entry point is reported once.
            $cycle = @($loop[([Array]::IndexOf($loop, $loop[-1]))..($loop.Count - 1)])
            $key = "$zone|" + ((@($cycle | Select-Object -Skip 1 | Sort-Object)) -join ',')
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $what = if ($zone) { "Conditional forwarder for $zone" } else { 'Server forwarders' }
            $rows += New-DnsAuditFinding 'Warning' 'Forwarding loop between DNS servers' $(if ($zone) { $zone } else { $Start }) ("$what`nPath: $($loop -join ' -> ')`n" +
                'Queries go round until they time out: clients get SERVFAIL or wait for the resolver timeout.')
        }
    }
    if ($unread.Count) {
        $rows += New-DnsAuditFinding 'Not verified' 'Forwarding chain could not be read further' $Start ("Servers: $(@($unread.Keys | Sort-Object) -join ', ')`n" +
            'Their forwarders could not be read from this computer: a loop through them is not excluded.')
    }
    if (-not $seen.Count) {
        $read = @($Graph.Keys | Where-Object { $Graph[$_].State -eq 'Read' }).Count
        $rows += New-DnsAuditFinding 'Information' 'Forwarding chains' $Start "Servers read: $read`nConditional forwarders followed: $(@($Zones).Count)`nNo loops found."
    }
    $rows
}

function Get-AuditPeerArgs([string]$Server) {
    if ($Target.CimSession -and (Get-Command Open-PeerSession -ErrorAction SilentlyContinue)) { return @{ CimSession = (Open-PeerSession $Server) } }
    $peer = @{ ComputerName = $Server }
    if ($Credential) { $peer.Credential = $Credential }
    $peer
}

function Get-AuditNodeName([string]$Address) {
    if (Test-AuditPublicAddress $Address) { return $Address }
    try { ([Net.Dns]::GetHostEntry($Address).HostName).TrimEnd('.').ToLowerInvariant() } catch { $Address }
}

function Write-AuditForwardLoops([string]$Source, [int]$Limit = 20) {
    $graph = @{}
    $start = $Source.TrimEnd('.').ToLowerInvariant()
    $own = @(Get-AuditZoneEndpoints $Source @() | Where-Object { ([ipaddress]$_.Address).AddressFamily -eq 'InterNetwork' } | Select-Object -First 1)
    if ($own.Count) { $named = Get-AuditNodeName $own[0].Address; if ($named -ne $own[0].Address) { $start = $named } }
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue($start)
    $zones = @{}
    while ($queue.Count -and $graph.Count -lt $Limit) {
        $node = $queue.Dequeue()
        if ($graph.ContainsKey($node)) { continue }
        $address = $null
        if ([Net.IPAddress]::TryParse($node, [ref]$address) -and (Test-AuditPublicAddress $node)) { $graph[$node] = @{ State = 'External' }; continue }
        $peer = $null
        try {
            $peer = if ($node -eq $start) { Get-AuditServerArgs } else { Get-AuditPeerArgs $node }
            $forwarders = @((Get-DnsServerForwarder @peer -ErrorAction Stop).IPAddress | ForEach-Object { [string]$_ } | Where-Object { $_ })
            $all = @(Get-DnsServerZone @peer -ErrorAction Stop)
            $conditional = @{}
            foreach ($zone in @($all | Where-Object ZoneType -eq 'Forwarder')) {
                $conditional[$zone.ZoneName.ToLowerInvariant()] = @($zone.MasterServers | ForEach-Object { Get-AuditNodeName ([string]$_) })
                $zones[$zone.ZoneName.ToLowerInvariant()] = $true
            }
            $graph[$node] = @{ State = 'Read'; Forwarders = @($forwarders | ForEach-Object { Get-AuditNodeName $_ })
                Conditional = $conditional; Zones = @($all | Where-Object { $_.ZoneType -in @('Primary', 'Secondary') } | ForEach-Object { $_.ZoneName.ToLowerInvariant() }) }
            foreach ($next in @($graph[$node].Forwarders) + @($conditional.Values | ForEach-Object { $_ })) { if (-not $graph.ContainsKey($next)) { $queue.Enqueue($next) } }
        }
        catch { $graph[$node] = @{ State = 'Unreadable'; Error = $_.Exception.Message } }
        finally { if ($peer -and $peer.CimSession -and $node -ne $start) { Remove-CimSession $peer.CimSession -ErrorAction SilentlyContinue } }
    }
    Get-AuditForwardLoopFindings $graph $start @($zones.Keys | Sort-Object)
}

# ---- One zone in several AD partitions: DomainDnsZones, ForestDnsZones, custom application partitions ----
# ---- and the old Windows 2000 storage CN=MicrosoftDNS,CN=System of a domain.                          ----

function New-AuditDirectoryEntry([string]$Path) { Get-AuditDirectoryEntry $Path }

function Find-AuditDirectoryObjects([string]$Server, [string]$Base, [string]$Filter, [string[]]$Properties, [switch]$CountOnly, [string]$Scope = 'OneLevel') {
    $entry = New-AuditDirectoryEntry "LDAP://$Server/$Base"
    $searcher = New-Object DirectoryServices.DirectorySearcher($entry, $Filter, $Properties, [DirectoryServices.SearchScope]$Scope)
    $searcher.ReferralChasing = [DirectoryServices.ReferralChasingOption]::None
    $searcher.PageSize = 1000
    try {
        $found = $searcher.FindAll()
        try {
            if ($CountOnly) { return $found.Count }
            foreach ($item in $found) {
                $values = @{}
                foreach ($name in $Properties) { $values[$name] = @($item.Properties[$name.ToLowerInvariant()]) | Select-Object -First 1 }
                [pscustomobject]$values
            }
        }
        finally { $found.Dispose() }
    }
    # The ADSI adapter of PowerShell reads $entry.Dispose as a directory attribute: call the .NET method.
    finally { $searcher.Dispose(); try { $entry.PSBase.Dispose() } catch { } }
}

# Partitions that can hold DNS zones: Root (dnsRoot), Label, Container (CN=MicrosoftDNS,...).
function Get-AuditDnsPartitions([string]$Server) {
    $rootDse = New-AuditDirectoryEntry "LDAP://$Server/RootDSE"
    try {
        $config = [string]$rootDse.Properties['configurationNamingContext'][0]
        $schema = [string]$rootDse.Properties['schemaNamingContext'][0]
    }
    finally { try { $rootDse.PSBase.Dispose() } catch { } }
    foreach ($ref in @(Find-AuditDirectoryObjects $Server "CN=Partitions,$config" '(objectClass=crossRef)' @('nCName', 'dnsRoot', 'systemFlags'))) {
        $nc = [string]$ref.nCName
        if (-not $nc -or $nc -in @($config, $schema)) { continue }
        $domain = ([int]$ref.systemFlags -band 2) -ne 0
        $rootName = ([string]$ref.dnsRoot).ToLowerInvariant()
        # A search based on CN=MicrosoftDNS of an application partition fails on some DCs ("attribute or value does not exist"),
        # so those are searched from the partition root and the zones are picked by their parent container.
        if ($domain) { [pscustomobject]@{ Root = $rootName; Label = "$rootName (domain partition, Windows 2000 compatible)"; Container = "CN=MicrosoftDNS,CN=System,$nc"; Base = "CN=MicrosoftDNS,CN=System,$nc"; Scope = 'OneLevel' } }
        else { [pscustomobject]@{ Root = $rootName; Label = $rootName; Container = "CN=MicrosoftDNS,$nc"; Base = $nc; Scope = 'Subtree' } }
    }
}

function Get-AuditZoneBaseName([string]$Name) {
    # A replication conflict renames the object to "name<LF>CNF:guid".
    ($Name -replace "`n.*$", '').ToLowerInvariant()
}

# $Copies: Zone, Name, Root, Label, Dn, Created, Changed, Nodes. $Loaded: dc -> @{ zone -> partition root } or an error text.
function Get-AuditPartitionFindings($Copies, $Loaded, $Partitions) {
    # $Zone fills the Zone column of a row (New-DnsAuditFinding reads it), so a double-click opens the zone.
    $Zone = ''
    $rows = @()
    foreach ($partition in @($Partitions | Where-Object Error)) {
        $rows += New-DnsAuditFinding 'Not verified' 'AD partition with DNS zones could not be read' $partition.Label "Container: $($partition.Container)`n$($partition.Error)"
    }
    foreach ($copy in @($Copies | Where-Object { $_.Name -match "`nCNF:" })) {
        # Service objects (..TrustAnchors, ..InProgress) are not zones the console can open.
        $Zone = if ($copy.Zone -like '..*') { '' } else { $copy.Zone }
        $severity = if ($copy.Zone -like '..*') { 'Review' } else { 'Warning' }
        $rows += New-DnsAuditFinding $severity 'Conflict copy of a zone in AD (CNF)' $copy.Zone ("Partition: $($copy.Label)`nObject: $($copy.Dn -replace "`n", '\0A')`n" +
            "Created: $(Format-AuditEventTime $copy.Created)`nChanged: $(Format-AuditEventTime $copy.Changed)`n" +
            'Two DCs created the zone at the same time; AD kept both. Check which copy the DNS servers load and delete the other.')
    }
    foreach ($copy in @($Copies | Where-Object { $_.Zone -like '..inprogress*' })) {
        $Zone = ''
        $target = $copy.Zone -replace '^\.\.inprogress-[0-9a-f]+-', ''
        $rows += New-DnsAuditFinding 'Review' 'Zone left in progress in AD' $copy.Label ("Zone: $target`nObject: $($copy.Dn)`nCreated: $(Format-AuditEventTime $copy.Created)`nChanged: $(Format-AuditEventTime $copy.Changed)`n" +
            'A zone creation or move between partitions did not finish. If the zone works from another partition, the object is a leftover and can be deleted (ADSI Edit, after a backup).')
    }
    $groups = @($Copies | Where-Object { $_.Zone -notlike '..*' -and $_.Zone -ne 'rootdnsservers' } | Group-Object Zone | Where-Object { @($_.Group | ForEach-Object Root | Sort-Object -Unique).Count -gt 1 })
    foreach ($group in $groups) {
        $Zone = $group.Name
        $lines = @("Zone: $($group.Name)")
        foreach ($copy in ($group.Group | Sort-Object Label)) {
            $lines += "Copy in partition: $($copy.Label)", "  Created: $(Format-AuditEventTime $copy.Created)", "  Changed: $(Format-AuditEventTime $copy.Changed)", "  Records (nodes): $($copy.Nodes)"
        }
        $lines += 'Loaded by the DNS servers:'
        $used = @{}
        $unread = @()
        foreach ($dc in @($Loaded.Keys | Sort-Object)) {
            $state = $Loaded[$dc]
            if ($state -is [string]) { $unread += "$dc ($state)"; continue }
            $root = $state[$group.Name]
            $copy = @($group.Group | Where-Object Root -eq $root | Select-Object -First 1)
            $text = if ($copy.Count) { $copy[0].Label } elseif ($root) { $root } else { 'Zone not loaded' }
            if ($root) { $used[$root] = $true }
            $lines += "  ${dc}: $text"
        }
        if ($unread.Count) { $lines += "Could not be read: $($unread -join '; ')" }
        $lines += if ($used.Count -gt 1) { 'DCs loaded different copies: they serve different records and updates go to different copies.' }
            else { 'Every DC loads one copy and ignores the other (event 4515). After a restart or replication change a DC may load the stale copy.' }
        $lines += 'Compare the copies, keep the one in use and delete the other one (ADSI Edit, after a backup).'
        $severity = if ($used.Count -gt 1) { 'Critical' } else { 'Warning' }
        $rows += New-DnsAuditFinding $severity 'Zone is stored in several AD partitions' $group.Name ($lines -join "`n")
    }
    $Zone = ''
    if (-not $groups.Count) {
        $summary = @($Partitions | Where-Object { -not $_.Error } | ForEach-Object { "$($_.Label): $($_.Count)" })
        $failed = @($Partitions | Where-Object Error | ForEach-Object Label)
        if ($failed.Count) {
            # A partition that was not read may hold the second copy.
            $rows += New-DnsAuditFinding 'Not verified' 'Zone duplicates in AD partitions: check incomplete' '' ("Zones by partition:`n  " + ($summary -join "`n  ") +
                "`nNot read: $($failed -join ', ')`nA zone may have a second copy in a partition that was not read.")
        }
        else { $rows += New-DnsAuditFinding 'Information' 'No zone is stored in several AD partitions' '' ("Zones by partition:`n  " + ($summary -join "`n  ")) }
    }
    $rows
}

function Write-AuditPartitionDuplicates([string]$Source, [int]$DcLimit = 15) {
    $server = if ($AuditDirectoryServer) { $AuditDirectoryServer } else { $Source }
    try { $partitions = @(Get-AuditDnsPartitions $server) }
    catch { New-DnsAuditFinding 'Not verified' 'AD partition with DNS zones could not be read' $server $_.Exception.Message; return }
    $copies = @(Get-AuditPartitionCopies $server $partitions)
    Write-AuditPartitionCopyFindings $Source $server $partitions $copies $DcLimit
}

# Zone objects (dnsZone) of every partition. Sets Count and Error on each partition.
function Get-AuditPartitionCopies([string]$server, $partitions) {
    $copies = @()
    foreach ($partition in $partitions) {
        $partition | Add-Member -NotePropertyName Count -NotePropertyValue 0 -Force
        $partition | Add-Member -NotePropertyName Error -NotePropertyValue '' -Force
        $objects = $null
        foreach ($ldapHost in @($server, $partition.Root)) {
            try {
                $objects = @(Find-AuditDirectoryObjects $ldapHost $partition.Base '(objectClass=dnsZone)' @('name', 'distinguishedName', 'whenCreated', 'whenChanged') -Scope $partition.Scope |
                    Where-Object { ([string]$_.distinguishedName) -like "*,$($partition.Container)" -and ([string]$_.distinguishedName).Substring(0, ([string]$_.distinguishedName).Length - $partition.Container.Length - 1) -notmatch '(?<!\\),' })
                $partition.Error = ''; break
            }
            catch {
                # No such container: the partition holds no DNS zones (often the domain partition).
                $failure = $_.Exception; $missing = $false
                while ($failure) { if ($failure.HResult -eq -2147016656 -or ($failure -is [Runtime.InteropServices.COMException] -and $failure.ErrorCode -eq -2147016656)) { $missing = $true }; $failure = $failure.InnerException }
                if ($missing) { $objects = @(); $partition.Error = ''; break }
                $partition.Error = $_.Exception.Message
            }
        }
        if ($null -eq $objects) { continue }
        $partition.Count = $objects.Count
        foreach ($object in $objects) {
            $copies += [pscustomobject]@{ Zone = Get-AuditZoneBaseName ([string]$object.name); Name = [string]$object.name; Root = $partition.Root; Label = $partition.Label
                Dn = [string]$object.distinguishedName; Created = $object.whenCreated; Changed = $object.whenChanged; Nodes = '' }
        }
    }
    $copies
}

function Write-AuditPartitionCopyFindings([string]$Source, [string]$server, $partitions, $copies, [int]$DcLimit) {
    $duplicates = @($copies | Where-Object { $_.Zone -notlike '..*' -and $_.Zone -ne 'rootdnsservers' } | Group-Object Zone | Where-Object { @($_.Group | ForEach-Object Root | Sort-Object -Unique).Count -gt 1 })
    $loaded = @{}
    if ($duplicates.Count) {
        foreach ($copy in @($duplicates | ForEach-Object Group)) {
            try { $copy.Nodes = Find-AuditDirectoryObjects $server ($copy.Dn -replace "`n", '\0A') '(objectClass=dnsNode)' @('name') -CountOnly } catch { $copy.Nodes = '?' }
        }
        $dcs = @($Source)
        try {
            $directory = if ($AuditDirectoryServer) { $AuditDirectoryServer } else { $Source }
            $dcs += @([SplitDns.AdReplication]::ReadForestControllers($directory, $Credential))
        }
        catch { }
        $names = @($duplicates | ForEach-Object Name)
        foreach ($dc in @($dcs | ForEach-Object { ([string]$_).TrimEnd('.').ToLowerInvariant() } | Select-Object -Unique | Select-Object -First $DcLimit)) {
            if ($loaded.Keys | Where-Object { $_.Split('.')[0] -eq $dc.Split('.')[0] }) { continue }
            $peer = $null
            try {
                $peer = if ($dc -eq $Source.ToLowerInvariant()) { Get-AuditServerArgs } else { Get-AuditPeerArgs $dc }
                $map = @{}
                foreach ($zone in @(Get-DnsServerZone @peer -ErrorAction Stop | Where-Object { $_.ZoneName.ToLowerInvariant() -in $names })) {
                    $map[$zone.ZoneName.ToLowerInvariant()] = ([string]$zone.DirectoryPartitionName).ToLowerInvariant()
                }
                $loaded[$dc] = $map
            }
            catch { $loaded[$dc] = ($_.Exception.Message -split "`n")[0] }
            finally { if ($peer -and $peer.CimSession -and $dc -ne $Source.ToLowerInvariant()) { Remove-CimSession $peer.CimSession -ErrorAction SilentlyContinue } }
        }
    }
    Get-AuditPartitionFindings $copies $loaded $partitions
}

# ---- DC Locator by site: site and domain SRV records against the AD topology, addresses reachable, locator answer per site ----

# Sites, DCs (site, domain, GC, RODC), subnets and domains from the configuration partition.
function Get-AuditAdTopology([string]$Server) {
    $rootDse = New-AuditDirectoryEntry "LDAP://$Server/RootDSE"
    try {
        $config = [string]$rootDse.Properties['configurationNamingContext'][0]
        $rootNc = [string]$rootDse.Properties['rootDomainNamingContext'][0]
    }
    finally { try { $rootDse.PSBase.Dispose() } catch { } }
    $domains = @{}
    $forest = ''
    foreach ($ref in @(Find-AuditDirectoryObjects $Server "CN=Partitions,$config" '(objectClass=crossRef)' @('nCName', 'dnsRoot', 'systemFlags'))) {
        if (([int]$ref.systemFlags -band 2) -eq 0) { continue }
        $name = ([string]$ref.dnsRoot).TrimEnd('.').ToLowerInvariant()
        $domains[([string]$ref.nCName).ToLowerInvariant()] = $name
        if ([string]$ref.nCName -eq $rootNc) { $forest = $name }
    }
    $sites = @(Find-AuditDirectoryObjects $Server "CN=Sites,$config" '(objectClass=site)' @('name') | ForEach-Object { [string]$_.name } | Sort-Object)
    $hosts = @{}
    foreach ($item in @(Find-AuditDirectoryObjects $Server "CN=Sites,$config" '(objectClass=server)' @('distinguishedName', 'dNSHostName') -Scope Subtree)) {
        $hosts[([string]$item.distinguishedName).ToLowerInvariant()] = ([string]$item.dNSHostName).TrimEnd('.').ToLowerInvariant()
    }
    $dcs = @(foreach ($dsa in @(Find-AuditDirectoryObjects $Server "CN=Sites,$config" '(objectClass=nTDSDSA)' @('distinguishedName', 'options', 'msDS-HasDomainNCs', 'msDS-isRODC') -Scope Subtree)) {
        $dn = [string]$dsa.distinguishedName
        $serverDn = $dn.Substring($dn.IndexOf(',') + 1)
        if ($dn -notmatch '^CN=NTDS Settings,CN=[^,]+,CN=Servers,CN=([^,]+),CN=Sites,') { continue }
        $name = $hosts[$serverDn.ToLowerInvariant()]
        if (-not $name) { continue }
        [pscustomobject]@{ Name = $name; Site = $Matches[1]; Domain = [string]$domains[([string]$dsa.'msDS-HasDomainNCs').ToLowerInvariant()]
            Gc = ([int]$dsa.options -band 1) -ne 0; Rodc = [bool]$dsa.'msDS-isRODC' }
    })
    $subnets = @(Find-AuditDirectoryObjects $Server "CN=Subnets,CN=Sites,$config" '(objectClass=subnet)' @('name', 'siteObject') |
        ForEach-Object { [pscustomobject]@{ Name = [string]$_.name; Site = $(if ($_.siteObject -match '^CN=([^,]+),') { $Matches[1] } else { '' }) } })
    [pscustomobject]@{ Forest = $forest; Domains = @($domains.Values | Sort-Object -Unique); Sites = $sites; Dcs = $dcs; Subnets = $subnets }
}

# What a client in each site asks for, and which DCs should answer. Expected empty = the site has no such DC (another site must cover it).
function Get-AuditLocatorNames($Topology) {
    foreach ($site in $Topology.Sites) {
        foreach ($domain in $Topology.Domains) {
            $expected = @($Topology.Dcs | Where-Object { $_.Site -eq $site -and $_.Domain -eq $domain } | ForEach-Object Name | Sort-Object)
            foreach ($service in @('_ldap', '_kerberos')) {
                [pscustomobject]@{ Site = $site; Name = "$service._tcp.$site._sites.dc._msdcs.$domain"; Expected = $expected; Kind = 'DC' }
            }
        }
        if ($Topology.Forest) {
            $gcs = @($Topology.Dcs | Where-Object { $_.Site -eq $site -and $_.Gc } | ForEach-Object Name | Sort-Object)
            [pscustomobject]@{ Site = $site; Name = "_ldap._tcp.$site._sites.gc._msdcs.$($Topology.Forest)"; Expected = $gcs; Kind = 'GC' }
        }
    }
    # Domain-wide records, used when the site is unknown or none of its DCs answers. RODCs do not register them.
    foreach ($domain in $Topology.Domains) {
        $writable = @($Topology.Dcs | Where-Object { $_.Domain -eq $domain -and -not $_.Rodc } | ForEach-Object Name | Sort-Object)
        [pscustomobject]@{ Site = ''; Name = "_ldap._tcp.dc._msdcs.$domain"; Expected = $writable; Kind = 'DC' }
        [pscustomobject]@{ Site = ''; Name = "_kerberos._tcp.dc._msdcs.$domain"; Expected = $writable; Kind = 'DC' }
    }
    if ($Topology.Forest) {
        $gcs = @($Topology.Dcs | Where-Object { $_.Gc -and -not $_.Rodc } | ForEach-Object Name | Sort-Object)
        [pscustomobject]@{ Site = ''; Name = "_ldap._tcp.gc._msdcs.$($Topology.Forest)"; Expected = $gcs; Kind = 'GC' }
    }
}

# SRV targets of an answer: State = Answered | NoRecords | Failed, Targets, Addresses (target -> IPv4 from the additional section).
function Get-AuditSrvAnswer($Result) {
    if (-not $Result -or $Result.Status -ne 'Answered') { return [pscustomobject]@{ State = 'Failed'; Text = (Format-AuditDnsResult $Result); Targets = @(); Addresses = @{} } }
    $rcode = $Result.Message.Rcode
    if ($rcode -notin @('NOERROR', 'NXDOMAIN')) { return [pscustomobject]@{ State = 'Failed'; Text = (Format-AuditDnsResult $Result); Targets = @(); Addresses = @{} } }
    $targets = @($Result.Message.Answer | Where-Object Type -eq 'SRV' | ForEach-Object { ([string]$_.Data -split ' ')[-1].TrimEnd('.').ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique)
    $addresses = @{}
    foreach ($record in @($Result.Message.Additional | Where-Object Type -eq 'A')) {
        $owner = ([string]$record.Name).TrimEnd('.').ToLowerInvariant()
        if (-not $addresses.ContainsKey($owner)) { $addresses[$owner] = @() }
        $addresses[$owner] += [string]$record.Data
    }
    [pscustomobject]@{ State = $(if ($targets.Count) { 'Answered' } else { 'NoRecords' }); Text = $rcode; Targets = $targets; Addresses = $addresses }
}

# One row per site (and one for the domain-wide records). $Items: Name, Expected, Answer, Branch (@{ server -> answer }).
# $Reach: dc -> text ("10.0.0.1: LDAP 389 open, Kerberos 88 open"); $Unreachable: dc -> $true; $Locator: text of the locator answer.
# $Writable: writable DCs. A site with only RODCs is covered by writable DCs of the nearest site as well: that is normal.
function Get-AuditLocatorSiteFinding([string]$Site, $Items, $AllDcs, $SiteDcs, [int]$Subnets, $Reach, $Unreachable, [string]$Locator, $Writable = @()) {
    $rodcOnly = @($SiteDcs).Count -and @($Writable).Count -and -not @($SiteDcs | Where-Object { $_ -in $Writable }).Count
    $object = if ($Site) { "Site $Site" } else { 'Domain-wide records' }
    $lines = @()
    if ($Site) {
        $lines += "DCs in the site: $(if (@($SiteDcs).Count) { @($SiteDcs) -join ', ' } else { 'none' })"
        $lines += "Subnets of the site: $Subnets"
    }
    $issues = @()
    $returned = @{}
    foreach ($item in $Items) {
        $answer = $item.Answer
        $lines += $item.Name
        $lines += "  Expected: $(if (@($item.Expected).Count) { @($item.Expected) -join ', ' } else { 'a DC of another site (no such DC in the site)' })"
        if ($answer.State -eq 'Failed') { $lines += "  Returned: query failed ($($answer.Text))"; $issues += 'Failed'; continue }
        $lines += "  Returned: $(if ($answer.Targets.Count) { $answer.Targets -join ', ' } else { "no records ($($answer.Text))" })"
        foreach ($target in $answer.Targets) { $returned[$target] = $true }
        $unknown = @($answer.Targets | Where-Object { $_ -notin $AllDcs })
        if ($unknown.Count) { $lines += "  Not a DC in AD: $($unknown -join ', ')"; $issues += 'Unknown' }
        if (@($item.Expected).Count) {
            $missing = @($item.Expected | Where-Object { $_ -notin $answer.Targets })
            if ($missing.Count) { $lines += "  Missing: $($missing -join ', ')"; $issues += 'Missing' }
            $other = @($answer.Targets | Where-Object { $_ -in $AllDcs -and $_ -notin $item.Expected })
            if ($other.Count) {
                $lines += "  DCs of other sites: $($other -join ', ')"
                $issues += if ($rodcOnly -and -not @($other | Where-Object { $_ -notin $Writable }).Count) { 'RodcCovered' } else { 'Other' }
            }
        }
        elseif ($answer.Targets.Count) { $issues += 'Covered' }
        else { $issues += 'Uncovered' }
        foreach ($server in @($item.Branch.Keys | Sort-Object)) {
            $branch = $item.Branch[$server]
            if ($branch.State -eq 'Failed') { $lines += "  Site DNS server: $server -> query failed ($($branch.Text))"; $issues += 'BranchFailed'; continue }
            if (($branch.Targets -join ',') -ne ($answer.Targets -join ',')) {
                $lines += "  Site DNS server: $server -> $(if ($branch.Targets.Count) { $branch.Targets -join ', ' } else { 'no records' })"; $issues += 'BranchDiffers'
            }
        }
    }
    $reached = @($returned.Keys | Sort-Object)
    if ($reached.Count) {
        $lines += 'Reachable from this computer:'
        foreach ($dc in $reached) { $lines += "  ${dc}: $(if ($Reach.ContainsKey($dc)) { $Reach[$dc] } else { 'not tested' })" }
        if (@($reached | Where-Object { $Unreachable.ContainsKey($_) }).Count) { $issues += 'Unreachable' }
    }
    if ($Locator) { $lines += "Locator for the site (from this computer): $Locator" }
    # The worst issue names the row.
    $order = @(
        @('Unknown', 'Warning', 'DC Locator: records point to a server that is not a DC', 'Clients may contact a removed or foreign server: delete the stale records.'),
        @('Missing', 'Warning', 'DC Locator: DC missing from the records', 'Clients of the site do not find this DC and go to other sites. Restart Netlogon on the DC or check its dynamic registration.'),
        @('Uncovered', 'Warning', 'DC Locator: site without DC and without covering DC', 'Clients of the site get no site records and use any DC of the domain, regardless of the WAN.'),
        @('BranchDiffers', 'Warning', 'DC Locator: site DNS server returns other records', 'Clients of the site use their local DNS server: check replication of the _msdcs zone.'),
        @('Failed', 'Not verified', 'DC Locator: records could not be read', ''),
        @('BranchFailed', 'Not verified', 'DC Locator: site DNS server did not answer', ''),
        @('Unreachable', 'Review', 'DC Locator: DC not reachable from this computer', 'A firewall may block this computer only: check from the branch with DcLocatorCheck.ps1.'),
        @('Other', 'Review', 'DC Locator: records list DCs of other sites', 'Site coverage set by hand (SiteCoverage) or a DC moved to another site without re-registration.'),
        @('Covered', 'Information', 'DC Locator: site is covered by DCs of other sites', 'The nearest site covers the site (automatic site coverage).'),
        @('RodcCovered', 'Information', 'DC Locator: RODC site is also covered by writable DCs', 'The site has only RODCs: writable DCs of the nearest site register in it too, for clients that need a writable DC. This is normal.'))
    foreach ($rule in $order) {
        if ($rule[0] -in $issues) {
            if ($rule[3]) { $lines += $rule[3] }
            if ($Site) { $lines += 'From the branch: run DcLocatorCheck.ps1 on a computer of the site.' }
            return New-DnsAuditFinding $rule[1] $rule[2] $object ($lines -join "`n")
        }
    }
    New-DnsAuditFinding 'Information' 'DC Locator: records match the sites' $object ($lines -join "`n")
}

function Get-AuditLocatorTopologyFindings($Topology) {
    $loose = @($Topology.Subnets | Where-Object { -not $_.Site } | ForEach-Object Name | Sort-Object)
    if ($loose.Count) {
        New-DnsAuditFinding 'Warning' 'Subnet is not linked to a site' "Subnets: $($loose.Count)" ("Subnets: $($loose -join ', ')`n" +
            'Clients in these subnets get no site: they use any DC of the domain, and the DCs log event 5807.')
    }
    foreach ($site in @($Topology.Sites | Where-Object { $_ -notin @($Topology.Subnets | ForEach-Object Site) })) {
        $dcs = @($Topology.Dcs | Where-Object Site -eq $site | ForEach-Object Name)
        New-DnsAuditFinding 'Review' 'Site has no subnets' "Site $site" ("DCs in the site: $(if ($dcs.Count) { $dcs -join ', ' } else { 'none' })`n" +
            'No client is mapped to the site. If the site is in use, link its subnets to it.')
    }
}

# Connects to every address:port at once and waits up to $TimeoutMs in total. Returns "address:port" -> OK | Timeout | Refused | Error.
function Test-AuditTcpPorts($Pairs, [int]$TimeoutMs = 2000) {
    $pending = @()
    foreach ($pair in $Pairs) {
        $socket = New-Object Net.Sockets.Socket([Net.Sockets.AddressFamily]::InterNetwork, [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
        try { $pending += [pscustomobject]@{ Key = "$($pair.Address):$($pair.Port)"; Socket = $socket; Async = $socket.BeginConnect([ipaddress]$pair.Address, [int]$pair.Port, $null, $null) } }
        catch { $pending += [pscustomobject]@{ Key = "$($pair.Address):$($pair.Port)"; Socket = $socket; Async = $null } }
    }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $state = @{}
    foreach ($item in $pending) {
        try {
            if (-not $item.Async) { $state[$item.Key] = 'Error'; continue }
            $left = [Math]::Max(0, $TimeoutMs - [int]$watch.ElapsedMilliseconds)
            if (-not $item.Async.AsyncWaitHandle.WaitOne($left)) { $state[$item.Key] = 'Timeout'; continue }
            try { $item.Socket.EndConnect($item.Async); $state[$item.Key] = 'OK' }
            catch {
                $failure = $_.Exception
                while ($failure.InnerException -and $failure -isnot [Net.Sockets.SocketException]) { $failure = $failure.InnerException }
                $state[$item.Key] = if ($failure -is [Net.Sockets.SocketException] -and [string]$failure.SocketErrorCode -eq 'ConnectionRefused') { 'Refused' } else { 'Error' }
            }
        }
        finally { $item.Socket.Close() }
    }
    $state
}

function Get-AuditLocatorAnswer([string]$Domain, [string]$Site) {
    try {
        $context = if ($Credential) { New-Object DirectoryServices.ActiveDirectory.DirectoryContext('Domain', $Domain, (Get-AuditBindUser $Credential.UserName), $Credential.GetNetworkCredential().Password) }
            else { New-Object DirectoryServices.ActiveDirectory.DirectoryContext('Domain', $Domain) }
        $dc = [DirectoryServices.ActiveDirectory.DomainController]::FindOne($context, $Site)
        try { "$(([string]$dc.Name).ToLowerInvariant()) (site $($dc.SiteName))" } finally { $dc.Dispose() }
    }
    catch { "no DC answered ($((($_.Exception.InnerException, $_.Exception) | Where-Object { $_ } | Select-Object -First 1).Message.Trim()))" }
}

function Write-AuditDcLocator([string]$Source) {
    $server = if ($AuditDirectoryServer) { $AuditDirectoryServer } else { $Source }
    try { $topology = Get-AuditAdTopology $server }
    catch { New-DnsAuditFinding 'Not verified' 'DC Locator: AD sites could not be read' $server $_.Exception.Message; return }
    if (-not $topology.Domains.Count -or -not $topology.Dcs.Count) { return }
    Get-AuditLocatorTopologyFindings $topology
    $endpoint = @(Get-AuditZoneEndpoints $Source @() | Where-Object { ([ipaddress]$_.Address).AddressFamily -eq 'InterNetwork' } | Select-Object -First 1)
    $dnsServer = if ($endpoint.Count) { $endpoint[0].Address } else { $Source }
    $allDcs = @($topology.Dcs | ForEach-Object Name)
    $names = @(Get-AuditLocatorNames $topology)
    $addresses = @{}
    foreach ($item in $names) {
        $item | Add-Member -NotePropertyName Answer -NotePropertyValue (Get-AuditSrvAnswer (Invoke-AuditDnsQuery $dnsServer $item.Name 'SRV' -TimeoutMs 2000)) -Force
        $item | Add-Member -NotePropertyName Branch -NotePropertyValue @{} -Force
        foreach ($key in $item.Answer.Addresses.Keys) { $addresses[$key] = $item.Answer.Addresses[$key] }
    }
    # The DNS servers of a site are usually its DCs: ask them the site names too.
    foreach ($site in $topology.Sites) {
        foreach ($dc in @($topology.Dcs | Where-Object Site -eq $site | ForEach-Object Name)) {
            if ($dc.Split('.')[0] -eq $Source.Split('.')[0].ToLowerInvariant()) { continue }
            $address = @(if ($addresses.ContainsKey($dc)) { $addresses[$dc] } else { try { [Net.Dns]::GetHostAddresses($dc) | Where-Object AddressFamily -eq 'InterNetwork' | ForEach-Object { $_.ToString() } } catch { } }) | Select-Object -First 1
            if (-not $address) { continue }
            foreach ($item in @($names | Where-Object Site -eq $site)) {
                $item.Branch[$dc] = Get-AuditSrvAnswer (Invoke-AuditDnsQuery $address $item.Name 'SRV' -TimeoutMs 2000)
            }
        }
    }
    $returned = @($names | ForEach-Object { $_.Answer.Targets } | Sort-Object -Unique)
    foreach ($dc in $returned) {
        if (-not $addresses.ContainsKey($dc)) { $addresses[$dc] = @(try { [Net.Dns]::GetHostAddresses($dc) | Where-Object AddressFamily -eq 'InterNetwork' | ForEach-Object { $_.ToString() } } catch { }) }
    }
    $ports = @(@(389, 'LDAP'), @(88, 'Kerberos'), @(445, 'SMB'))
    $pairs = @(foreach ($dc in $returned) { foreach ($address in @($addresses[$dc])) { foreach ($port in $ports) { [pscustomobject]@{ Address = $address; Port = $port[0] } } } })
    $state = if ($pairs.Count) { Test-AuditTcpPorts $pairs } else { @{} }
    $reach = @{}
    $unreachable = @{}
    foreach ($dc in $returned) {
        $list = @($addresses[$dc])
        if (-not $list.Count) { $reach[$dc] = 'name does not resolve'; $unreachable[$dc] = $true; continue }
        $reach[$dc] = (@(foreach ($address in $list) {
            $parts = @(foreach ($port in $ports) {
                $value = $state["${address}:$($port[0])"]
                if ($value -ne 'OK') { $unreachable[$dc] = $true }
                "$($port[1]) $($port[0]) $(switch ($value) { 'OK' { 'open' } 'Refused' { 'closed' } 'Timeout' { 'timeout' } default { 'error' } })"
            })
            "$address $($parts -join ', ')"
        })) -join '; '
    }
    $domain = $topology.Domains | Select-Object -First 1
    $primary = @($topology.Domains | Where-Object { $_ -eq $topology.Forest })
    if ($primary.Count) { $domain = $primary[0] }
    foreach ($site in @(@($topology.Sites) + @(''))) {
        $items = @($names | Where-Object Site -eq $site)
        if (-not $items.Count) { continue }
        $siteDcs = @($topology.Dcs | Where-Object Site -eq $site | ForEach-Object Name | Sort-Object)
        $rodcOnly = $siteDcs.Count -and -not @($topology.Dcs | Where-Object { $_.Site -eq $site -and -not $_.Rodc }).Count
        $subnets = @($topology.Subnets | Where-Object Site -eq $site).Count
        # The .NET locator asks for a DC of the site itself; a covered site has none.
        $locator = if ($site -and $siteDcs.Count -and $topology.Domains.Count -eq 1) { Get-AuditLocatorAnswer $domain $site } else { '' }
        $writable = @($topology.Dcs | Where-Object { -not $_.Rodc } | ForEach-Object Name)
        Get-AuditLocatorSiteFinding $site $items $allDcs $siteDcs $subnets $reach $unreachable $locator $writable
    }
}
# ---- Baseline of answers: the control queries of a run are saved to a file and repeated later (after a change or a repair) ----

$script:AuditCaseSensitiveTypes = @('TXT', 'SPF', 'CAA', 'HINFO')

# The answer of a Split DNS control query as the baseline keeps it: text records with their case.
function ConvertTo-AuditBaselineSplit($Answer) {
    if (-not $Answer) { return $null }
    $data = if ($Answer.PSObject.Properties['Raw'] -and $null -ne $Answer.Raw) { [string]$Answer.Raw } else { [string]$Answer.Data }
    [pscustomobject]@{ Code = [string]$Answer.Code; Data = $data; Ttl = [string]$Answer.Ttl }
}

# Runs of the console process: run id -> @{ Time; Entries (key -> entry) }. Every zone is audited in a new PowerShell, so the
# entries live in the AppDomain of the console, like the query series list.
function Get-AuditBaselineRuns {
    $runs = [AppDomain]::CurrentDomain.GetData('SplitDns.AuditBaselineRuns')
    if (-not $runs) {
        [AppDomain]::CurrentDomain.SetData('SplitDns.AuditBaselineRuns', (New-Object 'System.Collections.Concurrent.ConcurrentDictionary[string,object]'))
        $runs = [AppDomain]::CurrentDomain.GetData('SplitDns.AuditBaselineRuns')
    }
    , $runs
}

function Add-AuditBaselineEntry([string]$Method, [string]$Server, [string]$Name, [string]$Type, [bool]$Recurse, $Answer, [int]$Limit = 20000) {
    if (-not $AuditRunId -or $script:AuditBaselineReplay -or -not $Answer) { return }
    $runs = Get-AuditBaselineRuns
    $run = $runs.GetOrAdd($AuditRunId, [Func[string,object]] { param($key) @{ Time = [datetime]::UtcNow; Entries = (New-Object 'System.Collections.Concurrent.ConcurrentDictionary[string,object]') } })
    if ($run.Entries.Count -ge $Limit) { return }
    # Runs older than a day are dropped: nobody will save them any more.
    foreach ($old in @($runs.Keys)) { if (([datetime]::UtcNow - $runs[$old].Time).TotalHours -gt 24) { $gone = $null; [void]$runs.TryRemove($old, [ref]$gone) } }
    $name = $Name.TrimEnd('.').ToLowerInvariant()
    if (-not $name) { $name = '.' }
    $key = "$Method|$Server|$name|$Type|$Recurse"
    [void]$run.Entries.TryAdd($key, [pscustomobject]@{ Method = $Method; Server = $Server; Name = $name; Type = $Type; Recurse = $Recurse
        Zone = [string]$Zone; Code = [string]$Answer.Code; Data = [string]$Answer.Data; Ttl = [string]$Answer.Ttl })
}

# Code (response code, or TIMEOUT / PORTCLOSED / NOROUTE / ERROR), Data (sorted records of the asked type and CNAMEs), Ttl (smallest).
function ConvertTo-AuditBaselineAnswer($Result, [string]$Type) {
    if (-not $Result) { return [pscustomobject]@{ Code = 'ERROR'; Data = ''; Ttl = '' } }
    if ($Result.Status -ne 'Answered') {
        $code = switch ($Result.Status) { 'Timeout' { 'TIMEOUT' } 'Refused' { 'PORTCLOSED' } 'NoRoute' { 'NOROUTE' } default { 'ERROR' } }
        return [pscustomobject]@{ Code = $code; Data = ''; Ttl = '' }
    }
    $records = @($Result.Message.Answer | Where-Object { [string]$_.Type -in @($Type, 'CNAME') })
    # Names are case-insensitive; text records (TXT, SPF, CAA) are compared as they are: p=AbCd is not p=abcd.
    $data = @($records | ForEach-Object { "$($_.Type) $(if ([string]$_.Type -in $script:AuditCaseSensitiveTypes) { [string]$_.Data } else { ([string]$_.Data).ToLowerInvariant() })" } |
        Sort-Object -CaseSensitive -Unique)
    $ttl = @($records | ForEach-Object { [long]$_.Ttl } | Sort-Object | Select-Object -First 1)
    [pscustomobject]@{ Code = [string]$Result.Message.Rcode; Data = ($data -join '; '); Ttl = $(if ($ttl.Count) { [string]$ttl[0] } else { '' }) }
}

function Get-AuditLocalAddresses {
    @([Net.Dns]::GetHostAddresses([Net.Dns]::GetHostName()) | Where-Object { $_.AddressFamily -eq 'InterNetwork' -and -not [Net.IPAddress]::IsLoopback($_) } |
        ForEach-Object { $_.ToString() } | Sort-Object -Unique)
}

function Save-AuditBaseline([string]$RunId, [string]$Path, [string]$Server) {
    $run = $null
    if (-not $RunId -or -not (Get-AuditBaselineRuns).TryGetValue($RunId, [ref]$run) -or -not $run.Entries.Count) {
        throw 'The last audit made no control queries to save. Turn on the active DNS tests or audit zones with Split DNS policies, run the audit and save again.'
    }
    $entries = @($run.Entries.Values | Sort-Object Zone, Name, Type, Server, Method)
    $baseline = [pscustomobject]@{ Version = 2; Created = [datetime]::Now.ToString('yyyy-MM-dd HH:mm:ss'); Computer = $env:COMPUTERNAME
        Addresses = @(Get-AuditLocalAddresses); Server = $Server; Entries = $entries }
    [IO.File]::WriteAllText($Path, ($baseline | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $false))
    New-DnsAuditFinding 'Information' 'Baseline saved' $Path ("Queries: $($entries.Count)`nZones: $(@($entries | Where-Object Zone | ForEach-Object Zone | Sort-Object -Unique).Count)`nBaseline file: $Path")
}

function Read-AuditBaseline([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { throw "Baseline file not found: $Path" }
    # The dialog repeats a baseline in parts, each in a new PowerShell: the parsed file is kept in the console AppDomain.
    $key = "SplitDns.AuditBaseline|$Path|$((Get-Item -LiteralPath $Path).LastWriteTimeUtc.Ticks)"
    $baseline = [AppDomain]::CurrentDomain.GetData($key)
    if ($baseline) { return $baseline }
    $baseline = [IO.File]::ReadAllText($Path) | ConvertFrom-Json
    if ([int]$baseline.Version -notin @(1, 2) -or -not @($baseline.Entries).Count) { throw "Not a baseline file of the DNS audit: $Path" }
    $baseline | Add-Member -NotePropertyName Entries -NotePropertyValue @($baseline.Entries) -Force
    [AppDomain]::CurrentDomain.SetData($key, $baseline)
    $baseline
}

# Compares one entry with a new answer: Same | TtlOnly | Fixed | Broken | Changed.
function Compare-AuditBaselineAnswer($Entry, $Answer, [bool]$CaseSensitive = $true) {
    $failing = { param($code) $code -notin @('NOERROR', 'NXDOMAIN') }
    $sameData = if ($CaseSensitive) { [string]$Entry.Data -ceq [string]$Answer.Data } else { [string]$Entry.Data -eq [string]$Answer.Data }
    if ([string]$Entry.Code -eq [string]$Answer.Code -and $sameData) {
        # Through a resolver the TTL counts down in its cache: only an authoritative TTL is compared.
        if (-not $Entry.Recurse -and [string]$Entry.Ttl -ne [string]$Answer.Ttl) { return 'TtlOnly' }
        return 'Same'
    }
    if ((& $failing $Entry.Code) -and -not (& $failing $Answer.Code)) { return 'Fixed' }
    if (-not (& $failing $Entry.Code) -and (& $failing $Answer.Code)) { return 'Broken' }
    'Changed'
}

function Format-AuditBaselineAnswer($Answer) {
    $text = [string]$Answer.Code
    if ($Answer.Data) { $text += ", $($Answer.Data)" }
    if ($Answer.Ttl) { $text += ", TTL $($Answer.Ttl)" }
    $text
}

# Repeats $Entries with $Replay (entry -> new answer; a scriptblock, so the tests can answer without the network).
# Returns the rows of changed answers and the counts. Version 1 baselines were saved in lower case: compared without case.
function Measure-AuditBaselineEntries($Entries, $Replay, [bool]$CaseSensitive = $true) {
    $Zone = ''
    $rows = @()
    $counts = [ordered]@{ Same = 0; TtlOnly = 0; Fixed = 0; Broken = 0; Changed = 0 }
    $ttlOnly = @()
    foreach ($entry in @($Entries | Where-Object { $_ })) {
        $answer = & $Replay $entry
        $state = Compare-AuditBaselineAnswer $entry $answer $CaseSensitive
        $counts[$state]++
        if ($state -eq 'Same') { continue }
        $query = "$($entry.Name) $($entry.Type) at $($entry.Server)"
        if ($state -eq 'TtlOnly') { $ttlOnly += "$query`: TTL $($entry.Ttl) -> $($answer.Ttl)"; continue }
        $Zone = [string]$entry.Zone
        $lines = @("Query: $query", "Recursion: $(if ($entry.Recurse) { 'Yes' } else { 'No' })", "Baseline: $(Format-AuditBaselineAnswer $entry)", "Now: $(Format-AuditBaselineAnswer $answer)")
        $rows += switch ($state) {
            'Broken' { New-DnsAuditFinding 'Warning' 'Baseline: query fails now' $query ($lines -join "`n") }
            'Fixed' { New-DnsAuditFinding 'Information' 'Baseline: query answers now' $query ($lines -join "`n") }
            default { New-DnsAuditFinding 'Review' 'Baseline: answer changed' $query (($lines + 'Check whether the change was intended.') -join "`n") }
        }
    }
    [pscustomobject]@{ Rows = $rows; Counts = $counts; TtlLines = $ttlOnly }
}

# Summary rows: TTL-only changes, another computer, the totals. $Done < number of entries: the recheck was stopped.
function Get-AuditBaselineSummary($Baseline, [string]$Path, $Counts, $TtlLines, [int]$TtlCount, $LocalAddresses, [int]$Done) {
    $Zone = ''
    $rows = @()
    $total = @($Baseline.Entries).Count
    if ($TtlCount) {
        $rows += New-DnsAuditFinding 'Information' 'Baseline: only TTL changed' "Queries: $TtlCount" ((@($TtlLines | Select-Object -First 40) +
            $(if ($TtlCount -gt 40) { "... and $($TtlCount - 40) more" })) -join "`n")
    }
    $saved = @($Baseline.Addresses | ForEach-Object { [string]$_ })
    if (-not @($saved | Where-Object { $_ -in @($LocalAddresses) }).Count) {
        $rows += New-DnsAuditFinding 'Review' 'Baseline was saved on another computer or address' $Path ("Saved on: $($Baseline.Computer) ($($saved -join ', '))`n" +
            "This computer: $env:COMPUTERNAME ($(@($LocalAddresses) -join ', '))`n" +
            'Split DNS policies answer by the client address: differences may come from the other address, not from the servers.')
    }
    $severity = if ($Counts.Broken) { 'Warning' } elseif ($Counts.Changed -or $Done -lt $total) { 'Review' } else { 'Information' }
    $text = "Baseline: $Path`nSaved: $($Baseline.Created) on $($Baseline.Computer), server $($Baseline.Server)`n" +
        "Queries repeated: $Done of $total`nUnchanged: $($Counts.Same)`nOnly TTL changed: $($Counts.TtlOnly)`n" +
        "Fail now: $($Counts.Broken)`nAnswer now: $($Counts.Fixed)`nOther answer: $($Counts.Changed)"
    if ($Done -lt $total) { $text += "`nThe recheck was stopped: the remaining queries were not repeated." }
    $rows += New-DnsAuditFinding $severity 'Baseline recheck' $Path $text
    $rows
}

function Get-AuditBaselineFindings($Baseline, [string]$Path, $Replay, $LocalAddresses) {
    $measured = Measure-AuditBaselineEntries $Baseline.Entries $Replay ([int]$Baseline.Version -ge 2)
    @($measured.Rows) + @(Get-AuditBaselineSummary $Baseline $Path $measured.Counts $measured.TtlLines @($measured.TtlLines).Count $LocalAddresses @($Baseline.Entries).Count)
}
function Invoke-AuditBaselineEntry($Entry) {
    $script:AuditBaselineReplay = $true
    try {
        if ($Entry.Method -eq 'Split') { return ConvertTo-AuditBaselineSplit (Invoke-AuditSplitQueryOnce $Entry.Server $Entry.Name $Entry.Type) }
        $timeout = if ($Entry.Recurse) { 5000 } else { 3000 }
        $name = if ($Entry.Name -eq '.') { '.' } else { $Entry.Name }
        ConvertTo-AuditBaselineAnswer (Invoke-AuditDnsQuery $Entry.Server $name $Entry.Type -Recurse ([bool]$Entry.Recurse) -TimeoutMs $timeout) $Entry.Type
    }
    finally { $script:AuditBaselineReplay = $false }
}

function Write-AuditBaselineRecheck([string]$Path) {
    try { $baseline = Read-AuditBaseline $Path }
    catch { New-DnsAuditFinding 'Not verified' 'Baseline recheck' $Path $_.Exception.Message; return }
    Get-AuditBaselineFindings $baseline $Path { param($entry) Invoke-AuditBaselineEntry $entry } (Get-AuditLocalAddresses)
}

# One part of a recheck for the dialog, which runs several parts at once, shows progress and can stop between parts.
# Count 0 returns only the number of queries. The last object (BaselineBatch) carries the counts of the part.
function Write-AuditBaselineBatch([string]$Path, [int]$Start, [int]$Count) {
    $baseline = Read-AuditBaseline $Path
    $entries = @($baseline.Entries)
    $part = @(if ($Count -gt 0 -and $Start -lt $entries.Count) { $entries[$Start..([Math]::Min($entries.Count, $Start + $Count) - 1)] })
    $measured = Measure-AuditBaselineEntries $part { param($entry) Invoke-AuditBaselineEntry $entry } ([int]$baseline.Version -ge 2)
    $measured.Rows
    [pscustomobject]@{ BaselineBatch = 'True'; Total = $entries.Count; Done = $part.Count; Same = $measured.Counts.Same; TtlOnly = $measured.Counts.TtlOnly
        Fixed = $measured.Counts.Fixed; Broken = $measured.Counts.Broken; Changed = $measured.Counts.Changed; TtlLines = (@($measured.TtlLines) -join "`n") }
}

# $Counts: "done,same,ttlonly,fixed,broken,changed" from the parts; $TtlText: the first TTL lines, one per line.
function Write-AuditBaselineSummary([string]$Path, [string]$Counts, [string]$TtlText) {
    try { $baseline = Read-AuditBaseline $Path }
    catch { New-DnsAuditFinding 'Not verified' 'Baseline recheck' $Path $_.Exception.Message; return }
    $n = @(($Counts -split ',') | ForEach-Object { [int]$_ })
    while ($n.Count -lt 6) { $n += 0 }
    $sums = [ordered]@{ Same = $n[1]; TtlOnly = $n[2]; Fixed = $n[3]; Broken = $n[4]; Changed = $n[5] }
    $lines = @(($TtlText -split "`n") | Where-Object { $_ })
    Get-AuditBaselineSummary $baseline $Path $sums $lines $n[2] (Get-AuditLocalAddresses) $n[0]
}
# ---- DHCP leases and dynamic updates: lease against A/PTR, the owner of the DNS node and DHCID, and why DHCP cannot update ----

function Get-AuditDhcpServerNames([string]$Source) {
    $names = @(([string]$AuditDhcpServers) -split '[,;\s]+' | Where-Object { $_ } | ForEach-Object { $_.Trim().TrimEnd('.').ToLowerInvariant() })
    if ($names.Count) { return $names }
    @(Get-DhcpServerInDC -ErrorAction Stop | ForEach-Object { ([string]$_.DnsName).TrimEnd('.').ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique)
}

# SID of the account DHCP updates DNS with (its DNS credential, or the computer account) and the SIDs of its groups.
function Get-AuditDhcpIdentity([string]$Server, [string]$CredentialUser, [string]$Directory) {
    $identity = [pscustomobject]@{ Name = ''; Sid = ''; Groups = @(); Error = '' }
    try {
        $searcher = New-Object DirectoryServices.DirectorySearcher((New-AuditDirectoryEntry "LDAP://$Directory"))
        $searcher.Filter = if ($CredentialUser) { "(&(objectCategory=person)(sAMAccountName=$((($CredentialUser -split '\\')[-1]) -replace '[()*\\]', ''))))" }
            else { "(&(objectCategory=computer)(dNSHostName=$($Server -replace '[()*\\]', '')))" }
        [void]$searcher.PropertiesToLoad.Add('distinguishedName')
        $found = $searcher.FindOne()
        if (-not $found) { throw "Account not found in AD: $(if ($CredentialUser) { $CredentialUser } else { $Server })" }
        $entry = New-AuditDirectoryEntry "LDAP://$Directory/$($found.Properties['distinguishedname'][0])"
        try {
            $entry.RefreshCache([string[]]@('tokenGroups', 'objectSid'))
            $sid = New-Object Security.Principal.SecurityIdentifier ([byte[]]$entry.Properties['objectSid'][0]), 0
            $identity.Sid = $sid.Value
            $identity.Groups = @(foreach ($bytes in $entry.Properties['tokenGroups']) { (New-Object Security.Principal.SecurityIdentifier ([byte[]]$bytes), 0).Value })
            $identity.Name = try { $sid.Translate([Security.Principal.NTAccount]).Value } catch { $sid.Value }
        }
        finally { try { $entry.PSBase.Dispose() } catch { } }
    }
    catch { $identity.Error = $_.Exception.Message }
    $identity
}

# Everything DHCP knows, read once per audit run (every zone runs in a new PowerShell: kept in the console AppDomain).
function Get-AuditDhcpData([string]$Server, [string]$Directory) {
    $key = "SplitDns.AuditDhcp|$AuditRunId|$Server"
    if ($AuditRunId) { $cached = [AppDomain]::CurrentDomain.GetData($key); if ($cached) { return $cached } }
    $data = [pscustomobject]@{ Server = $Server; Error = ''; Settings = $null; CredentialUser = ''; Identity = $null; Scopes = @(); Leases = @(); IsController = $false }
    try {
        $settings = Get-DhcpServerv4DnsSetting -ComputerName $Server -ErrorAction Stop
        $data.Settings = [pscustomobject]@{ DynamicUpdates = [string]$settings.DynamicUpdates; DeleteOnExpiry = [bool]$settings.DeleteDnsRROnLeaseExpiry
            OlderClients = [bool]$settings.UpdateDnsRRForOlderClients; NameProtection = [bool]$settings.NameProtection }
        # Not $credential: PowerShell names ignore case, and $Credential is the console credential.
        $dnsAccount = Get-DhcpServerDnsCredential -ComputerName $Server -ErrorAction SilentlyContinue
        if ($dnsAccount -and $dnsAccount.UserName) { $data.CredentialUser = "$($dnsAccount.DomainName)\$($dnsAccount.UserName)" }
        $serverDomain = [string](Get-DhcpServerv4OptionValue -ComputerName $Server -OptionId 15 -ErrorAction SilentlyContinue).Value
        $data.Scopes = @(foreach ($scope in @(Get-DhcpServerv4Scope -ComputerName $Server -ErrorAction Stop)) {
            $dns = Get-DhcpServerv4DnsSetting -ComputerName $Server -ScopeId $scope.ScopeId -ErrorAction SilentlyContinue
            $domain = [string](Get-DhcpServerv4OptionValue -ComputerName $Server -ScopeId $scope.ScopeId -OptionId 15 -ErrorAction SilentlyContinue).Value
            [pscustomobject]@{ ScopeId = [string]$scope.ScopeId; Name = [string]$scope.Name; Domain = $(if ($domain) { $domain } else { $serverDomain }).TrimEnd('.').ToLowerInvariant()
                DynamicUpdates = $(if ($dns) { [string]$dns.DynamicUpdates } else { $data.Settings.DynamicUpdates }); NameProtection = $(if ($dns) { [bool]$dns.NameProtection } else { $data.Settings.NameProtection }) }
        })
        $data.Leases = @(foreach ($scope in $data.Scopes) {
            foreach ($lease in @(Get-DhcpServerv4Lease -ComputerName $Server -ScopeId $scope.ScopeId -ErrorAction SilentlyContinue)) {
                if ([string]$lease.AddressState -notlike 'Active*') { continue }
                # An "active" lease whose time is long over is a leftover of the DHCP database, not a client.
                if ($lease.LeaseExpiryTime -and $lease.LeaseExpiryTime -lt [datetime]::Now.AddDays(-1)) { continue }
                $name = ([string]$lease.HostName).TrimEnd('.').ToLowerInvariant()
                if (-not $name) { continue }
                if ($name -notmatch '\.' -and $scope.Domain) { $name = "$name.$($scope.Domain)" }
                [pscustomobject]@{ Ip = [string]$lease.IPAddress; Name = $name; State = [string]$lease.AddressState; Expiry = $lease.LeaseExpiryTime
                    ClientId = [string]$lease.ClientId; ScopeId = $scope.ScopeId; DynamicUpdates = $scope.DynamicUpdates; NameProtection = $scope.NameProtection }
            }
        })
        $data.Identity = Get-AuditDhcpIdentity $Server $data.CredentialUser $Directory
        $controllers = @(try { [SplitDns.AdReplication]::ReadForestControllers($Directory, $Credential) | ForEach-Object { ([string]$_).ToLowerInvariant() } } catch { })
        $data | Add-Member -NotePropertyName IsController -NotePropertyValue ($Server -in $controllers) -Force
        if ($data.IsController -and -not $data.CredentialUser) {
            # DHCP on a DC updates the DNS server of the same DC: there its computer account is SYSTEM, and a DC.
            $data.Identity.Groups = @($data.Identity.Groups) + @('S-1-5-18', 'S-1-5-9')
        }
    }
    catch { $data.Error = $_.Exception.Message }
    if ($AuditRunId) { [AppDomain]::CurrentDomain.SetData($key, $data) }
    $data
}

function Get-AuditZoneDn($Hosted) {
    $zoneDn = [string]$Hosted.DistinguishedName
    if ($zoneDn) { return $zoneDn }
    $partition = Get-PartitionDn $Hosted
    if (-not $partition) { return '' }
    $container = if ($partition -match '^DC=(DomainDnsZones|ForestDnsZones),') { 'CN=MicrosoftDNS,' } else { 'CN=MicrosoftDNS,CN=System,' }
    "DC=$($Hosted.ZoneName),$container$partition"
}

# Can $Identity (Sid, Groups) change a DNS node with this security ($Entries from ReadDnsNodeSecurity)?
function Test-AuditDnsNodeWritable($Entries, $Identity) {
    $mine = @(@($Identity.Sid) + @($Identity.Groups) + @('S-1-1-0', 'S-1-5-11') | Where-Object { $_ })
    $owner = @($Entries | Where-Object Rule -eq 'Owner' | Select-Object -First 1)
    if ($owner.Count -and $owner[0].Sid -in $mine) { return $true }
    foreach ($entry in @($Entries | Where-Object { $_.Rule -eq 'AccessAllowed' -and $_.Sid -in $mine })) {
        if ([string]$entry.Rights -match 'GenericAll|GenericWrite|WriteProperty') { return $true }
    }
    $false
}

# Why the DNS data of a lease is not what DHCP would write. $Node: the zone records at the owner name; $Security: ACL entries or $null.
function Get-AuditDhcpReasons($Lease, $Data, [string]$ZoneUpdate, [string]$RecordType, $Node, $Security, [string]$SecurityError) {
    $reasons = @()
    if ($ZoneUpdate -eq 'None') { $reasons += 'The zone does not accept dynamic updates.' }
    if ($Lease.DynamicUpdates -eq 'Never') { $reasons += 'DHCP does not update DNS for this scope.' }
    elseif ($Lease.DynamicUpdates -eq 'OnClientRequest' -and $RecordType -eq 'A') {
        $reasons += 'DHCP registers the A record only for old clients; a Windows client registers its own A record (check the client: ipconfig /registerdns).'
    }
    $records = @($Node | Where-Object { [string]$_.RecordType -eq $RecordType })
    $dynamic = @($records | Where-Object Timestamp)
    if ($dynamic.Count -and -not @($dynamic | Where-Object { $_.Timestamp -gt [datetime]::Now.AddDays(-14) }).Count) {
        $reasons += "Last refresh of the record: $(Format-AuditEventTime (@($dynamic | Sort-Object Timestamp -Descending)[0].Timestamp))"
        $reasons += 'The record is stale: nobody updates it; scavenging (if on) will remove it.'
    }
    if ($RecordType -eq 'A' -and $records.Count -and @($records | Where-Object Timestamp).Count) {
        $reasons += 'The name has other dynamic addresses: the host may have another adapter or VPN that registers itself, or it moved to another network and the old record was not removed.'
    }
    if (@($records | Where-Object { -not $_.Timestamp }).Count) { $reasons += 'The record is static: it is not aged, and the dynamic update needs write rights on it.' }
    if ($Lease.NameProtection -and -not @($Node | Where-Object { [string]$_.RecordType -eq 'DHCID' }).Count -and $records.Count) {
        $reasons += 'Name protection is on, but the name has no DHCID: DHCP does not take over a name registered by someone else.'
    }
    elseif ($Lease.NameProtection -and @($Node | Where-Object { [string]$_.RecordType -eq 'DHCID' }).Count) {
        $reasons += 'Name protection is on and the name has a DHCID: if it belongs to another client, DHCP refuses the update.'
    }
    if ($Security) {
        $owner = @($Security | Where-Object Rule -eq 'Owner' | Select-Object -First 1)
        if ($owner.Count) { $reasons += "Owner of the DNS node: $($owner[0].Account)" }
        if ($Data.Identity -and $Data.Identity.Sid) {
            $reasons += "DHCP updates as: $($Data.Identity.Name)"
            $reasons += if (Test-AuditDnsNodeWritable $Security $Data.Identity) { 'DHCP may change this node.' } else { 'DHCP has no write right on this node: a secure dynamic update is refused.' }
        }
    }
    elseif ($SecurityError) { $reasons += "Node security could not be read: $SecurityError" }
    if (-not $reasons.Count) { $reasons += 'No cause found in the DHCP and zone settings: check the DHCP server log (DhcpSrvLog, event 31) and the client.' }
    $reasons
}

function Write-AuditDhcpLeases([string]$ZoneName, [string]$Source, $ZoneRecords, $Hosted, [int]$DetailLimit = 40) {
    $zone = $ZoneName.TrimEnd('.').ToLowerInvariant()
    $reverse = $zone -like '*.in-addr.arpa'
    if ($zone -like '*.ip6.arpa') { return }
    try { $servers = @(Get-AuditDhcpServerNames $Source) }
    catch { New-DnsAuditFinding 'Not verified' 'DHCP servers could not be found' $ZoneName $_.Exception.Message; return }
    if (-not $servers.Count) { return }
    $directory = if ($AuditDirectoryServer) { $AuditDirectoryServer } else { $Source }
    $nodes = @{}
    foreach ($record in @($ZoneRecords)) {
        $owner = ([string]$record.HostName).ToLowerInvariant()
        if (-not $nodes.ContainsKey($owner)) { $nodes[$owner] = @() }
        $nodes[$owner] += $record
    }
    $zoneDn = if ($Hosted.IsDsIntegrated) { Get-AuditZoneDn $Hosted } else { '' }
    $counts = @{ Leases = 0; Match = 0; Missing = 0; Differs = 0 }
    $detailed = 0
    $problems = @()
    foreach ($server in $servers) {
        $data = Get-AuditDhcpData $server $directory
        # A server that cannot be read is reported once, in the server summary.
        if ($data.Error) { continue }
        foreach ($lease in $data.Leases) {
            if ($reverse) {
                $octets = $lease.Ip.Split('.')
                $ptrName = "$($octets[3]).$($octets[2]).$($octets[1]).$($octets[0]).in-addr.arpa"
                if (-not $ptrName.EndsWith(".$zone")) { continue }
                $owner = $ptrName.Substring(0, $ptrName.Length - $zone.Length - 1)
                $type = 'PTR'
                $expected = $lease.Name
                $values = @($nodes[$owner] | Where-Object { [string]$_.RecordType -eq 'PTR' } | ForEach-Object { ([string]$_.RecordData.PtrDomainName).TrimEnd('.').ToLowerInvariant() })
            }
            else {
                if ($lease.Name -ne $zone -and -not $lease.Name.EndsWith(".$zone")) { continue }
                $owner = if ($lease.Name -eq $zone) { '@' } else { $lease.Name.Substring(0, $lease.Name.Length - $zone.Length - 1) }
                # A name in a child zone hosted separately is checked there.
                if ($owner.Contains('.') -and -not $nodes.ContainsKey($owner)) { continue }
                $type = 'A'
                $expected = $lease.Ip
                $values = @($nodes[$owner] | Where-Object { [string]$_.RecordType -eq 'A' } | ForEach-Object { [string]$_.RecordData.IPv4Address })
            }
            $counts.Leases++
            if ($expected -in $values) { $counts.Match++; continue }
            $state = if ($values.Count) { 'Differs' } else { 'Missing' }
            $counts[$state]++
            $problems += [pscustomobject]@{ Lease = $lease; Data = $data; Server = $server; Owner = $owner; Type = $type; Expected = $expected; Values = $values; State = $state }
        }
    }
    # Wrong data first: a missing record is often a client that registers itself.
    foreach ($problem in @($problems | Sort-Object @{ Expression = { $_.State -ne 'Differs' } }, @{ Expression = { $_.Lease.Name } })) {
        if ($detailed -ge $DetailLimit) { break }
        $detailed++
        $lease = $problem.Lease; $data = $problem.Data; $server = $problem.Server; $owner = $problem.Owner; $type = $problem.Type
        $expected = $problem.Expected; $values = $problem.Values; $state = $problem.State
            $security = $null
            $securityError = ''
            if ($zoneDn -and $nodes.ContainsKey($owner)) {
                try { $security = @([SplitDns.AdReplication]::ReadDnsNodeSecurity($Source, $zoneDn, $owner, $Credential)) }
                catch { $securityError = $(if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }) }
            }
            $reasons = @(Get-AuditDhcpReasons $lease $data ([string]$Hosted.DynamicUpdate) $type $nodes[$owner] $security $securityError)
            $label = if ($reverse) { "$($lease.Ip) (PTR)" } else { "$($lease.Name) (A)" }
            $lines = @("DHCP server: $server", "Scope: $($lease.ScopeId)", "Lease: $($lease.Name) = $($lease.Ip) ($($lease.State)$(if ($lease.Expiry) { ", until $(Format-AuditEventTime $lease.Expiry)" }))",
                "Client ID: $($lease.ClientId)", "Expected $type`: $expected", "In the zone: $(if ($values.Count) { $values -join ', ' } else { 'no record' })")
            $stamps = @($nodes[$owner] | Where-Object { [string]$_.RecordType -eq $type } | ForEach-Object { if ($_.Timestamp) { Format-AuditEventTime $_.Timestamp } else { 'static' } })
            if ($stamps.Count) { $lines += "Record time stamps: $($stamps -join ', ')" }
            $lines = @($lines + 'Possible causes:') +
                @($reasons | ForEach-Object { "  $_" })
            if ($state -eq 'Differs') { New-DnsAuditFinding 'Warning' 'DNS record does not match the DHCP lease' $label ($lines -join "`n") }
            else { New-DnsAuditFinding 'Review' 'DHCP lease has no DNS record' $label ($lines -join "`n") }
    }
    if ($counts.Leases) {
        $text = "Leases with a name in the zone: $($counts.Leases)`nMatch: $($counts.Match)`nNo record: $($counts.Missing)`nOther data: $($counts.Differs)"
        if ($counts.Missing + $counts.Differs -gt $detailed) { $text += "`nShown with causes: $detailed (the first ones)" }
        New-DnsAuditFinding 'Information' 'DHCP leases and DNS records' $ZoneName $text
    }
}

# Server summary: how the DHCP servers update DNS.
function Write-AuditDhcpServerSettings([string]$Source) {
    try { $servers = @(Get-AuditDhcpServerNames $Source) }
    catch { New-DnsAuditFinding 'Not verified' 'DHCP servers could not be found' $Source $_.Exception.Message; return }
    $directory = if ($AuditDirectoryServer) { $AuditDirectoryServer } else { $Source }
    foreach ($server in $servers) {
        $data = Get-AuditDhcpData $server $directory
        if ($data.Error) { New-DnsAuditFinding 'Not verified' 'DHCP server could not be read' $server $data.Error; continue }
        $proxy = @($data.Identity.Groups | Where-Object { $_ } | ForEach-Object { try { (New-Object Security.Principal.SecurityIdentifier $_).Translate([Security.Principal.NTAccount]).Value } catch { } } | Where-Object { $_ -like '*\DnsUpdateProxy' })
        $lines = @("Dynamic updates: $($data.Settings.DynamicUpdates)", "Delete records when the lease expires: $($data.Settings.DeleteOnExpiry)",
            "Update records of old clients: $($data.Settings.OlderClients)", "Name protection (DHCID): $($data.Settings.NameProtection)",
            "DNS updates as: $(if ($data.Identity.Name) { $data.Identity.Name } else { $data.Identity.Error })", "Member of DnsUpdateProxy: $(if ($proxy.Count) { 'Yes' } else { 'No' })",
            "Scopes: $(@($data.Scopes).Count)", "Active leases with a name: $(@($data.Leases).Count)")
        if (-not $data.CredentialUser -and $data.IsController) {
            New-DnsAuditFinding 'Warning' 'DHCP on a domain controller updates DNS as the DC itself' $server (($lines + @(
                'Records DHCP creates belong to the DC computer account, which may change any DNS record of AD (also of other DCs).',
                'Set a dedicated account: Set-DhcpServerDnsCredential, and keep DHCP out of DnsUpdateProxy.')) -join "`n")
        }
        elseif ($proxy.Count) {
            New-DnsAuditFinding 'Review' 'DHCP server is in DnsUpdateProxy' $server (($lines + 'Records it creates have no owner: the first computer that updates the name takes it over.') -join "`n")
        }
        else { New-DnsAuditFinding 'Information' 'How DHCP updates DNS' $server ($lines -join "`n") }
    }
}
# ---- Split DNS answers from branches: a script made from the baseline runs on branch computers, its files come back to one report ----

# Functions the generated branch script needs: $Start and everything they call, from the loaded audit code.
function Get-AuditFunctionClosure([string[]]$Start) {
    $known = @{}
    $queue = New-Object System.Collections.Queue
    foreach ($name in $Start) { $queue.Enqueue($name) }
    while ($queue.Count) {
        $name = [string]$queue.Dequeue()
        if ($known.ContainsKey($name)) { continue }
        $command = Get-Command -Name $name -CommandType Function -ErrorAction SilentlyContinue
        if (-not $command) { continue }
        $known[$name] = $command.ScriptBlock
        foreach ($call in $command.ScriptBlock.Ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true)) {
            $called = $call.GetCommandName()
            if ($called -and -not $known.ContainsKey($called)) { $queue.Enqueue($called) }
        }
    }
    $known
}

# PowerShell source of a script variable value (hashtable, array, string, number, bool).
function ConvertTo-AuditPsLiteral($Value) {
    if ($null -eq $Value) { return '$null' }
    if ($Value -is [bool]) { return $(if ($Value) { '$true' } else { '$false' }) }
    if ($Value -is [int] -or $Value -is [long]) { return [string]$Value }
    if ($Value -is [string]) { return "'" + $Value.Replace("'", "''") + "'" }
    if ($Value -is [Collections.IDictionary]) {
        return '@{ ' + ((@($Value.Keys) | ForEach-Object { "$(ConvertTo-AuditPsLiteral $_) = $(ConvertTo-AuditPsLiteral $Value[$_])" }) -join '; ') + ' }'
    }
    if ($Value -is [Collections.IEnumerable]) { return '@(' + ((@($Value) | ForEach-Object { ConvertTo-AuditPsLiteral $_ }) -join ', ') + ')' }
    throw "Cannot write a value of type $($Value.GetType().FullName) into the branch script."
}

# Text of the standalone script for branch computers: the queries of $Baseline and the DNS client of the audit.
function New-AuditBranchScript($Baseline, [string]$BaselinePath) {
    $functions = Get-AuditFunctionClosure @('Invoke-AuditBaselineEntry', 'Get-AuditLocalAddresses', 'Get-AuditBranchSource')
    # Only the constants of the audit code are copied, not the parameters and run state of the console.
    $constants = @{}
    foreach ($match in [regex]::Matches([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'DnsAudit.ps1')), '(?m)^\$script:(Audit\w+)\s*=')) { $constants[$match.Groups[1].Value] = $true }
    $used = @{}
    foreach ($block in $functions.Values) {
        foreach ($match in [regex]::Matches($block.ToString(), '\$(?:script:)?(Audit\w+)')) { if ($constants.ContainsKey($match.Groups[1].Value)) { $used[$match.Groups[1].Value] = $true } }
    }
    $lines = @('# DNS answers from a branch computer: repeats the queries of a Split DNS audit baseline from here.',
        '# Read-only: it only sends DNS queries. Made by the Split DNS snap-in; needs Windows 8 / Server 2012 or later.',
        "# Baseline: $(Split-Path -Leaf $BaselinePath), saved $($Baseline.Created) on $($Baseline.Computer), $(@($Baseline.Entries).Count) queries.",
        '# Run: powershell -ExecutionPolicy Bypass -File <this file> [-OutFile <result.json>]',
        'param([string]$OutFile)', '$AuditRunId = ''''', '$Zone = ''''')
    foreach ($name in @($used.Keys | Sort-Object)) {
        $value = Get-Variable -Name $name -Scope Script -ValueOnly -ErrorAction SilentlyContinue
        $lines += "`$script:$name = $(ConvertTo-AuditPsLiteral $value)"
    }
    foreach ($name in @($functions.Keys | Sort-Object)) { $lines += "function $name {$($functions[$name].ToString())}" }
    $json = ConvertTo-Json -InputObject @(@($Baseline.Entries) | Select-Object Method, Server, Name, Type, Recurse, Zone) -Compress -Depth 3
    # Windows PowerShell 5.1 returns a JSON array as one object: ForEach-Object unrolls it.
    $lines += @('$entries = @(@''', $json, '''@ | ConvertFrom-Json | ForEach-Object { $_ })')
    $lines += @'
$site = ''
try { $site = ([string](& nltest /dsgetsite 2>$null | Select-Object -First 1)).Trim(); if ($LASTEXITCODE -ne 0) { $site = '' } } catch { $site = '' }
$answers = New-Object System.Collections.ArrayList
$sources = @{}
$index = 0
foreach ($entry in $entries) {
    $index++
    Write-Progress -Activity 'DNS answers from this branch' -Status "$index of $($entries.Count): $($entry.Name) $($entry.Type) at $($entry.Server)" -PercentComplete ($index * 100 / [Math]::Max(1, $entries.Count))
    $answer = Invoke-AuditBaselineEntry $entry
    if (-not $sources.ContainsKey([string]$entry.Server)) { $sources[[string]$entry.Server] = Get-AuditBranchSource $entry.Server }
    [void]$answers.Add([pscustomobject]@{ Method = $entry.Method; Server = $entry.Server; Name = $entry.Name; Type = $entry.Type; Recurse = $entry.Recurse; Zone = $entry.Zone
        Code = [string]$answer.Code; Data = [string]$answer.Data; Ttl = [string]$answer.Ttl; Source = $sources[[string]$entry.Server] })
}
Write-Progress -Activity 'DNS answers from this branch' -Completed
$result = [pscustomobject]@{ Version = 1; Kind = 'BranchAnswers'; Created = [datetime]::Now.ToString('yyyy-MM-dd HH:mm:ss'); Computer = $env:COMPUTERNAME; Site = $site
    Addresses = @(Get-AuditLocalAddresses); Answers = @($answers) }
if (-not $OutFile) { $OutFile = Join-Path $env:TEMP ("SplitDnsBranch-$env:COMPUTERNAME-" + (Get-Date -Format 'yyyyMMdd-HHmm') + '.json') }
[IO.File]::WriteAllText($OutFile, ($result | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $false))
$failed = @($answers | Where-Object { $_.Code -notin @('NOERROR', 'NXDOMAIN') }).Count
Write-Host "Queries: $($answers.Count), without an answer or with an error: $failed"
Write-Host "Result saved: $OutFile"
Write-Host 'Send this file to the DNS administrator: it is loaded in the audit window of the snap-in (Load branch answers).'
'@ -split "`r?`n"
    ($lines -join "`r`n") + "`r`n"
}

# The address this computer uses towards a server: the one the Split DNS policies see.
function Get-AuditBranchSource([string]$Server) {
    $socket = $null
    try {
        $address = [ipaddress]$Server
        $socket = New-Object Net.Sockets.Socket($address.AddressFamily, [Net.Sockets.SocketType]::Dgram, [Net.Sockets.ProtocolType]::Udp)
        $socket.Connect($address, 53)
        $socket.LocalEndPoint.Address.ToString()
    }
    catch { '' }
    finally { if ($socket) { $socket.Close() } }
}

function Save-AuditBranchScript([string]$BaselinePath, [string]$ScriptPath) {
    $Zone = ''
    try {
        $baseline = Read-AuditBaseline $BaselinePath
        $text = New-AuditBranchScript $baseline $BaselinePath
        $errors = $null
        [void][Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errors)
        if ($errors.Count) { throw "The branch script could not be built: $($errors[0].Message)" }
        # UTF-8 with BOM: Windows PowerShell 5.1 reads non-ASCII names correctly only with it.
        [IO.File]::WriteAllText($ScriptPath, $text, (New-Object Text.UTF8Encoding $true))
    }
    catch { New-DnsAuditFinding 'Not verified' 'Branch script' $ScriptPath $_.Exception.Message; return }
    New-DnsAuditFinding 'Information' 'Branch script created' $ScriptPath ("Queries: $(@($baseline.Entries).Count)`nScript: $ScriptPath`n" +
        'Run it on a computer in each branch and load the result files in this window.')
}

# Values of an answer without record types. Dns method: "A 10.0.0.1; CNAME x"; Split method: "10.0.0.1, x".
function Get-AuditAnswerValues([string]$Data, [string]$Method) {
    $items = if ($Method -eq 'Split') { $Data -split ', ' } else { @($Data -split '; ' | ForEach-Object { $_ -replace '^[A-Z0-9]+ ', '' }) }
    @($items | Where-Object { $_ } | ForEach-Object { ([string]$_).TrimEnd('.').ToLowerInvariant() } | Sort-Object -Unique)
}

# What the Split DNS policies of the zone give to $Address. $null: the name is not in the zone.
function Get-AuditPolicyAnswer($Context, $ScopeRecords, [string]$ZoneName, [string]$Name, [string]$Type, [string]$Address) {
    if (-not $Context -or -not $Address -or -not $ZoneName -or $Type -notin @('A', 'AAAA', 'CNAME')) { return $null }
    $relative = if ($Name -eq $ZoneName) { '@' } elseif ($Name.EndsWith(".$ZoneName")) { $Name.Substring(0, $Name.Length - $ZoneName.Length - 1) } else { return $null }
    $decision = Get-AuditScopeFor $Context $ZoneName $Name $Type $Address
    if ($decision.Action -eq 'Deny') { return [pscustomobject]@{ Code = 'REFUSED'; Values = @(); Policy = $decision.Policy; Scopes = '' } }
    if ($decision.Action -eq 'Ignore') { return [pscustomobject]@{ Code = 'TIMEOUT'; Values = @(); Policy = $decision.Policy; Scopes = '' } }
    $values = @(foreach ($scope in @($decision.Scopes)) {
        foreach ($record in @($ScopeRecords[$scope] | Where-Object { ([string]$_.HostName).ToLowerInvariant() -eq $relative -and [string]$_.RecordType -in @($Type, 'CNAME') })) {
            (Get-AuditRecordText $record).TrimEnd('.').ToLowerInvariant()
        }
    })
    [pscustomobject]@{ Code = 'NOERROR'; Values = @($values | Where-Object { $_ } | Sort-Object -Unique); Policy = $decision.Policy; ScopeCount = @($decision.Scopes).Count
        Scopes = (@($decision.Scopes | ForEach-Object { Format-AuditScopeName $_ $ZoneName }) -join ', ') }
}

# Does the branch answer match what the policies give? No expected values: an empty answer (NOERROR without data or NXDOMAIN).
# One scope: every record of it is in the answer (the server may add the target of a CNAME). Several scopes (weights): the server
# answers from one of them, so a part of the union is enough.
function Test-AuditPolicyAnswer($Expected, $Answer) {
    if ($Expected.Code -in @('REFUSED', 'TIMEOUT')) { return [string]$Answer.Code -eq $Expected.Code }
    $values = @(Get-AuditAnswerValues $Answer.Data $Answer.Method)
    if (-not @($Expected.Values).Count) { return [string]$Answer.Code -in @('NOERROR', 'NXDOMAIN') -and -not $values.Count }
    if ([string]$Answer.Code -ne 'NOERROR' -or -not $values.Count) { return $false }
    if ($Expected.ScopeCount -gt 1) { return [bool]@($values | Where-Object { $_ -in @($Expected.Values) }).Count }
    -not @($Expected.Values | Where-Object { $_ -notin $values }).Count
}

# $Branches: result files read; $Policy: zone -> @{ Context; Records } of the connected server, whose addresses are $PolicyServers:
# policies belong to one server, so only the queries sent to it are checked against them.
function Get-AuditBranchFindings($Baseline, $Branches, $Policy, $PolicyServers) {
    $Zone = ''
    $rows = @()
    $center = @{}
    foreach ($entry in @($Baseline.Entries)) { $center["$($entry.Method)|$($entry.Server)|$($entry.Name)|$($entry.Type)|$($entry.Recurse)"] = $entry }
    foreach ($branch in @($Branches)) {
        $where = "$($branch.Computer)$(if ($branch.Site) { " / $($branch.Site)" })"
        $counts = [ordered]@{ Same = 0; ByPolicy = 0; AgainstPolicy = 0; Fails = 0; Differs = 0; NotInBaseline = 0 }
        foreach ($answer in @($branch.Answers)) {
            $base = $center["$($answer.Method)|$($answer.Server)|$($answer.Name)|$($answer.Type)|$($answer.Recurse)"]
            if (-not $base) { $counts.NotInBaseline++; continue }
            $query = "$($answer.Name) $($answer.Type) at $($answer.Server)"
            $Zone = [string]$answer.Zone
            $lines = @("Branch: $where", "Branch address: $(if ($answer.Source) { $answer.Source } else { 'unknown' })", "Query: $query",
                "In the center: $(Format-AuditBaselineAnswer $base)", "At the branch: $(Format-AuditBaselineAnswer $answer)")
            $zonePolicy = if ($Zone -and $Policy -and $Policy.ContainsKey($Zone)) { $Policy[$Zone] } else { $null }
            $expected = if ($zonePolicy -and -not $answer.Recurse -and [string]$answer.Server -in @($PolicyServers)) { Get-AuditPolicyAnswer $zonePolicy.Context $zonePolicy.Records $Zone $answer.Name $answer.Type ([string]$answer.Source) } else { $null }
            $sameAsCenter = (Compare-AuditBaselineAnswer $base $answer) -in @('Same', 'TtlOnly')
            if ($expected) {
                if (Test-AuditPolicyAnswer $expected $answer) { if ($sameAsCenter) { $counts.Same++ } else { $counts.ByPolicy++ }; continue }
                if ($answer.Code -notin @('NOERROR', 'NXDOMAIN', 'REFUSED') -and $expected.Code -ne 'TIMEOUT') {
                    $counts.Fails++
                    $rows += New-DnsAuditFinding 'Warning' 'Branch: query fails' "$query · $($branch.Computer)" (($lines + 'The branch gets no answer from this server: check the route and the firewall from the branch.') -join "`n")
                    continue
                }
                $counts.AgainstPolicy++
                $rows += New-DnsAuditFinding 'Warning' 'Branch: answer does not match the Split DNS policies' "$query · $($branch.Computer)" (($lines +
                    "Expected by the policies: $($expected.Code)$(if ($expected.Values.Count) { ', ' + ($expected.Values -join ', ') })" +
                    "Policy: $(if ($expected.Policy) { $expected.Policy } else { 'none, default scope' })" + "Scopes: $($expected.Scopes)") -join "`n")
                continue
            }
            if ($sameAsCenter) { $counts.Same++; continue }
            if ($answer.Code -notin @('NOERROR', 'NXDOMAIN')) {
                $counts.Fails++
                $rows += New-DnsAuditFinding 'Warning' 'Branch: query fails' "$query · $($branch.Computer)" (($lines + 'The branch gets no answer from this server: check the route and the firewall from the branch.') -join "`n")
                continue
            }
            $counts.Differs++
            $rows += New-DnsAuditFinding 'Review' 'Branch: answer differs from the center' "$query · $($branch.Computer)" (($lines +
                $(if ($answer.Recurse) { 'The answer came through a resolver: it may be cached or chosen by the address of the branch.' } else { 'No Split DNS policy of the zone explains the difference.' })) -join "`n")
        }
        $Zone = ''
        $severity = if ($counts.Fails -or $counts.AgainstPolicy) { 'Warning' } elseif ($counts.Differs) { 'Review' } else { 'Information' }
        $text = "Computer: $($branch.Computer)`nSite: $(if ($branch.Site) { $branch.Site } else { 'unknown' })`nAddresses: $(@($branch.Addresses) -join ', ')`n" +
            "Collected: $($branch.Created)`nCenter baseline: $($Baseline.Computer), $($Baseline.Created)`nQueries: $(@($branch.Answers).Count)`nSame as the center: $($counts.Same)`n" +
            "Other answer, as the policies give: $($counts.ByPolicy)`nAgainst the policies: $($counts.AgainstPolicy)`n" +
            "Fail at the branch: $($counts.Fails)`nOther answer without a policy: $($counts.Differs)"
        if ($counts.NotInBaseline) { $text += "`nNot in this baseline: $($counts.NotInBaseline)" }
        $rows += New-DnsAuditFinding $severity 'Branch answers' $where $text
    }
    $rows
}

# $Files: result files separated by |. Policies are read from the connected server for the zones of the answers.
function Write-AuditBranchImport([string]$BaselinePath, [string]$Files) {
    $Zone = ''
    try { $baseline = Read-AuditBaseline $BaselinePath }
    catch { New-DnsAuditFinding 'Not verified' 'Branch answers' $BaselinePath $_.Exception.Message; return }
    $branches = @()
    foreach ($file in @($Files -split '\|' | Where-Object { $_ })) {
        try {
            $branch = [IO.File]::ReadAllText($file) | ConvertFrom-Json
            if ($branch.Kind -ne 'BranchAnswers') { throw 'Not a file of branch answers.' }
            $branches += $branch
        }
        catch { New-DnsAuditFinding 'Not verified' 'Branch answers' $file $_.Exception.Message }
    }
    $policy = @{}
    $server = if ($Computer) { $Computer } else { $env:COMPUTERNAME }
    $servers = @(try { [Net.Dns]::GetHostAddresses($server) | ForEach-Object { $_.ToString() } } catch { }) + @($server)
    foreach ($zoneName in @($branches | ForEach-Object { @($_.Answers) } | Where-Object { $_.Zone -and -not $_.Recurse } | ForEach-Object { [string]$_.Zone } | Sort-Object -Unique)) {
        try {
            $Zone = $zoneName
            $context = Get-AuditPolicyContext $zoneName
            if (-not $context -or -not @($context.Policies).Count) { continue }
            $serverArgs = Get-AuditServerArgs
            $defaults = @(Get-DnsServerResourceRecord @serverArgs -ZoneName $zoneName -ErrorAction Stop)
            $policy[$zoneName] = @{ Context = $context; Records = (Get-AuditScopeRecords $zoneName $defaults) }
        }
        catch { New-DnsAuditFinding 'Not verified' 'Split DNS policies could not be read' $zoneName $_.Exception.Message }
    }
    Get-AuditBranchFindings $baseline $branches $policy $servers
}

# ---- Defaults for the audit dialog: what the server is and values the dialog can fill in itself ----------------------
# Role: 'Internal (AD)' when the server is a DC with AD-integrated DNS, 'Public' when it has public addresses or recursion is
# disabled (a server behind NAT, like ns1, has recursion off), else 'Internal'. Read from the server only: the dialog runs this
# when it opens, before the user has allowed any query to public DNS.
function Get-AuditDefaults($Target) {
    $serverArgs = Get-AuditServerArgs
    $source = if ($Computer) { $Computer.TrimEnd('.') } else { $env:COMPUTERNAME }
    $reasons = @()
    $setting = try { Get-DnsServerSetting @serverArgs -All -WarningAction SilentlyContinue -ErrorAction Stop } catch { $null }
    $zones = @(Get-DnsServerZone @serverArgs -ErrorAction SilentlyContinue | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' })
    $adZones = @($zones | Where-Object IsDsIntegrated)
    $ad = [bool]($setting -and $setting.DsAvailable) -or $adZones.Count -gt 0
    if ($ad) { $reasons += "AD-integrated zones: $($adZones.Count)" }
    $addresses = @(if ($setting) { @($setting.ListeningIPAddress) + @($setting.AllIPAddress) | ForEach-Object { [string]$_ } | Where-Object { $_ } | Sort-Object -Unique })
    $publicAddresses = @($addresses | Where-Object { Test-AuditPublicAddress $_ })
    if ($publicAddresses.Count) { $reasons += "Public addresses: $($publicAddresses -join ', ')" }
    $recursion = try { (Get-DnsServerRecursion @serverArgs -ErrorAction Stop).Enable } catch { $null }
    if ($recursion -eq $false) { $reasons += 'Recursion is disabled' }
    $role = if ($ad) { 'Internal (AD)' } elseif ($publicAddresses.Count -or $recursion -eq $false) { 'Public' } else { 'Internal' }
    # Another DC as the AD inventory source; the zones' transfer partners as servers to compare (DCs are compared by AD).
    $directory = ''
    $controllers = @()
    if ($ad) {
        try {
            $controllers = @([SplitDns.AdReplication]::ReadForestControllers($source, $Credential) | ForEach-Object { ([string]$_).TrimEnd('.').ToLowerInvariant() })
            $self = $source.ToLowerInvariant().Split('.')[0]
            # a writable DC other than this one, preferring the same name prefix (site1-dc01 -> site1-dc02)
            $others = @($controllers | Where-Object { $_.Split('.')[0] -ne $self -and $_ -notmatch 'rodc' } | Sort-Object)
            $prefix = if ($self -match '^([a-z0-9]+)-') { $Matches[1] + '-' } else { '' }
            $directory = @(@($others | Where-Object { $prefix -and $_.StartsWith($prefix) }) + $others)[0]
            if ($directory) { $reasons += "Second DC for the AD inventory: $directory" }
        }
        catch { $reasons += "Domain controllers could not be read: $($_.Exception.Message)" }
    }
    # Partners of file-backed zones as names (servers are compared by name); DCs are compared through AD anyway.
    $partnerAddresses = @($zones | Where-Object { -not $_.IsDsIntegrated } | ForEach-Object { @($_.SecondaryServers) + @($_.MasterServers) + @($_.NotifyServers) } |
        ForEach-Object { [string]$_ } | Where-Object { $_ -and $_ -notin $addresses } | Sort-Object -Unique)
    $unnamed = @()
    $partners = @(foreach ($address in $partnerAddresses) {
        $name = try { ([Net.Dns]::GetHostEntry($address).HostName).TrimEnd('.').ToLowerInvariant() } catch { '' }
        if (-not $name -or $name -eq $address) { $unnamed += $address; continue }
        if ($name -in $controllers -or @($controllers | Where-Object { $_.Split('.')[0] -eq $name.Split('.')[0] }).Count) { continue }
        $name
    })
    $partners = @($partners | Sort-Object -Unique)
    if ($partners.Count) { $reasons += "Zone transfer partners: $($partners -join ', ')" }
    if ($unnamed.Count) { $reasons += "Zone transfer partners without a DNS name (not compared): $($unnamed -join ', ')" }
    [pscustomobject]@{
        Role = $role; RoleReasons = ($reasons -join "`n"); Ad = $ad
        DirectoryServer = [string]$directory; CompareServers = ($partners -join ', ')
    }
}

# ---- Presentation of findings: a short conclusion for the row, coverage and where a double-click leads ----------------
# Conclusion is an English template with {0}, {1}...; ConclusionArgs are its values joined by "|". The dialog translates the
# template and fills it in. The values come from "Label: value" lines of the details, so the details stay the evidence.

function Get-AuditDetailValue([string]$Details, [string]$Label) {
    foreach ($line in ([string]$Details -split "`r?`n")) {
        if ($line.StartsWith("${Label}: ", [StringComparison]::Ordinal)) { return $line.Substring($Label.Length + 2).Trim() }
    }
    ''
}

# Templates by check: the conclusion and the detail labels that fill it ('@Object' is the Object column).
$script:AuditConclusions = @{
    'Policy is missing on a server' = @('Policy {0} is missing on {1}: clients of its networks that ask this server get the answer of the default scope.', 'Policy', 'Server')
    'Zone scope is missing on a server' = @('Zone scope {0} is missing on {1}: policies that send clients to it fail on this server.', 'Zone scope', 'Server')
    'Server returned an error to a Split DNS query' = @('{0} returns SERVFAIL for {1}: the server fails, not the policy.', 'Server', '@Object')
    'Policy refers to a missing client subnet' = @('Policy {0} never matches: client subnet {1} does not exist.', 'Policy', 'Client subnet')
    'Policy refers to a missing zone scope' = @('Policy {0} sends clients to zone scope {1}, which does not exist.', 'Policy', 'Zone scope')
    'Policy refers to a missing recursion scope' = @('Policy {0} uses recursion scope {1}, which does not exist.', 'Policy', 'Recursion scope')
    'Policy never applies: an earlier policy takes all its queries' = @('Policy {0} never applies: an earlier policy takes all its queries.', '@Object')
    'Answer through the resolver differs from the authoritative one' = @('{0} gives another answer for {1} than the authoritative server.', 'Server', 'Query')
    'Internet answer differs from the internal one' = @('The internet gets another answer for {0} than internal clients.', 'Query')
    'Resolver answers from its own copy of the zone differently' = @('{0} holds its own copy of the zone and answers {1} differently.', 'Server', 'Query')
    'Resolver cache holds an old answer' = @('{0} still returns an old answer for {1} from its cache.', 'Server', 'Query')
    'Policy evaluates the address of the resolver' = @('The policy sees {0}, not the client: every client behind it gets the same answer for {1}.', 'Server', 'Query')
    'CNAME target does not exist' = @('Alias {0} points to a name that does not exist.', '@Object')
    'CNAME chain loops' = @('Alias {0} loops: clients get no address.', '@Object')
    'CNAME chain breaks only in one scope' = @('Alias {0} breaks in one zone scope: clients of that scope get no address.', '@Object')
}

# Checks that looked at part of what they should: counted apart from problems and from checks that did not run.
$script:AuditPartialChecks = @('Split DNS answer: only simulation', 'Split DNS control queries limited', 'Split DNS answer could not be predicted')

# Checks about one policy or zone scope of the connected server: a double-click opens it.
$script:AuditPolicyChecks = @('Policy refers to a missing client subnet', 'Policy refers to a missing zone scope', 'Policy refers to a missing recursion scope',
    'Policy never applies: an earlier policy takes all its queries', 'An earlier policy takes part of the queries of a later one')

function Set-AuditConclusion($Row, [string]$Template, [string[]]$Values) {
    $Row | Add-Member -NotePropertyName Conclusion -NotePropertyValue $Template -Force
    $Row | Add-Member -NotePropertyName ConclusionArgs -NotePropertyValue (($Values | ForEach-Object { ([string]$_) -replace '\|', '/' }) -join '|') -Force
}

# A Split DNS answer that differs from the policy: the hint lines in the details say why.
function Get-AuditSplitConclusion([string]$Details, [string]$Object) {
    $server = Get-AuditDetailValue $Details 'Server'
    $network = Get-AuditDetailValue $Details 'Network'
    $actual = Get-AuditDetailValue $Details 'Actual answer'
    $expected = Get-AuditDetailValue $Details 'Expected answer'
    $missing = Get-AuditDetailValue $Details 'Policy is not on this server'
    if ($missing) { return @('Policy {0} is missing on {1}: clients of {2} get {3} instead of {4}.', $missing, $server, $network, $actual, $expected) }
    $stale = Get-AuditDetailValue $Details 'Policy and zone scope on this server are the same, but not applied'
    if ($stale) { return @('{0} holds policy {1} but does not apply it: restart the DNS Server service on this server.', $server, ($stale -split ' -> ')[0]) }
    $disabled = Get-AuditDetailValue $Details 'Policy is disabled on this server'
    if ($disabled) { return @('Policy {0} is disabled on {1}: clients of {2} get {3}.', $disabled, $server, $network, $actual) }
    $other = Get-AuditDetailValue $Details 'Policy on this server sends clients to another scope'
    if ($other) { return @('Policy on {0} sends clients to another scope: {1}.', $server, $other) }
    $records = Get-AuditDetailValue $Details 'Zone scope on this server has other records'
    if ($records) { return @('Zone scope on {0} has other records: {1}; the policy expects {2}.', $server, $records, $expected) }
    @('{0} answers {1} for clients of {2}; the policy expects {3}.', $server, $actual, $network, $expected)
}

function Add-AuditPresentation($Row) {
    if (-not $Row -or -not $Row.PSObject.Properties['Check'] -or -not $Row.PSObject.Properties['Severity']) { return $Row }
    $check = [string]$Row.Check
    $details = [string]$Row.Details
    if ($check -eq 'Split DNS answer differs from the policy') {
        $values = @(Get-AuditSplitConclusion $details ([string]$Row.Object))
        Set-AuditConclusion $Row $values[0] @($values | Select-Object -Skip 1)
    }
    elseif ($script:AuditConclusions.ContainsKey($check)) {
        $template = $script:AuditConclusions[$check]
        $values = @($template | Select-Object -Skip 1 | ForEach-Object {
            if ($_ -eq '@Object') { [string]$Row.Object } else { Get-AuditDetailValue $details $_ } })
        # A template with an empty value reads wrong: then the row keeps only its check name.
        if (-not @($values | Where-Object { -not $_ }).Count) { Set-AuditConclusion $Row $template[0] $values }
    }
    if ($check -in $script:AuditPartialChecks) { $Row | Add-Member -NotePropertyName Coverage -NotePropertyValue 'Partial' -Force }
    if (-not $Row.PSObject.Properties['OpenPage'] -or -not $Row.OpenPage) {
        $source = ([string]$(if ($Computer) { $Computer } else { $env:COMPUTERNAME })).TrimEnd('.').Split('.')[0]
        if ($check -in $script:AuditPolicyChecks -and $Row.Zone) {
            $Row | Add-Member -NotePropertyMembers @{ OpenPage = 'Policies'; PolicyName = [string]$Row.Object } -Force
        }
        elseif ($check -in @('Split DNS answer differs from the policy', 'Server returned an error to a Split DNS query') -and $Row.Zone) {
            $server = (Get-AuditDetailValue $details 'Server').Split(' ')[0].TrimEnd('.').Split('.')[0]
            $policy = Get-AuditDetailValue $details 'Policy'
            if ($server -and $server -ne $source) { $Row | Add-Member -NotePropertyName OpenPage -NotePropertyValue 'Replication' -Force }
            elseif ($policy -and $policy -ne 'none (default scope)') {
                $Row | Add-Member -NotePropertyMembers @{ OpenPage = 'Policies'; PolicyName = $policy } -Force
            }
        }
        elseif ($check -like '*zone scope*' -and $Row.Zone -and -not $Row.RecordName) {
            $scope = Get-AuditDetailValue $details 'Zone scope'
            if ($scope) { $Row | Add-Member -NotePropertyMembers @{ OpenPage = 'Scopes'; ScopeName = $scope } -Force }
        }
    }
    $Row
}

# ---- Scenarios ------------------------------------------------------------------------------------------------------
# A scenario's summary row carries Conclusion (the most likely cause), Causes (every cause, most likely first: what to do
# next) and Confirmed (what was really seen, and from where): "template|value|value" lines that the dialog translates.
# A model of the answer is given only when every setting it needs was read: a refused read is not "no policies" or
# "no records", and a criterion that cannot be checked here is not a match or a miss.

function Add-AuditTemplateLines($Row, [string]$Property, $Lines) {
    $text = @($Lines | Where-Object { $_ } | ForEach-Object { (@($_) | ForEach-Object { ([string]$_) -replace '\|', '/' }) -join '|' }) -join "`n"
    $Row | Add-Member -NotePropertyName $Property -NotePropertyValue $text -Force
}

function Read-AuditList([scriptblock]$Read) {
    try { [pscustomobject]@{ Items = @(& $Read | Where-Object { $_ }); Error = '' } }
    catch {
        if (Test-AuditNotFound $_) { [pscustomobject]@{ Items = @(); Error = '' } }
        else { [pscustomobject]@{ Items = @(); Error = $_.Exception.Message } }
    }
}

# What the policies, client networks and zone scopes of a server give a client address. Problems lists the settings
# that could not be read; Modeled is false then, and also when a policy criterion cannot be checked here.
function Get-AuditAnswerModel([hashtable]$ServerArgs, [string]$ZoneName, [string]$Name, [string]$Type, [string]$Client) {
    $model = [pscustomobject]@{ Decision = $null; Expected = $null; Inside = @(); PolicyLines = @(); Problems = @(); Modeled = $false
        Policies = @(); Request = $null; Networks = @{} }
    $zoneRead = Read-AuditList { Get-DnsServerQueryResolutionPolicy @ServerArgs -ZoneName $ZoneName -ErrorAction Stop }
    $serverRead = Read-AuditList { Get-DnsServerQueryResolutionPolicy @ServerArgs -ErrorAction Stop }
    $networkRead = Read-AuditList { Get-DnsServerClientSubnet @ServerArgs -ErrorAction Stop }
    if ($zoneRead.Error) { $model.Problems += "Zone policies could not be read: $($zoneRead.Error)" }
    if ($serverRead.Error) { $model.Problems += "Server policies could not be read: $($serverRead.Error)" }
    if ($networkRead.Error) { $model.Problems += "Client networks could not be read: $($networkRead.Error)" }
    foreach ($network in $networkRead.Items) { $model.Networks[[string]$network.Name] = $network }
    $enabled = { param($p) $p.IsEnabled -ne $false -and [string]$p.IsEnabled -ne 'False' }
    $model.Policies = @(@($serverRead.Items | Where-Object { (& $enabled $_) -and [string]$_.AppliesOn -notmatch 'Recursion' } | Sort-Object ProcessingOrder) +
        @($zoneRead.Items | Where-Object { & $enabled $_ } | Sort-Object ProcessingOrder))
    $address = [ipaddress]$Client
    $clock = (Get-Date).TimeOfDay
    $model.Request = @{ Name = $Name; Type = $Type; Time = (New-TimeSpan -Hours $clock.Hours -Minutes $clock.Minutes); Address = $address; Transport = 'UDP'
        Protocol = $(if ($address.AddressFamily -eq 'InterNetwork') { 'IPv4' } else { 'IPv6' }) }
    $model.Inside = @($model.Networks.Keys | Sort-Object | Where-Object { (Test-DnsPolicyValue 'ClientSubnet' $_ $model.Request $model.Networks) -eq $true })
    foreach ($policy in $model.Policies) {
        $one = Get-AuditPolicyDecision @($policy) $model.Request $model.Networks $ZoneName
        $label = if ($one.State -eq 'Match') { 'Policy matches' } elseif ($one.State -eq 'Unknown') { 'Policy cannot be checked here' } else { 'Policy does not match' }
        $model.PolicyLines += "${label}: $($policy.Name) ($(if ($policy.Level) { $policy.Level } else { 'Zone' }), $($policy.ProcessingOrder))"
    }
    foreach ($policy in @(@($serverRead.Items) + @($zoneRead.Items) | Where-Object { -not (& $enabled $_) })) { $model.PolicyLines += "Policy is disabled: $($policy.Name)" }
    $model.Decision = Get-AuditPolicyDecision $model.Policies $model.Request $model.Networks $ZoneName
    $scopeData = Get-AuditScopeData $ServerArgs $ZoneName @(@($ZoneName) + @($model.Decision.Scopes)) $Name $Type
    $model.Problems += @($scopeData.Errors)
    $model.Expected = Get-AuditExpectedAnswer $model.Decision $scopeData.Data $scopeData.Cname
    $model.Modeled = -not $model.Problems.Count -and $model.Decision.State -ne 'Unknown'
    $model
}

function Get-AuditZoneForName($Target, [string]$Name) {
    @(Get-DnsServerZone @Target -ErrorAction Stop | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' -and
        ($Name -eq $_.ZoneName -or $Name.EndsWith(".$($_.ZoneName)", [StringComparison]::OrdinalIgnoreCase)) } |
        Sort-Object { $_.ZoneName.Length } -Descending | Select-Object -First 1)
}

$script:AuditNotAppliedCause = '{0} holds policy {1} and its zone scope as expected, but answers otherwise. The service may not have loaded the scope after AD replication: ask again, and restart the DNS Server service only if the answer stays wrong.'

# ---- Scenario: why do two DNS servers answer differently? ------------------------------------------------------------
# Both servers are asked from this computer without recursion; each server's own zone copy (SOA serial), policies,
# client networks and zone scopes say what it should answer this computer. The causes are named in order of weight.

function Get-AuditServerView([string]$Server, [hashtable]$ServerArgs, [string]$ZoneName, [string]$Name, [string]$Type) {
    $view = [pscustomobject]@{ Server = $Server; Address = ''; Local = ''; Serial = ''; Decision = $null; Expected = $null; Actual = $null
        Verdict = ''; Hint = @(); Error = ''; Unknown = $false }
    $view.Address = @(try { [Net.Dns]::GetHostAddresses($Server) | Sort-Object { $_.AddressFamily -ne 'InterNetwork' } | ForEach-Object IPAddressToString } catch { }) | Select-Object -First 1
    if (-not $view.Address) { $view.Error = "The server name could not be resolved: $Server"; return $view }
    $view.Local = try { Get-AuditSourceAddress $view.Address } catch { '' }
    $view.Actual = Invoke-AuditSplitQueryOnce $view.Address $Name $Type
    try {
        $soa = Read-AuditList { Get-DnsServerResourceRecord @ServerArgs -ZoneName $ZoneName -Name '@' -RRType SOA -ErrorAction Stop }
        if ($soa.Error) { $view.Error = "The settings of this server could not be read: $($soa.Error)"; return $view }
        if ($soa.Items.Count) { $view.Serial = [string]@($soa.Items)[0].RecordData.SerialNumber }
        $model = Get-AuditAnswerModel $ServerArgs $ZoneName $Name $Type $(if ($view.Local) { $view.Local } else { '192.0.2.1' })
        if ($model.Problems.Count) { $view.Error = "The settings of this server could not be read: $($model.Problems -join '; ')"; return $view }
        $view.Decision = $model.Decision
        $view.Expected = $model.Expected
        $view.Unknown = $model.Decision.State -eq 'Unknown'
        if ($model.Modeled) {
            $view.Verdict = Test-AuditSplitAnswer $view.Expected $view.Actual
            if ($view.Verdict -eq 'Differs') { $view.Hint = @(Get-AuditSplitDiffersHint $ZoneName $Name $Type $view.Decision $view.Expected $ServerArgs) }
        }
    }
    catch { $view.Error = "The settings of this server could not be read: $($_.Exception.Message)" }
    $view
}

function Format-AuditActual($Actual) { if ($Actual.Data) { $Actual.Data } elseif ($Actual.Code -eq 'NOERROR') { 'no records' } else { $Actual.Code } }

function Format-AuditServerView($View) {
    $lines = @("Server: $($View.Server) ($($View.Address))", "Client address: $($View.Local)")
    if ($View.Serial) { $lines += "Zone SOA serial: $($View.Serial)" }
    if ($View.Decision) {
        $lines += @("Policy: $(Format-AuditDecisionPolicy $View.Decision)", "Expected scope: $(Format-AuditDecisionScope $View.Decision)")
        $lines += if ($View.Unknown) { 'A policy criterion (time of day, server interface) could not be evaluated here.' } else { "Expected answer: $(Format-AuditExpected $View.Expected)" }
    }
    if ($View.Actual) { $lines += @("Actual answer: $(Format-AuditActual $View.Actual)", "Response code: $($View.Actual.Code)") }
    if ($View.Error) { $lines += $View.Error }
    $lines + @($View.Hint)
}

function Invoke-AuditAnswerCompare($Target, [string]$Name, [string]$Type, [string]$Other) {
    $Name = $Name.Trim().TrimEnd('.')
    if (-not $Type) { $Type = 'A' }
    if (-not $Name -or -not $Other) { throw 'Enter the name to check and the second DNS server.' }
    $source = if ($Computer) { $Computer.TrimEnd('.') } else { $env:COMPUTERNAME }
    $zoneName = @(Get-DnsServerZone @Target | Where-Object { -not $_.IsAutoCreated -and ($Name -eq $_.ZoneName -or $Name.EndsWith(".$($_.ZoneName)", [StringComparison]::OrdinalIgnoreCase)) } |
        Sort-Object { $_.ZoneName.Length } -Descending | ForEach-Object ZoneName | Select-Object -First 1)
    if (-not $zoneName) { throw "No zone on the connected server holds the name: $Name" }
    $zoneName = [string]$zoneName[0]
    $session = $null
    try {
        $otherArgs = try { $session = Open-PeerSession $Other; @{ CimSession = $session } } catch { @{ ComputerName = $Other } }
        $views = @((Get-AuditServerView $source (Get-AuditServerArgs) $zoneName $Name $Type), (Get-AuditServerView $Other $otherArgs $zoneName $Name $Type))
    }
    finally { if ($session) { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue } }
    $a = $views[0]; $b = $views[1]
    $query = "$Name $Type"
    $Zone = $zoneName
    $answer = { param($v) if ($v.Actual) { Format-AuditActual $v.Actual } else { '-' } }
    foreach ($view in $views) {
        $row = New-DnsAuditFinding 'Information' 'Answer of the server' "$query - $($view.Server)" ((Format-AuditServerView $view) -join "`n")
        Set-AuditConclusion $row '{0} answered {1} from this computer ({2}): {3}.' @($view.Server, $query, $view.Local, (& $answer $view))
        $row | Add-Member -NotePropertyName Zone -NotePropertyValue $zoneName -Force
        $row
    }
    $confirmed = @($views | ForEach-Object { ,@('{0} answered {1} from this computer ({2}): {3}.', $_.Server, $query, $_.Local, (& $answer $_)) })
    $lines = @("Query: $query", "Zone: $zoneName", "From: $(Get-AuditLocalName)",
        "$($a.Server): $(& $answer $a)", "$($b.Server): $(& $answer $b)")
    $finish = {
        param($Severity, $Check, $Causes)
        $row = New-DnsAuditFinding $Severity $Check $query ($lines -join "`n")
        Set-AuditConclusion $row $Causes[0][0] @($Causes[0] | Select-Object -Skip 1)
        Add-AuditTemplateLines $row 'Causes' $Causes
        Add-AuditTemplateLines $row 'Confirmed' $confirmed
        $row | Add-Member -NotePropertyName Zone -NotePropertyValue $zoneName -Force
        $row
    }
    # Two silences or two failures are not "the same answer": nothing was compared.
    $silent = @('TIMEOUT', 'ERROR')
    if ($a.Actual.Code -in $silent -and $b.Actual.Code -in $silent) {
        $lines += @($a.Actual.Error, $b.Actual.Error | Where-Object { $_ })
        return & $finish 'Not verified' 'Both servers did not answer' @(,@('{0} and {1} did not answer {2} from this computer: nothing could be compared. Check the network path and the firewall to both servers.', $a.Server, $b.Server, $query))
    }
    if ($a.Actual.Code -eq 'SERVFAIL' -and $b.Actual.Code -eq 'SERVFAIL') {
        return & $finish 'Warning' 'Both servers return an error' @(,@('{0} and {1} both return SERVFAIL for {2}: the zone or the servers fail, not the policies.', $a.Server, $b.Server, $query))
    }
    if ((& $answer $a) -eq (& $answer $b)) {
        return & $finish 'Information' 'Servers answer the same' @(,@('{0} and {1} give the same answer for {2}: {3}.', $a.Server, $b.Server, $query, (& $answer $a)))
    }
    $causes = @()
    foreach ($v in $views) {
        if ($v.Actual.Code -eq 'SERVFAIL') { $causes += ,@('{0} returns SERVFAIL for {1}: the server fails, not the policy.', $v.Server, $query) }
        if (@($v.Hint | Where-Object { $_ -like 'Policy and zone scope on this server are the same, but not applied:*' }).Count) {
            $causes += ,@($script:AuditNotAppliedCause, $v.Server, $v.Decision.Policy)
        }
        if ($v.Actual.Code -in @('TIMEOUT', 'ERROR', 'REFUSED')) { $causes += ,@('{0} does not answer {1} from this computer: {2}.', $v.Server, $query, $v.Actual.Code) }
        if ($v.Error) { $causes += ,@('The settings of {0} could not be read: the cause can only be seen from its answers.', $v.Server) }
        if ($v.Unknown) { $causes += ,@('Policy {0} on {1} has criteria that cannot be checked here (time of day, server interface, ECS): its answer could not be modeled.', $v.Decision.Policy, $v.Server) }
    }
    if ($a.Serial -and $b.Serial -and $a.Serial -ne $b.Serial) {
        $causes += ,@('The zone copies differ: SOA serial {0} on {1}, {2} on {3}. Replication or zone transfer has not reached one of them yet.', $a.Serial, $a.Server, $b.Serial, $b.Server)
    }
    if ($a.Decision -and $b.Decision -and (Format-AuditDecisionPolicy $a.Decision) -ne (Format-AuditDecisionPolicy $b.Decision)) {
        $causes += ,@('The servers choose different policies for this computer: {0} on {1}, {2} on {3}. Copy the policies with the policy copy window.',
            (Format-AuditDecisionPolicy $a.Decision), $a.Server, (Format-AuditDecisionPolicy $b.Decision), $b.Server)
    }
    elseif ($a.Expected -and $b.Expected -and -not $a.Unknown -and -not $b.Unknown -and (Format-AuditExpected $a.Expected) -ne (Format-AuditExpected $b.Expected)) {
        $causes += ,@('The same policy and scope hold other records: {0} on {1}, {2} on {3}.', (Format-AuditExpected $a.Expected), $a.Server, (Format-AuditExpected $b.Expected), $b.Server)
    }
    if (-not $causes.Count) { $causes += ,@('The servers answer differently: {0} on {1}, {2} on {3}.', (& $answer $a), $a.Server, (& $answer $b), $b.Server) }
    & $finish 'Warning' 'Why the servers answer differently' $causes
}

# ---- Scenario: why did the client get this answer? ------------------------------------------------------------------
# The connected server's own policies, client networks and zone scopes decide for the client address; every policy is
# listed with its result. Only this computer's address can really be asked, other addresses are modeled.

function Invoke-AuditAnswerExplain($Target, [string]$Name, [string]$Type, [string]$Client) {
    $Name = $Name.Trim().TrimEnd('.')
    if (-not $Type) { $Type = 'A' }
    if (-not $Name) { throw 'Enter the name the client asked for.' }
    $source = if ($Computer) { $Computer.TrimEnd('.') } else { $env:COMPUTERNAME }
    $serverAddress = @(try { [Net.Dns]::GetHostAddresses($source) | Sort-Object { $_.AddressFamily -ne 'InterNetwork' } | ForEach-Object IPAddressToString } catch { }) | Select-Object -First 1
    $local = if ($serverAddress) { try { Get-AuditSourceAddress $serverAddress } catch { '' } } else { '' }
    $Client = ([string]$Client).Trim()
    if (-not $Client) { $Client = $local }
    $parsed = $null
    if (-not $Client -or -not [ipaddress]::TryParse($Client, [ref]$parsed)) { throw "Enter the IP address of the client: $Client" }
    $Client = $parsed.IPAddressToString
    $self = $Client -eq $local
    $query = "$Name $Type"
    $lines = @("Query: $query", "Server: $source ($serverAddress)", "Client address: $Client", "Queries from: $(Get-AuditLocalName) ($local)")
    $actual = $null
    $confirmed = @()
    if ($self -and $serverAddress) {
        $actual = Invoke-AuditSplitQueryOnce $serverAddress $Name $Type
        $confirmed += ,@('{0} answered {1} from this computer ({2}): {3}.', $source, $query, $local, (Format-AuditActual $actual))
    }
    $finish = {
        param($Severity, $Check, $Causes, [string]$ZoneName)
        $all = @($lines)
        if ($actual) { $all += @("Actual answer: $(Format-AuditActual $actual)", "Response code: $($actual.Code)") }
        elseif (-not $self) { $all += 'Only simulation: the queries leave from the address of this computer.' }
        $row = New-DnsAuditFinding $Severity $Check $query ($all -join "`n")
        Set-AuditConclusion $row $Causes[0][0] @($Causes[0] | Select-Object -Skip 1)
        Add-AuditTemplateLines $row 'Causes' $Causes
        Add-AuditTemplateLines $row 'Confirmed' $confirmed
        if ($ZoneName) { $row | Add-Member -NotePropertyName Zone -NotePropertyValue $ZoneName -Force }
        $row
    }
    $cannotRead = 'The answer for {0} could not be modeled: the settings of {1} could not be read ({2}). Run the scenario with an account that may read the DNS server.'
    $zoneRead = Read-AuditList { Get-AuditZoneForName $Target $Name }
    if ($zoneRead.Error) {
        $lines += "Zones could not be read: $($zoneRead.Error)"
        return & $finish 'Not verified' 'Could not model the answer' @(,@($cannotRead, $Client, $source, $zoneRead.Error)) ''
    }
    if (-not $zoneRead.Items.Count) {
        $forwarders = Read-AuditList { (Get-DnsServerForwarder @Target -ErrorAction Stop).IPAddress | ForEach-Object { [string]$_ } }
        $list = if ($forwarders.Items.Count) { $forwarders.Items -join ', ' } elseif ($forwarders.Error) { '?' } else { '-' }
        $lines += "Forwarders: $list"
        $confirmed += ,@('{0} holds no zone for {1}.', $source, $Name)
        return & $finish 'Information' 'Why the client gets this answer' @(,@('{0} holds no zone for {1}: it answers from its forwarders ({2}) or the root hints, and refuses when recursion is off. Zone policies do not apply.', $source, $Name, $list)) ''
    }
    $zoneItem = $zoneRead.Items[0]
    $zoneName = [string]$zoneItem.ZoneName
    $Zone = $zoneName
    $lines += "Zone: $zoneName ($($zoneItem.ZoneType))"
    if ([string]$zoneItem.ZoneType -eq 'Forwarder') {
        $masters = @($zoneItem.MasterServers | ForEach-Object { [string]$_ }) -join ', '
        $confirmed += ,@('{0} has the conditional forwarder {1} to {2}.', $source, $zoneName, $masters)
        return & $finish 'Information' 'Why the client gets this answer' @(,@('{0} is answered by the conditional forwarder {1} on {2}: the server asks {3} and passes their answer on; zone policies do not apply.', $Name, $zoneName, $source, $masters)) $zoneName
    }
    $model = Get-AuditAnswerModel $Target $zoneName $Name $Type $Client
    $decision = $model.Decision
    $lines += "Client networks of the address: $(if ($model.Inside.Count) { $model.Inside -join ', ' } else { '-' })"
    $lines += $model.PolicyLines
    $lines += $model.Problems
    if ($model.Problems.Count) {
        return & $finish 'Not verified' 'Could not model the answer' @(,@($cannotRead, $Client, $source, ($model.Problems -join '; '))) $zoneName
    }
    $lines += @("Policy: $(Format-AuditDecisionPolicy $decision)", "Expected scope: $(Format-AuditDecisionScope $decision)")
    if ($decision.State -eq 'Unknown') {
        $rest = Get-AuditPolicyDecision @($model.Policies | Where-Object { [string]$_.Name -ne $decision.Policy }) $model.Request $model.Networks $zoneName
        $restData = Get-AuditScopeData $Target $zoneName @(@($zoneName) + @($rest.Scopes)) $Name $Type
        $without = if ($restData.Errors.Count) { '?' } else { Format-AuditExpected (Get-AuditExpectedAnswer $rest $restData.Data $restData.Cname) }
        $row = & $finish 'Not verified' 'Could not model the answer' @(,@('Policy {0} on {1} may decide for {2}, but its criteria cannot be checked here (time of day, server interface, ECS). Without it the answer is {3}.', $decision.Policy, $source, $Client, $without)) $zoneName
        $row | Add-Member -NotePropertyMembers @{ OpenPage = 'Policies'; PolicyName = $decision.Policy } -Force
        return $row
    }
    $expected = $model.Expected
    $answerText = Format-AuditExpected $expected
    $lines += "Expected answer: $answerText$(if ($expected.Cname) { ' (CNAME)' })"
    $confirmed += ,@('By the policies of {0}, client {1} gets {2}: policy {3}, zone scope {4}.', $source, $Client, $answerText, (Format-AuditDecisionPolicy $decision), (Format-AuditDecisionScope $decision))
    $causes = @()
    if ($decision.Action -eq 'Deny') { $causes += ,@('Policy {0} on {1} refuses {2} to {3}: the client gets REFUSED.', $decision.Policy, $source, $query, $Client) }
    elseif ($decision.Action -eq 'Ignore') { $causes += ,@('Policy {0} on {1} ignores {2} from {3}: the client gets no answer (timeout).', $decision.Policy, $source, $query, $Client) }
    elseif ($decision.State -eq 'Default') {
        $causes += ,@('{0} gets {1} for {2} from {3}: no policy matches this client, so the default zone scope answers.', $Client, $answerText, $query, $source)
    }
    else {
        $network = if ($model.Inside.Count) { $model.Inside -join ', ' } else { '-' }
        $causes += ,@('{0} gets {1} for {2} from {3}: the address is in client network {4}, policy {5} sends it to zone scope {6}.',
            $Client, $answerText, $query, $source, $network, $decision.Policy, (Format-AuditDecisionScope $decision))
    }
    $severity = 'Information'
    if ($actual) {
        $verdict = Test-AuditSplitAnswer $expected $actual
        if ($verdict -ne 'Matches') {
            $severity = 'Warning'
            $hint = @(if ($verdict -eq 'Differs') { Get-AuditSplitDiffersHint $zoneName $Name $Type $decision $expected $Target })
            $lines += $hint
            $first = if (@($hint | Where-Object { $_ -like 'Policy and zone scope on this server are the same, but not applied:*' }).Count) {
                $severity = 'Review'
                ,@($script:AuditNotAppliedCause, $source, $decision.Policy)
            } elseif ($verdict -eq 'ServerError') { ,@('{0} returns SERVFAIL for {1}: the server fails, not the policy.', $source, $query) }
            elseif ($verdict -eq 'Failed') { ,@('{0} does not answer {1} from this computer: {2}.', $source, $query, $actual.Code) }
            else { ,@('This computer gets {0} from {1}, but the policies of the server give {2}.', (Format-AuditActual $actual), $source, $answerText) }
            $causes = @(,$first) + $causes
        }
    }
    $causes += ,@('If the client sees another answer: it may ask another DNS server or keep an old answer until its TTL runs out. On the client: nslookup {0} {1}, ipconfig /flushdns.', $Name, $source)
    $row = & $finish $severity 'Why the client gets this answer' $causes $zoneName
    if ($decision.Policy) { $row | Add-Member -NotePropertyMembers @{ OpenPage = 'Policies'; PolicyName = $decision.Policy } -Force }
    $row
}

# ---- Scenario: why is the secondary zone not updated? ---------------------------------------------------------------
# The secondary copy on the connected server (state, last transfer, SOA serial) against every master: its SOA serial,
# whether it answers on UDP and TCP 53 from this computer, and, where readable, its transfer and notify settings.
# Every master gets its own conclusion; the summary names the state of the copy first, then a reachable master with a
# newer copy. What this computer sees of a master is not what the secondary sees: a refusal to this computer proves nothing.

# RFC 1982 serial arithmetic: 1 when $Master is newer, 0 when equal, -1 when the secondary is ahead; $null if unknown.
function Compare-AuditSerial([string]$Master, [string]$Secondary) {
    if (-not $Master -or -not $Secondary) { return $null }
    $diff = [long][uint32]$Master - [long][uint32]$Secondary
    if ($diff -lt 0) { $diff += 4294967296 }
    if ($diff -eq 0) { 0 } elseif ($diff -lt 2147483648) { 1 } else { -1 }
}

function Get-AuditSoaAnswer([string]$Server, [string]$ZoneName) {
    try {
        $soa = @(Resolve-DnsName -Name $ZoneName -Type SOA -Server $Server -DnsOnly -NoRecursion -NoHostsFile -ErrorAction Stop |
            Where-Object { [string]$_.Type -eq 'SOA' -and [string]$_.Section -eq 'Answer' }) | Select-Object -First 1
        if ($soa) { [pscustomobject]@{ Code = 'NOERROR'; Serial = [string]$soa.SerialNumber; Refresh = [string]$soa.TimeToZoneRefresh; Error = '' } }
        else { [pscustomobject]@{ Code = 'NOTAUTH'; Serial = ''; Refresh = ''; Error = '' } }
    }
    catch {
        $id = [string](Get-DnsQueryErrorId $_)
        $code = if ($id -match 'NAME_ERROR') { 'NXDOMAIN' } elseif ($id -match 'NO_RECORDS') { 'NOTAUTH' } elseif ($id -match 'REFUSED') { 'REFUSED' }
            elseif ($id -match 'TIMEOUT') { 'TIMEOUT' } elseif ($id -match 'SERVER_FAILURE') { 'SERVFAIL' } else { 'ERROR' }
        [pscustomobject]@{ Code = $code; Serial = ''; Refresh = ''; Error = $_.Exception.Message }
    }
}

# The zone on a master, read over CIM: State Read (Zone set), NotFound (the master was read and has no such zone),
# NoAccess (no session or a refused read: Error says why) or NoName (no host name for a CIM session).
function Get-AuditMasterZone([string]$Master, [string]$ZoneName) {
    $hostName = $Master
    $parsed = $null
    if ([ipaddress]::TryParse($Master, [ref]$parsed)) { $hostName = try { [Net.Dns]::GetHostEntry($parsed).HostName } catch { '' } }
    if (-not $hostName) { return [pscustomobject]@{ State = 'NoName'; Zone = $null; Error = '' } }
    $session = $null
    try {
        $session = Open-PeerSession $hostName
        [pscustomobject]@{ State = 'Read'; Zone = (Get-DnsServerZone -CimSession $session -Name $ZoneName -ErrorAction Stop); Error = '' }
    }
    catch {
        if ($session -and (Test-AuditNotFound $_)) { [pscustomobject]@{ State = 'NotFound'; Zone = $null; Error = '' } }
        else { [pscustomobject]@{ State = 'NoAccess'; Zone = $null; Error = $_.Exception.Message } }
    }
    finally { if ($session) { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue } }
}

# One master against the secondary copy: Status (Newer, Same, Older, Unknown, Unreachable, Refused, NoZone, Failing),
# Severity, Cause and Block (template and values), Confirmed lines and Details.
function Get-AuditMasterVerdict([string]$Master, [string]$ZoneName, [string]$Own, [string]$Source, [string[]]$SecondaryAddresses, [string]$Local) {
    $soa = Get-AuditSoaAnswer $Master $ZoneName
    $probe = Test-AuditZoneTransfer $Master $ZoneName
    $config = Get-AuditMasterZone $Master $ZoneName
    $compare = Compare-AuditSerial $soa.Serial $Own
    $v = [pscustomobject]@{ Master = $Master; Soa = $soa; Probe = $probe; Config = $config; Compare = $compare; Status = ''; Severity = 'Information'
        Cause = $null; Block = $null; Confirmed = @(); Details = @() }
    $v.Details = @("Master: $Master", "Checked from: $(Get-AuditLocalName) ($Local)", "Master answer: $($soa.Code)")
    if ($soa.Serial) { $v.Details += @("Master SOA serial: $($soa.Serial)", "Secondary SOA serial: $(if ($Own) { $Own } else { '-' })", "SOA refresh, seconds: $($soa.Refresh)") }
    if ($soa.Error) { $v.Details += $soa.Error }
    $v.Details += "Zone transfer from this computer: $($probe.Status)"
    $mode = ''
    switch ($config.State) {
        'Read' {
            $mode = [string]$config.Zone.SecureSecondaries
            $v.Details += @("Transfers on the master: $mode", "Allowed secondaries: $(@($config.Zone.SecondaryServers) -join ', ')",
                "Notify: $($config.Zone.Notify) $(@($config.Zone.NotifyServers) -join ', ')".Trim())
        }
        'NotFound' { $v.Details += 'The zone is not on the master (read over WinRM).' }
        'NoAccess' { $v.Details += "Transfer settings of the master could not be read: $($config.Error)" }
        default { $v.Details += 'Transfer settings of the master could not be read: no host name for its address.' }
    }
    if ($soa.Serial) { $v.Confirmed += ,@('Master {0} answered this computer: SOA serial {1}.', $Master, $soa.Serial) }
    else { $v.Confirmed += ,@('Master {0} gave this computer no SOA: {1}.', $Master, $soa.Code) }
    # the transfer permission, when the settings of the master were read
    if ($config.State -eq 'Read') {
        $allowed = @($config.Zone.SecondaryServers | ForEach-Object { [string]$_ })
        if ($mode -eq 'NoTransfer') { $v.Block = @('Zone transfers of {0} are turned off on the master {1}: allow them to {2}.', $ZoneName, $Master, ($SecondaryAddresses -join ', ')) }
        elseif ($mode -eq 'TransferToSecureServers' -and -not @($SecondaryAddresses | Where-Object { $_ -in $allowed }).Count) {
            $v.Block = @('The master {0} allows transfers of {1} only to {2}; {3} ({4}) is not in the list. Add it on the Zone Transfers tab of the master.',
                $Master, $ZoneName, $(if ($allowed.Count) { $allowed -join ', ' } else { '-' }), $Source, ($SecondaryAddresses -join ', '))
        }
        elseif ($mode -eq 'TransferToZoneNameServer') {
            $nsAddresses = @(try { Resolve-DnsName -Name $ZoneName -Type NS -Server $Master -DnsOnly -NoRecursion -ErrorAction Stop | Where-Object { [string]$_.Type -eq 'NS' } |
                ForEach-Object { try { [Net.Dns]::GetHostAddresses([string]$_.NameHost) | ForEach-Object IPAddressToString } catch { } } } catch { })
            if ($nsAddresses.Count -and -not @($SecondaryAddresses | Where-Object { $_ -in $nsAddresses }).Count) {
                $v.Block = @('The master {0} allows transfers of {1} only to the NS servers of the zone, and {2} is not one of them. Add an NS record for it or list it on the Zone Transfers tab.', $Master, $ZoneName, $Source)
            }
        }
    }
    if ($soa.Serial) {
        if ($compare -eq 1) {
            $v.Status = 'Newer'
            if ($v.Block) { $v.Severity = 'Warning'; $v.Cause = $v.Block }
            elseif ($config.State -eq 'Read' -and [string]$config.Zone.Notify -eq 'NoNotify') {
                $v.Severity = 'Review'
                $v.Cause = @('The master {0} has a newer copy ({1}, here {2}) but does not notify secondaries: {3} checks only every {4} seconds (SOA refresh). Start a transfer from the master or turn on notification.', $Master, $soa.Serial, $Own, $Source, $soa.Refresh)
            }
            else {
                $v.Severity = 'Review'
                $v.Cause = @('The master {0} has a newer copy ({1}, here {2}): {3} has not taken it yet; it checks every {4} seconds (SOA refresh). Start a transfer from the master to take it now.', $Master, $soa.Serial, $Own, $Source, $soa.Refresh)
            }
        }
        elseif ($compare -eq -1) {
            $v.Status = 'Older'; $v.Severity = 'Warning'
            $v.Cause = @('The SOA serial of {0} on the master {1} ({2}) is lower than on the secondary ({3}): the secondary takes the master copy as older and never transfers it. Raise the serial on the master above {3}.', $ZoneName, $Master, $soa.Serial, $Own)
        }
        elseif ($compare -eq 0) {
            $v.Status = 'Same'
            $v.Cause = @('The master {0} has the same SOA serial {1} as {2}.', $Master, $soa.Serial, $Source)
            if ($v.Block) { $v.Severity = 'Review'; $v.Cause = $v.Block }
        }
        else {
            $v.Status = 'Unknown'; $v.Severity = 'Not verified'
            $v.Cause = @('The SOA serial of {0} on {1} could not be read: the copies cannot be compared.', $ZoneName, $Source)
        }
        return $v
    }
    if ($soa.Code -in @('NXDOMAIN', 'NOTAUTH') -or $config.State -eq 'NotFound') {
        $v.Status = 'NoZone'; $v.Severity = 'Warning'
        $v.Cause = @('The master {0} does not hold the zone {1} (answer {2} to {3}): point the secondary to a server that holds the zone.', $Master, $ZoneName, $soa.Code, $Local)
    }
    elseif ($soa.Code -eq 'SERVFAIL') {
        $v.Status = 'Failing'; $v.Severity = 'Warning'
        $v.Cause = @('The master {0} answers SERVFAIL for {1}: its own copy of the zone fails. See the DNS Server event log on the master.', $Master, $ZoneName)
    }
    elseif ($soa.Code -eq 'REFUSED') {
        $v.Status = 'Refused'; $v.Severity = 'Not verified'
        $v.Cause = @('The master {0} refused this computer ({1}) the SOA query. Masters often answer only their secondaries, so this says nothing about {2}: check from {2} with nslookup -type=soa {3} {0}.', $Master, $Local, $Source, $ZoneName)
    }
    else {
        $v.Status = 'Unreachable'; $v.Severity = 'Not verified'
        $v.Cause = @('The master {0} did not answer this computer ({1}) on UDP and TCP 53 ({2}). This is the path from this computer, not from {3}: check from {3} with nslookup -type=soa {4} {0}.', $Master, $Local, $soa.Code, $Source, $ZoneName)
    }
    $v
}

function Invoke-AuditSecondaryWhy($Target, [string]$ZoneName) {
    $ZoneName = ([string]$ZoneName).Trim().TrimEnd('.')
    if (-not $ZoneName) { throw 'Enter the secondary zone.' }
    $source = if ($Computer) { $Computer.TrimEnd('.') } else { $env:COMPUTERNAME }
    $hosted = try { Get-DnsServerZone @Target -Name $ZoneName -ErrorAction Stop }
    catch {
        if (Test-AuditNotFound $_) { throw "The zone is not on the connected server: $ZoneName" }
        throw "The zone could not be read on the connected server (rights or connection): $($_.Exception.Message)"
    }
    $Zone = $ZoneName
    if ([string]$hosted.ZoneType -ne 'Secondary') {
        $row = New-DnsAuditFinding 'Information' 'Zone is not secondary' $ZoneName "Zone type: $($hosted.ZoneType)"
        $cause = if ($hosted.IsDsIntegrated) {
            $row | Add-Member -NotePropertyName OpenPage -NotePropertyValue 'Replication' -Force
            @('{0} on {1} is stored in AD: it is updated by AD replication, not by zone transfer. Double-click opens the comparison of the zone on its servers.', $ZoneName, $source)
        }
        else { @('{0} on {1} is a {2} zone: it is not updated by zone transfer.', $ZoneName, $source, [string]$hosted.ZoneType) }
        Set-AuditConclusion $row $cause[0] @($cause | Select-Object -Skip 1)
        Add-AuditTemplateLines $row 'Causes' @(,$cause)
        Add-AuditTemplateLines $row 'Confirmed' @(,@('{0} on {1}: zone type {2}.', $ZoneName, $source, [string]$hosted.ZoneType))
        return $row
    }
    $state = [pscustomobject]@{ Severity = 'Information'; SecondaryMasters = ''; TransferAttempt = ''; TransferSuccess = ''; TransferCode = ''
        TransferState = ''; SecondaryState = ''; CanTransfer = $false }
    Set-AuditSecondaryState $state $hosted ''
    $serverAddresses = @(try { [Net.Dns]::GetHostAddresses($source) | Where-Object { -not $_.IsIPv6LinkLocal } | ForEach-Object IPAddressToString } catch { })
    $soaRead = Read-AuditList { Get-DnsServerResourceRecord @Target -ZoneName $ZoneName -Name '@' -RRType SOA -ErrorAction Stop }
    $own = if ($soaRead.Items.Count) { [string]@($soaRead.Items)[0].RecordData.SerialNumber } else { '' }
    if (-not $own -and $serverAddresses.Count) { $own = (Get-AuditSoaAnswer $serverAddresses[0] $ZoneName).Serial }
    $local = if ($serverAddresses.Count) { try { Get-AuditSourceAddress $serverAddresses[0] } catch { '' } } else { '' }
    $masters = @($hosted.MasterServers | ForEach-Object { [string]$_ } | Where-Object { $_ })
    $lines = @("Zone: $ZoneName", "Secondary server: $source ($($serverAddresses -join ', '))", "Secondary state: $($state.SecondaryState)",
        "Secondary SOA serial: $(if ($own) { $own } else { '-' })", "Masters: $(if ($masters.Count) { $masters -join ', ' } else { '-' })", "Checked from: $(Get-AuditLocalName) ($local)")
    if ($soaRead.Error) { $lines += "The SOA of the secondary copy could not be read: $($soaRead.Error)" }
    if ($state.TransferAttempt) { $lines += "Last transfer attempt: $($state.TransferAttempt) (code $($state.TransferCode))" }
    $lines += "Last successful transfer: $(if ($state.TransferSuccess) { $state.TransferSuccess } else { '-' })"
    if ($state.PSObject.Properties['SoaCheck']) { $lines += "Last successful SOA check: $($state.SoaCheck)"; $confirmed += ,@('Last successful SOA check of {0}: {1}.', $source, $state.SoaCheck) }
    $confirmed = @(,@('The copy on {0}: {1}, SOA serial {2}.', $source, $state.SecondaryState, $(if ($own) { $own } else { '-' })))
    $verdicts = @()
    foreach ($master in $masters) {
        $v = Get-AuditMasterVerdict $master $ZoneName $own $source $serverAddresses $local
        $verdicts += $v
        $confirmed += $v.Confirmed
        $row = New-DnsAuditFinding $v.Severity 'Master server' "$ZoneName - $master" ($v.Details -join "`n")
        Set-AuditConclusion $row $v.Cause[0] @($v.Cause | Select-Object -Skip 1)
        $row | Add-Member -NotePropertyName Zone -NotePropertyValue $ZoneName -Force
        $row
    }
    # The state of the copy first, then a reachable master with a newer copy, then the other masters.
    $copy = @()
    if ($hosted.IsShutdown) {
        $copy += ,@('The copy of {0} on {1} is shut down: the zone expired because no master answered for longer than the SOA expire time. Fix the path to the master, then start a transfer from the master.', $ZoneName, $source)
    }
    if ($hosted.IsPaused) { $copy += ,@('The copy of {0} on {1} is paused: it does not ask the masters. Resume the zone.', $ZoneName, $source) }
    if (-not $masters.Count) { $copy += ,@('The secondary zone {0} on {1} has no masters: set them in the zone properties.', $ZoneName, $source) }
    $code = [string]$state.TransferCode
    $transfer = $null
    if ($state.SecondaryState -eq 'Last zone transfer attempt failed') {
        $template = switch ($code) {
            '9005' { 'The last transfer attempt ({0}) was refused by the master (code {1}): allow transfers to {2} on the master.' }
            { $_ -in @('1460', '10060') } { 'The last transfer attempt ({0}) timed out (code {1}): {2} cannot reach the master on TCP 53.' }
            '10061' { 'The last transfer attempt ({0}) found TCP 53 closed on the master (code {1}): {2} cannot open a transfer connection.' }
            default { 'The last transfer attempt ({0}) failed with code {1}: see the DNS Server event log on {2}.' }
        }
        $transfer = @($template, $state.TransferAttempt, $code, $source)
        $confirmed += ,@('Last zone transfer attempt of {0}: {1}, code {2}.', $source, $state.TransferAttempt, $code)
    }
    $newer = @($verdicts | Where-Object { $_.Status -eq 'Newer' })
    $older = @($verdicts | Where-Object { $_.Status -eq 'Older' })
    $same = @($verdicts | Where-Object { $_.Status -eq 'Same' })
    $broken = @($verdicts | Where-Object { $_.Status -in @('NoZone', 'Failing') })
    $unchecked = @($verdicts | Where-Object { $_.Status -in @('Unreachable', 'Refused', 'Unknown') })
    $causes = @($copy)
    foreach ($v in $newer) { $causes += ,$v.Cause }
    if ($transfer -and -not $same.Count) { $causes += ,$transfer }
    foreach ($v in $older) { $causes += ,$v.Cause }
    foreach ($v in $broken) { $causes += ,$v.Cause }
    if ($same.Count -and -not $newer.Count) {
        $causes += ,@('The copy of {0} on {1} is current: serial {2}, as on the master {3}. If a change is missing, it was made on another server or the serial was not raised on the master.', $ZoneName, $source, $own, $same[0].Master)
        foreach ($v in @($same | Where-Object { $_.Block })) { $causes += ,$v.Block }
    }
    if ($transfer -and $same.Count) { $causes += ,$transfer }
    foreach ($v in $unchecked) { $causes += ,$v.Cause }
    $severity = if ($hosted.IsShutdown) { 'Critical' }
        elseif ($copy.Count) { 'Warning' }
        elseif ($newer.Count) { $(if (@($newer | Where-Object { $_.Severity -eq 'Warning' }).Count) { 'Warning' } else { 'Review' }) }
        elseif ($older.Count -or $broken.Count) { 'Warning' }
        elseif ($same.Count) { $(if (@($same | Where-Object { $_.Block }).Count -or $transfer) { 'Review' } else { 'Information' }) }
        elseif ($transfer) { 'Warning' }
        else { 'Not verified' }
    if ($severity -eq 'Not verified') {
        $causes = @(,@('No master of {0} could be checked from this computer, so the cause is not known. Check from {1} itself: nslookup -type=soa {0} and the address of a master.', $ZoneName, $source)) + $causes
    }
    $row = New-DnsAuditFinding $severity 'Why the secondary zone is not updated' $ZoneName ($lines -join "`n")
    Set-AuditConclusion $row $causes[0][0] @($causes[0] | Select-Object -Skip 1)
    Add-AuditTemplateLines $row 'Causes' $causes
    Add-AuditTemplateLines $row 'Confirmed' $confirmed
    $row | Add-Member -NotePropertyName Zone -NotePropertyValue $ZoneName -Force
    $row
}

function Invoke-DnsAudit($Target) {
    if ($Operation -eq 'Defaults') { Get-AuditDefaults $Target; return }
    if ($Operation -eq 'CompareAnswers') { Invoke-AuditAnswerCompare $Target $Name $RecordType $Peer; return }
    if ($Operation -eq 'ExplainAnswer') { Invoke-AuditAnswerExplain $Target $Name $RecordType $ClientAddress; return }
    if ($Operation -eq 'SecondaryWhy') { Invoke-AuditSecondaryWhy $Target $Name; return }
    if ($Operation -eq 'BaselineSave') { Save-AuditBaseline $AuditRunId $AuditBaselinePath $(if ($Computer) { $Computer } else { $env:COMPUTERNAME }); return }
    if ($Operation -eq 'BaselineCompare') {
        if ($AuditBaselineCount -ne '') { Write-AuditBaselineBatch $AuditBaselinePath ([int]$AuditBaselineStart) ([int]$AuditBaselineCount) }
        else { Write-AuditBaselineRecheck $AuditBaselinePath }
        return
    }
    if ($Operation -eq 'BranchScript') { Save-AuditBranchScript $AuditBaselinePath $AuditBranchFiles; return }
    if ($Operation -eq 'BranchImport') { Write-AuditBranchImport $AuditBaselinePath $AuditBranchFiles; return }
    if ($Operation -eq 'BaselineSummary') { Write-AuditBaselineSummary $AuditBaselinePath $AuditBaselineCounts $AuditBaselineTtl; return }
    if ($Operation -eq 'Remove') { Remove-AuditControllerRecord $Target; return }
    if ($Zone -and $Peer -and $Operation -in @('Verify','Sync')) {
        $hostedZone = Get-HostedZone $Target
        $source = if ($Computer) { $Computer } else { $env:COMPUTERNAME }
        $mode = $hostedZone.SecureSecondaries
        $listed = $mode -eq 'TransferToSecureServers' -and
            $Peer -in @($hostedZone.SecondaryServers | ForEach-Object { [string]$_ })
        if ($hostedZone.ZoneType -ne 'Primary' -or ($mode -ne 'TransferToZoneNameServer' -and -not $listed)) {
            throw 'The secondary is no longer in the zone transfer list. Run the audit again.'
        }
        $endpoint = $null
        try {
            $names = @(Get-DnsServerResourceRecord @Target -Name '@' -Node -RRType NS |
                ForEach-Object { ([string]$_.RecordData.NameServer).TrimEnd('.') } |
                Where-Object { [Uri]::CheckHostName($_) -eq 'Dns' -and $_.Contains('.') })
            $endpoint = Get-AuditNsEndpoints $names $source | Where-Object Address -eq $Peer | Sort-Object Host | Select-Object -First 1
        }
        catch {
            # An explicit IP can still be verified by its PTR if the apex NS lookup fails.
            if (-not $listed) { throw }
        }
        if (-not $listed -and -not $endpoint) {
            throw 'The secondary is no longer in the zone transfer list. Run the audit again.'
        }
        $probe = Get-AuditDnsEndpointResult $Zone $Peer $true
        Get-AuditSecondaryZoneRow $Peer $source $probe $Operation -DnsHost $endpoint.Host
        return
    }
    if ($Operation -eq 'Verify' -and -not $Zone) {
        $scavenging = Get-DnsServerScavenging @Target
        [pscustomobject]@{ ScavengingState = $scavenging.ScavengingState }
        $source = if ($Computer) { $Computer } else { $env:COMPUTERNAME }
        $logDays = Get-AuditLogDays
        if ($logDays -gt 0) {
            # $null only when the list could not be read; an empty list that was read stays an (empty) array
            $logZones = $null
            try { $logZones = @(Get-DnsServerZone @Target -ErrorAction Stop) } catch { }
            Get-AuditDnsLogFindings (Read-AuditDnsEvents $logDays) $source $logDays $logZones
        }
        Write-AuditPolicies '' $source
        if ($AuditActiveTests -eq 'True') { Write-AuditForwarderTests $source }
        if ($AuditServices) { Write-AuditServiceChecks $source $AuditServices }
        Write-AuditForwardLoops $source
        # A server without AD (a public or standalone DNS server) has no DNS partitions and no DC Locator records to check.
        $adSetting = try { Get-DnsServerSetting @Target -All -WarningAction SilentlyContinue -ErrorAction Stop } catch { $null }
        $hasAd = -not $adSetting -or [bool]$adSetting.DsAvailable -or @(Get-DnsServerZone @Target -ErrorAction SilentlyContinue | Where-Object IsDsIntegrated).Count -gt 0
        if ($hasAd) {
            Write-AuditPartitionDuplicates $source
            Write-AuditDcMetadata $source
            if ($AuditActiveTests -eq 'True') { Write-AuditDcLocator $source }
        }
        else { New-DnsAuditFinding 'Information' 'AD checks skipped' $source 'The server does not use AD: it has no AD-integrated zones, so AD partitions and DC Locator records are not checked.' }
        if ($AuditDhcp -eq 'True') { Write-AuditDhcpServerSettings $source }
        $serverAddresses = @()
        $setting = $null
        try {
            $setting = Get-DnsServerSetting @Target -All -WarningAction SilentlyContinue -ErrorAction Stop
            $serverAddresses = @(@($setting.ListeningIPAddress) + @($setting.AllIPAddress) | ForEach-Object { [string]$_ } | Where-Object { $_ } | Sort-Object -Unique)
        }
        catch { }
        $publicZones = @(if ($AuditPublicResolver) { Get-AuditPublicZones $Target ([string]$AuditPublicResolver) })
        $recursionEnabled = $(try { (Get-DnsServerRecursion @Target -ErrorAction Stop).Enable } catch { $null })
        $hostedZones = @(try { Get-DnsServerZone @Target -ErrorAction Stop } catch { })
        $exposure = Get-AuditExposureReasons $serverAddresses $publicZones $hostedZones $recursionEnabled
        $exposedReason = @($exposure.Confirmed)
        $exposed = $exposedReason.Count -gt 0
        try {
            $rrl = Get-DnsServerResponseRateLimiting @Target -ErrorAction Stop
            $exceptions = @(try { Get-DnsServerResponseRateLimitingExceptionlist @Target -ErrorAction Stop } catch { })
            $signed = @($hostedZones | Where-Object IsSigned | ForEach-Object ZoneName | Sort-Object)
            $finding = Get-AuditRrlFinding $rrl $exceptions $exposed $signed $exposedReason @($exposure.Likely)
            New-DnsAuditFinding $finding.Severity $finding.Check $source $finding.Details
        }
        catch { New-DnsAuditFinding 'Not verified' 'DNS response rate limiting' $source $_.Exception.Message }
        try { New-DnsAuditFinding 'Information' 'Zone transfer policies' $source ([string]@(Get-DnsServerZoneTransferPolicy @Target -ErrorAction Stop).Count) }
        catch { New-DnsAuditFinding 'Not verified' 'Zone transfer policies' $source $_.Exception.Message }
        # Root hints matter only when the server resolves names itself.
        $recursionOff = $recursionEnabled -eq $false
        if (-not $recursionOff) { try {
            foreach ($hint in (Get-DnsServerRootHint @Target)) {
                $nameServer = [string]$hint.NameServer.RecordData.NameServer
                $addresses = @($hint.IPAddress | ForEach-Object { [string]$_.RecordData.IPv4Address + [string]$_.RecordData.IPv6Address } | Where-Object { $_ })
                $problem = Test-AuditRootHint $nameServer $addresses
                if ($problem) { New-DnsAuditFinding 'Review' 'Root hint differs from the IANA list' $nameServer.TrimEnd('.') $problem }
            }
        }
        catch { New-DnsAuditFinding 'Not verified' 'Root hints' $source $_.Exception.Message } }
        try {
            $forwarders = @((Get-DnsServerForwarder @Target).IPAddress | ForEach-Object { [string]$_ } | Where-Object { $_ })
            $mixed = Test-AuditForwarderProfiles $forwarders
            if ($mixed) { New-DnsAuditFinding 'Warning' 'Forwarders use different filtering profiles' $source $mixed }
        }
        catch { New-DnsAuditFinding 'Not verified' 'Server forwarders' $source $_.Exception.Message }
        try {
            foreach ($check in (Get-DnsSecServerState $Target).Checks) { New-DnsAuditFinding $check.Severity $check.Check $source $check.Details }
        }
        catch { New-DnsAuditFinding 'Not verified' 'DNSSEC trust anchors' $source $_.Exception.Message }
        Write-AuditQueryFiltering $Target $source $serverAddresses $publicZones
        if ($setting) { Write-AuditListening $Target $source $setting }
        else { New-DnsAuditFinding 'Not verified' 'DNS server listening addresses' $source '' }
        Write-AuditRemoteManagement $Target $source $setting (@($serverAddresses | Where-Object { Test-AuditPublicAddress $_ }).Count -gt 0)
        if ($setting) {
            $sets = @(try { Get-AuditAddressSets $Target } catch { })
            foreach ($finding in (Get-AuditResponseSizeFindings $setting $exposed $sets)) { New-DnsAuditFinding $finding.Severity $finding.Check $source $finding.Details }
            $transfers = @(try {
                Get-DnsServerZone @Target | Where-Object { $_.ZoneType -eq 'Primary' -and -not $_.IsAutoCreated -and $_.SecureSecondaries -ne 'NoTransfer' } |
                    ForEach-Object ZoneName | Sort-Object
            } catch { })
            $finding = Get-AuditBindSecondariesFinding $setting $transfers
            New-DnsAuditFinding $finding.Severity $finding.Check $source $finding.Details
            $finding = Get-AuditTransferTimeoutFinding $setting
            New-DnsAuditFinding $finding.Severity $finding.Check $source $finding.Details
            Write-AuditZoneSize $Target $source
            try {
                $recursionOn = [bool](Get-DnsServerRecursion @Target -ErrorAction Stop).Enable
                $adZones = @(Get-DnsServerZone @Target -ErrorAction Stop | Where-Object { $_.IsDsIntegrated -and -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' }).Count -gt 0
                $finding = Get-AuditNameCheckingFinding $setting.NameCheckFlag $recursionOn $adZones
                New-DnsAuditFinding $finding.Severity $finding.Check $source $finding.Details
            }
            catch { New-DnsAuditFinding 'Not verified' 'Name checking' $source $_.Exception.Message }
            try {
                $noRoundRobin = ''
                try {
                    $registry = @{ Namespace = 'root/default'; ClassName = 'StdRegProv'; MethodName = 'GetStringValue'; ErrorAction = 'Stop'
                        Arguments = @{ hDefKey = [uint32]2147483650; sSubKeyName = 'SYSTEM\CurrentControlSet\Services\DNS\Parameters'; sValueName = 'DoNotRoundRobinTypes' } }
                    if ($Target.CimSession) { $registry.CimSession = $Target.CimSession } elseif ($Computer) { $registry.ComputerName = $Computer }
                    $read = Invoke-CimMethod @registry
                    if ([int]$read.ReturnValue -eq 0) { $noRoundRobin = [string]$read.sValue }
                }
                catch { }
                $recursionOn = [bool](Get-DnsServerRecursion @Target -ErrorAction Stop).Enable
                foreach ($finding in (Get-AuditAddressOrderingFindings $setting $noRoundRobin $recursionOn)) {
                    New-DnsAuditFinding $finding.Severity $finding.Check $source $finding.Details
                }
            }
            catch { New-DnsAuditFinding 'Not verified' 'Round robin' $source $_.Exception.Message }
            try {
                $dynamic = @(Get-DnsServerZone @Target -ErrorAction Stop | Where-Object { $_.ZoneType -eq 'Primary' -and -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' } |
                    ForEach-Object { [pscustomobject]@{ Zone = $_.ZoneName; DynamicUpdate = [string]$_.DynamicUpdate } })
                $finding = Get-AuditUpdateOptionsFinding $setting.UpdateOptions $dynamic
                New-DnsAuditFinding $finding.Severity $finding.Check $source $finding.Details
            }
            catch { New-DnsAuditFinding 'Not verified' 'Record types in dynamic updates' $source $_.Exception.Message }
            try {
                $edns = Get-DnsServerEDns @Target -ErrorAction Stop
                $recursionOn = [bool](Get-DnsServerRecursion @Target -ErrorAction Stop).Enable
                $signedZones = @(Get-DnsServerZone @Target -ErrorAction Stop | Where-Object IsSigned).Count -gt 0
                $finding = Get-AuditEdnsFinding $edns ([int]$setting.MaximumUdpPacketSize) $recursionOn $signedZones ([bool]$setting.EnableDnsSec)
                New-DnsAuditFinding $finding.Severity $finding.Check $source $finding.Details
            }
            catch { New-DnsAuditFinding 'Not verified' 'EDNS0' $source $_.Exception.Message }
        }
        return
    }
    if ($Operation -ne 'Read') { throw 'Unsupported DNS audit operation.' }
    if (-not $Zone) {
        Get-DnsServerZone @Target | Where-Object { -not $_.IsAutoCreated -and ($_.ZoneType -in @('Primary','Secondary') -or $_.ZoneName -eq 'TrustAnchors') } | Sort-Object ZoneName |
            ForEach-Object {
                # Direction and Storage group the zone list in the audit dialog.
                $direction = if ($_.ZoneName -eq 'TrustAnchors') { 'Other' } elseif ($_.IsReverseLookupZone) { 'Reverse' } else { 'Forward' }
                $storage = if ($_.ZoneType -eq 'Secondary') { 'Secondary' } elseif ($_.IsDsIntegrated) { 'AD' } else { 'File' }
                [pscustomobject]@{ Zone = $_.ZoneName; Direction = $direction; Storage = $storage }
            }
        return
    }
    $minTtl = [uint32]0
    $maxTtl = [uint32]0
    $lease = [uint32]0
    $publicResolver = $null
    if ($AuditPublicResolver -and -not [Net.IPAddress]::TryParse($AuditPublicResolver, [ref]$publicResolver)) {
        throw 'Enter the IP address of a public DNS resolver.'
    }
    $hosted = Get-HostedZone $Target
    if ($hosted.IsAutoCreated) { return }
    if ($hosted.ZoneType -notin @('Primary','Secondary') -and $Zone -ne 'TrustAnchors') { throw 'Select an authoritative zone.' }
    $checkPublicVisibility = $publicResolver -and $Zone -ne 'TrustAnchors' -and -not (Test-AuditInternalZone $Zone)
    if ($hosted.IsDsIntegrated -and $hosted.DynamicUpdate -eq 'NonsecureAndSecure') {
        New-DnsAuditFinding 'Warning' 'AD zone allows unauthenticated dynamic updates' $Zone ''
    }
    if ($checkPublicVisibility -and $hosted.DynamicUpdate -and $hosted.DynamicUpdate -ne 'None') {
        $publicSoa = Get-AuditDnsEndpointResult $Zone $publicResolver.ToString() $false $true
        if ($publicSoa.Status -eq 'Confirmed') {
            New-DnsAuditFinding 'Critical' 'Public DNS zone has dynamic updates enabled' $Zone ([string]$hosted.DynamicUpdate)
        }
    }
    if (($AuditMinTtl -and -not [uint32]::TryParse($AuditMinTtl, [ref]$minTtl)) -or
        ($AuditMaxTtl -and -not [uint32]::TryParse($AuditMaxTtl, [ref]$maxTtl)) -or
        ($AuditLeaseHours -and -not [uint32]::TryParse($AuditLeaseHours, [ref]$lease)) -or
        ($maxTtl -and $minTtl -gt $maxTtl)) { throw 'Enter valid TTL limits and DHCP lease hours.' }
    # TrustAnchors is compared with the DC inventory only on a domain controller; a member server has no AD to read.
    $auditAd = $hosted.IsDsIntegrated
    if (-not $auditAd -and $Zone -eq 'TrustAnchors') {
        $serverArgs = Get-AuditServerArgs
        $auditAd = [bool](Get-DnsServerSetting @serverArgs -WarningAction SilentlyContinue -ErrorAction SilentlyContinue).DsAvailable
    }
    $source = if ($Computer) { $Computer } else { $env:COMPUTERNAME }
    if ($hosted.ZoneType -eq 'Secondary') {
        $row = New-DnsAuditFinding 'Information' 'Secondary zone status' $source ''
        $row | Add-Member -NotePropertyMembers @{
            SecondaryState = ''; SecondaryMasters = ''; TransferAttempt = ''; TransferSuccess = ''
            TransferCode = ''; TransferState = ''; CanTransfer = $false
        }
        Set-AuditSecondaryState $row $hosted ''
        $row
        $secondarySoa = $null
        try { $secondarySoa = (Get-DnsServerResourceRecord @Target -Name '@' -RRType Soa -ErrorAction Stop | Select-Object -First 1).RecordData } catch { }
        Get-AuditSecondaryExpiryFinding $hosted $secondarySoa $source
        $logDays = Get-AuditLogDays
        if ($logDays -gt 0) {
            $expired = Read-AuditDnsEvents $logDays @(6527)
            $mine = @($expired.Events | Where-Object { $_.Zone -eq $Zone })
            if ($mine.Count) {
                $lastEvent = ($mine | Sort-Object Time | Select-Object -Last 1).Time
                $state = Get-AuditExpiredZoneState $Zone $lastEvent @($hosted)
                New-DnsAuditFinding $state.Severity $state.Check $source ((@("Event ID: 6527", "Events: $($mine.Count)", "Last: $(Format-AuditEventTime $lastEvent)") +
                    $state.Lines) -join "`n")
            }
            elseif ($expired.State -eq 'Failed') {
                New-DnsAuditFinding 'Not verified' 'Event log could not be read' $source ("Log: DNS Server`n{0}" -f $expired.Error)
            }
        }
        # fe80:: is valid only on one link and changes with the NIC: transfers break silently
        $linkLocal = @($hosted.MasterServers | ForEach-Object { [string]$_ } | Where-Object { $_ -like 'fe80:*' })
        if ($linkLocal.Count) {
            New-DnsAuditFinding 'Warning' 'Secondary zone master is a link-local IPv6 address' $source ($linkLocal -join ', ')
        }
    }
    Write-AuditParentOverlap $Zone $hosted
    Write-AuditDnsSec $Zone $hosted
    if ($Zone -ne 'TrustAnchors') { Write-AuditPolicies $Zone $source }
    $server = @{ Name = $Zone }
    if ($Target.CimSession) { $server.CimSession = $Target.CimSession }
    $aging = $null
    $ageWindow = $null
    if ($hosted.ZoneType -eq 'Primary') {
        try {
            $aging = Get-DnsServerZoneAging @server
            if ($aging.AgingEnabled) {
                $ageWindow = $aging.NoRefreshInterval + $aging.RefreshInterval
                [pscustomobject]@{ AgingSummaryState = 'Enabled' }
                if ($lease -and $ageWindow.TotalHours -lt $lease) {
                    New-DnsAuditFinding 'Warning' 'Aging window shorter than DHCP lease' $Zone ("{0} h < {1} h" -f $ageWindow.TotalHours, $lease)
                }
            }
            elseif ($hosted.DynamicUpdate -and $hosted.DynamicUpdate -ne 'None') {
                [pscustomobject]@{ AgingSummaryState = 'DisabledDynamic' }
            }
        }
        catch { New-DnsAuditFinding 'Not verified' 'Aging window' $Zone $_.Exception.Message }
    }
    $nameServers = @{}
    $nsRecords = [System.Collections.Generic.List[object]]::new()
    $srvLookups = @{}
    $addressPairLookups = @{}
    $dcReferences = @()
    $adAddresses = @()
    $nsProbes = @{}
    $delegationProbes = @{}
    $now = [datetime]::UtcNow
    $scopes = @($Zone)
    $zoneRecords = @()
    $reverseZone = $hosted.IsReverseLookupZone -or $Zone -match '(?:^|\.)(?:in-addr|ip6)\.arpa\.?$'
    if ($hosted.ZoneType -eq 'Primary' -and $AuditCustomScopes -eq 'True' -and -not $reverseZone -and $Zone -ne 'TrustAnchors') {
        try { $scopes = @(Get-ZoneScopes $Target) }
        catch { New-DnsAuditFinding 'Not verified' 'Zone Scopes' $Zone $_.Exception.Message }
    }
    foreach ($scopeName in $scopes) {
        $scopeArgs = @{}
        if ($scopeName -ne $Zone) { $scopeArgs.ZoneScope = $scopeName }
        try { $records = @(Get-DnsServerResourceRecord @Target @scopeArgs) }
        catch {
            New-DnsAuditFinding 'Not verified' 'Records' $scopeName $_.Exception.Message
            continue
        }
        if ($scopeName -eq $Zone) { $zoneRecords = $records }
        Write-AuditSrvFindings $records $scopeName $source $srvLookups
        if ($AuditAddressPairs -eq 'True' -and $scopeName -eq $Zone) {
            Write-AuditAddressPairs $records $scopeName $source $addressPairLookups
        }
        foreach ($record in $records) {
            $label = "$scopeName / $($record.HostName)"
            $type = [string]$record.RecordType
            $data = $record.RecordData
            if ($type -eq 'SOA') {
                # In a secondary zone the SOA comes from the master: nothing to change here, so report it as information.
                $soaSeverity = 'Review'
                $soaNote = ''
                if ($hosted.ZoneType -eq 'Secondary') {
                    $soaSeverity = 'Information'
                    $soaNote = 'Set on the master server: ' + (@($hosted.MasterServers | ForEach-Object { [string]$_ }) -join ', ')
                }
                elseif ($Zone -eq 'TrustAnchors') {
                    # Created and maintained by the DNS server for DNSSEC trust anchors: its SOA is normally left at the defaults.
                    $soaSeverity = 'Information'
                    $soaNote = 'System zone for DNSSEC trust anchors, its SOA is usually left at the defaults'
                }
                Test-AuditTimingRange $record.TimeToLive 3600 86400 'SOA TTL outside recommended range (s)' $label $record $scopeName $soaSeverity $soaNote
                Test-AuditTimingRange $data.MinimumTimeToLive 300 3600 'SOA Minimum outside recommended range (s)' $label $record $scopeName $soaSeverity $soaNote
                if ($hosted.IsDsIntegrated -and $hosted.SecureSecondaries -notin
                    @('TransferAnyServer','TransferToZoneNameServer','TransferToSecureServers')) { continue }
                Test-AuditTimingRange $data.ExpireLimit 604800 3600000 'SOA Expire outside recommended range (s)' $label $record $scopeName $soaSeverity $soaNote
                if ($data.ExpireLimit -and $data.RefreshInterval -and $data.ExpireLimit -le $data.RefreshInterval) {
                    $severity = if ($soaNote) { 'Information' } else { 'Warning' }
                    New-DnsAuditFinding $severity 'SOA expiry is not longer than refresh' $label ("{0} ≤ {1}" -f $data.ExpireLimit, $data.RefreshInterval) $record $scopeName
                }
                elseif ($null -ne $data.ExpireLimit -and $null -ne $data.RefreshInterval -and $null -ne $data.RetryDelay) {
                    $buffer = 2 * ($data.RefreshInterval.TotalSeconds + $data.RetryDelay.TotalSeconds)
                    if ($data.ExpireLimit.TotalSeconds -lt $buffer) {
                        New-DnsAuditFinding $soaSeverity 'SOA Expire below twice Refresh + Retry (s)' $label ("{0} < {1}" -f $data.ExpireLimit.TotalSeconds, $buffer) $record $scopeName
                    }
                }
                continue
            }
            if ($type -eq 'SRV') {
                # RFC 2782: _service._protocol.name. "autodiscover.tcp" without underscores is never queried by clients.
                $relativeName = [string]$record.HostName
                if ($relativeName -notmatch '^_[A-Za-z0-9-]+\._[A-Za-z0-9-]+(\.|$)') {
                    New-DnsAuditFinding 'Warning' 'SRV name is not in _service._protocol form' "$label ($type)" $relativeName $record $scopeName
                }
            }
            if ($type -in @('SRV', 'MX', 'CNAME')) {
                $targetName = switch ($type) {
                    'SRV' { [string]$data.DomainName }
                    'MX' { [string]$data.MailExchange }
                    'CNAME' { [string]$data.HostNameAlias }
                }
                if ($targetName.TrimEnd('.') -match '^\d{1,3}(\.\d{1,3}){3}$' -or $targetName.Contains(':')) {
                    New-DnsAuditFinding 'Warning' 'Record target is an IP address instead of a host name' "$label ($type)" $targetName $record $scopeName
                }
            }
            if ($type -eq 'NS') {
                $ownerName = Get-AuditOwnerName $record.HostName
                $ns = ([string]$data.NameServer).TrimEnd('.')
                $apex = $ownerName -eq $Zone
                if ($apex) { $nameServers[$ns] = $true }
                if ([Uri]::CheckHostName($ns) -ne [UriHostNameType]::Dns -or -not $ns.Contains('.')) {
                    $visibility = if ($checkPublicVisibility) { 'Could not verify' }
                    New-DnsAuditFinding 'Warning' 'NS target must be a fully qualified hostname' $label $ns $record $scopeName $visibility
                    continue
                }
                $nsRecords.Add([pscustomobject]@{ Owner = $ownerName; Target = $ns; Label = "$label ($type)"; Scope = $scopeName; Record = $record })
                $probeKey = "$ownerName|$ns"
                if (-not $nsProbes.ContainsKey($probeKey)) {
                    $nsProbes[$probeKey] = Get-AuditNsProbe $ownerName $ns $source $publicResolver
                }
                $probe = $nsProbes[$probeKey]
                if ($probe.Status -eq 'Unreached') {
                    New-DnsAuditFinding 'Not verified' 'NS could not be reached from this computer' $label (
                        "$ns`n$($probe.Details)`nCheck the NS from another place. From here it may be blocked by the network between sites, a firewall or missing hairpin NAT.") $record $scopeName
                }
                elseif ($probe.Status -ne 'Confirmed') {
                    $check = if ($apex) { 'Apex NS did not confirm zone SOA' } else { 'Delegated NS did not confirm child zone SOA' }
                    $severity = if ($Zone -eq 'TrustAnchors' -and $apex) { 'Review' } else { 'Warning' }
                    New-DnsAuditFinding $severity $check $label "$ns · $($probe.Details)" $record $scopeName
                }
                if (-not $apex -and $scopeName -eq $Zone -and $Zone -ne 'TrustAnchors' -and
                    -not $delegationProbes.ContainsKey($ownerName)) {
                    $delegationProbes[$ownerName] = Get-AuditDnsEndpointProblem $ownerName $source $false $true
                    if ($delegationProbes[$ownerName]) {
                        New-DnsAuditFinding 'Review' 'Child zone failed to resolve through audited DNS server' $label "$source · $($delegationProbes[$ownerName])" $record $scopeName
                    }
                }
            }
            if ($type -in @('A','AAAA','CNAME','PTR','SRV','MX','TXT')) {
                $ttl = $record.TimeToLive.TotalSeconds
                if ($type -in @('A','AAAA','CNAME','TXT') -and $null -ne $ttl -and $ttl -eq 0) {
                    New-DnsAuditFinding 'Review' 'Record TTL is zero' "$label ($type)" '0 s' $record $scopeName
                }
                elseif (($minTtl -and $ttl -lt $minTtl) -or ($maxTtl -and $ttl -gt $maxTtl)) {
                    New-DnsAuditFinding 'Warning' 'TTL outside configured limits' "$label ($type)" ("TTL {0} s · min {1} · max {2}" -f $ttl, $minTtl, $maxTtl) $record $scopeName
                }
            }
            if ($null -ne $ageWindow -and $record.Timestamp -is [datetime] -and $record.Timestamp.Year -gt 1601) {
                if (($now - $record.Timestamp.ToUniversalTime()) -gt $ageWindow) {
                    New-DnsAuditFinding 'Review' 'Timestamp past the aging window' "$label ($type)" ($record.Timestamp.ToString('u')) $record $scopeName
                }
            }
            if ($auditAd) {
                $controller = Get-AuditControllerTarget $record
                if ($controller) {
                    $dcReferences += @{ Label = "$label ($type)"; Target = $controller; Record = $record; Scope = $scopeName }
                }
                elseif ($type -in @('A','AAAA')) {
                    $adAddresses += @{ Label = "$label ($type)"; Owner = Get-AuditOwnerName $record.HostName; Record = $record; Scope = $scopeName }
                }
            }
        }
    }
    if ($nsRecords.Count -and $checkPublicVisibility) {
        Write-AuditNsVisibility $nsRecords ([string]$publicResolver)
    }
    if (-not $nameServers.Count -and $Zone -ne 'TrustAnchors') { New-DnsAuditFinding 'Warning' 'No apex NS records' $Zone '' }
    $apexNs = @($nsRecords | Where-Object Owner -eq $Zone)
    $apexNames = @($apexNs | Where-Object Scope -eq $Zone | ForEach-Object Target | Sort-Object -Unique)
    Write-AuditTransferFindings $hosted $apexNames $source
    if ($Zone -ne 'TrustAnchors') {
        Write-AuditDelegation $Zone $source $apexNames
        Write-AuditNsAddressStates $Zone $source $apexNames $hosted $publicResolver
        Write-AuditDnsSecNs $Zone $hosted $source $apexNames
        Write-AuditSplitConsistency $Zone $source $hosted
        $scopeRecords = Get-AuditScopeRecords $Zone $zoneRecords
        Write-AuditCnameChains $Zone $source $scopeRecords ($AuditActiveTests -eq 'True')
        if ($AuditActiveTests -eq 'True') {
            Write-AuditActiveZoneTests $Zone $source $zoneRecords $apexNames
            Write-AuditQuerySeries $Zone @(Get-AuditZoneEndpoints $source $apexNames)
            if (-not $reverseZone) {
                $policyContext = Get-AuditPolicyContext $Zone
                Write-AuditWildcardTests $Zone $source $scopeRecords $policyContext
                Write-AuditResolverTests $Zone $source $scopeRecords $policyContext
            }
        }
        if ($AuditMailDns -eq 'True' -and -not $reverseZone) { Write-AuditMailDns $Zone $source $zoneRecords }
    if ($AuditDhcp -eq 'True') { Write-AuditDhcpLeases $Zone $source $zoneRecords $hosted }
    }
    Write-AuditAdTransfer $hosted $source
    $directoryNs = if ($Zone -eq 'TrustAnchors') { @($nsRecords) } else { $apexNs }
    if ($auditAd -and ($dcReferences.Count -or @($directoryNs).Count)) {
        $directoryServer = if ($AuditDirectoryServer) { $AuditDirectoryServer } else { $source }
        try {
            $liveControllers = [SplitDns.AdReplication]::ReadForestControllers($directoryServer, $Credential)
            foreach ($reference in $dcReferences) {
                if ($reference.Target -and $reference.Target -notin $liveControllers) {
                    New-DnsAuditFinding 'Review' 'DC target absent from AD inventory' $reference.Label $reference.Target $reference.Record $reference.Scope
                }
            }
            $staleTargets = @($dcReferences | ForEach-Object Target | Where-Object { $_ -notin $liveControllers } | Sort-Object -Unique)
            $staleAddresses = @{}
            $activeAddresses = @{}
            foreach ($entry in $adAddresses) {
                $address = [string]$entry.Record.RecordData.IPv4Address + [string]$entry.Record.RecordData.IPv6Address
                if (-not $address) { continue }
                if ($entry.Owner -in $staleTargets) { $staleAddresses["$($entry.Scope)|$address"] = $entry.Owner }
                if ($entry.Owner -in $liveControllers) { $activeAddresses["$($entry.Scope)|$address"] = $true }
            }
            foreach ($entry in $adAddresses) {
                if ($entry.Owner -in $staleTargets) {
                    New-DnsAuditFinding 'Review' 'Address record linked to absent AD controller' $entry.Label $entry.Owner $entry.Record $entry.Scope
                }
                elseif ($entry.Owner -eq $Zone -or $entry.Owner -like 'gc._msdcs.*') {
                    $address = [string]$entry.Record.RecordData.IPv4Address + [string]$entry.Record.RecordData.IPv6Address
                    $key = "$($entry.Scope)|$address"
                    if ($staleAddresses.ContainsKey($key) -and -not $activeAddresses.ContainsKey($key)) {
                        New-DnsAuditFinding 'Review' 'Address record linked to absent AD controller' $entry.Label "$address · $($staleAddresses[$key])" $entry.Record $entry.Scope
                    }
                }
            }
            $controllerAddresses = $null
            $transferAddresses = @($hosted.SecondaryServers | ForEach-Object { [string]$_ } | Where-Object { $_ })
            foreach ($entry in $directoryNs) {
                if ($entry.Target -in $liveControllers) { continue }
                # Compare by address: ns1.example.com may be another name of a DC.
                $probeKey = "$($entry.Owner)|$($entry.Target)"
                $nsProbe = if ($nsProbes.ContainsKey($probeKey)) { $nsProbes[$probeKey] } else { $null }
                $nsAddresses = @(Get-AuditHostAddresses $entry.Target $source)
                if (-not $nsAddresses.Count -and $nsProbe) { $nsAddresses = @($nsProbe.Addresses) }
                if ($null -eq $controllerAddresses) {
                    $controllerAddresses = @{}
                    foreach ($controller in $liveControllers) {
                        foreach ($ip in (Get-AuditHostAddresses $controller $source)) { $controllerAddresses[$ip] = $controller }
                    }
                }
                $sameController = @($nsAddresses | Where-Object { $controllerAddresses.ContainsKey($_) } |
                    ForEach-Object { $controllerAddresses[$_] } | Sort-Object -Unique)
                if ($sameController.Count) {
                    New-DnsAuditFinding 'Information' 'NS name is another name of an AD controller' $entry.Label "$($entry.Target) = $($sameController -join ', ')" $entry.Record $entry.Scope
                    continue
                }
                # A non-DC server that holds a copy of the zone (secondary that receives transfers and answers with the SOA)
                $receives = $hosted.SecureSecondaries -eq 'TransferToZoneNameServer' -or
                    @($nsAddresses | Where-Object { $_ -in $transferAddresses }).Count -gt 0
                $answers = $nsProbe -and $nsProbe.Status -eq 'Confirmed'
                if ($nsProbe -and $nsProbe.Status -eq 'Unreached') {
                    # Not reachable from here: whether it holds a copy is unknown, so do not call it a stray NS.
                    New-DnsAuditFinding 'Not verified' 'NS outside AD could not be checked from this computer' $entry.Label $entry.Target $entry.Record $entry.Scope
                    continue
                }
                if ($answers -and ($receives -or $hosted.IsDsIntegrated)) {
                    $copyDetails = $entry.Target
                    if ($nsAddresses.Count) { $copyDetails += " ($($nsAddresses -join ', '))" }
                    if (-not $receives) {
                        # Transfer settings of an AD zone are stored on each DC: the copy may be fed by another DC.
                        $copyDetails += "`nThis server does not transfer the zone to it; the copy is received from another domain controller."
                    }
                    New-DnsAuditFinding 'Information' 'NS is a secondary copy outside AD' $entry.Label $copyDetails $entry.Record $entry.Scope
                    continue
                }
                New-DnsAuditFinding 'Review' 'NS target absent from AD inventory' $entry.Label $entry.Target $entry.Record $entry.Scope
            }
        }
        catch { New-DnsAuditFinding 'Not verified' 'AD controller inventory' $directoryServer $_.Exception.Message }
    }
}

