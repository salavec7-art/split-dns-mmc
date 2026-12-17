. (Join-Path $PSScriptRoot 'DnsCommon.ps1')
. (Join-Path $PSScriptRoot 'DnsReplication.ps1')
. (Join-Path $PSScriptRoot 'DnsAudit.ps1')
. (Join-Path $PSScriptRoot 'DnsAdMetadata.ps1')
. (Join-Path $PSScriptRoot 'DnsSec.ps1')
. (Join-Path $PSScriptRoot 'DnsPolicies.ps1')
. (Join-Path $PSScriptRoot 'DnsTransfer.ps1')
. (Join-Path $PSScriptRoot 'DnsJournal.ps1')
. (Join-Path $PSScriptRoot 'DnsReplace.ps1')
# Read-Dns.ps1 (not loaded here) defines it at run time; tests mock it.
if (-not (Get-Command Open-PeerSession -ErrorAction SilentlyContinue)) { function Open-PeerSession([string]$Server) { throw 'Open-PeerSession is defined in Read-Dns.ps1.' } }

Describe 'Client networks referenced by a zone' {
    It 'includes EQ and NE networks once and limits policy details to the selected zone' {
        function Get-DnsServerQueryResolutionPolicy {
            [CmdletBinding()]param([string]$ZoneName)
            if ($ZoneName -ne 'example.test') { throw 'Unexpected zone' }
            [pscustomobject]@{
                Name = 'Edge'; IsEnabled = $true; ProcessingOrder = 1; Action = 'Allow'; Condition = 'And'
                Criteria = @([pscustomobject]@{ CriteriaType = 'ClientSubnet'; Criteria = @('EQ,Office','NE,Guest,Office') })
                Content = @([pscustomobject]@{ ScopeName = 'edge'; Weight = 1 })
            }
            [pscustomobject]@{
                Name = 'Unrelated'; Criteria = @([pscustomobject]@{ CriteriaType = 'Fqdn'; Criteria = 'EQ,example.test' })
            }
        }
        $Zone = 'example.test'
        $Scope = 'Office'
        $target = @{ ZoneName = $Zone }
        $networks = @(Read-ZoneNetworks $target)
        ($networks.Name -join ',') | Should Be 'Guest,Office'
        ($networks.Policies -join ',') | Should Be 'Edge,Edge'
        $links = @(Read-NetworkPolicies $target)
        $links.Count | Should Be 1
        $links[0].Zone | Should Be $Zone
        $links[0].'Network criterion' | Should Be 'EQ / NE'
        $links[0].'Zone / recursion scopes' | Should Be 'edge,1'
    }
}

Describe 'Russian UI translations' {
    It 'contains each literal translation key and has no duplicate keys' {
        $keys = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        $dictionary = [IO.File]::ReadAllLines((Join-Path $PSScriptRoot 'DnsText.ru.txt'))
        foreach ($line in $dictionary) {
            $delimiter = $line.IndexOf('|')
            if ($delimiter -gt 0 -and -not $keys.Add($line.Substring(0, $delimiter))) {
                throw "Duplicate translation key: $line"
            }
        }
        $pattern = 'DnsText\.(?:Get|Format)\(\s*"((?:[^"\\]|\\.)*)"'
        $missing = @(foreach ($file in (Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.cs')) {
            foreach ($match in [regex]::Matches([IO.File]::ReadAllText($file.FullName), $pattern)) {
                $key = $match.Groups[1].Value.TrimEnd()
                if ($key -and -not $keys.Contains($key)) { $key }
            }
        })
        if ($missing.Count) { throw "Missing Russian translations: $($missing -join ', ')" }
    }

    It 'translates complete message box texts and captions' {
        $keys = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($line in [IO.File]::ReadAllLines((Join-Path $PSScriptRoot 'DnsText.ru.txt'))) {
            $delimiter = $line.IndexOf('|')
            if ($delimiter -gt 0) { [void]$keys.Add($line.Substring(0, $delimiter)) }
        }
        # Only a literal that is the whole argument; a composed text is checked through its Format key.
        $literal = '"((?:[^"\\]|\\.)*)"'
        $pattern = 'DnsText\.Message\(\s*[\w.]+,\s*(?:' + $literal + '\s*,|[^,"()]+,)\s*' + $literal + '\s*[,)]'
        $missing = @(foreach ($file in (Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.cs')) {
            foreach ($match in [regex]::Matches([IO.File]::ReadAllText($file.FullName), $pattern)) {
                foreach ($group in @($match.Groups[1], $match.Groups[2])) {
                    $key = $group.Value.TrimEnd()
                    if ($group.Success -and $key -cnotmatch '^[A-Z0-9]+$' -and -not $keys.Contains($key)) { "$($file.Name): $key" }
                }
            }
        })
        if ($missing.Count) { throw "Missing Russian translations: $($missing -join '; ')" }
    }
}

Describe 'Built-in help' {
    It 'has every toc topic in each language and only links to toc topics' {
        $root = Join-Path $PSScriptRoot 'Help'
        $toc = [IO.File]::ReadAllText((Join-Path $root 'toc.json'), [Text.Encoding]::UTF8) | ConvertFrom-Json
        $files = @($toc.topics | ForEach-Object { $_.file })
        $problems = @(foreach ($language in $toc.languages) {
            foreach ($file in $files) {
                $path = Join-Path (Join-Path $root $language) $file
                if (-not (Test-Path -LiteralPath $path)) { "$language/$file missing"; continue }
                $folder = Split-Path $file -Parent
                foreach ($match in [regex]::Matches([IO.File]::ReadAllText($path, [Text.Encoding]::UTF8), '\]\(([^)\s:]+\.md)\)')) {
                    $parts = New-Object System.Collections.Generic.List[string]
                    foreach ($part in (($folder.Replace('\', '/') + '/' + $match.Groups[1].Value) -split '/')) {
                        if ($part -eq '..') { if ($parts.Count) { $parts.RemoveAt($parts.Count - 1) } }
                        elseif ($part -and $part -ne '.') { $parts.Add($part) }
                    }
                    if ($files -notcontains ($parts -join '/')) { "$language/$file -> $($match.Groups[1].Value)" }
                }
            }
        })
        if ($problems.Count) { throw ($problems -join '; ') }
    }
}

Describe 'DNS client subnet validation' {
    It 'parses both address families and accepts prefix boundaries' {
        $parsed = Read-ClientNetworkPrefixes '0.0.0.0/0,192.0.2.1/32' "::/0;2001:DB8::1/128"
        ($parsed.IPv4Subnet -join ',') | Should Be '0.0.0.0/0,192.0.2.1/32'
        ($parsed.IPv6Subnet -join ',') | Should Be '::/0,2001:db8::1/128'
    }

    It 'rejects the wrong family and out-of-range mask' {
        { Read-ClientNetworkPrefixes '::/0' '' } | Should Throw
        { Read-ClientNetworkPrefixes '' '2001:db8::/129' } | Should Throw
    }
}

Describe 'DNS record comparison' {
    It 'treats equivalent names for an apex as one key' {
        $Zone = 'example.test'
        $one = [pscustomobject]@{HostName = '@'; RecordType = 'A'; RecordData = '192.0.2.1'}
        $two = [pscustomobject]@{HostName = $Zone; RecordType = 'a'; RecordData = '192.0.2.1'}
        (Get-ScopeCopyKey $one) | Should Be (Get-ScopeCopyKey $two)
    }

    It 'distinguishes a TTL change from a missing record and ignores AD SOA' {
        $source = @{ Scopes = @{ default = @(
            [pscustomobject]@{Name='test';Type='A';TTL='00:05:00';Key='left';DataKey='192.0.2.1'},
            [pscustomobject]@{Name='missing';Type='TXT';Key='text';DataKey='hello'},
            [pscustomobject]@{Name='@';Type='SOA';Key='soa1'}
        ) } }
        $peer = @{ Scopes = @{ default = @(
            [pscustomobject]@{Name='test';Type='A';TTL='00:10:00';Key='right';DataKey='192.0.2.1'},
            [pscustomobject]@{Name='@';Type='SOA';Key='soa2'}
        ) } }
        $rows = @(Compare-SnapshotRecords $source $peer -IgnoreSoa)
        $rows.Count | Should Be 2
        ($rows | Where-Object Name -eq 'test').Status | Should Be 'TTL differs'
        ($rows | Where-Object Name -eq 'missing').Status | Should Be 'Missing on NS'
    }

    It 'treats a different apex NS set of two AD copies as replication in progress' {
        $source = @{ Scopes = @{ default = @(
            [pscustomobject]@{Name='@';Type='NS';Key='ns-dc01';DataKey='dc01.example.com.'},
            [pscustomobject]@{Name='@';Type='A';Key='a';DataKey='192.0.2.1'}
        ) } }
        $peer = @{ Scopes = @{ default = @(
            [pscustomobject]@{Name='@';Type='NS';Key='ns-dc01';DataKey='dc01.example.com.'},
            [pscustomobject]@{Name='@';Type='NS';Key='ns-dc04';DataKey='dc04.example.com.'},
            [pscustomobject]@{Name='@';Type='A';Key='a';DataKey='192.0.2.1'},
            [pscustomobject]@{Name='www';Type='NS';Key='ns-sub';DataKey='dc04.example.com.'}
        ) } }
        $rows = @(Compare-SnapshotRecords $source $peer -IgnoreSoa -AdApexNs)
        @($rows | Where-Object Status -eq 'NS replicating').Count | Should Be 1
        ($rows | Where-Object Name -eq 'www').Status | Should Be 'Only on NS'
        # without -AdApexNs (file or secondary copy) the apex NS is an ordinary difference
        (@(Compare-SnapshotRecords $source $peer -IgnoreSoa) | Where-Object Name -eq '@').Status | Should Be 'Only on NS'
        # the audit does not report apex NS replication as a finding
        $apexOnly = @($rows | Where-Object Status -eq 'NS replicating')
        (Get-AuditPeerSplitFindings 'dc04' @() @() @() $apexOnly $true).Check | Should Be 'Split DNS configuration matches on server'
    }
}

Describe 'Windows DNS query error IDs' {
    It 'normalizes SERVFAIL with and without the DNS_ERROR prefix' {
        (Get-DnsQueryErrorId ([pscustomobject]@{FullyQualifiedErrorId='DNS_ERROR_RCODE_SERVER_FAILURE,ResolveDnsName'})) | Should Be 'RCODE_SERVER_FAILURE'
        (Get-DnsQueryErrorId ([pscustomobject]@{FullyQualifiedErrorId='RCODE_SERVER_FAILURE,ResolveDnsName'})) | Should Be 'RCODE_SERVER_FAILURE'
    }
}

Describe 'Audit root hints and forwarders' {
    It 'accepts current root hints and reports outdated, duplicate and missing addresses' {
        Test-AuditRootHint 'c.root-servers.net.' @('192.33.4.12', '2001:500:2::c') | Should BeNullOrEmpty
        Test-AuditRootHint 'c.root-servers.net.' @('192.33.4.12') | Should BeNullOrEmpty
        $b = Test-AuditRootHint 'b.root-servers.net.' @('192.228.79.201')
        $b | Should Match 'Outdated address: 192\.228\.79\.201'
        $b | Should Match 'Missing address: 170\.247\.170\.2'
        Test-AuditRootHint 'a.root-servers.net.' @('198.41.0.4', '198.41.0.4') | Should Match 'Duplicate address: 198\.41\.0\.4'
    }
    It 'reports forwarders that mix filtering levels only' {
        Test-AuditForwarderProfiles @('77.88.8.8', '8.8.8.8', '1.1.1.1', '2001:4860:4860::8888') | Should BeNullOrEmpty
        Test-AuditForwarderProfiles @('10.0.0.1', '77.88.8.88', '77.88.8.2') | Should BeNullOrEmpty
        # same level from different providers is not a mix
        Test-AuditForwarderProfiles @('77.88.8.88', '9.9.9.9', '1.1.1.2') | Should BeNullOrEmpty
        $mixed = Test-AuditForwarderProfiles @('77.88.8.88', '77.88.8.2', '77.88.8.8')
        $lines = @($mixed -split "`n")
        $lines[0] | Should Be 'Yandex basic (None): 77.88.8.8'
        $lines[1] | Should Be 'Yandex safe (Malware): 77.88.8.88, 77.88.8.2'
    }
    It 'describes each forwarder for the settings tooltip' {
        $result = Format-AuditForwarderProfiles @('2A02:6B8::FEED:0FF', '94.140.14.15', '10.71.0.2')
        $result.Lines[0] | Should Be 'Yandex basic (None): 2A02:6B8::FEED:0FF'
        $result.Lines[1] | Should Be 'AdGuard family (Family): 94.140.14.15'
        $result.Lines[2] | Should Be 'Not a known public resolver: 10.71.0.2'
        $result.Levels.Count | Should Be 2
        (Get-AuditResolverProfile '193.58.251.251').Level | Should Be 'Account'
        Get-AuditResolverProfile 'bad' | Should BeNullOrEmpty
    }
}

Describe 'Audit NS probes from another site' {
    It 'resolves the NS through the audited server first and then the public resolver' {
        Mock Get-AuditHostAddresses { if ($Server -eq '8.8.8.8') { @('203.0.113.251') } else { @() } }
        @(Resolve-AuditNsAddresses 'ns1.example.ru' 'ns3-local' '8.8.8.8') | Should Be '203.0.113.251'
        Mock Get-AuditHostAddresses { if ($Server -eq 'ns3-local') { @('10.0.0.5') } else { @('192.0.2.1') } }
        @(Resolve-AuditNsAddresses 'ns1.example.ru' 'ns3-local' '8.8.8.8') | Should Be '10.0.0.5'
    }
    It 'never asks the public resolver for an internal NS name' {
        Mock Get-AuditHostAddresses { @() }
        Mock Get-AuditHostAddresses { @('203.0.113.9') } -ParameterFilter { $Server -eq '8.8.8.8' }
        @(Resolve-AuditNsAddresses 'hq-dc101.corp.lan' 'ns3-local' '8.8.8.8' | Where-Object { $_ -eq '203.0.113.9' }).Count | Should Be 0
        Assert-MockCalled Get-AuditHostAddresses -Times 0 -Scope It -ParameterFilter { $Server -eq '8.8.8.8' }
    }
    It 'reports a timeout or an unresolved name as unreached, a real answer without SOA as a failure' {
        Mock Resolve-AuditNsAddresses { @('10.0.0.5', '10.0.0.6') }
        Mock Get-AuditDnsEndpointResult { if ($Server -eq '10.0.0.6') { @{ Status = 'Confirmed'; Details = '' } } else { @{ Status = 'NoResponse'; Details = 'timeout' } } }
        (Get-AuditNsProbe 'example.ru' 'ns1.example.ru' 'src' $null).Status | Should Be 'Confirmed'
        Mock Get-AuditDnsEndpointResult { @{ Status = 'NoResponse'; Details = 'timeout' } }
        $probe = Get-AuditNsProbe 'example.ru' 'ns1.example.ru' 'src' $null
        $probe.Status | Should Be 'Unreached'
        $probe.Addresses.Count | Should Be 2
        Mock Get-AuditDnsEndpointResult { @{ Status = 'NoSoa'; Details = 'refused' } }
        (Get-AuditNsProbe 'example.ru' 'ns1.example.ru' 'src' $null).Status | Should Be 'NoSoa'
        Mock Resolve-AuditNsAddresses { @() }
        $probe = Get-AuditNsProbe 'example.ru' 'ns1.example.ru' 'src' $null
        $probe.Status | Should Be 'Unreached'
        $probe.Details | Should Be 'The NS name does not resolve from this computer.'
    }
}

Describe 'Review fixes 2026-12-12: unknown DS, public resolver, DNSKEY timeout, NS addresses' {
    function New-TestError([string]$Id) {
        New-Object Management.Automation.ErrorRecord((New-Object Exception $Id), $Id, 'NotSpecified', $null)
    }
    It 'treats an unreadable local parent DS as unknown and a missing one as absent' {
        Mock Get-DnsServerZone { [pscustomobject]@{ ZoneName = 'example.local'; ZoneType = 'Primary'; IsAutoCreated = $false } }
        Mock Get-DnsServerResourceRecord { throw (New-TestError 'WIN32 5,Get-DnsServerResourceRecord') }
        (Get-DnsSecLocalParent 'child.example.local' @{}).DsVerified | Should Be $false
        Mock Get-DnsServerResourceRecord { throw (New-TestError 'WIN32 9714,Get-DnsServerResourceRecord') }
        $local = Get-DnsSecLocalParent 'child.example.local' @{}
        $local.DsVerified | Should Be $true
        @($local.Ds).Count | Should Be 0
    }
    It 'returns an unverified public parent when the parent lookup fails, none only on NXDOMAIN' {
        Mock Resolve-DnsName { throw (New-TestError 'ERROR_TIMEOUT,Microsoft.DnsClient.Commands.ResolveDnsName') }
        $public = Get-DnsSecPublicParent 'example.ru' '192.0.2.53'
        $public | Should Not BeNullOrEmpty
        $public.Verified | Should Be $false
        Mock Resolve-DnsName { throw (New-TestError 'DNS_ERROR_RCODE_NAME_ERROR,Microsoft.DnsClient.Commands.ResolveDnsName') }
        Get-DnsSecPublicParent 'example.ru' '192.0.2.53' | Should BeNullOrEmpty
    }
    It 'sends nothing outside without a public resolver and does not call a DNSKEY timeout unsigned' {
        $script:found = @()
        Mock New-DnsAuditFinding { $script:found += [pscustomobject]@{ Severity = $Severity; Check = $Check } }
        Mock Resolve-DnsName { throw 'must not be called' }
        $publicResolver = $null
        Write-AuditDnsSec 'example.ru' ([pscustomobject]@{ IsSigned = $false; ZoneType = 'Primary'; IsReverseLookupZone = $false; IsAutoCreated = $false })
        Assert-MockCalled Resolve-DnsName -Times 0 -Scope It
        $publicResolver = [ipaddress]'192.0.2.53'
        Mock Resolve-DnsName {
            if ($Type -eq 'DS') { [pscustomobject]@{ Type = 'DS'; KeyTag = 1; Algorithm = 13; DigestType = 2 } }
            else { throw (New-TestError 'ERROR_TIMEOUT,Microsoft.DnsClient.Commands.ResolveDnsName') }
        }
        Write-AuditDnsSec 'example.ru' ([pscustomobject]@{ IsSigned = $false; ZoneType = 'Primary'; IsReverseLookupZone = $false; IsAutoCreated = $false })
        @($script:found | Where-Object Severity -eq 'Critical').Count | Should Be 0
        @($script:found | Where-Object Severity -eq 'Not verified').Count | Should Be 1
    }
    It 'keeps a signed internal zone away from the public resolver' {
        Mock Get-DnsSecZoneState { [pscustomobject]@{ Checks = @(); Light = [bool]$Light; Resolver = $Resolver } }
        Mock New-DnsAuditFinding { }
        $publicResolver = [ipaddress]'77.88.8.8'
        Write-AuditDnsSec 'corp.lan' ([pscustomobject]@{ IsSigned = $true; ZoneType = 'Primary'; IsReverseLookupZone = $false; IsAutoCreated = $false })
        Assert-MockCalled Get-DnsSecZoneState -Times 1 -Scope It -ParameterFilter { $Light -and -not $Resolver }
        Write-AuditDnsSec 'example.ru' ([pscustomobject]@{ IsSigned = $true; ZoneType = 'Primary'; IsReverseLookupZone = $false; IsAutoCreated = $false })
        Assert-MockCalled Get-DnsSecZoneState -Times 1 -Scope It -ParameterFilter { $Resolver -eq '77.88.8.8' }
    }
    It 'asks every address of an NS before reporting it' {
        Mock Resolve-AuditNsAddresses { @('192.0.2.1', '192.0.2.2') }
        Mock Get-AuditDnsEndpointResult { if ($Server -eq '192.0.2.2') { @{ Status = 'Confirmed'; Details = '' } } else { @{ Status = 'NoSoa'; Details = 'refused' } } }
        (Get-AuditNsProbe 'example.ru' 'ns1.example.ru' 'src' $null).Status | Should Be 'Confirmed'
    }
}

Describe 'Audit secondary zone expiry margin' {
    $soa = [pscustomobject]@{ ExpireLimit = [TimeSpan]::FromDays(7); RefreshInterval = [TimeSpan]::FromMinutes(15) }
    $now = [datetime]'2026-12-12 12:00'
    It 'counts from the later of the SOA check and the transfer' {
        $z = [pscustomobject]@{ LastSuccessfulSoaCheck = $now.AddMinutes(-10); LastSuccessfulZoneTransfer = $now.AddDays(-20) }
        $row = Get-AuditSecondaryExpiryFinding $z $soa 'dc' $now
        $row.Severity | Should Be 'Information'
        $row.Details | Should Match 'Time left \(d\.hh:mm\): 6\.23:50'
    }
    It 'warns when the master has been silent and less than a day is left' {
        $z = [pscustomobject]@{ LastSuccessfulSoaCheck = $now.AddDays(-6.5); LastSuccessfulZoneTransfer = $now.AddDays(-6.5) }
        $row = Get-AuditSecondaryExpiryFinding $z $soa 'dc' $now
        $row.Severity | Should Be 'Warning'
        $row.Check | Should Be 'Secondary zone is not refreshing from the master'
        (Get-AuditSecondaryExpiryFinding ([pscustomobject]@{ LastSuccessfulSoaCheck = $now.AddDays(-2) }) $soa 'dc' $now).Severity | Should Be 'Review'
    }
    It 'reports an expired zone and an unknown history' {
        $z = [pscustomobject]@{ LastSuccessfulSoaCheck = $now.AddDays(-8); LastSuccessfulZoneTransfer = [datetime]'1970-01-01' }
        $row = Get-AuditSecondaryExpiryFinding $z $soa 'dc' $now
        $row.Severity | Should Be 'Critical'
        $row.Details | Should Match 'Time left \(d\.hh:mm\): -1\.00:00'
        (Get-AuditSecondaryExpiryFinding ([pscustomobject]@{ LastSuccessfulSoaCheck = [datetime]'1970-01-01' }) $soa 'dc' $now).Severity | Should Be 'Not verified'
        (Get-AuditSecondaryExpiryFinding $z $null 'dc' $now).Severity | Should Be 'Not verified'
    }
}

Describe 'Audit policy order and references' {
    function New-TestPolicy([string]$Name, [int]$Order, [object[]]$Criteria, [string]$Scope = 'internal', [string]$Level = 'Zone',
        [string]$Condition = 'And', [string]$AppliesOn = 'QueryProcessing', [string]$Action = 'Allow') {
        [pscustomobject]@{ Name = $Name; ProcessingOrder = $Order; IsEnabled = $true; Action = $Action; Condition = $Condition
            Level = $Level; AppliesOn = $AppliesOn; RecursionScope = ''
            Criteria = @(for ($i = 0; $i -lt $Criteria.Count; $i += 2) { [pscustomobject]@{ CriteriaType = $Criteria[$i]; Criteria = $Criteria[$i + 1] } })
            Content = @([pscustomobject]@{ ScopeName = $Scope; Weight = 1 }) }
    }
    $subnets = @{ Big = @('10.0.0.0/8'); Branch = @('10.12.0.0/16'); Office = @('172.20.0.0/16') }
    $scopes = @('example.ru', 'internal', 'branch')
    function Get-TestRows($ServerPolicies, $ZonePolicies) {
        @(Get-AuditPolicyFindings $ServerPolicies $ZonePolicies $subnets $scopes $null 'example.ru' 'dc')
    }
    It 'finds a later policy whose subnet lies inside an earlier one' {
        $rows = Get-TestRows @() @((New-TestPolicy 'all' 1 @('ClientSubnet', 'EQ,Big')), (New-TestPolicy 'branch' 2 @('ClientSubnet', 'EQ,Branch') 'branch'))
        @($rows).Count | Should Be 1
        $rows[0].Severity | Should Be 'Warning'
        $rows[0].Check | Should Be 'Policy never applies: an earlier policy takes all its queries'
        $rows[0].Object | Should Be 'branch'
        $rows[0].Details | Should Match 'Applies first: all \(zone example.ru, order 1, Allow\)'
        $rows[0].Details | Should Match 'Example query: test.example.ru A from 10\.12\.0\.1'
    }
    It 'reports a partial overlap for review and keeps disjoint subnets quiet' {
        $rows = Get-TestRows @() @((New-TestPolicy 'branch' 1 @('ClientSubnet', 'EQ,Branch') 'branch'), (New-TestPolicy 'all' 2 @('ClientSubnet', 'EQ,Big')))
        @($rows).Count | Should Be 1
        $rows[0].Severity | Should Be 'Review'
        $rows[0].Details | Should Match 'from 10\.12\.0\.1'
        (Get-TestRows @() @((New-TestPolicy 'office' 1 @('ClientSubnet', 'EQ,Office')), (New-TestPolicy 'branch' 2 @('ClientSubnet', 'EQ,Branch') 'branch'))).Count |
            Should Be 0
    }
    It 'compares the other criteria: a narrower earlier policy takes only part' {
        $rows = Get-TestRows @() @((New-TestPolicy 'a' 1 @('ClientSubnet', 'EQ,Big', 'QType', 'EQ,A')), (New-TestPolicy 'b' 2 @('ClientSubnet', 'EQ,Branch')))
        $rows[0].Severity | Should Be 'Review'
        $rows = Get-TestRows @() @((New-TestPolicy 'a' 1 @('ClientSubnet', 'EQ,Big')), (New-TestPolicy 'b' 2 @('ClientSubnet', 'EQ,Branch', 'QType', 'EQ,AAAA')))
        $rows[0].Severity | Should Be 'Warning'
        $rows[0].Details | Should Match 'AAAA from 10\.12\.0\.1'
        (Get-TestRows @() @((New-TestPolicy 'a' 1 @('ClientSubnet', 'EQ,Big', 'QType', 'EQ,A')), (New-TestPolicy 'b' 2 @('ClientSubnet', 'EQ,Branch', 'QType', 'EQ,MX')))).Count |
            Should Be 0
    }
    It 'compares FQDN patterns' {
        Test-AuditFqdnCovers '*.example.ru' 'www.example.ru' | Should Be $true
        Test-AuditFqdnCovers '*.example.ru' '*.a.example.ru' | Should Be $true
        Test-AuditFqdnCovers '*.example.ru' 'example.ru' | Should Be $false
        $rows = Get-TestRows @() @((New-TestPolicy 'a' 1 @('Fqdn', 'EQ,*.example.ru')), (New-TestPolicy 'b' 2 @('Fqdn', 'EQ,www.example.ru')))
        $rows[0].Severity | Should Be 'Warning'
        $rows[0].Details | Should Match 'Example query: www.example.ru A from any client'
        (Get-TestRows @() @((New-TestPolicy 'a' 1 @('Fqdn', 'EQ,*.other.ru')), (New-TestPolicy 'b' 2 @('Fqdn', 'EQ,www.example.ru')))).Count | Should Be 0
    }
    It 'makes no order claim for Or conditions and NE clauses' {
        (Get-TestRows @() @((New-TestPolicy 'a' 1 @('ClientSubnet', 'EQ,Big', 'QType', 'EQ,A') -Condition Or), (New-TestPolicy 'b' 2 @('ClientSubnet', 'EQ,Branch')))).Count |
            Should Be 0
        (Get-TestRows @() @((New-TestPolicy 'a' 1 @('ClientSubnet', 'NE,Office')), (New-TestPolicy 'b' 2 @('ClientSubnet', 'EQ,Branch')))).Count | Should Be 0
    }
    It 'puts server-level policies before the zone ones, but not recursion policies' {
        $deny = New-TestPolicy 'deny-big' 1 @('ClientSubnet', 'EQ,Big') '' 'Server' -Action Deny
        $rows = Get-TestRows @($deny) @(New-TestPolicy 'branch' 1 @('ClientSubnet', 'EQ,Branch') 'branch')
        $rows[0].Details | Should Match 'Applies first: deny-big \(server, order 1, Deny\)'
        $recursion = New-TestPolicy 'rec' 1 @('ClientSubnet', 'EQ,Big') '' 'Server' -AppliesOn Recursion
        (Get-TestRows @($recursion) @(New-TestPolicy 'branch' 1 @('ClientSubnet', 'EQ,Branch') 'branch')).Count | Should Be 0
    }
    It 'finds missing client subnets and zone scopes' {
        $rows = Get-TestRows @() @(New-TestPolicy 'a' 1 @('ClientSubnet', 'EQ,Gone') 'nosuch')
        @($rows | Where-Object Check -eq 'Policy refers to a missing client subnet').Count | Should Be 1
        @($rows | Where-Object Check -eq 'Policy refers to a missing zone scope').Count | Should Be 1
    }
    It 'reports overlapping client subnets in the server audit' {
        $rows = @(Get-AuditPolicyFindings @() @() $subnets $null @() '' 'dc')
        @($rows).Count | Should Be 1
        $rows[0].Check | Should Be 'Client subnets overlap'
        $rows[0].Object | Should Be 'Big, Branch'
    }
}

Describe 'Audit Split DNS control queries' {
    function New-SplitPolicy([string]$Name, [int]$Order, [string]$Type, [string]$Value, [string]$Scope, [string]$Action = 'Allow', [string]$Level = 'Zone') {
        [pscustomobject]@{ Name = $Name; ProcessingOrder = $Order; IsEnabled = $true; Action = $Action; Condition = 'And'; Level = $Level
            AppliesOn = 'QueryProcessing'; Criteria = @([pscustomobject]@{ CriteriaType = $Type; Criteria = $Value })
            Content = @(if ($Scope) { [pscustomobject]@{ ScopeName = $Scope; Weight = 1 } }) }
    }
    $networks = @{ Branch = [pscustomobject]@{ Name = 'Branch'; IPv4Subnet = @('10.12.0.0/16'); IPv6Subnet = @() } }
    $request = { param($a) @{ Name = 'app.example.ru'; Type = 'A'; Time = [timespan]'12:00'; Address = [ipaddress]$a; Protocol = 'IPv4'; Transport = 'UDP' } }
    It 'finds the deciding policy and its scope for a client address' {
        $policies = @(New-SplitPolicy 'branch' 1 'ClientSubnet' 'EQ,Branch' 'branch')
        $d = Get-AuditPolicyDecision $policies (& $request '10.12.0.5') $networks 'example.ru'
        $d.Policy | Should Be 'branch'
        $d.Scopes | Should Be 'branch'
        $d = Get-AuditPolicyDecision $policies (& $request '172.20.1.1') $networks 'example.ru'
        $d.State | Should Be 'Default'
        $d.Scopes | Should Be 'example.ru'
        $deny = New-SplitPolicy 'deny' 1 'ClientSubnet' 'EQ,Branch' '' 'Deny' 'Server'
        (Get-AuditPolicyDecision @($deny) (& $request '10.12.0.5') $networks 'example.ru').Action | Should Be 'Deny'
        (Get-AuditPolicyDecision @(New-SplitPolicy 'if' 1 'ServerInterfaceIP' 'EQ,10.0.0.1' 'x') (& $request '10.12.0.5') $networks 'example.ru').State |
            Should Be 'Unknown'
    }
    It 'compares an answer with the expected one' {
        $exp = [pscustomobject]@{ Code = 'NOERROR'; Data = '10.0.0.1'; Alternatives = @('10.0.0.1') }
        Test-AuditSplitAnswer $exp ([pscustomobject]@{ Code = 'NOERROR'; Data = '10.0.0.1' }) | Should Be 'Matches'
        Test-AuditSplitAnswer $exp ([pscustomobject]@{ Code = 'NOERROR'; Data = '194.0.0.1' }) | Should Be 'Differs'
        Test-AuditSplitAnswer $exp ([pscustomobject]@{ Code = 'TIMEOUT'; Data = '' }) | Should Be 'Failed'
        $none = [pscustomobject]@{ Code = 'NOERROR'; Data = ''; Alternatives = @('') }
        Test-AuditSplitAnswer $none ([pscustomobject]@{ Code = 'NXDOMAIN'; Data = '' }) | Should Be 'Matches'
        $weighted = [pscustomobject]@{ Code = 'NOERROR'; Data = '10.0.0.1, 10.0.0.2'; Alternatives = @('10.0.0.1', '10.0.0.2') }
        Test-AuditSplitAnswer $weighted ([pscustomobject]@{ Code = 'NOERROR'; Data = '10.0.0.2' }) | Should Be 'Matches'
        Test-AuditSplitAnswer ([pscustomobject]@{ Code = 'REFUSED'; Data = ''; Alternatives = @() }) ([pscustomobject]@{ Code = 'REFUSED'; Data = '' }) |
            Should Be 'Matches'
    }
    It 'asks each NS from this computer and simulates the other networks' {
        Mock Get-DnsServerResourceRecord {
            if ($ZoneScope -eq 'branch') { [pscustomobject]@{ HostName = 'app'; RecordType = 'A'; RecordData = [pscustomobject]@{ IPv4Address = '10.12.0.10' } } }
            else { [pscustomobject]@{ HostName = 'app'; RecordType = 'A'; RecordData = [pscustomobject]@{ IPv4Address = '194.0.0.10' } } }
        }
        Mock Get-AuditSourceAddress { '10.12.0.5' }
        Mock Open-PeerSession { throw 'no session in tests' }
        Mock Invoke-AuditSplitQuery { if ($Server -eq '10.0.0.1') { [pscustomobject]@{ Code = 'NOERROR'; Data = '10.12.0.10'; Ttl = '3600'; Error = '' } }
            else { [pscustomobject]@{ Code = 'NOERROR'; Data = '194.0.0.10'; Ttl = '3600'; Error = '' } } }
        $endpoints = @([pscustomobject]@{ Host = 'ns1.example.ru'; Address = '10.0.0.1' }, [pscustomobject]@{ Host = 'ns2.example.ru'; Address = '10.0.0.2' })
        $rows = @(Write-AuditSplitControl 'example.ru' 'nosuchhost.invalid' @() @(New-SplitPolicy 'branch' 1 'ClientSubnet' 'EQ,Branch' 'branch') $networks @('example.ru', 'branch') $endpoints)
        @($rows).Count | Should Be 3
        $ok = $rows | Where-Object { $_.Object -like 'app.example.ru A * ns1.example.ru' }
        $ok.Check | Should Be 'Split DNS answer matches the policy'
        $ok.Details | Should Match 'Network: Branch'
        $ok.Details | Should Match 'TTL: 3600'
        $bad = $rows | Where-Object { $_.Object -like 'app.example.ru A * ns2.example.ru' }
        $bad.Severity | Should Be 'Warning'
        $bad.Details | Should Match 'The answer is the one of scope: example.ru'
        $sim = $rows | Where-Object Check -eq 'Split DNS answer: only simulation'
        $sim.Object | Should BeLike 'app.example.ru A * Other clients'
        $sim.Details | Should Match 'Expected answer: 194\.0\.0\.10'
    }
    It 'says why a server answers other than the policies: policy missing, other records, or the service has not taken them' {
        $decision = [pscustomobject]@{ Policy = 'branch'; Action = 'Allow'; Scopes = @('branch'); State = 'Match'; Level = 'Zone' }
        $expected = [pscustomobject]@{ Code = 'NOERROR'; Data = '10.12.0.10'; Alternatives = @('10.12.0.10') }
        Mock Get-DnsServerResourceRecord { [pscustomobject]@{ HostName = 'app'; RecordType = 'A'; RecordData = [pscustomobject]@{ IPv4Address = '10.12.0.10' } } }
        Mock Get-DnsServerQueryResolutionPolicy { @() }
        $hint = @(Get-AuditSplitDiffersHint 'example.ru' 'app.example.ru' 'A' $decision $expected @{})
        $hint[0] | Should Be 'Policy is not on this server: branch'
        Mock Get-DnsServerQueryResolutionPolicy { New-SplitPolicy 'branch' 1 'ClientSubnet' 'EQ,Branch' 'branch' }
        $hint = @(Get-AuditSplitDiffersHint 'example.ru' 'app.example.ru' 'A' $decision $expected @{})
        $hint[0] | Should Be 'Policy and zone scope on this server are the same, but not applied: branch -> branch'
        $hint[1] | Should Match 'Restart-Service DNS'
        Mock Get-DnsServerResourceRecord { [pscustomobject]@{ HostName = 'app'; RecordType = 'A'; RecordData = [pscustomobject]@{ IPv4Address = '10.99.0.1' } } }
        $hint = @(Get-AuditSplitDiffersHint 'example.ru' 'app.example.ru' 'A' $decision $expected @{})
        $hint[0] | Should Be 'Zone scope on this server has other records: branch = 10.99.0.1'
        Mock Get-DnsServerQueryResolutionPolicy { throw 'Access is denied.' }
        (@(Get-AuditSplitDiffersHint 'example.ru' 'app.example.ru' 'A' $decision $expected @{}))[0] | Should Be 'Policies of this server could not be read: Access is denied.'
        @(Get-AuditSplitDiffersHint 'example.ru' 'app.example.ru' 'A' ([pscustomobject]@{ Policy = ''; Action = 'Allow'; Scopes = @('example.ru'); State = 'Default' }) $expected @{}).Count |
            Should Be 0
    }
    It 'checks after a copy whether the target answers by its policy' {
        Mock Get-DnsServerQueryResolutionPolicy { if ($ZoneName) { [pscustomobject]@{ Name = 'branch'; ProcessingOrder = 1; IsEnabled = $true; Action = 'Allow'; Condition = 'And'; Level = 'Zone'
            AppliesOn = 'QueryProcessing'; Criteria = @([pscustomobject]@{ CriteriaType = 'ClientSubnet'; Criteria = 'EQ,Branch' }); Content = @([pscustomobject]@{ ScopeName = 'branch'; Weight = 1 }) } } }
        Mock Get-DnsServerClientSubnet { [pscustomobject]@{ Name = 'Branch'; IPv4Subnet = @('10.12.0.0/16'); IPv6Subnet = @() } }
        Mock Get-DnsServerZoneScope { [pscustomobject]@{ ZoneScope = 'example.ru' }, [pscustomobject]@{ ZoneScope = 'branch' } }
        Mock Get-DnsServerResourceRecord {
            if ($ZoneScope -eq 'branch') { [pscustomobject]@{ HostName = 'app'; RecordType = 'A'; RecordData = [pscustomobject]@{ IPv4Address = '10.12.0.10' } } }
            else { [pscustomobject]@{ HostName = 'app'; RecordType = 'A'; RecordData = [pscustomobject]@{ IPv4Address = '194.0.0.10' } } }
        }
        Mock Get-AuditSourceAddress { '10.12.0.5' }
        Mock Invoke-AuditSplitQueryOnce { [pscustomobject]@{ Code = 'NOERROR'; Data = '10.12.0.10'; Ttl = '300'; Error = '' } }
        $ok = Test-SplitPolicyEffect 'localhost' 'example.ru' @{} 'branch'
        $ok.Check | Should Be 'Policy works'
        $ok.'Check details' | Should Match 'Actual answer: 10\.12\.0\.10'
        Mock Invoke-AuditSplitQueryOnce { [pscustomobject]@{ Code = 'NOERROR'; Data = '194.0.0.10'; Ttl = '300'; Error = '' } }
        $bad = Test-SplitPolicyEffect 'localhost' 'example.ru' @{} 'branch'
        $bad.Check | Should Be 'Policy not applied'
        $bad.'Check details' | Should Match 'Restart-Service DNS'
        Mock Get-AuditSourceAddress { '172.20.21.111' }
        $out = Test-SplitPolicyEffect 'localhost' 'example.ru' @{} 'branch'
        $out.Check | Should Be 'Not verified'
        $out.'Check details' | Should Match 'This computer is not a client of the policy'
        (Test-SplitPolicyEffect 'localhost' 'example.ru' @{} 'other').'Check details' | Should Be 'Policy is not on this server: other'
    }
    It 'restarts the DNS Server service through CIM and waits until it answers' {
        $script:dnsState = 'Running'
        Mock Get-CimInstance { New-CimInstance -ClassName Win32_Service -ClientOnly -Property @{ Name = 'DNS'; State = $script:dnsState } }
        Mock Invoke-CimMethod { if ($MethodName -eq 'StopService') { $script:dnsState = 'Stopped' } else { $script:dnsState = 'Running' }; [pscustomobject]@{ ReturnValue = 0 } }
        Mock Get-DnsServerSetting { [pscustomobject]@{ BuildNumber = 17763 } }
        Mock Start-Sleep { }
        Restart-DnsServerServiceOnTarget @{ CimSession = 'session' }
        Assert-MockCalled Invoke-CimMethod -ParameterFilter { $MethodName -eq 'StopService' } -Times 1 -Exactly -Scope It
        Assert-MockCalled Invoke-CimMethod -ParameterFilter { $MethodName -eq 'StartService' } -Times 1 -Exactly -Scope It
        Mock Invoke-CimMethod { [pscustomobject]@{ ReturnValue = 2 } }
        { Restart-DnsServerServiceOnTarget @{ CimSession = 'session' } } | Should Throw 'could not be stopped'
        { Restart-DnsServerServiceOnTarget @{} } | Should Throw 'CIM session'
    }
    It 'waits after a restart until the server answers the zone SOA over DNS' {
        $script:dnsState = 'Running'
        Mock Get-CimInstance { New-CimInstance -ClassName Win32_Service -ClientOnly -Property @{ Name = 'DNS'; State = $script:dnsState } }
        Mock Invoke-CimMethod { if ($MethodName -eq 'StopService') { $script:dnsState = 'Stopped' } else { $script:dnsState = 'Running' }; [pscustomobject]@{ ReturnValue = 0 } }
        Mock Get-DnsServerSetting { [pscustomobject]@{ BuildNumber = 17763 } }
        Mock Start-Sleep { }
        Mock Resolve-DnsName { [pscustomobject]@{ Type = 'SOA'; Name = 'example.ru' } }
        Restart-DnsServerServiceOnTarget @{ CimSession = 'session' } 5 'ns2.example.ru' 'example.ru'
        Assert-MockCalled Resolve-DnsName -Scope It -ParameterFilter { $Server -eq 'ns2.example.ru' -and $Type -eq 'SOA' }
        Mock Resolve-DnsName { throw 'timeout' }
        { Restart-DnsServerServiceOnTarget @{ CimSession = 'session' } 1 'ns2.example.ru' 'example.ru' } | Should Throw 'does not answer DNS queries for the zone yet'
    }
    It 'adds the hint to the finding of a server that answers other than the policies' {
        Mock Get-DnsServerResourceRecord {
            if ($ZoneScope -eq 'branch') { [pscustomobject]@{ HostName = 'app'; RecordType = 'A'; RecordData = [pscustomobject]@{ IPv4Address = '10.12.0.10' } } }
            else { [pscustomobject]@{ HostName = 'app'; RecordType = 'A'; RecordData = [pscustomobject]@{ IPv4Address = '194.0.0.10' } } }
        }
        Mock Get-DnsServerQueryResolutionPolicy { New-SplitPolicy 'branch' 1 'ClientSubnet' 'EQ,Branch' 'branch' }
        Mock Open-PeerSession { 'session' }
        Mock Remove-CimSession { }
        Mock Get-AuditSourceAddress { '10.12.0.5' }
        Mock Invoke-AuditSplitQuery { [pscustomobject]@{ Code = 'NOERROR'; Data = '194.0.0.10'; Ttl = '300'; Error = '' } }
        $endpoints = @([pscustomobject]@{ Host = 'ns2.example.ru'; Address = '10.0.0.2' })
        $rows = @(Write-AuditSplitControl 'example.ru' 'nosuchhost.invalid' @() @(New-SplitPolicy 'branch' 1 'ClientSubnet' 'EQ,Branch' 'branch') $networks @('example.ru', 'branch') $endpoints)
        $bad = $rows | Where-Object { $_.Object -like 'app.example.ru A * ns2.example.ru' }
        $bad.Details | Should Match 'are the same, but not applied: branch -> branch'
        $bad.Details | Should Match 'Restart-Service DNS'
        Assert-MockCalled Open-PeerSession -Times 1 -Exactly -Scope It
        Assert-MockCalled Remove-CimSession -Times 1 -Exactly -Scope It
    }
}

Describe 'Audit Split DNS across servers, delegation and DNSSEC per NS' {
    function New-ComparePolicy([string]$Name, [int]$Order, [string]$Subnet = 'Branch') {
        [pscustomobject]@{ Name = $Name; ProcessingOrder = $Order; IsEnabled = $true; Action = 'Allow'; Condition = 'And'; AppliesOn = 'QueryProcessing'
            Criteria = @([pscustomobject]@{ CriteriaType = 'ClientSubnet'; Criteria = "EQ,$Subnet" }); Content = @([pscustomobject]@{ ScopeName = 'branch'; Weight = 1 }) }
    }
    It 'reports missing, extra, reordered and changed policies on another server' {
        $rows = @(Compare-AuditZonePolicies @((New-ComparePolicy 'a' 1), (New-ComparePolicy 'b' 2), (New-ComparePolicy 'c' 3)) @((New-ComparePolicy 'b' 5), (New-ComparePolicy 'c' 3 'Big'), (New-ComparePolicy 'd' 4)) 'dc102')
        ($rows | Where-Object { $_.Object -like 'a*' }).Check | Should Be 'Policy is missing on a server'
        ($rows | Where-Object { $_.Object -like 'b*' }).Check | Should Be 'Policy processing order differs between servers'
        ($rows | Where-Object { $_.Object -like 'c*' }).Check | Should Be 'Policy differs between servers'
        ($rows | Where-Object { $_.Object -like 'd*' }).Check | Should Be 'Policy exists only on another server'
        ($rows | Where-Object { $_.Object -like 'a*' }).OpenPage | Should Be 'Replication'
    }
    It 'turns subnet, scope and record differences into findings, or one match row' {
        $networks = @([pscustomobject]@{ Network = 'Branch'; Status = 'Different'; 'Source CIDRs' = '10.12.0.0/16'; 'NS CIDRs' = '10.12.0.0/24'; 'Source policies' = 'a'; 'NS policies' = 'a' })
        $records = @([pscustomobject]@{ Scope = 'branch'; Name = ''; Type = ''; Status = 'Missing scope on NS' },
            [pscustomobject]@{ Scope = 'example.ru'; Name = 'app'; Type = 'A'; Status = 'Data differs'; 'Source data' = '10.0.0.1'; 'NS data' = '10.0.0.2' })
        $rows = @(Get-AuditPeerSplitFindings 'dc102' @() @() $networks $records $true)
        ($rows | Where-Object Check -eq 'Client subnet CIDRs differ between servers').Severity | Should Be 'Warning'
        ($rows | Where-Object Check -eq 'Zone scope is missing on a server').Severity | Should Be 'Warning'
        $rec = $rows | Where-Object Check -eq 'Records of a zone scope differ between servers'
        $rec.Severity | Should Be 'Review'
        $rec.Details | Should Match 'Data differs: app A 10\.0\.0\.1 -> 10\.0\.0\.2'
        (Get-AuditPeerSplitFindings 'dc102' @() @() @() @() $false).Check | Should Be 'Split DNS configuration matches on server'
    }
    It 'compares the delegation in the parent with the zone NS and glue' {
        $view = [pscustomobject]@{ Parent = 'example.ru'; From = 'dc'; Found = $true; Ns = @('ns1.sub.example.ru', 'ns2.example.ru', 'old.example.ru')
            Glue = @{ 'ns1.sub.example.ru' = @('10.0.0.1') } }
        $current = @{ 'ns1.sub.example.ru' = @('10.0.0.9'); 'ns2.example.ru' = @('10.0.0.2'); 'old.example.ru' = @() }
        $probes = @{ 'old.example.ru' = [pscustomobject]@{ Status = 'NoSoa'; Details = 'refused' } }
        $rows = @(Get-AuditDelegationFindings $view @('ns1.sub.example.ru', 'ns2.example.ru', 'ns3.sub.example.ru') $current $probes 'sub.example.ru')
        ($rows | Where-Object Check -eq 'Delegation NS differ from the zone NS').Details | Should Match 'Only in the parent: old\.example\.ru'
        ($rows | Where-Object Check -eq 'Parent has an old address of a name server').Details | Should Match 'Address now: 10\.0\.0\.9'
        ($rows | Where-Object Check -eq 'Delegated name server does not answer for the zone').Object | Should Be 'old.example.ru'
        $ok = [pscustomobject]@{ Parent = 'example.ru'; From = 'dc'; Found = $true; Ns = @('ns2.example.ru'); Glue = @{} }
        (Get-AuditDelegationFindings $ok @('ns2.example.ru') @{ 'ns2.example.ru' = @('10.0.0.2') } @{} 'sub.example.ru').Check | Should Be 'Delegation matches the zone'
        $glueless = [pscustomobject]@{ Parent = 'example.ru'; From = 'dc'; Found = $true; Ns = @('ns1.sub.example.ru'); Glue = @{} }
        (Get-AuditDelegationFindings $glueless @('ns1.sub.example.ru') @{} @{} 'sub.example.ru').Check | Should Be 'In-zone name server has no glue in the parent'
        $public = [pscustomobject]@{ Parent = 'example.kz'; Kind = 'Public'; From = 'ns1'; Found = $false; Ns = @(); Glue = @{} }
        (Get-AuditDelegationFindings $public @('dc1') @{} @{} 'mcp.example.kz').Severity | Should Be 'Information'
        $local = [pscustomobject]@{ Parent = 'example.lan'; Kind = 'Local'; From = 'dc'; Found = $false; Ns = @(); Glue = @{} }
        (Get-AuditDelegationFindings $local @('dc1') @{} @{} 'sub.example.lan').Severity | Should Be 'Review'
    }
    It 'shows the nearest signature expiry per NS and a key not yet on every NS' {
        $now = [datetime]'2026-12-12 12:00'
        $views = @([pscustomobject]@{ Host = 'ns1'; Address = '10.0.0.1'; State = 'OK'; Tags = @(100, 200); Expires = $now.AddDays(5); Error = '' },
            [pscustomobject]@{ Host = 'ns2'; Address = '10.0.0.2'; State = 'OK'; Tags = @(100); Expires = $now.AddHours(20); Error = '' },
            [pscustomobject]@{ Host = 'ns3'; Address = '10.0.0.3'; State = 'OK'; Tags = @(100, 200); Expires = $null; Error = '' })
        $rows = @(Get-AuditDnsSecNsFindings $views @(100, 200) $true $now)
        ($rows | Where-Object { $_.Object -like 'ns1*' }).Check | Should Be 'DNSSEC on a name server'
        ($rows | Where-Object { $_.Object -like 'ns1*' }).Details | Should Match 'Time left \(d\.hh:mm\): 5\.00:00'
        @($rows | Where-Object { $_.Object -like 'ns2*' } | ForEach-Object Check) -join '|' | Should Be 'New DNSKEY is not yet on every name server|Signatures on a name server expire in less than 3 days'
        ($rows | Where-Object { $_.Object -like 'ns3*' }).Check | Should Be 'Name server returns no DNSSEC signatures'
        @(Get-AuditDnsSecNsFindings @($views[1]) @(100, 200) $false $now | Where-Object Check -like 'New DNSKEY*').Count | Should Be 0
    }
}

Describe 'Audit errors in event logs' {
    $t0 = [datetime]'2026-12-10 08:00'
    function New-TestEvent([int]$Id, [datetime]$Time, [string]$Zone = '', [string]$Message = 'text') {
        [pscustomobject]@{ Id = $Id; Time = $Time; Zone = $Zone; Message = $Message; RecordId = 1 }
    }
    It 'tells no errors, a disabled log and a failed read apart' {
        (Get-AuditDnsLogFindings ([pscustomobject]@{ Log = 'DNS Server'; State = 'NoEvents'; Error = ''; Events = @() }) 'dc' 7).Check |
            Should Be 'No errors in event logs for the period'
        (Get-AuditDnsLogFindings ([pscustomobject]@{ Log = 'DNS Server'; State = 'Disabled'; Error = ''; Events = @() }) 'dc' 7).Check |
            Should Be 'Event log is disabled'
        $row = Get-AuditDnsLogFindings ([pscustomobject]@{ Log = 'DNS Server'; State = 'Failed'; Error = 'RPC server is unavailable'; Events = @() }) 'dc' 7
        $row.Severity | Should Be 'Not verified'
        $row.Check | Should Be 'Event log could not be read'
        # only server start events: still no errors
        (Get-AuditDnsLogFindings ([pscustomobject]@{ Log = 'DNS Server'; State = 'Read'; Error = ''; Events = @(New-TestEvent 2 $t0) }) 'dc' 7).Check |
            Should Be 'No errors in event logs for the period'
    }
    It 'groups repeats by event ID and zone with count, first and last time' {
        $events = @((New-TestEvent 6527 $t0 'a.ru'), (New-TestEvent 6527 $t0.AddHours(5) 'a.ru'), (New-TestEvent 6527 $t0.AddHours(1) 'b.ru'))
        $rows = @(Get-AuditDnsLogFindings ([pscustomobject]@{ Log = 'DNS Server'; State = 'Read'; Error = ''; Events = $events }) 'dc' 7)
        $rows.Count | Should Be 2
        $rows[0].Severity | Should Be 'Critical'
        $rows[0].Object | Should Be 'a.ru'
        $rows[0].Details | Should Match 'Events: 2'
        $rows[0].Details | Should Match 'First: 2026-12-10 08:00'
        $rows[0].Details | Should Match 'Last: 2026-12-10 13:00'
    }
    It 'downgrades an expired secondary zone that recovered or is gone, keeps it Critical otherwise' {
        $events = @((New-TestEvent 6527 $t0 'files.example'), (New-TestEvent 6527 $t0 'SHOP.EXAMPLE'), (New-TestEvent 6527 $t0 'dead.ru'))
        $read = [pscustomobject]@{ Log = 'DNS Server'; State = 'Read'; Error = ''; Events = $events }
        $zones = @(
            [pscustomobject]@{ ZoneName = 'files.example'; ZoneType = 'Secondary'; IsShutdown = $false; LastSuccessfulSoaCheck = $t0.AddDays(3); LastSuccessfulZoneTransfer = $t0.AddDays(-1) },
            [pscustomobject]@{ ZoneName = 'dead.ru'; ZoneType = 'Secondary'; IsShutdown = $true; LastSuccessfulSoaCheck = $t0.AddDays(-9); LastSuccessfulZoneTransfer = $null })
        $rows = @(Get-AuditDnsLogFindings $read 'ns3' 30 $zones)
        $row = $rows | Where-Object Object -eq 'files.example'
        $row.Severity | Should Be 'Information'
        $row.Check | Should Be 'Secondary zone expired earlier'
        $row.Details | Should Match 'Last contact with the master: 2026-12-13 08:00'
        ($rows | Where-Object Object -eq 'SHOP.EXAMPLE').Details | Should Match 'no longer hosted'
        ($rows | Where-Object Object -eq 'SHOP.EXAMPLE').Severity | Should Be 'Information'
        ($rows | Where-Object Object -eq 'dead.ru').Severity | Should Be 'Critical'
        # zone list unknown: the event stays Critical
        @(Get-AuditDnsLogFindings $read 'ns3' 30 | Where-Object Severity -eq 'Critical').Count | Should Be 3
        (Get-AuditExpiredZoneState 'a.ru' $t0 @([pscustomobject]@{ ZoneName = 'a.ru'; ZoneType = 'Primary' })).Check | Should Be 'Secondary zone expired earlier'
    }
    It 'keeps a paused zone Critical after a later SOA check, and reads an empty zone list as known' {
        $paused = [pscustomobject]@{ ZoneName = 'p.ru'; ZoneType = 'Secondary'; IsShutdown = $false; IsPaused = $true; LastSuccessfulSoaCheck = $t0.AddDays(1); LastSuccessfulZoneTransfer = $null }
        $state = Get-AuditExpiredZoneState 'p.ru' $t0 @($paused)
        $state.Severity | Should Be 'Critical'
        ($state.Lines -join ' ') | Should Match 'paused'
        # the list was read and is empty: the zone is gone, not unknown
        (Get-AuditExpiredZoneState 'gone.ru' $t0 @()).Severity | Should Be 'Information'
        (Get-AuditExpiredZoneState 'gone.ru' $t0 $null).Severity | Should Be 'Critical'
    }
    It 'tells a 4013 at startup from a repeated one' {
        $startup = @((New-TestEvent 2 $t0), (New-TestEvent 4013 $t0.AddMinutes(2)))
        (Get-AuditDnsLogFindings ([pscustomobject]@{ Log = 'DNS Server'; State = 'Read'; Error = ''; Events = $startup }) 'dc' 7).Severity |
            Should Be 'Information'
        $repeated = @((New-TestEvent 4013 $t0), (New-TestEvent 4013 $t0.AddDays(1)), (New-TestEvent 4013 $t0.AddDays(2)))
        $row = Get-AuditDnsLogFindings ([pscustomobject]@{ Log = 'DNS Server'; State = 'Read'; Error = ''; Events = $repeated }) 'dc' 7
        $row.Severity | Should Be 'Warning'
        $row.Check | Should Be 'DNS server repeatedly waits for AD'
    }
    It 'takes the AD error code from a 4015 and names the cause' {
        (Get-AuditAdErrorCause 'The extended error debug information is "0000203A: LdapErr: DSID-0C090447, server not operational"').Cause |
            Should Be 'Connection to a domain controller'
        $c = Get-AuditAdErrorCause 'information is "00002098: SecErr: DSID-03150F94, problem 4003 (INSUFF_ACCESS_RIGHTS)"'
        $c.Code | Should Be '00002098'
        $c.Cause | Should Be 'Permissions in Active Directory'
        $row = Get-AuditDnsLogFindings ([pscustomobject]@{ Log = 'DNS Server'; State = 'Read'; Error = ''
            Events = @(New-TestEvent 4015 $t0 '' 'is "00002098: SecErr"') }) 'dc' 7
        $row.Details | Should Match 'Error code: 00002098'
        $row.Details | Should Match 'Cause: Permissions in Active Directory'
    }
    It 'reads events even when the log properties are denied, and takes the zone of a 6527' {
        Mock Get-WinEvent { if ($ListLog) { throw 'Attempted to perform an unauthorized operation.' }
            [pscustomobject]@{ Id = 6527; TimeCreated = $t0; Message = 'Zone a.ru expired'; RecordId = 9
                Properties = @([pscustomobject]@{ Value = 'a.ru' }) } }
        $read = Read-AuditDnsEvents 7
        $read.State | Should Be 'Read'
        $read.Error | Should Be ''
        $read.Events[0].Zone | Should Be 'a.ru'
        Mock Get-WinEvent { if ($ListLog) { [pscustomobject]@{ IsEnabled = $false } } }
        (Read-AuditDnsEvents 7).State | Should Be 'Disabled'
        # denied log properties and an empty answer: not "no errors"
        Mock Get-WinEvent { if ($ListLog) { throw 'Attempted to perform an unauthorized operation.' } }
        (Read-AuditDnsEvents 7).State | Should Be 'Failed'
        Mock Get-WinEvent { if ($ListLog) { [pscustomobject]@{ IsEnabled = $true } } }
        (Read-AuditDnsEvents 7).State | Should Be 'NoEvents'
        Mock Get-WinEvent { throw 'Attempted to perform an unauthorized operation.' }
        $read = Read-AuditDnsEvents 7
        $read.State | Should Be 'Failed'
        $read.Error | Should Match 'unauthorized'
    }
    It 'reads the period from the dialog: 0 turns the logs off, bad input means 7' {
        $AuditLogDays = '0'; Get-AuditLogDays | Should Be 0
        $AuditLogDays = '30'; Get-AuditLogDays | Should Be 30
        $AuditLogDays = 'x'; Get-AuditLogDays | Should Be 7
        $AuditLogDays = ''; Get-AuditLogDays | Should Be 7
    }
}

Describe 'Audit secondary outside the forest' {
    It 'treats hosts outside the audited server domain as outside the forest' {
        Test-AuditOutsideForest 'br3-dc01.branch.example.net' 'hq-dc101.corp.example.net' | Should Be $true
        Test-AuditOutsideForest 'ns1.partner2.example' 'hq-dc101.corp.example.net' | Should Be $true
        Test-AuditOutsideForest 'br2-rodc.br2.corp.example.net' 'hq-dc101.corp.example.net' | Should Be $false
        Test-AuditOutsideForest 'hq-dc102.corp.example.net' 'hq-dc101.corp.example.net' | Should Be $false
    }
    It 'takes server arguments from a hashtable or a PSCustomObject target' {
        $Target = [pscustomobject]@{ ComputerName = 'hq-dc101.corp.example.net'; ZoneName = 'x.lan'; CimSession = $null }
        $a = Get-AuditServerArgs
        ($a.Keys -join ',') | Should Be 'ComputerName'
        $a.ComputerName | Should Be 'hq-dc101.corp.example.net'
        $Target = @{ ComputerName = 'hq-dc102.corp.example.net'; ZoneName = 'x.lan' }
        (Get-AuditServerArgs).ComputerName | Should Be 'hq-dc102.corp.example.net'
    }
}
Describe 'Audit child zone over its parent' {
    It 'reports a child zone that hides a parent CNAME and is not delegated' {
        function Get-DnsServerZone { [CmdletBinding()]param([string]$ComputerName)
            [pscustomobject]@{ ZoneName = 'company.example'; ZoneType = 'Secondary'; IsAutoCreated = $false }
            [pscustomobject]@{ ZoneName = 'app2.company.example'; ZoneType = 'Primary'; IsAutoCreated = $false }
        }
        function Get-DnsServerResourceRecord { [CmdletBinding()]param([string]$ComputerName, [string]$ZoneName, [string]$Name, [switch]$Node)
            if ($ZoneName -ne 'company.example' -or $Name -ne 'app2') { throw 'Unexpected query' }
            [pscustomobject]@{ HostName = 'app2'; RecordType = 'CNAME'; RecordData = $null; TimeToLive = [timespan]::FromHours(1); Timestamp = $null }
        }
        function Format-DnsValue { param($Value) '' }
        $Target = @{ ComputerName = 'app-cn.corp.example.net'; ZoneName = 'app2.company.example' }
        $Zone = 'app2.company.example'
        $rows = @(Write-AuditParentOverlap 'app2.company.example' ([pscustomobject]@{ IsAutoCreated = $false; IsReverseLookupZone = $false }))
        ($rows | ForEach-Object Check) -join ',' | Should Be 'Zone hides records of its parent zone on this server,Zone is not delegated from its parent zone'
        $rows[0].Details | Should Be ('company.example ' + [char]0xB7 + ' app2 (CNAME)')
    }
}
Describe 'DNSSEC key tag and DS digest' {
    It 'matches the RFC 6605 example DS (example.net, KSK 55648, ECDSA P-256)' {
        $key = [Convert]::FromBase64String('GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==')
        Get-DnsSecKeyTag 257 13 $key | Should Be 55648
        Get-DnsSecDsDigest 'example.net.' 257 13 $key 2 | Should Be 'B4C8C1FE2E7477127B27115656AD6256F424625BF5C1E2770CE6D6E37DF61D17'
        (Get-DnsSecDsDigest 'example.net' 257 13 $key 4).Length | Should Be 96
        Get-DnsSecAlgorithmNumber 'ECDsaP256Sha256' | Should Be 13
        Get-DnsSecAlgorithmNumber 8 | Should Be 8
    }
    It 'builds the canonical wire name' {
        ([BitConverter]::ToString((ConvertTo-DnsSecWireName 'Ab.RU.'))) | Should Be '02-61-62-02-72-75-00'
    }
    It 'reads signing settings with recommended defaults and rejects bad values' {
        $s = Read-DnsSecSettings ''
        $s.Algorithm | Should Be 'ECDsaP256Sha256'
        $s.Denial | Should Be 'NSec3'
        $s.SignatureDays | Should Be 21
        $s.ZskRolloverDays | Should Be 90
        $s.KskRolloverDays | Should Be 0
        { Read-DnsSecSettings '{"Algorithm":"RsaSha1"}' } | Should Throw
        { Read-DnsSecSettings '{"SignatureDays":45}' } | Should Throw
        (Read-DnsSecSettings '{"Denial":"NSec","TtlSeconds":"600"}').TtlSeconds | Should Be 600
    }
}
Describe 'Audit DNSSEC of unsigned zones' {
    It 'reports a parent DS as critical only when the public zone is not signed either' {
        function Test-AuditInternalZone { param($Name) $false }
        $script:publicKeys = $true
        function Resolve-DnsName { [CmdletBinding()]param($Name, $Type, $Server, [switch]$DnsOnly, [switch]$NoHostsFile, [switch]$QuickTimeout)
            if ($Type -eq 'DS') { [pscustomobject]@{ Type = 'DS'; KeyTag = 42284; Algorithm = 13; DigestType = 2 } }
            elseif ($Type -eq 'DNSKEY' -and $script:publicKeys) { [pscustomobject]@{ Type = 'DNSKEY' } }
        }
        $hosted = [pscustomobject]@{ IsReverseLookupZone = $false; IsAutoCreated = $false; IsSigned = $false; ZoneType = 'Primary' }
        $publicResolver = [ipaddress]'8.8.8.8'
        $row = @(Write-AuditDnsSec 'signed.example' $hosted)
        $row[0].Severity | Should Be 'Information'
        $row[0].Check | Should Be 'Unsigned internal copy of a zone that is signed on its public name servers'
        $script:publicKeys = $false
        $row = @(Write-AuditDnsSec 'signed.example' $hosted)
        $row[0].Severity | Should Be 'Critical'
        $row[0].Details | Should Be '42284 13 2'
    }
}

Describe 'Query filtering audit' {
    $subnets = @{ Internal = '10.0.0.0/8, 172.16.0.0/12' }
    function New-TestPolicy($Name, $Action, $Type, $Criteria, $Scope, $Enabled = $true) {
        [pscustomobject]@{ Name = $Name; Action = $Action; RecursionScope = $Scope; IsEnabled = $Enabled; ProcessingOrder = 1; Condition = 'And'
            Criteria = @([pscustomobject]@{ CriteriaType = $Type; Criteria = $Criteria }) }
    }
    It 'tells public addresses from private ones' {
        Test-AuditPublicAddress '203.0.113.251' | Should Be $true
        Test-AuditPublicAddress '172.21.10.2' | Should Be $false
        Test-AuditPublicAddress '100.64.1.1' | Should Be $false
        Test-AuditPublicAddress 'fd00::1' | Should Be $false
        Test-AuditPublicAddress '2a02:6b8::feed:ff' | Should Be $true
    }
    It 'classifies recursion access' {
        $on = [pscustomobject]@{ Enable = $true }
        $off = [pscustomobject]@{ Enable = $false }
        (Get-AuditRecursionAccess $on @([pscustomobject]@{ Name = '.'; EnableRecursion = $true }) @() $subnets).Mode | Should Be 'All'
        (Get-AuditRecursionAccess $off @([pscustomobject]@{ Name = '.'; EnableRecursion = $false }) @() $subnets).Mode | Should Be 'Off'
        # documented split: '.' off, InternalScope on, Allow by subnet
        $scopes = @([pscustomobject]@{ Name = '.'; EnableRecursion = $false }, [pscustomobject]@{ Name = 'InternalScope'; EnableRecursion = $true })
        $allow = New-TestPolicy 'InternalRecursion' 'Allow' 'ClientSubnet' 'EQ,Internal' 'InternalScope'
        $result = Get-AuditRecursionAccess $off $scopes @($allow) $subnets
        $result.Mode | Should Be 'Limited'
        $result.Lines[0] | Should Be 'InternalRecursion (Allow, recursion scope InternalScope): ClientSubnet EQ,Internal (10.0.0.0/8, 172.16.0.0/12)'
        # a disabled policy does not count
        $disabled = New-TestPolicy 'Off' 'Allow' 'ClientSubnet' 'EQ,Internal' 'InternalScope' $false
        (Get-AuditRecursionAccess $off $scopes @($disabled) $subnets).Mode | Should Be 'Off'
        # recursion on, outside clients dropped
        $deny = New-TestPolicy 'DropOutside' 'Ignore' 'ClientSubnet' 'NE,Internal'
        (Get-AuditRecursionAccess $on @([pscustomobject]@{ Name = '.'; EnableRecursion = $true }) @($deny) $subnets).Mode | Should Be 'Limited'
        # a domain block is not a recursion limit
        $block = New-TestPolicy 'BlockBad' 'Deny' 'Fqdn' 'EQ,*.bad.example'
        (Get-AuditRecursionAccess $on @() @($block) $subnets).Mode | Should Be 'All'
        @(Get-AuditBlockingPolicies @($block, $deny) $subnets) | Should Be 'BlockBad (Deny): Fqdn EQ,*.bad.example'
    }
    It 'reports open recursion on a server that serves public zones and unfiltered forwarders' {
        function Get-DnsServerQueryResolutionPolicy { [CmdletBinding()]param() }
        function Get-DnsServerClientSubnet { [CmdletBinding()]param() }
        function Get-DnsServerRecursion { [CmdletBinding()]param() [pscustomobject]@{ Enable = $true; SecureResponse = $true } }
        function Get-DnsServerRecursionScope { [CmdletBinding()]param() [pscustomobject]@{ Name = '.'; EnableRecursion = $true } }
        function Get-DnsServerGlobalQueryBlockList { [CmdletBinding()]param() [pscustomobject]@{ Enable = $true; List = @('wpad') } }
        function Get-DnsServerForwarder { [CmdletBinding()]param() [pscustomobject]@{ IPAddress = @('77.88.8.88', '77.88.8.2'); UseRootHint = $true } }
        function Get-DnsServerZone { [CmdletBinding()]param() [pscustomobject]@{ ZoneName = 'corp.example.net'; ZoneType = 'Primary'; DynamicUpdate = 'NonsecureAndSecure'; IsAutoCreated = $false; IsReverseLookupZone = $false } }
        function Get-DnsServerResourceRecord { [CmdletBinding()]param($ZoneName, $Name, [switch]$Node, $RRType) }
        function Resolve-DnsName { [CmdletBinding()]param($Name, $Type, $Server, [switch]$DnsOnly, [switch]$NoHostsFile, [switch]$QuickTimeout) [pscustomobject]@{ Type = 'A'; IPAddress = '10.0.0.1' } }
        function Get-DnsServerCache { [CmdletBinding()]param() [pscustomobject]@{ LockingPercent = 100; MaxTTL = [timespan]::FromDays(1); MaxNegativeTtl = [timespan]::FromMinutes(15); MaxKBSize = 0 } }
        function Test-DnsServer { [CmdletBinding()]param($IPAddress, $Context, $ZoneName) [pscustomobject]@{ IPAddress = $IPAddress; Result = 'Success'; RoundTripTime = [timespan]::FromMilliseconds(20) } }
        function Get-DnsServerRootHint { [CmdletBinding()]param() }
        function Get-DnsServerSetting { [CmdletBinding()]param([switch]$All) [pscustomobject]@{ SocketPoolSize = 2500; SendPort = 0 } }
        $rows = @(Write-AuditQueryFiltering @{} 'srv' @('172.21.10.2') @('example.ru'))
        @($rows | Where-Object Check -eq 'Recursion for any client on a server whose zones are served on the internet').Count | Should Be 1
        ($rows | Where-Object Check -eq 'isatap is not blocked and any client can register it').Severity | Should Be 'Warning'
        @($rows | Where-Object Check -eq 'Forwarder filtering can be bypassed through root hints').Count | Should Be 1
        @($rows | Where-Object Check -eq 'Domains are filtered by the forwarders only').Count | Should Be 1
        $rows = @(Write-AuditQueryFiltering @{} 'srv' @('203.0.113.251') @())
        ($rows | Where-Object Severity -eq 'Critical').Check | Should Be 'Open resolver: recursion for any client on a public address'
    }
}

Describe 'Server DNS test of forwarder targets' {
    It 'passes -ZoneName without -Context, because they are in different parameter sets of Test-DnsServer' {
        function Test-DnsServer {
            [CmdletBinding(DefaultParameterSetName = 'Context')]
            param([Parameter(Mandatory)]$IPAddress, $ComputerName,
                [Parameter(ParameterSetName = 'Context')]$Context,
                [Parameter(ParameterSetName = 'ZoneMaster', Mandatory)]$ZoneName)
            [pscustomobject]@{ IPAddress = $IPAddress; Result = "Success:$($PSCmdlet.ParameterSetName)"; RoundTripTime = [timespan]::Zero }
        }
        $zone = @(Invoke-AuditServerDnsTest @{} @('172.20.10.101', '172.20.10.102') 'DnsServer' 'branch.example.net' 3)
        $zone.Count | Should Be 2
        @($zone | Where-Object Result -eq 'Success:ZoneMaster').Count | Should Be 2
        $forwarder = @(Invoke-AuditServerDnsTest @{} @('77.88.8.88') 'Forwarder')
        $forwarder[0].Result | Should Be 'Success:Context'
    }
}

Describe 'Cache poisoning protection audit' {
    It 'rates cache locking and socket pool by recursion' {
        (Get-AuditCacheProtection 100 $null 'All').Severity | Should Be 'Information'
        (Get-AuditCacheProtection 50 $null 'All').Severity | Should Be 'Review'
        (Get-AuditCacheProtection 0 $null 'Limited').Severity | Should Be 'Warning'
        (Get-AuditCacheProtection 0 $null 'Off').Severity | Should Be 'Information'
        (Get-AuditCacheProtection 0 $null 'Off').Details | Should Be "Value: 0 %`nNot used, because recursion is disabled and the server caches no other domains."
        (Get-AuditCacheProtection $null 2500 'All').Severity | Should Be 'Information'
        (Get-AuditCacheProtection $null 100 'All').Severity | Should Be 'Review'
        (Get-AuditCacheProtection $null 100 'All').Check | Should Be 'Socket pool size'
        (Get-AuditCacheProtection $null 2500 'All' 53).Severity | Should Be 'Warning'
        (Get-AuditCacheProtection $null 2500 'All' 53).Details | Should Match 'Send port: 53'
        (Get-AuditCacheProtection $null 2500 'Off' 53).Severity | Should Be 'Information'
        (Get-AuditCacheProtection $null 2500 'All' 0 @('1024-20000')).Severity | Should Be 'Review'
        (Get-AuditCacheProtection $null 2500 'All' 0 @('3389')).Severity | Should Be 'Information'
    }
}

Describe 'Response rate limiting audit' {
    $defaults = @{ ResponsesPerSec = 5; ErrorsPerSec = 5; WindowInSec = 5; LeakRate = 3; TruncateRate = 2; IPv4PrefixLength = 24; IPv6PrefixLength = 56 }
    It 'rates RRL by exposure, mode and parameters' {
        $off = [pscustomobject]($defaults + @{ Mode = 'Disable' })
        $on = [pscustomobject]($defaults + @{ Mode = 'Enable' })
        $log = [pscustomobject]($defaults + @{ Mode = 'LogOnly' })
        $loose = [pscustomobject]($defaults + @{ Mode = 'Enable' }); $loose.ResponsesPerSec = 50; $loose.TruncateRate = 0
        $row = Get-AuditRrlFinding $off @() $true @('files.example')
        $row.Severity | Should Be 'Warning'
        $row.Details | Should Match 'DNSSEC answers are large'
        (Get-AuditRrlFinding $log @() $true @()).Severity | Should Be 'Review'
        (Get-AuditRrlFinding $on @() $true @()).Severity | Should Be 'Information'
        (Get-AuditRrlFinding $loose @() $true @()).Severity | Should Be 'Review'
        (Get-AuditRrlFinding $off @() $false @()).Severity | Should Be 'Information'
        (Get-AuditRrlFinding $on @() $false @()).Severity | Should Be 'Review'
        (Get-AuditRrlFinding $on @([pscustomobject]@{ Name = 'Internal' }) $false @()).Severity | Should Be 'Information'
    }

    It 'reports a possibly NAT-published authoritative server as not confirmed, not as reachable' {
        $off = [pscustomobject]($defaults + @{ Mode = 'Disable' })
        $public = { param($name, $type = 'Secondary', $ds = $false) [pscustomobject]@{ ZoneName = $name; ZoneType = $type; IsDsIntegrated = $ds; IsAutoCreated = $false; IsReverseLookupZone = $false } }
        $ns3 = @((& $public 'plant.example'), (& $public 'files.example'), (& $public 'TrustAnchors' 'Primary'))
        $e = Get-AuditExposureReasons @('10.16.254.253') @() $ns3 $false
        @($e.Confirmed).Count | Should Be 0
        @($e.Likely).Count | Should Be 2
        $e.Likely[1] | Should Be 'Public zones: files.example, plant.example'
        $row = Get-AuditRrlFinding $off @() $false @() @() $e.Likely
        $row.Severity | Should Be 'Review'
        $row.Details | Should Match 'Reachability from the internet is not confirmed'
        $row.Details | Should Not Match 'is reachable from the internet and does not limit'
        # a private zone with a public-looking name gives the same signs: still only Review
        $corp = Get-AuditExposureReasons @('10.0.0.5') @() @((& $public 'private.corp.example.com' 'Primary')) $false
        (Get-AuditRrlFinding $off @() $false @() @() $corp.Likely).Severity | Should Be 'Review'
        @((Get-AuditExposureReasons @('10.16.254.253') @() $ns3 $true).Likely).Count | Should Be 0
        @((Get-AuditExposureReasons @('10.16.254.253') @() @((& $public 'plant.example'), (& $public 'corp.example.net' 'Primary' $true)) $false).Likely).Count | Should Be 0
        @((Get-AuditExposureReasons @('10.0.0.2') @() @((& $public 'branch.local')) $false).Likely).Count | Should Be 0
        $pub = Get-AuditExposureReasons @('203.0.113.251', '10.0.0.2') @() @() $true
        @($pub.Confirmed) | Should Be 'Public address: 203.0.113.251'
        (Get-AuditRrlFinding $off @() $true @() $pub.Confirmed).Severity | Should Be 'Warning'
        $plain = Get-AuditRrlFinding $off @() $false @()
        $plain.Severity | Should Be 'Information'
        $plain.Details | Should Match 'published on the internet'
    }
}

Describe 'DNS server interface binding audit' {
    It 'reports listening scope, stale, service and unlistened registered addresses' {
        $nic = @{ '172.20.10.101' = 'LAN'; '10.254.70.6' = 'iSCSI'; '192.168.5.2' = 'Backup' }
        $rows = @(Get-AuditListeningFindings @('172.21.10.2') @('172.21.10.2', '127.0.0.1') @{ '172.21.10.2' = 'Ethernet 2' } @('172.21.10.2'))
        @($rows).Count | Should Be 1
        $rows[0].Details | Should Be 'Listening on all addresses: 172.21.10.2 (Ethernet 2)'
        $rows = @(Get-AuditListeningFindings @('172.20.10.101', '10.254.70.6', '192.168.5.2') @('172.20.10.101', '10.254.70.6', '192.168.5.2') $nic @())
        ($rows | Where-Object Severity -eq 'Review').Check | Should Be 'DNS server listens on service network interfaces'
        $rows = @(Get-AuditListeningFindings @('172.20.10.101', '172.20.10.50') @('172.20.10.101', '10.254.70.6') $nic @('172.20.10.101', '10.254.70.6'))
        $rows[0].Details | Should Be 'Listening addresses: 172.20.10.101 (LAN), 172.20.10.50'
        ($rows | Where-Object Check -eq 'Listening address is not configured on the server').Details | Should Match '^Addresses: 172.20.10.50'
        ($rows | Where-Object Check -eq 'Server name resolves to an address where DNS does not listen').Details | Should Match '^Addresses: 10.254.70.6 \(iSCSI\)'
        $rows = @(Get-AuditListeningFindings @('172.20.10.101', '172.20.11.101') @('172.20.10.101', '172.20.11.101') @{} @())
        ($rows | Where-Object Severity -eq 'Review').Check | Should Be 'DNS server listens on every address of a multi-homed server'
    }
}

Describe 'DNS remote management audit' {
    It 'finds non-standard principals that can manage the DNS server object' {
        $empty = [guid]::Empty
        function New-TestAce($Sid, $Rights, $Inheritance = 'All', $Inherited = $true, $ObjectType = [guid]::Empty, $InheritedObjectType = [guid]::Empty) {
            [pscustomobject]@{ IdentityReference = $Sid; ActiveDirectoryRights = $Rights; InheritanceType = $Inheritance; IsInherited = $Inherited
                AccessControlType = 'Allow'; ObjectType = $ObjectType; InheritedObjectType = $InheritedObjectType }
        }
        $rules = @(
            New-TestAce 'S-1-5-18' 'GenericAll' 'None' $false
            New-TestAce 'S-1-5-21-1-2-3-512' 'GenericAll' 'None' $false
            New-TestAce 'S-1-5-21-1-2-3-1105' 'GenericAll'
            New-TestAce 'S-1-5-21-1-2-3-1106' 'WriteDacl' 'Descendents'
            New-TestAce 'S-1-5-21-1-2-3-1107' 'WriteProperty' 'All' $true ([guid]'bf967a86-0de6-11d0-a285-00aa003049e2')
            New-TestAce 'S-1-5-21-1-2-3-1108' 'GenericAll' 'All' $true $empty ([guid]'bf967a86-0de6-11d0-a285-00aa003049e2')
            New-TestAce 'S-1-5-21-1-2-3-1109' 'CreateChild, WriteOwner' 'None' $false
        )
        $found = @(Get-AuditManagementAces $rules @('S-1-5-18', 'S-1-5-21-1-2-3-512'))
        ($found.Sid -join ',') | Should Be 'S-1-5-21-1-2-3-1105,S-1-5-21-1-2-3-1109'
        $found[0].Inherited | Should Be $true
        $found[1].Rights | Should Be 'WriteOwner'
        $found[1].Inherited | Should Be $false
    }

    It 'ignores object ACEs of Exchange PrepareAD that are limited to other classes' {
        function New-TestAce($Sid, $Rights, $ObjectType = [guid]::Empty, $InheritedObjectType = [guid]::Empty) {
            [pscustomobject]@{ IdentityReference = $Sid; ActiveDirectoryRights = $Rights; InheritanceType = 'All'; IsInherited = $true
                AccessControlType = 'Allow'; ObjectType = $ObjectType; InheritedObjectType = $InheritedObjectType }
        }
        $rules = @(
            # Organization Management: GenericAll limited to msExchDynamicDistributionList (create/delete such children only)
            New-TestAce 'S-1-5-21-1-2-3-2001' 'GenericAll' ([guid]'018849b0-a981-11d2-a9ff-00c04f8eedd8')
            # Exchange Servers: write limited to the msExchActiveSyncDevice class
            New-TestAce 'S-1-5-21-1-2-3-2002' 'CreateChild, DeleteChild, ListChildren, ReadProperty, WriteProperty, ListObject' ([guid]'e8b2aff2-59a7-4eac-9a70-819adef701dd')
            # Exchange Trusted Subsystem: GenericAll only on publicFolder objects below
            New-TestAce 'S-1-5-21-1-2-3-2003' 'GenericAll' ([guid]::Empty) ([guid]'f0f8ffac-1191-11d0-a060-00aa006c33ed')
            New-TestAce 'S-1-5-21-1-2-3-2004' 'GenericRead'
            # an object ACE for the container class itself does apply to the container
            New-TestAce 'S-1-5-21-1-2-3-2005' 'WriteDacl' ([guid]'bf967a8b-0de6-11d0-a285-00aa003049e2')
        )
        $found = @(Get-AuditManagementAces $rules @())
        ($found.Sid -join ',') | Should Be 'S-1-5-21-1-2-3-2005'
        $found[0].Rights | Should Be 'WriteDacl'
    }
}

Describe 'Global query block list audit' {
    It 'rates wpad and isatap by block list, records and dynamic updates' {
        $zones = @(
            [pscustomobject]@{ Zone = 'corp.example.net'; ZoneType = 'Primary'; DynamicUpdate = 'Secure' }
            [pscustomobject]@{ Zone = 'company.example'; ZoneType = 'Primary'; DynamicUpdate = 'NonsecureAndSecure' }
            [pscustomobject]@{ Zone = 'kz.lan'; ZoneType = 'Secondary'; DynamicUpdate = 'None' }
        )
        $default = [pscustomobject]@{ Enable = $true; List = @('wpad', 'isatap') }
        $rows = @(Get-AuditBlockListFindings $default $zones @())
        @($rows).Count | Should Be 1
        $rows[0].Details | Should Be "State: Enabled`nNames: isatap, wpad"
        $record = [pscustomobject]@{ Zone = 'corp.example.net'; Label = 'wpad'; Type = 'A'; Data = '172.20.29.105'; Dynamic = $true }
        $rows = @(Get-AuditBlockListFindings $default $zones @($record))
        $rows[1].Check | Should Be 'Records hidden by the global query block list'
        $off = [pscustomobject]@{ Enable = $false; List = @('wpad', 'isatap') }
        $rows = @(Get-AuditBlockListFindings $off $zones @($record))
        ($rows | Where-Object Check -eq 'wpad is registered dynamically').Severity | Should Be 'Warning'
        ($rows | Where-Object Check -eq 'wpad is not blocked and any client can register it').Details | Should Match '^Zones with unauthenticated dynamic updates: company.example'
        @($rows | Where-Object Check -eq 'wpad is not blocked and domain computers can register it').Count | Should Be 0
        ($rows | Where-Object Check -eq 'isatap is not blocked and domain computers can register it').Details | Should Match 'corp.example.net'
        $static = [pscustomobject]@{ Enable = $true; List = @('isatap') }
        $proxy = [pscustomobject]@{ Zone = 'corp.example.net'; Label = 'wpad'; Type = 'CNAME'; Data = 'proxy.corp.example.net.'; Dynamic = $false }
        $rows = @(Get-AuditBlockListFindings $static @($zones[0]) @($proxy))
        ($rows | Where-Object Check -eq 'wpad is used deliberately').Severity | Should Be 'Information'
    }
}

Describe 'Recursive query handling audit' {
    It 'rates timeouts, forwarders and cache limits' {
        (Get-AuditRecursionTimeoutFinding ([pscustomobject]@{ Timeout = 8; RetryInterval = 3; AdditionalTimeout = 4 })).Severity | Should Be 'Information'
        (Get-AuditRecursionTimeoutFinding ([pscustomobject]@{ Timeout = 30; RetryInterval = 3; AdditionalTimeout = 4 })).Severity | Should Be 'Review'
        (Get-AuditRecursionTimeoutFinding ([pscustomobject]@{ Timeout = 3; RetryInterval = 5; AdditionalTimeout = 4 })).Severity | Should Be 'Review'
        $forwarder = [pscustomobject]@{ IPAddress = @('77.88.8.88', '172.20.10.101'); Timeout = 3 }
        $tests = @([pscustomobject]@{ IPAddress = '77.88.8.88'; Result = 'Success'; RoundTripTime = [timespan]::FromMilliseconds(15) })
        $rows = @(Get-AuditForwarderFindings $forwarder @('172.20.10.101') $tests)
        ($rows | Where-Object Severity -eq 'Warning').Check | Should Be 'Server forwards queries to itself'
        ($rows | Where-Object Check -eq 'Forwarders answer the server').Details | Should Be '77.88.8.88: 15 ms'
        $one = [pscustomobject]@{ IPAddress = @('192.0.2.1'); Timeout = 10 }
        $bad = @([pscustomobject]@{ IPAddress = '192.0.2.1'; Result = 'UnknownError'; RoundTripTime = [timespan]::FromSeconds(12) })
        $rows = @(Get-AuditForwarderFindings $one @() $bad)
        ($rows | Where-Object Check -eq 'Forwarder does not answer the server').Severity | Should Be 'Critical'
        @($rows | Where-Object Check -in @('Only one forwarder', 'Forwarder timeout is long')).Count | Should Be 2
        $cache = [pscustomobject]@{ MaxTTL = [timespan]::FromDays(1); MaxNegativeTtl = [timespan]::FromMinutes(15); MaxKBSize = 0 }
        (Get-AuditCacheLimitFinding $cache).Severity | Should Be 'Information'
        $cache.MaxNegativeTtl = [timespan]::FromHours(3)
        (Get-AuditCacheLimitFinding $cache).Severity | Should Be 'Review'
    }
}

Describe 'AD zone transfer audit' {
    It 'rates transfer modes of AD zones and the AXFR probe' {
        $dcs = @('172.20.10.101', '172.20.10.102')
        $any = [pscustomobject]@{ SecureSecondaries = 'TransferAnyServer'; SecondaryServers = @() }
        (Get-AuditAdTransferFindings $any $dcs $null @())[0].Severity | Should Be 'Critical'
        $ns = [pscustomobject]@{ SecureSecondaries = 'TransferToZoneNameServer'; SecondaryServers = @() }
        (Get-AuditAdTransferFindings $ns $dcs $null @())[0].Severity | Should Be 'Review'
        $list = [pscustomobject]@{ SecureSecondaries = 'TransferToSecureServers'; SecondaryServers = @('172.20.10.102', '10.71.0.2') }
        $rows = @(Get-AuditAdTransferFindings $list $dcs ([pscustomobject]@{ Status = 'Refused' }) @('172.20.29.50'))
        $rows[0].Details | Should Match '^Addresses: 172.20.10.102'
        $rows[1].Details | Should Be 'Secondaries: 10.71.0.2'
        $rows[2].Check | Should Be 'Zone transfer is refused for this computer'
        $none = [pscustomobject]@{ SecureSecondaries = 'NoTransfer'; SecondaryServers = @() }
        $rows = @(Get-AuditAdTransferFindings $none $dcs ([pscustomobject]@{ Status = 'Allowed' }) @('172.20.29.50'))
        ($rows | Where-Object Check -eq 'Zone transfer works from this computer').Severity | Should Be 'Critical'
        $rows = @(Get-AuditAdTransferFindings $list $dcs ([pscustomobject]@{ Status = 'Allowed' }) @('10.71.0.2'))
        ($rows | Where-Object Check -eq 'Zone transfer works from this computer').Severity | Should Be 'Review'
    }
}

Describe 'Records in one answer audit' {
    It 'rates the address answer limit, UDP size and update limit' {
        $default = [pscustomobject]@{ AddressAnswerLimit = 0; MaximumUdpPacketSize = 4000; MaxResourceRecordsInNonSecureUpdate = 30; TcpReceivePacketSize = 65536 }
        $sets = @([pscustomobject]@{ Name = 'corp.example.net (A)'; Count = 7; Bytes = 155 })
        $rows = @(Get-AuditResponseSizeFindings $default $false $sets)
        $rows.Count | Should Be 2
        $rows[0].Details | Should Be "Address answer limit: unlimited (0)`nLargest address answers (addresses / approximate bytes)`ncorp.example.net (A): 7 / ~155 B"
        $rows[1].Severity | Should Be 'Information'
        (Get-AuditResponseSizeFindings $default $true $sets)[1].Severity | Should Be 'Review'
        $big = @([pscustomobject]@{ Name = 'x.lan (A)'; Count = 40; Bytes = 680 })
        (Get-AuditResponseSizeFindings $default $false $big)[0].Severity | Should Be 'Review'
        $bad = [pscustomobject]@{ AddressAnswerLimit = 3; MaximumUdpPacketSize = 1232; MaxResourceRecordsInNonSecureUpdate = 100; TcpReceivePacketSize = 0xFF00 }
        $rows = @(Get-AuditResponseSizeFindings $bad $true $sets)
        $rows[0].Severity | Should Be 'Review'
        $rows[1].Severity | Should Be 'Information'
        @($rows | Where-Object Check -eq 'Unauthenticated updates may change many records').Count | Should Be 1
        @($rows | Where-Object Check -eq 'TCP receive packet size').Count | Should Be 1
    }

    It 'rates EDNS0 settings' {
        $default = [pscustomobject]@{ EnableReception = $true; EnableProbes = $true; CacheTimeout = [timespan]::FromMinutes(15) }
        $row = Get-AuditEdnsFinding $default 4000 $true $false $true
        $row.Severity | Should Be 'Information'
        $row.Details | Should Be "EDNS reception: True`nEDNS probes: True`nEDNS cache timeout (seconds): 900`nMaximum UDP packet size (bytes): 4000"
        $noReception = [pscustomobject]@{ EnableReception = $false; EnableProbes = $true; CacheTimeout = [timespan]::FromMinutes(15) }
        (Get-AuditEdnsFinding $noReception 4000 $false $false $false).Severity | Should Be 'Review'
        (Get-AuditEdnsFinding $noReception 4000 $false $true $false).Severity | Should Be 'Warning'
        $noProbes = [pscustomobject]@{ EnableReception = $true; EnableProbes = $false; CacheTimeout = [timespan]::FromMinutes(15) }
        (Get-AuditEdnsFinding $noProbes 4000 $false $false $true).Severity | Should Be 'Information'
        (Get-AuditEdnsFinding $noProbes 4000 $true $false $false).Severity | Should Be 'Review'
        (Get-AuditEdnsFinding $noProbes 4000 $true $false $true).Severity | Should Be 'Warning'
        $long = [pscustomobject]@{ EnableReception = $true; EnableProbes = $true; CacheTimeout = [timespan]::FromDays(7) }
        (Get-AuditEdnsFinding $long 4000 $true $false $false).Severity | Should Be 'Review'
        (Get-AuditEdnsFinding $default 512 $true $false $false).Severity | Should Be 'Review'
    }

    It 'rates BIND secondaries by zones that allow transfers' {
        $off = Get-AuditBindSecondariesFinding ([pscustomobject]@{ BindSecondaries = $false }) @('a.ru')
        $off.Severity | Should Be 'Information'
        $off.Check | Should Be 'BIND secondaries'
        $on = [pscustomobject]@{ BindSecondaries = $true }
        (Get-AuditBindSecondariesFinding $on @()).Severity | Should Be 'Information'
        $row = Get-AuditBindSecondariesFinding $on @('a.ru', 'b.ru')
        $row.Severity | Should Be 'Review'
        ($row.Details -split "`n")[1] | Should Be 'Zones that allow transfers: a.ru, b.ru'
    }

    It 'rates record types allowed in dynamic updates' {
        $zones = @([pscustomobject]@{ Zone = 'ad.lan'; DynamicUpdate = 'Secure' }, [pscustomobject]@{ Zone = 'f.ru'; DynamicUpdate = 'None' })
        $row = Get-AuditUpdateOptionsFinding 0x30F $zones
        $row.Severity | Should Be 'Review'
        $lines = $row.Details -split "`n"
        $lines[0] | Should Be 'Update options: 0x0000030F'
        $lines[1] | Should Be 'Zones with non-secure updates: 0'
        $lines[3..8] -join '|' | Should Be 'Allowed in non-secure updates|No record types|Allowed in secure updates|Delegation NS|Address of the DNS server itself|Any computer or user with update rights in a secure zone can change the SOA or name servers or create a delegation (NS records below the zone root) and redirect a whole subdomain.'
        $lines -contains 'Recommended value: 0x0000070F' | Should Be $true
        (Get-AuditUpdateOptionsFinding 0x70F $zones).Severity | Should Be 'Information'
        (Get-AuditUpdateOptionsFinding 0x30F @([pscustomobject]@{ Zone = 'f.ru'; DynamicUpdate = 'None' })).Severity | Should Be 'Information'
        $open = @([pscustomobject]@{ Zone = 'x.lan'; DynamicUpdate = 'NonsecureAndSecure' })
        (Get-AuditUpdateOptionsFinding 0 $open).Severity | Should Be 'Warning'
        (Get-AuditUpdateOptionsFinding 0x707 $open).Severity | Should Be 'Review'
        (Get-AuditUpdateOptionsFinding 0x70F $open).Severity | Should Be 'Information'
    }

    It 'converts netmask ordering masks and rates address ordering' {
        ConvertTo-AuditNetmaskPrefix 255 | Should Be 24
        ConvertTo-AuditNetmaskPrefix 65535 | Should Be 16
        ConvertTo-AuditNetmaskPrefix 0 | Should Be 32
        ConvertTo-AuditNetmaskPrefix 0x0F0F | Should Be $null
        ConvertFrom-AuditNetmaskPrefix 16 | Should Be 65535
        ConvertFrom-AuditNetmaskPrefix 8 | Should Be 16777215
        $default = [pscustomobject]@{ RoundRobin = $true; LocalNetPriority = $true; LocalNetPriorityMask = 255 }
        $rows = @(Get-AuditAddressOrderingFindings $default '' $true)
        $rows.Count | Should Be 2
        @($rows | Where-Object Severity -ne 'Information').Count | Should Be 0
        $rows[1].Details | Should Be "Netmask ordering: True`nMask: /24 (0x000000FF)"
        (Get-AuditAddressOrderingFindings $default 'SRV a' $true)[0].Severity | Should Be 'Review'
        ((Get-AuditAddressOrderingFindings $default 'SRV' $true)[0].Details -split "`n")[1] | Should Be 'Types not rotated: SRV'
        $off = [pscustomobject]@{ RoundRobin = $false; LocalNetPriority = $false; LocalNetPriorityMask = 255 }
        (Get-AuditAddressOrderingFindings $off '' $true)[0].Severity | Should Be 'Review'
        (Get-AuditAddressOrderingFindings $off '' $true)[1].Severity | Should Be 'Review'
        (Get-AuditAddressOrderingFindings $off '' $false)[1].Severity | Should Be 'Information'
        $odd = [pscustomobject]@{ RoundRobin = $true; LocalNetPriority = $true; LocalNetPriorityMask = 0x0F0F }
        (Get-AuditAddressOrderingFindings $odd '' $true)[1].Severity | Should Be 'Review'
    }

    It 'rates name checking by recursion and AD zones' {
        $row = Get-AuditNameCheckingFinding 2 $true $true
        $row.Severity | Should Be 'Information'
        $row.Details | Should Be 'Name checking: Multibyte (UTF8)'
        @((Get-AuditNameCheckingFinding 2 $false $false).Details -split "`n").Count | Should Be 2
        (Get-AuditNameCheckingFinding 0 $true $true).Severity | Should Be 'Warning'
        (Get-AuditNameCheckingFinding 0 $false $false).Severity | Should Be 'Review'
        (Get-AuditNameCheckingFinding 1 $false $false).Details | Should Be 'Name checking: Non RFC (ANSI)'
        @((Get-AuditNameCheckingFinding 1 $true $false).Details -split "`n").Count | Should Be 2
        (Get-AuditNameCheckingFinding 3 $true $false).Severity | Should Be 'Review'
        (Get-AuditNameCheckingFinding 7 $true $false).Details | Should Match 'Unknown \(7\)'
    }

    It 'reports zone sizes in transfers' {
        $zones = @(
            [pscustomobject]@{ Zone = 'a.ru'; Type = 'Primary'; Masters = @(); Records = 165 },
            [pscustomobject]@{ Zone = 'ext.lan'; Type = 'Secondary'; Masters = @('8.8.4.4', '10.1.1.1'); Records = 20 },
            [pscustomobject]@{ Zone = 'int.lan'; Type = 'Secondary'; Masters = @('10.1.1.1'); Records = -1 },
            [pscustomobject]@{ Zone = 'big.ru'; Type = 'Primary'; Masters = @(); Records = 60000 })
        $rows = @(Get-AuditZoneSizeFindings $zones 2)
        $rows[0].Severity | Should Be 'Information'
        ($rows[0].Details -split "`n")[2] | Should Be 'big.ru: 60000'
        @($rows[0].Details -split "`n").Count | Should Be 6
        ($rows[0].Details -split "`n")[-1] | Should Be 'Zones not counted: 2'
        $external = @($rows | Where-Object Check -eq 'Secondary zone from an external primary')
        $external.Count | Should Be 1
        $external[0].Object | Should Be 'ext.lan'
        ($external[0].Details -split "`n")[0] | Should Be 'Primary servers: 8.8.4.4'
        @($rows | Where-Object Check -eq 'Large zone in transfers').Object | Should Be 'big.ru'
    }

    It 'rates zone transfer timeouts' {
        $default = Get-AuditTransferTimeoutFinding ([pscustomobject]@{ XfrConnectTimeout = 0; XfrThrottleMultiplier = 10 })
        $default.Severity | Should Be 'Information'
        $default.Details | Should Be "Connect timeout (seconds): 30`nThrottle multiplier: 10"
        (Get-AuditTransferTimeoutFinding ([pscustomobject]@{ XfrConnectTimeout = 3; XfrThrottleMultiplier = 10 })).Severity | Should Be 'Review'
        (Get-AuditTransferTimeoutFinding ([pscustomobject]@{ XfrConnectTimeout = 300; XfrThrottleMultiplier = 10 })).Severity | Should Be 'Review'
        $off = Get-AuditTransferTimeoutFinding ([pscustomobject]@{ XfrConnectTimeout = 30; XfrThrottleMultiplier = 0 })
        $off.Severity | Should Be 'Review'
        @($off.Details -split "`n").Count | Should Be 3
    }
}

Describe 'DNS rebinding audit' {
    It 'rates the rebinding probe, blocked services and internal addresses in public zones' {
        $rows = @(Get-AuditRebindingFindings 'All' @('10.0.0.1') '' @() @())
        $rows[0].Check | Should Be 'No DNS rebinding protection'
        $rows[0].Details | Should Match '^Probe: 10.0.0.1.nip.io -> 10.0.0.1'
        $rows = @(Get-AuditRebindingFindings 'All' @() '' @('BlockRebind (Deny): Fqdn EQ,*.nip.io,*.sslip.io') @())
        $rows[0].Severity | Should Be 'Information'
        $rows[0].Details | Should Match 'Rebinding services blocked by policies: nip.io, sslip.io'
        (Get-AuditRebindingFindings 'Limited' $null 'Query refused' @() @())[0].Severity | Should Be 'Not verified'
        $leaks = @([pscustomobject]@{ Name = 'vpn.example.ru'; Address = '172.20.10.5' })
        $rows = @(Get-AuditRebindingFindings 'Off' $null '' @() $leaks)
        @($rows).Count | Should Be 1
        $rows[0].Check | Should Be 'Zones served on the internet contain internal addresses'
    }
}
Describe 'DNS server overview: zone transfer on domain controllers' {
    . (Join-Path $PSScriptRoot 'DnsMaintenance.ps1')
    $zone = { param($mode, $servers, $notify = 'Notify')
        [pscustomobject]@{ SecureSecondaries = $mode; SecondaryServers = $servers; Notify = $notify; NotifyServers = @() } }
    $copy = { param($server, $transfer)
        [pscustomobject]@{ Server = $server; _Role = 'Primary'; _AdIntegrated = $true; _Partition = 'DomainDnsZones'; _Transfer = $transfer
            _Masters = @(); Status = 'Running'; Serial = '' } }

    It 'describes the transfer settings of a zone copy' {
        $transfer = Get-DnsOverviewTransfer (& $zone 'TransferToSecureServers' @('10.0.0.2', '10.0.0.1'))
        $transfer.Mode | Should Be 'Listed servers'
        $transfer.Targets | Should Be '10.0.0.1, 10.0.0.2'
        $transfer.Notify | Should Be 'Name servers'
        (Get-DnsOverviewTransfer (& $zone 'NoTransfer' @('10.0.0.1'))).Targets | Should Be ''
    }

    It 'reports AD zone copies with different transfer settings' {
        $same = @((& $copy 'dc1' (Get-DnsOverviewTransfer (& $zone 'NoTransfer' @()))), (& $copy 'dc2' (Get-DnsOverviewTransfer (& $zone 'NoTransfer' @()))))
        @(Get-DnsOverviewFindings 'partner.example' $same @() @{}).Count | Should Be 0
        $different = @((& $copy 'dc1' (Get-DnsOverviewTransfer (& $zone 'TransferToSecureServers' @('10.0.0.2')))),
            (& $copy 'dc2' (Get-DnsOverviewTransfer (& $zone 'NoTransfer' @()))))
        $finding = @(Get-DnsOverviewFindings 'partner.example' $different @() @{})
        $finding.Count | Should Be 1
        $finding[0].Severity | Should Be 'Review'
        $finding[0].Finding | Should Be 'Zone transfer settings differ between domain controllers'
        ($finding[0].Details -split "`n")[0..2] -join '|' | Should Be 'dc1|Zone transfer: Listed servers|Transfer to: 10.0.0.2'
        $open = @((& $copy 'dc1' (Get-DnsOverviewTransfer (& $zone 'TransferAnyServer' @()))), (& $copy 'dc2' (Get-DnsOverviewTransfer (& $zone 'NoTransfer' @()))))
        (Get-DnsOverviewFindings 'partner.example' $open @() @{})[0].Severity | Should Be 'Warning'
    }
    It 'sets MaximumUdpPacketSize through the registry and restarts the DNS service' {
        $script:state = 'Running'; $script:calls = @()
        Mock Invoke-CimMethod {
            $script:calls += $MethodName
            if ($MethodName -eq 'StopService') { $script:state = 'Stopped' } elseif ($MethodName -eq 'StartService') { $script:state = 'Running' }
            if ($MethodName -eq 'GetDWORDValue') { return [pscustomobject]@{ ReturnValue = 1; uValue = $null } }
            [pscustomobject]@{ ReturnValue = 0 }
        }
        Mock Get-CimInstance { New-CimInstance -ClassName Win32_Service -ClientOnly -Property @{ Name = 'DNS'; State = $script:state } }
        Mock Start-Sleep { }
        Mock Get-DnsServerSetting { [pscustomobject]@{ MaximumUdpPacketSize = 1232 } }
        Set-DnsMaximumUdpPacketSize @{ ComputerName = 'ns3' } 1232
        $script:calls -join ',' | Should Be 'GetDWORDValue,SetDWORDValue,StopService,StartService'
        Assert-MockCalled Invoke-CimMethod -Times 1 -Exactly -ParameterFilter { $MethodName -eq 'SetDWORDValue' -and $Arguments.uValue -eq 1232 -and $ComputerName -eq 'ns3' }
    }

    It 'treats a missing registry value (code 1 or 2) as not set and removes it again when the size does not take effect' {
        foreach ($code in 1, 2) {
            $script:state = 'Running'; $script:reg = $null; $script:calls = @()
            Mock Invoke-CimMethod {
                $script:calls += $MethodName
                switch ($MethodName) {
                    'GetDWORDValue' { return [pscustomobject]@{ ReturnValue = $code; uValue = $null } }
                    'SetDWORDValue' { $script:reg = [int]$Arguments.uValue }
                    'DeleteValue' { $script:reg = $null }
                    'StopService' { $script:state = 'Stopped' }
                    'StartService' { $script:state = 'Running' }
                }
                [pscustomobject]@{ ReturnValue = 0 }
            }
            Mock Get-CimInstance { New-CimInstance -ClassName Win32_Service -ClientOnly -Property @{ Name = 'DNS'; State = $script:state } }
            Mock Start-Sleep { }
            # the service starts but keeps the old size: the change is rolled back and the service restarted
            Mock Get-DnsServerSetting { [pscustomobject]@{ MaximumUdpPacketSize = 4000 } }
            $message = ''
            try { Set-DnsMaximumUdpPacketSize @{ ComputerName = 'ns3' } 1232 } catch { $message = $_.Exception.Message }
            $message | Should Match 'uses 4000 after the restart'
            $message | Should Match 'previous value \(not set \(default 4000\)\) was put back'
            $message | Should Match 'now: Running, UDP size in use 4000'
            $script:reg | Should BeNullOrEmpty
            ($script:calls -join ',') | Should Be 'GetDWORDValue,SetDWORDValue,StopService,StartService,DeleteValue,StopService,StartService'
        }
    }

    It 'does not restart DNS when the new UDP size cannot be written, and does not claim a failed restore' {
        $script:state = 'Running'; $script:reg = 4000; $script:calls = @(); $script:setCodes = @(2)
        Mock Invoke-CimMethod {
            $script:calls += $MethodName
            switch ($MethodName) {
                'GetDWORDValue' { return [pscustomobject]@{ ReturnValue = 0; uValue = $script:reg } }
                'SetDWORDValue' {
                    $c = $script:setCodes[0]; $script:setCodes = @($script:setCodes | Select-Object -Skip 1)
                    if ($c -eq 0) { $script:reg = [int]$Arguments.uValue }
                    return [pscustomobject]@{ ReturnValue = $c }
                }
                'StopService' { $script:state = 'Stopped' }
                'StartService' { $script:state = 'Running' }
            }
            [pscustomobject]@{ ReturnValue = 0 }
        }
        Mock Get-CimInstance { New-CimInstance -ClassName Win32_Service -ClientOnly -Property @{ Name = 'DNS'; State = $script:state } }
        Mock Start-Sleep { }
        Mock Get-DnsServerSetting { [pscustomobject]@{ MaximumUdpPacketSize = 4000 } }
        { Set-DnsMaximumUdpPacketSize @{ ComputerName = 'ns3' } 1232 } | Should Throw 'SetDWORDValue code 2'
        ($script:calls -join ',') | Should Be 'GetDWORDValue,SetDWORDValue'
        $script:reg | Should Be 4000

        # the write succeeds, the size does not take effect, and putting 4000 back answers 2
        $script:state = 'Running'; $script:reg = 4000; $script:calls = @(); $script:setCodes = @(0, 2)
        $message = ''
        try { Set-DnsMaximumUdpPacketSize @{ ComputerName = 'ns3' } 1232 } catch { $message = $_.Exception.Message }
        $message | Should Match 'previous value \(4000\) could not be put back'
        $message | Should Not Match 'was put back'
        $script:reg | Should Be 1232
    }

    It 'puts the previous UDP size back and starts the DNS service when it does not start' {
        $script:state = 'Running'; $script:reg = 4000; $script:calls = @()
        Mock Invoke-CimMethod {
            $script:calls += $MethodName
            switch ($MethodName) {
                'GetDWORDValue' { return [pscustomobject]@{ ReturnValue = 0; uValue = [uint32]$script:reg } }
                'SetDWORDValue' { $script:reg = [int]$Arguments.uValue }
                'StopService' { $script:state = 'Stopped' }
                'StartService' { if ($script:reg -eq 1232) { return [pscustomobject]@{ ReturnValue = 1069 } }; $script:state = 'Running' }
            }
            [pscustomobject]@{ ReturnValue = 0 }
        }
        Mock Get-CimInstance { New-CimInstance -ClassName Win32_Service -ClientOnly -Property @{ Name = 'DNS'; State = $script:state } }
        Mock Start-Sleep { }
        $message = ''
        try { Set-DnsMaximumUdpPacketSize @{ ComputerName = 'ns3' } 1232 } catch { $message = $_.Exception.Message }
        $message | Should Match 'StartService returned 1069'
        $message | Should Match 'previous value \(4000\) was put back'
        $message | Should Match 'DNS Server service now: Running'
        $script:reg | Should Be 4000
        $script:state | Should Be 'Running'
    }
}

Describe 'Active DNS tests' {
    $answer = { param($Rcode, $Count, [bool]$Tc = $false, $Soa, [bool]$Aa = $true, $Size = 100)
        $records = @(1..$Count | Where-Object { $Count } | ForEach-Object { [pscustomobject]@{ Name = 'x.ex.lan'; Type = 'A'; Ttl = 60; Data = "10.0.0.$_"; Soa = $null } })
        $authority = @(if ($Soa) { [pscustomobject]@{ Name = 'ex.lan'; Type = 'SOA'; Ttl = $Soa; Data = ''; Soa = [pscustomobject]@{ MName = 'ns.ex.lan'; Serial = 1; Minimum = 600 } } })
        [pscustomobject]@{ Server = '10.0.0.1'; Family = 'IPv4'; Source = '10.0.0.9'; Status = 'Answered'; Error = ''; Ms = 1; Size = $Size
            Message = [pscustomobject]@{ Rcode = $Rcode; Aa = $Aa; Tc = $Tc; Ra = $false; Ad = $false; Answer = $records; Authority = $authority; Ede = @() } } }
    $lost = { param($Status = 'Timeout') [pscustomobject]@{ Server = '10.0.0.1'; Family = 'IPv4'; Source = '10.0.0.9'; Status = $Status; Error = 'x'; Ms = 3000; Size = 0; Message = $null } }

    It 'parses a DNS answer with compressed names, SOA and EDE' {
        $bytes = [byte[]]@(0x12,0x34, 0x85,0x83, 0,1, 0,0, 0,1, 0,1) + [byte[]]@(2) + [Text.Encoding]::ASCII.GetBytes('ex') + [byte[]]@(3) + [Text.Encoding]::ASCII.GetBytes('lan') + [byte[]]@(0, 0,1, 0,1)
        $rdata = [byte[]]@(2) + [Text.Encoding]::ASCII.GetBytes('ns') + [byte[]]@(0xC0,12, 1) + [Text.Encoding]::ASCII.GetBytes('h') + [byte[]]@(0xC0,12, 0,0,0,7, 0,0,0,1, 0,0,0,1, 0,0,0,1, 0,0,2,0x58)
        $bytes += [byte[]]@(0xC0,12, 0,6, 0,1, 0,0,1,0x2C, 0, $rdata.Length) + $rdata
        $bytes += [byte[]]@(0, 0,41, 4,0xD0, 0,0,0,0, 0,6, 0,15, 0,2, 0,22)
        $m = ConvertFrom-AuditDnsMessage $bytes
        $m.Rcode | Should Be 'NXDOMAIN'
        $m.Aa | Should Be $true
        $m.Authority[0].Ttl | Should Be 300
        $m.Authority[0].Soa.MName | Should Be 'ns.ex.lan'
        $m.Authority[0].Soa.Minimum | Should Be 600
        $m.UdpSize | Should Be 1232
        $m.Ede[0].Code | Should Be 22
    }
    It 'builds a query with EDNS and the RD flag' {
        $q = New-AuditDnsQuery 'ex.lan' 6 0x1234 $true 1232 $false
        $q.Length | Should Be (12 + 8 + 4 + 11)
        $q[2] | Should Be 1
        (Get-AuditWord $q ($q.Length - 8)) | Should Be 1232
    }
    It 'picks the largest RRset of the zone' {
        $records = @(
            [pscustomobject]@{ HostName = '@'; RecordType = 'A'; RecordData = [pscustomobject]@{ IPv4Address = '10.0.0.1' } },
            [pscustomobject]@{ HostName = 'txt'; RecordType = 'TXT'; RecordData = [pscustomobject]@{ DescriptiveText = ('v' * 600) } },
            [pscustomobject]@{ HostName = '@'; RecordType = 'SOA'; RecordData = $null })
        $set = Get-AuditLargeRrset $records 'ex.lan'
        $set.Name | Should Be 'txt.ex.lan'
        $set.Type | Should Be 'TXT'
    }
    It 'judges a large answer over UDP and TCP' {
        $rrset = [pscustomobject]@{ Name = 'big.ex.lan'; Type = 'TXT'; Count = 3; Estimate = 2000 }
        $ok = Get-AuditLargeAnswerFinding $rrset 'pc' 'dc1' (& $answer 'NOERROR' 1 $true) (& $answer 'NOERROR' 3) $null $null
        $ok.Severity | Should Be 'Information'
        $ok.Details | Should Match 'From: pc \(10\.0\.0\.9\)'
        $ok.Details | Should Match 'Server: dc1 \(10\.0\.0\.1\)'
        $ok.Details | Should Match 'Expected: '
        (Get-AuditLargeAnswerFinding $rrset 'pc' 'dc1' (& $answer 'NOERROR' 1 $true) (& $lost) $null $null).Check | Should Be 'Active test: TCP retry fails after a truncated answer'
        (Get-AuditLargeAnswerFinding $rrset 'pc' 'dc1' (& $lost) (& $answer 'NOERROR' 3) (& $answer 'NOERROR' 1) $null).Check | Should Be 'Active test: large UDP answer does not arrive'
        (Get-AuditLargeAnswerFinding $rrset 'pc' 'dc1' (& $lost 'NoRoute') $null $null $null).Severity | Should Be 'Not verified'
        $small = [pscustomobject]@{ Name = 'ex.lan'; Type = 'NS'; Count = 3; Estimate = 600 }
        (Get-AuditLargeAnswerFinding $small 'pc' 'dc1' (& $answer 'NOERROR' 3) (& $answer 'NOERROR' 3) $null (& $answer 'NOERROR' 2)).Check | Should Be 'Active test: answer shortened without the TC flag'
        (Get-AuditLargeAnswerFinding $small 'pc' 'dc1' (& $answer 'NOERROR' 3) (& $lost) $null $null).Check | Should Be 'Active test: server does not answer over TCP'
    }
    It 'judges NXDOMAIN and NODATA with the negative TTL' {
        (Get-AuditNegativeFinding 'NXDOMAIN' 'Authoritative' 'pc' 'dc1' 'nx.ex.lan A' (& $answer 'NXDOMAIN' 0 $false 600) 600).Severity | Should Be 'Information'
        (Get-AuditNegativeFinding 'NXDOMAIN' 'Authoritative' 'pc' 'dc1' 'nx.ex.lan A' (& $answer 'NXDOMAIN' 0 $false 3600) 600).Check | Should Be 'Active test: negative TTL differs from the zone SOA'
        (Get-AuditNegativeFinding 'NXDOMAIN' 'Authoritative' 'pc' 'dc1' 'nx.ex.lan A' (& $answer 'NXDOMAIN' 0 $false 600 $false) 600).Check | Should Be 'Active test: negative answer is not authoritative'
        (Get-AuditNegativeFinding 'NODATA' 'Authoritative' 'pc' 'dc1' 'ex.lan HINFO' (& $answer 'NOERROR' 0) 600).Check | Should Be 'Active test: negative answer without SOA'
        (Get-AuditNegativeFinding 'NODATA' 'Authoritative' 'pc' 'dc1' 'ex.lan HINFO' (& $answer 'NXDOMAIN' 0 $false 600) 600).Check | Should Be 'Active test: wrong negative answer'
        (Get-AuditNegativeFinding 'NXDOMAIN' 'Resolver' 'pc' 'r1' 'nx.ex.lan A' (& $answer 'NOERROR' 1) 600).Check | Should Be 'Active test: wrong negative answer'
        (Get-AuditNegativeFinding 'NXDOMAIN' 'Resolver' 'pc' 'r1' 'nx.ex.lan A' (& $answer 'NXDOMAIN' 0 $false 120 $false) 600).Severity | Should Be 'Information'
        (Get-AuditNegativeFinding 'NXDOMAIN' 'Resolver' 'pc' 'r1' 'nx.ex.lan A' (& $answer 'NXDOMAIN' 0 $false 900 $false) 600 'ex.lan').Check | Should Be 'Active test: resolver keeps negative answers longer than the zone'
        (Get-AuditNegativeFinding 'NXDOMAIN' 'Resolver' 'pc' 'r1' 'nx.sub.ex.lan A' (& $answer 'NXDOMAIN' 0 $false 900 $false) 600 'sub.ex.lan').Severity | Should Be 'Information'
    }
    It 'judges a forwarded or secondary zone through a site server' {
        $reference = [pscustomobject]@{ MName = 'ns.ex.lan'; Serial = 5; Minimum = 600 }
        $soaAnswer = { param($MName) $r = & $answer 'NOERROR' 0; $r.Message.Answer = @([pscustomobject]@{ Name = 'ex.lan'; Type = 'SOA'; Ttl = 60; Data = ''; Soa = [pscustomobject]@{ MName = $MName; Serial = 5; Minimum = 600 } }); $r }
        $alive = & $answer 'NOERROR' 0
        (Get-AuditForwarderFinding 'ex.lan' @('10.9.0.1') $reference 'pc' 'rodc1' (& $soaAnswer 'ns.ex.lan') $alive).Check | Should Be 'Active test: zone resolves through the site server'
        (Get-AuditForwarderFinding 'ex.lan' @('10.9.0.1') $reference 'pc' 'rodc1' (& $soaAnswer 'public.example') $alive).Check | Should Be 'Active test: server answers from another copy of the zone'
        $nx = Get-AuditForwarderFinding 'ex.lan' @('10.9.0.1') $reference 'pc' 'rodc1' (& $answer 'NXDOMAIN' 0 $false 30) $alive 'Secondary'
        $nx.Check | Should Be 'Active test: site server does not know the zone'
        $nx.Details | Should Match 'Zone on the audited server: secondary zone'
        (Get-AuditForwarderFinding 'ex.lan' @('10.9.0.1') $reference 'pc' 'rodc1' (& $lost) $alive).Check | Should Be 'Active test: zone does not resolve through the site server'
        (Get-AuditForwarderFinding 'ex.lan' @('10.9.0.1') $reference 'pc' 'rodc1' (& $lost) (& $lost)).Severity | Should Be 'Not verified'
    }
}
Describe 'Mail DNS and service checks' {
    $mk = { param($Name, $Type, $Records, $Rcode = 'NOERROR', $Cname = '')
        [pscustomobject]@{ Name = $Name; Type = $Type; Server = '10.0.0.1'; Status = 'Answered'; Rcode = $Rcode; Records = @($Records); Cname = $Cname; Text = $Rcode; Source = '10.0.0.9' } }

    It 'reads the RSA key length of a DKIM key' {
        $modulus = [byte[]](@(0xC0) + @(1..255 | ForEach-Object { 1 }))
        $rsa = [byte[]](@(0x30, 0x82, 0x01, 0x0A, 0x02, 0x82, 0x01, 0x01, 0x00) + $modulus + @(0x02, 0x03, 1, 0, 1))
        Get-AuditRsaKeyBits $rsa | Should Be 2048
        $algorithm = [byte[]]@(0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00)
        $bits = [byte[]](@(0x03, 0x82, 0x01, 0x0F, 0x00) + $rsa)
        $spki = [byte[]](@(0x30, 0x82, 0x01, 0x22) + $algorithm + $bits)
        Get-AuditRsaKeyBits $spki | Should Be 2048
    }
    It 'counts SPF lookups through includes' {
        Mock Invoke-AuditMailLookup { & $mk $Name $Type @('v=spf1 include:_spf.ex.net include:mail.ex.net ~all') } -ParameterFilter { $Name -eq 'ex.ru' }
        Mock Invoke-AuditMailLookup { & $mk $Name $Type @('v=spf1 a mx ip4:10.0.0.0/8 -all') } -ParameterFilter { $Name -eq '_spf.ex.net' }
        Mock Invoke-AuditMailLookup { & $mk $Name $Type @() 'NXDOMAIN' } -ParameterFilter { $Name -eq 'mail.ex.net' }
        $state = @{ Lookups = 0; Void = 0; Errors = @(); Seen = @{}; Record = ''; All = ''; Redirect = $false; Ptr = $false }
        Measure-AuditSpf 'ex.ru' 0 $state
        $state.Lookups | Should Be 4
        $state.Void | Should Be 1
        $state.All | Should Be '~'
        $state.Record | Should Be 'v=spf1 include:_spf.ex.net include:mail.ex.net ~all'
        (Get-AuditSpfFinding 'ex.ru' 'pc' (& $mk 'ex.ru' 'TXT' @($state.Record)) $state 'Accepts').Check | Should Be 'Mail DNS: SPF record has errors'
    }
    It 'judges SPF without errors' {
        $state = @{ Lookups = 11; Void = 0; Errors = @(); Seen = @{}; Record = 'v=spf1 -all'; All = '-'; Redirect = $false; Ptr = $false }
        (Get-AuditSpfFinding 'ex.ru' 'pc' (& $mk 'ex.ru' 'TXT' @('v=spf1 -all')) $state 'Accepts').Check | Should Be 'Mail DNS: SPF needs more than 10 DNS lookups'
        $state.Lookups = 1; $state.All = '+'
        (Get-AuditSpfFinding 'ex.ru' 'pc' (& $mk 'ex.ru' 'TXT' @('v=spf1 +all')) $state 'Accepts').Severity | Should Be 'Critical'
        $state.Record = ''
        (Get-AuditSpfFinding 'ex.ru' 'pc' (& $mk 'ex.ru' 'TXT' @()) $state 'Accepts').Check | Should Be 'Mail DNS: no SPF record'
    }
    It 'recognizes null MX and CNAME targets' {
        (Get-AuditMxFindings 'ex.ru' 'pc' (& $mk 'ex.ru' 'MX' @('0 ')) @{} $true).Check | Should Be 'Mail DNS: domain does not accept mail (null MX)'
        (Get-AuditMxFindings 'ex.ru' 'pc' (& $mk 'ex.ru' 'MX' @('0 ', '10 mx.ex.ru')) @{} $true).Check | Should Be 'Mail DNS: null MX together with other MX records'
        $targets = @{ 'mx.ex.ru' = @{ A = (& $mk 'mx.ex.ru' 'A' @('1.2.3.4') 'NOERROR' 'host.ex.net'); AAAA = (& $mk 'mx.ex.ru' 'AAAA' @()) } }
        (Get-AuditMxFindings 'ex.ru' 'pc' (& $mk 'ex.ru' 'MX' @('10 mx.ex.ru')) $targets $true).Check | Should Be 'Mail DNS: MX target is a CNAME'
        $targets = @{ 'mx.ex.ru' = @{ A = (& $mk 'mx.ex.ru' 'A' @('10.1.1.1')); AAAA = (& $mk 'mx.ex.ru' 'AAAA' @()) } }
        (Get-AuditMxFindings 'ex.ru' 'pc' (& $mk 'ex.ru' 'MX' @('10 mx.ex.ru')) $targets $true).Check | Should Be 'Mail DNS: MX target has a private address'
    }
    It 'judges DMARC records' {
        (Get-AuditDmarcFindings 'ex.ru' 'pc' (& $mk '_dmarc.ex.ru' 'TXT' @('v=DMARC1; p=reject')) $null '' 'Accepts').Severity | Should Be 'Information'
        (Get-AuditDmarcFindings 'ex.ru' 'pc' (& $mk '_dmarc.ex.ru' 'TXT' @('v=DMARC1; p=none; rua=mailto:d@ex.ru')) $null '' 'Accepts').Check | Should Be 'Mail DNS: DMARC policy is none (monitoring only)'
        (Get-AuditDmarcFindings 'ex.ru' 'pc' (& $mk '_dmarc.ex.ru' 'TXT' @('v=DMARC1; p=block')) $null '' 'Accepts').Check | Should Be 'Mail DNS: DMARC record has errors'
        (Get-AuditDmarcFindings 'ex.ru' 'pc' (& $mk '_dmarc.ex.ru' 'TXT' @() 'NXDOMAIN') $null '' 'Accepts').Check | Should Be 'Mail DNS: no DMARC record'
        (Get-AuditDmarcFindings 'ex.ru' 'pc' (& $mk '_dmarc.ex.ru' 'TXT' @() 'REFUSED') $null '' 'Accepts').Severity | Should Be 'Not verified'
        $org = & $mk '_dmarc.ex.ru' 'TXT' @('v=DMARC1; p=reject; sp=quarantine')
        (Get-AuditDmarcFindings 'shop.ex.ru' 'pc' (& $mk '_dmarc.shop.ex.ru' 'TXT' @() 'NXDOMAIN') $org 'ex.ru' 'Accepts').Check | Should Be 'Mail DNS: DMARC inherited from the organizational domain'
    }
    It 'judges DKIM records' {
        (Get-AuditDkimFinding 'ex.ru' 's1' 'pc' (& $mk 's1._domainkey.ex.ru' 'TXT' @('v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuKlov84'))).Check | Should Be 'Mail DNS: DKIM key is damaged or cut off'
        (Get-AuditDkimFinding 'ex.ru' 's1' 'pc' (& $mk 's1._domainkey.ex.ru' 'TXT' @('v=DKIM1; p='))).Check | Should Be 'Mail DNS: DKIM key is revoked (empty p=)'
        (Get-AuditDkimFinding 'ex.ru' 's1' 'pc' (& $mk 's1._domainkey.ex.ru' 'TXT' @() 'NXDOMAIN')).Check | Should Be 'Mail DNS: DKIM selector not found'
        (Get-AuditDkimFinding 'ex.ru' 's1' 'pc' (& $mk 's1._domainkey.ex.ru' 'TXT' @() 'NXDOMAIN') $false).Severity | Should Be 'Review'
        (Get-AuditDkimFinding 'ex.ru' 's1' 'pc' (& $mk 's1._domainkey.ex.ru' 'TXT' @('v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo='))).Check | Should Be 'Mail DNS: DKIM key'
    }
    It 'parses the service list' {
        $list = @(ConvertFrom-AuditServiceList 'https://owa.ex.ru, mail.ex.ru:25 ldap.ex.ru:636 bad/entry')
        $list[0].Port | Should Be 443
        $list[0].Tls | Should Be $true
        $list[1].Tls | Should Be $false
        $list[2].Tls | Should Be $true
        $list[3].Error | Should Not BeNullOrEmpty
    }
    It 'separates DNS, connection and TLS errors of a service' {
        $service = [pscustomobject]@{ Host = 'owa.ex.ru'; Port = 443; Tls = $true; Error = '' }
        $probe = { param($Address, $Connect = 'OK', $Tls = 'OK', $Errors = 'None')
            [pscustomobject]@{ Address = $Address; Family = 'IPv4'; Source = '10.0.0.9'; Connect = $Connect; ConnectMs = 1; ConnectError = ''; Tls = $Tls; TlsError = 'x'; Protocol = 'Tls12'
                Subject = 'owa.ex.ru'; Issuer = 'CA'; NotAfter = [datetime]::Now.AddDays(100); PolicyErrors = $Errors } }
        $a = & $mk 'owa.ex.ru' 'A' @('10.0.0.1', '10.0.0.2')
        $aaaa = & $mk 'owa.ex.ru' 'AAAA' @()
        $rows = @(Get-AuditServiceFindings $service 'pc' 'dc1' $a $aaaa @((& $probe '10.0.0.1'), (& $probe '10.0.0.2' 'Timeout' '')))
        @($rows | ForEach-Object Check) -join '|' | Should Be 'Service check: service is reachable|Service check: connection error|Service check: only some addresses work'
        (Get-AuditServiceFindings $service 'pc' 'dc1' $a $aaaa @((& $probe '10.0.0.1' 'OK' 'Untrusted' 'RemoteCertificateNameMismatch'))).Check | Should Be 'Service check: TLS certificate error'
        (Get-AuditServiceFindings $service 'pc' 'dc1' (& $mk 'owa.ex.ru' 'A' @() 'NXDOMAIN') (& $mk 'owa.ex.ru' 'AAAA' @() 'NXDOMAIN') @()).Check | Should Be 'Service check: DNS error'
    }
}
Describe 'Plausible but wrong answers' {
    $res = { param($Rcode = 'NOERROR', $Answers = @(), [bool]$Aa = $true, $Server = '10.0.0.1', $Family = 'IPv4', $Status = 'Answered', $Name = 'x.ex.lan')
        [pscustomobject]@{ Server = $Server; Name = $Name; Family = $Family; Source = '10.0.0.9'; Status = $Status; Error = ''; Ms = 1; Size = 80
            Message = [pscustomobject]@{ Rcode = $Rcode; Aa = $Aa; Tc = $false; Ra = $false; Ad = $false; Answer = @($Answers); Authority = @(); Ede = @() } } }
    $soa = { param($Serial, $MName = 'ns1.ex.lan') [pscustomobject]@{ Name = 'ex.lan'; Type = 'SOA'; Ttl = 60; Data = ''; Soa = [pscustomobject]@{ MName = $MName; Serial = $Serial; Minimum = 60 } } }
    $a = { param($Ip, $Ttl = 60) [pscustomobject]@{ Name = 'x.ex.lan'; Type = 'A'; Ttl = $Ttl; Data = $Ip; Soa = $null } }

    It 'reports every address of a name server' {
        $v4 = & $res 'NOERROR' @(& $soa 5)
        $v6 = & $res 'REFUSED' @() $false '2001:db8::1' 'IPv6'
        $row = Get-AuditNsAddressFinding 'ex.lan' 'ns1.ex.lan' 'pc' @($v4, $v6) $null $true
        $row.Check | Should Be 'Name server answers differently on its addresses'
        $row.Details | Should Match 'Address 2001:db8::1 \(IPv6\): REFUSED'
        (Get-AuditNsAddressFinding 'ex.lan' 'ns1.ex.lan' 'pc' @($v4, (& $res 'NOERROR' @(& $soa 4) $true '2001:db8::1' 'IPv6')) $null $true).Check | Should Be 'Addresses of a name server return different zone versions'
        (Get-AuditNsAddressFinding 'ex.lan' 'ns1.ex.lan' 'pc' @($v4, (& $res 'NOERROR' @(& $soa 5 'other.ex.lan') $true '2001:db8::1' 'IPv6')) $null $true).Check | Should Be 'Addresses of a name server return different zone copies'
        $reference = [pscustomobject]@{ MName = 'ns1.ex.lan'; Serial = 9 }
        (Get-AuditNsAddressFinding 'ex.lan' 'ns2.ex.lan' 'pc' @($v4) $reference $true).Check | Should Be 'Name server has an older version of the zone'
        Get-AuditNsAddressFinding 'ex.lan' 'ns2.ex.lan' 'pc' @($v4) $reference $false | Should BeNullOrEmpty
        (Get-AuditNsAddressFinding 'ex.lan' 'ns1.ex.lan' 'pc' @($v4, (& $res 'NOERROR' @() $true '2001:db8::1' 'IPv6' 'NoRoute'), (& $res 'NOERROR' @(& $soa 5) $true '10.0.0.2')) $null $true).Severity | Should Be 'Information'
    }
    It 'finds empty non-terminals below a wildcard' {
        $records = @('@', 'www', 'a.b', 'c.d.e', '_ldap._tcp', 'x.sub', '*') | ForEach-Object { [pscustomobject]@{ HostName = $_; RecordType = 'A' } }
        $nodes = @(Get-AuditEmptyNodes $records '' 10 | ForEach-Object Node)
        ($nodes -join ',') | Should Be '_tcp,b,d.e,e,sub'
        @(Get-AuditEmptyNodes $records 'e' 10 | ForEach-Object Node) -join ',' | Should Be 'd.e'
    }
    It 'judges a wildcard answer by the scope of the client' {
        $wild = [ordered]@{ 'ex.lan' = '10.0.0.80'; 'ex.lan-int' = '' }
        $decision = [pscustomobject]@{ Policy = 'INT'; Action = 'Allow'; Scopes = @('ex.lan-int'); State = 'Match' }
        (Get-AuditWildcardFinding 'ex.lan' '' 'pc' 'dc1' $wild $decision (& $res 'NXDOMAIN' @() $true '10.0.0.1' 'IPv4' 'Answered' 'nx.ex.lan')).Check | Should Be 'Wildcard answers missing names'
        (Get-AuditWildcardFinding 'ex.lan' '' 'pc' 'dc1' $wild $decision (& $res 'NOERROR' @(& $a '10.0.0.80'))).Check | Should Be 'Wildcard answer differs from the expected scope'
        $default = [pscustomobject]@{ Policy = ''; Action = 'Allow'; Scopes = @('ex.lan'); State = 'Default' }
        $row = Get-AuditWildcardFinding 'ex.lan' '' 'pc' 'dc1' $wild $default (& $res 'NOERROR' @(& $a '10.0.0.80'))
        $row.Severity | Should Be 'Review'
        $row.Details | Should Match 'ex.lan-int: no wildcard, NXDOMAIN'
    }
    It 'checks that a wildcard does not answer an empty node' {
        (Get-AuditEmptyNodeFinding 'ex.lan' 'b' 'a.b' 'pc' 'dc1' (& $res 'NOERROR' @()) (& $res 'NXDOMAIN' @()) $false).Severity | Should Be 'Information'
        (Get-AuditEmptyNodeFinding 'ex.lan' 'b' 'a.b' 'pc' 'dc1' (& $res 'NOERROR' @(& $a '10.0.0.80')) (& $res 'NXDOMAIN' @()) $false).Check | Should Be 'Wildcard answers a name that exists only through its children'
        (Get-AuditEmptyNodeFinding 'ex.lan' 'b' 'a.b' 'pc' 'dc1' (& $res 'NOERROR' @()) (& $res 'NOERROR' @(& $a '10.0.0.80')) $false).Check | Should Be 'Wildcard answers a name that exists only through its children'
    }
    It 'compares the resolver view with the authoritative answer' {
        $direct = & $res 'NOERROR' @(& $a '10.0.0.5')
        $int = [pscustomobject]@{ Policy = 'INT'; Scopes = @('ex.lan-int'); State = 'Match' }
        $def = [pscustomobject]@{ Policy = ''; Scopes = @('ex.lan'); State = 'Default' }
        $answers = @{ 'ex.lan' = '10.0.0.80'; 'ex.lan-int' = '10.0.0.5' }
        $cached = & $res 'NOERROR' @(& $a '10.0.0.4' 120) $false
        (Get-AuditResolverFinding 'ex.lan' 'x.ex.lan' 'A' 'pc' 'dc1' 'r1' $direct $cached $null $int $int $answers).Check | Should Be 'Resolver cache holds an old answer'
        $cachedPolicy = & $res 'NOERROR' @(& $a '10.0.0.80') $false
        (Get-AuditResolverFinding 'ex.lan' 'x.ex.lan' 'A' 'pc' 'dc1' 'r1' $direct $cachedPolicy $null $int $def $answers).Check | Should Be 'Policy evaluates the address of the resolver'
        $own = & $res 'NOERROR' @(& $a '10.0.0.80') $true
        (Get-AuditResolverFinding 'ex.lan' 'x.ex.lan' 'A' 'pc' 'dc1' 'r1' $direct $own $null $int $int $answers).Check | Should Be 'Resolver answers from its own copy of the zone differently'
        $empty = & $res 'NOERROR' @() $false
        (Get-AuditResolverFinding 'ex.lan' 'x.ex.lan' 'A' 'pc' 'dc1' 'r1' $direct $empty (& $res 'NOERROR' @(& $a '10.0.0.5') $false) $int $int $answers).Severity | Should Be 'Information'
        (Get-AuditResolverFinding 'ex.lan' 'x.ex.lan' 'A' 'pc' 'dc1' 'r1' $direct $empty (& $res 'NOERROR' @(& $a '10.0.0.7') $false) $int $int $answers).Check | Should Be 'Answer through the resolver differs from the authoritative one'
        (Get-AuditResolverFinding 'ex.lan' 'x.ex.lan' 'A' 'pc' 'dc1' 'pub' $direct $empty (& $res 'NOERROR' @(& $a '10.0.0.80') $false) $int $def $answers $true).Severity | Should Be 'Information'
        (Get-AuditResolverFinding 'ex.lan' 'x.ex.lan' 'A' 'pc' 'dc1' 'pub' $direct $empty (& $res 'NOERROR' @(& $a '193.0.0.1') $false) $int $def $answers $true).Check | Should Be 'Internet answer differs from the internal one'
    }
}
Describe 'Regressions from review: internal names, response codes, AAAA' {
    $res = { param($Rcode = 'NOERROR', $Answers = @(), [bool]$Aa = $true)
        [pscustomobject]@{ Server = '10.0.0.1'; Name = 'x.ex.lan'; Family = 'IPv4'; Source = '10.0.0.9'; Status = 'Answered'; Error = ''; Ms = 1; Size = 80
            Message = [pscustomobject]@{ Rcode = $Rcode; Aa = $Aa; Tc = $false; Ra = $false; Ad = $false; Answer = @($Answers); Authority = @(); Ede = @() } } }
    It 'never sends an internal name outside the audited zone to the public resolver' {
        Mock Invoke-AuditDnsQuery { [pscustomobject]@{ Server = $Server; Status = 'Timeout'; Source = ''; Message = $null; Ms = 1; Error = '' } }
        Set-AuditMailContext 'sales.corp.lan' '10.0.0.1' '77.88.8.8'
        (Invoke-AuditMailLookup 'mx.corp.lan' 'A').Server | Should Be '10.0.0.1'
        (Invoke-AuditMailLookup '_spf.corp.local' 'TXT').Server | Should Be '10.0.0.1'
        (Invoke-AuditMailLookup '_spf.example.com' 'TXT').Server | Should Be '77.88.8.8'
        (Invoke-AuditMailLookup 'mail.sales.corp.lan' 'A').Server | Should Be '10.0.0.1'
    }
    It 'treats SERVFAIL through the resolver as a difference from an empty NOERROR' {
        $int = [pscustomobject]@{ Policy = ''; Scopes = @('ex.lan'); State = 'Default' }
        $row = Get-AuditResolverFinding 'ex.lan' 'x.ex.lan' 'AAAA' 'pc' 'dc1' 'r1' (& $res 'NOERROR' @()) (& $res 'NOERROR' @() $false) (& $res 'SERVFAIL' @() $false) $int $int @{ 'ex.lan' = '' }
        $row.Check | Should Be 'Answer through the resolver differs from the authoritative one'
        $row.Details | Should Match 'Response codes differ: authoritative NOERROR, resolver SERVFAIL'
        (Get-AuditResolverFinding 'ex.lan' 'x.ex.lan' 'A' 'pc' 'dc1' 'r1' (& $res 'NXDOMAIN' @()) (& $res 'NOERROR' @() $false) (& $res 'NXDOMAIN' @() $false) $int $int @{ 'ex.lan' = '' }).Severity | Should Be 'Information'
    }
    It 'does not report a CNAME that leaves the zone when the resolver adds the target records' {
        $cname = [pscustomobject]@{ Name = 'mail.ex.lan'; Type = 'CNAME'; Ttl = 60; Data = 'ghs.example.com'; Soa = $null }
        $target = [pscustomobject]@{ Name = 'ghs.example.com'; Type = 'A'; Ttl = 60; Data = '192.0.2.10'; Soa = $null }
        $other = [pscustomobject]@{ Name = 'mail.ex.lan'; Type = 'CNAME'; Ttl = 60; Data = 'other.example.com'; Soa = $null }
        $int = [pscustomobject]@{ Policy = ''; Scopes = @('ex.lan'); State = 'Default' }
        $row = Get-AuditResolverFinding 'ex.lan' 'mail.ex.lan' 'A' 'pc' 'dc1' 'r1' (& $res 'NOERROR' @($cname)) (& $res 'NOERROR' @() $false) (& $res 'NOERROR' @($cname, $target) $false) $int $int @{ 'ex.lan' = 'ghs.example.com' }
        $row.Severity | Should Be 'Information'
        $row.Details | Should Match 'The alias leads outside the zone'
        (Get-AuditResolverFinding 'ex.lan' 'mail.ex.lan' 'A' 'pc' 'dc1' 'pub' (& $res 'NOERROR' @($cname)) (& $res 'NOERROR' @() $false) (& $res 'NOERROR' @($cname, $target) $false) $int $int @{ 'ex.lan' = 'ghs.example.com' } $true).Severity | Should Be 'Information'
        (Get-AuditResolverFinding 'ex.lan' 'mail.ex.lan' 'A' 'pc' 'dc1' 'r1' (& $res 'NOERROR' @($cname)) (& $res 'NOERROR' @() $false) (& $res 'NOERROR' @($other, $target) $false) $int $int @{ 'ex.lan' = 'ghs.example.com' }).Check | Should Be 'Answer through the resolver differs from the authoritative one'
    }
    It 'resolves a CNAME target outside the zone through this computer when the server refuses recursion' {
        Mock Get-AuditZoneEndpoints { [pscustomobject]@{ Host = 'ns1'; Address = '10.0.0.1' } }
        Mock Get-AuditClientResolvers { '10.0.0.53' }
        Mock Invoke-AuditDnsQuery {
            $code = if ($Server -eq '10.0.0.1') { 'REFUSED' } else { 'NOERROR' }
            $answer = @(if ($code -eq 'NOERROR') { [pscustomobject]@{ Name = 'ghs.example.com'; Type = 'A'; Ttl = 60; Data = '192.0.2.10'; Soa = $null } })
            [pscustomobject]@{ Server = $Server; Name = $Name; Family = 'IPv4'; Source = '10.0.0.9'; Status = 'Answered'; Error = ''; Ms = 1; Size = 80
                Message = [pscustomobject]@{ Rcode = $code; Aa = $false; Tc = $false; Ra = $true; Ad = $false; Answer = $answer; Authority = @(); Ede = @() } } }
        $records = @([pscustomobject]@{ HostName = 'mail'; RecordType = 'CNAME'; RecordData = [pscustomobject]@{ HostNameAlias = 'ghs.example.com.' } })
        $rows = @(Write-AuditCnameChains 'ex.lan' 'ns1' ([ordered]@{ 'ex.lan' = $records }) $true)
        @($rows | Where-Object Severity -ne 'Information').Count | Should Be 0
        Assert-MockCalled Invoke-AuditDnsQuery -Times 1 -Scope It -ParameterFilter { $Server -eq '10.0.0.53' }
    }
    It 'finds the secondary name through this computer when the server refuses the reverse zone' {
        Mock Resolve-DnsName {
            if ($Server) { $id = 'DNS_ERROR_RCODE_REFUSED,Microsoft.DnsClient.Commands.ResolveDnsName'; throw (New-Object Management.Automation.ErrorRecord((New-Object Exception $id), $id, 'NotSpecified', $null)) }
            if ($Type -eq 'PTR') { return [pscustomobject]@{ Type = 'PTR'; Section = 'Answer'; NameHost = 'ns2.ex.lan.' } }
            [pscustomobject]@{ Type = 'A'; Section = 'Answer'; IPAddress = '10.0.0.2' } }
        Get-AuditSecondaryHost '10.0.0.2' 'ns1.ex.lan' | Should Be 'ns2.ex.lan'
    }
    It 'compares AAAA as well as A' {
        $records = @(
            [pscustomobject]@{ HostName = 'www'; RecordType = 'A' }, [pscustomobject]@{ HostName = 'www'; RecordType = 'AAAA' },
            [pscustomobject]@{ HostName = 'v6'; RecordType = 'AAAA' }, [pscustomobject]@{ HostName = 'alias'; RecordType = 'CNAME' })
        $tests = @(Get-AuditResolverTestNames 'ex.lan' ([ordered]@{ 'ex.lan' = $records }))
        (@($tests | Where-Object Relative -eq 'www')[0].Types -join ',') | Should Be 'A,AAAA'
        (@($tests | Where-Object Relative -eq 'v6')[0].Types -join ',') | Should Be 'AAAA'
        (@($tests | Where-Object Relative -eq 'alias')[0].Types -join ',') | Should Be 'A'
        $aaaa = { param($Ip) [pscustomobject]@{ Name = 'www.ex.lan'; Type = 'AAAA'; Ttl = 60; Data = $Ip; Soa = $null } }
        $int = [pscustomobject]@{ Policy = ''; Scopes = @('ex.lan'); State = 'Default' }
        (Get-AuditResolverFinding 'ex.lan' 'www.ex.lan' 'AAAA' 'pc' 'dc1' 'r1' (& $res 'NOERROR' @(& $aaaa '2001:db8::1')) (& $res 'NOERROR' @() $false) (& $res 'NOERROR' @(& $aaaa '2001:db8::2') $false) $int $int @{ 'ex.lan' = '2001:db8::1' }).Check | Should Be 'Answer through the resolver differs from the authoritative one'
    }
}
Describe 'CNAME chains, query series and forwarding loops' {
    $cn = { param($HostName, $Target) [pscustomobject]@{ HostName = $HostName; RecordType = 'CNAME'; RecordData = [pscustomobject]@{ HostNameAlias = "$Target." } } }
    $ad = { param($HostName) [pscustomobject]@{ HostName = $HostName; RecordType = 'A'; RecordData = [pscustomobject]@{ IPv4Address = '10.0.0.1' } } }
    It 'follows CNAME chains and finds loops and missing targets' {
        $index = Get-AuditNameIndex @((& $cn 'a' 'b.ex.lan'), (& $cn 'b' 'c.ex.lan'), (& $ad 'c'), (& $cn 'l1' 'l2.ex.lan'), (& $cn 'l2' 'l1.ex.lan'), (& $cn 'm' 'gone.ex.lan'), (& $cn 'x' 'host.ex.net')) 'ex.lan'
        $chain = Get-AuditCnameChain 'a.ex.lan' $index 'ex.lan'
        $chain.End | Should Be 'Address'
        ($chain.Path -join ',') | Should Be 'a.ex.lan,b.ex.lan,c.ex.lan'
        (Get-AuditCnameChain 'l1.ex.lan' $index 'ex.lan').End | Should Be 'Loop'
        (Get-AuditCnameChain 'm.ex.lan' $index 'ex.lan').End | Should Be 'Missing'
        (Get-AuditCnameChain 'x.ex.lan' $index 'ex.lan').End | Should Be 'External'
        $rows = @(Get-AuditCnameFindings 'ex.lan' ([ordered]@{ 'ex.lan' = $index }) @{})
        @($rows | Where-Object Check -eq 'CNAME chain loops').Count | Should Be 2
        @($rows | Where-Object Check -eq 'CNAME target does not exist')[0].Details | Should Match 'm\.ex\.lan -> gone\.ex\.lan'
        @($rows | Where-Object Check -eq 'CNAME chains')[0].Details | Should Match 'Chains checked: 6'
    }
    It 'reports a chain that breaks only in one scope and an external target without a name' {
        $default = Get-AuditNameIndex @((& $cn 'web' 'app.ex.lan'), (& $ad 'app')) 'ex.lan'
        $inside = Get-AuditNameIndex @((& $cn 'web' 'app.ex.lan')) 'ex.lan'
        $rows = @(Get-AuditCnameFindings 'ex.lan' ([ordered]@{ 'ex.lan' = $default; 'ex.lan-int' = $inside }) @{})
        $row = @($rows | Where-Object Check -eq 'CNAME chain breaks only in one scope')
        $row.Count | Should Be 1
        $row[0].Object | Should Be 'web.ex.lan (ex.lan-int)'
        $external = Get-AuditNameIndex @((& $cn 'x' 'host.ex.net')) 'ex.lan'
        $nx = [pscustomobject]@{ Server = '10.0.0.1'; Status = 'Answered'; Ms = 1; Size = 60; Source = ''; Error = ''
            Message = [pscustomobject]@{ Rcode = 'NXDOMAIN'; Aa = $false; Tc = $false; Ra = $true; Ad = $false; Answer = @(); Authority = @(); Ede = @() } }
        @(Get-AuditCnameFindings 'ex.lan' ([ordered]@{ 'ex.lan' = $external }) @{ 'host.ex.net' = $nx } | Where-Object Check -eq 'CNAME target does not exist').Count | Should Be 1
    }
    It 'measures lost answers and latency in a query series' {
        $ok = { param($Ms) [pscustomobject]@{ Server = '10.0.0.1'; Status = 'Answered'; Ms = $Ms; Source = '10.0.0.9'; Message = [pscustomobject]@{ Rcode = 'NOERROR'; Ede = @() } } }
        $lost = [pscustomobject]@{ Server = '10.0.0.1'; Status = 'Timeout'; Ms = 2000; Source = '10.0.0.9'; Message = $null }
        $steady = @(1..20 | ForEach-Object { & $ok 3 })
        (Get-AuditQuerySeriesFinding 'ex.lan' 'ns1' 'pc' $steady).Severity | Should Be 'Information'
        (Get-AuditQuerySeriesFinding 'ex.lan' 'ns1' 'pc' (@(1..17 | ForEach-Object { & $ok 3 }) + @($lost, $lost, $lost))).Check | Should Be 'Query series: answers are lost'
        (Get-AuditQuerySeriesFinding 'ex.lan' 'ns1' 'pc' (@(1..19 | ForEach-Object { & $ok 3 }) + @($lost))).Check | Should Be 'Query series: some answers are lost'
        $row = Get-AuditQuerySeriesFinding 'ex.lan' 'ns1' 'pc' (@(1..18 | ForEach-Object { & $ok 3 }) + @((& $ok 900), (& $ok 950)))
        $row.Check | Should Be 'Query series: latency varies'
        $row.Details | Should Match 'median 3, 95% 900, max 950'
    }
    It 'finds forwarding loops, also through conditional forwarders' {
        $graph = @{
            a = @{ State = 'Read'; Forwarders = @('b'); Conditional = @{ 'corp.lan' = @('c') }; Zones = @() }
            b = @{ State = 'Read'; Forwarders = @('a'); Conditional = @{}; Zones = @() }
            c = @{ State = 'Read'; Forwarders = @('77.88.8.8'); Conditional = @{ 'corp.lan' = @('a') }; Zones = @() }
            '77.88.8.8' = @{ State = 'External' }
        }
        $rows = @(Get-AuditForwardLoopFindings $graph 'a' @('corp.lan'))
        $loops = @($rows | Where-Object Check -eq 'Forwarding loop between DNS servers')
        $loops.Count | Should Be 2
        $loops[0].Details | Should Match 'Path: a -> b -> a'
        $loops[1].Details | Should Match 'Conditional forwarder for corp.lan'
        $graph.c.Zones = @('corp.lan')
        $graph.b.Forwarders = @('d')
        $graph.d = @{ State = 'Unreadable' }
        $rows = @(Get-AuditForwardLoopFindings $graph 'a' @('corp.lan'))
        ($rows | ForEach-Object Check) -join '|' | Should Be 'Forwarding chain could not be read further|Forwarding chains'
    }
}
Describe 'Zone in several AD partitions' {
    $parts = @(
        [pscustomobject]@{ Root = 'forestdnszones.ex.lan'; Label = 'forestdnszones.ex.lan'; Container = 'CN=MicrosoftDNS,DC=ForestDnsZones,DC=ex,DC=lan'; Count = 2; Error = '' },
        [pscustomobject]@{ Root = 'domaindnszones.ex.lan'; Label = 'domaindnszones.ex.lan'; Container = 'CN=MicrosoftDNS,DC=DomainDnsZones,DC=ex,DC=lan'; Count = 3; Error = '' },
        [pscustomobject]@{ Root = 'ex.lan'; Label = 'ex.lan (domain partition, Windows 2000 compatible)'; Container = 'CN=MicrosoftDNS,CN=System,DC=ex,DC=lan'; Count = 0; Error = 'Access is denied.' })
    function New-TestCopy([string]$Name, [string]$Root) {
        [pscustomobject]@{ Zone = Get-AuditZoneBaseName $Name; Name = $Name; Root = $Root; Label = $Root; Dn = "DC=$Name,CN=MicrosoftDNS,DC=x"
            Created = [datetime]'2020-01-01'; Changed = [datetime]'2026-01-01'; Nodes = 5 }
    }
    It 'strips the conflict suffix from a zone name' {
        Get-AuditZoneBaseName "Corp.Lan`nCNF:4c337a82-9880-4558-9f6d-81902322cf5a" | Should Be 'corp.lan'
        Get-AuditZoneBaseName 'Corp.Lan' | Should Be 'corp.lan'
    }
    It 'warns about a zone kept in two partitions when every DC loads one copy' {
        $copies = @((New-TestCopy 'corp.lan' 'forestdnszones.ex.lan'), (New-TestCopy 'corp.lan' 'domaindnszones.ex.lan'), (New-TestCopy 'other.lan' 'domaindnszones.ex.lan'))
        $loaded = @{ 'dc1.ex.lan' = @{ 'corp.lan' = 'domaindnszones.ex.lan' }; 'dc2.ex.lan' = @{ 'corp.lan' = 'domaindnszones.ex.lan' }; 'dc3.ex.lan' = 'RPC server is unavailable' }
        $rows = @(Get-AuditPartitionFindings $copies $loaded $parts)
        $row = @($rows | Where-Object Check -eq 'Zone is stored in several AD partitions')
        $row.Count | Should Be 1
        $row[0].Severity | Should Be 'Warning'
        $row[0].Zone | Should Be 'corp.lan'
        $row[0].Details | Should Match 'Could not be read: dc3\.ex\.lan \(RPC server is unavailable\)'
        @($rows | Where-Object Check -eq 'AD partition with DNS zones could not be read')[0].Object | Should Be 'ex.lan (domain partition, Windows 2000 compatible)'
        @($rows | Where-Object Check -eq 'No zone is stored in several AD partitions').Count | Should Be 0
    }
    It 'is critical when DCs loaded different copies' {
        $copies = @((New-TestCopy 'corp.lan' 'forestdnszones.ex.lan'), (New-TestCopy 'corp.lan' 'domaindnszones.ex.lan'))
        $loaded = @{ 'dc1.ex.lan' = @{ 'corp.lan' = 'domaindnszones.ex.lan' }; 'dc2.ex.lan' = @{ 'corp.lan' = 'forestdnszones.ex.lan' } }
        $row = @(Get-AuditPartitionFindings $copies $loaded $parts | Where-Object Check -eq 'Zone is stored in several AD partitions')
        $row[0].Severity | Should Be 'Critical'
        $row[0].Details | Should Match 'DCs loaded different copies'
    }
    It 'reports conflict copies and unfinished moves, and counts zones by partition' {
        $copies = @((New-TestCopy "corp.lan`nCNF:1234" 'domaindnszones.ex.lan'), (New-TestCopy "..TrustAnchors`nCNF:5678" 'forestdnszones.ex.lan'),
            (New-TestCopy '..InProgress-4B4C595B001EDFC4-corp.lan' 'forestdnszones.ex.lan'), (New-TestCopy '..TrustAnchors' 'domaindnszones.ex.lan'), (New-TestCopy 'RootDNSServers' 'ex.lan'), (New-TestCopy 'RootDNSServers' 'domaindnszones.ex.lan'))
        $rows = @(Get-AuditPartitionFindings $copies @{} @($parts | Where-Object { -not $_.Error }))
        $cnf = @($rows | Where-Object Check -eq 'Conflict copy of a zone in AD (CNF)')
        $cnf.Count | Should Be 2
        @($cnf | Where-Object Zone -eq 'corp.lan')[0].Severity | Should Be 'Warning'
        @($cnf | Where-Object Object -eq '..trustanchors')[0].Severity | Should Be 'Review'
        @($cnf | Where-Object Object -eq '..trustanchors')[0].Zone | Should Be ''
        $progress = @($rows | Where-Object Check -eq 'Zone left in progress in AD')
        $progress.Count | Should Be 1
        $progress[0].Details | Should Match 'Zone: corp\.lan'
        # service zones in several partitions are not duplicates
        @($rows | Where-Object Check -eq 'Zone is stored in several AD partitions').Count | Should Be 0
        $summary = @($rows | Where-Object Check -eq 'No zone is stored in several AD partitions')
        $summary[0].Severity | Should Be 'Information'
        $summary[0].Details | Should Match 'domaindnszones\.ex\.lan: 3'
    }
    It 'takes the zone of an event 4515 and names the check' {
        Mock Get-WinEvent { if ($ListLog) { [pscustomobject]@{ IsEnabled = $true }; return }
            [pscustomobject]@{ Id = 4515; TimeCreated = [datetime]'2026-12-10'; Message = 'Zone corp.lan found in two partitions'; RecordId = 3
                Properties = @([pscustomobject]@{ Value = 'corp.lan.' }) } }
        $read = Read-AuditDnsEvents 7
        $read.Events[0].Zone | Should Be 'corp.lan'
        $row = @(Get-AuditDnsLogFindings $read 'dc' 7)
        $row[0].Check | Should Be 'Zone found in several AD partitions (event 4515)'
        $row[0].Object | Should Be 'corp.lan'
    }
}
Describe 'Review fixes 2026-12-12: parent suffix loops, incomplete partitions, one query series per run' {
    It 'finds a loop through a parent suffix conditional forwarder' {
        $graph = @{
            a = @{ State = 'Read'; Forwarders = @(); Conditional = @{ 'child.example.test' = @('b') }; Zones = @() }
            b = @{ State = 'Read'; Forwarders = @(); Conditional = @{ 'example.test' = @('a') }; Zones = @() }
        }
        $rows = @(Get-AuditForwardLoopFindings $graph 'a' @('child.example.test', 'example.test'))
        $loop = @($rows | Where-Object Check -eq 'Forwarding loop between DNS servers')
        $loop.Count | Should Be 1
        $loop[0].Details | Should Match 'Path: a -> b -> a'
        # a hosted child zone stops the chain; a conditional forwarder of a child does not apply to the parent
        $graph.b.Zones = @('child.example.test')
        @(Get-AuditForwardLoopFindings $graph 'a' @('child.example.test', 'example.test') | Where-Object Check -eq 'Forwarding loop between DNS servers').Count | Should Be 0
        $graph.b.Zones = @()
        $graph.a.Conditional = @{ 'deep.child.example.test' = @('b') }
        @(Find-AuditForwardLoops $graph 'a' 'other.example.test').Loops.Count | Should Be 0
    }
    It 'does not report "no duplicates" when a partition could not be read' {
        $parts = @([pscustomobject]@{ Root = 'forestdnszones.ex.lan'; Label = 'forestdnszones.ex.lan'; Container = 'c'; Count = 0; Error = 'Access is denied.' },
            [pscustomobject]@{ Root = 'domaindnszones.ex.lan'; Label = 'domaindnszones.ex.lan'; Container = 'c'; Count = 4; Error = '' })
        $rows = @(Get-AuditPartitionFindings @() @{} $parts)
        @($rows | Where-Object Check -eq 'No zone is stored in several AD partitions').Count | Should Be 0
        $row = @($rows | Where-Object Check -eq 'Zone duplicates in AD partitions: check incomplete')
        $row[0].Severity | Should Be 'Not verified'
        $row[0].Details | Should Match 'Not read: forestdnszones\.ex\.lan'
    }
    It 'runs one query series per address and run, across PowerShell instances' {
        Mock Invoke-AuditDnsExchange { [pscustomobject]@{ Server = $Server; Status = 'Answered'; Ms = 1; Source = ''; Message = [pscustomobject]@{ Rcode = 'NOERROR'; Ede = @() } } }
        Mock Get-AuditLocalName { 'pc' }
        $AuditRunId = [guid]::NewGuid().ToString('N')
        $ep = @([pscustomobject]@{ Host = 'ns1'; Address = '10.0.0.53' })
        @(Write-AuditQuerySeries 'a.lan' $ep -Count 2 -PauseMs 0).Count | Should Be 1
        # a second PowerShell instance of the same run shares the list through the AppDomain
        $ps = [PowerShell]::Create()
        [void]$ps.AddScript('$d = [AppDomain]::CurrentDomain.GetData("SplitDns.AuditSeriesDone"); $d.ContainsKey($args[0])').AddArgument("$AuditRunId|10.0.0.53")
        $ps.Invoke()[0] | Should Be $true
        $ps.Dispose()
        @(Write-AuditQuerySeries 'b.lan' $ep -Count 2 -PauseMs 0).Count | Should Be 0
        $AuditRunId = [guid]::NewGuid().ToString('N')
        @(Write-AuditQuerySeries 'b.lan' $ep -Count 2 -PauseMs 0).Count | Should Be 1
    }
}
Describe 'DC Locator by site' {
    $topology = [pscustomobject]@{ Forest = 'ex.lan'; Domains = @('ex.lan'); Sites = @('Hub', 'Branch', 'Empty')
        Dcs = @([pscustomobject]@{ Name = 'dc1.ex.lan'; Site = 'Hub'; Domain = 'ex.lan'; Gc = $true; Rodc = $false },
            [pscustomobject]@{ Name = 'dc2.ex.lan'; Site = 'Hub'; Domain = 'ex.lan'; Gc = $false; Rodc = $false },
            [pscustomobject]@{ Name = 'rodc.ex.lan'; Site = 'Branch'; Domain = 'ex.lan'; Gc = $true; Rodc = $true })
        Subnets = @([pscustomobject]@{ Name = '10.0.0.0/24'; Site = 'Hub' }, [pscustomobject]@{ Name = '10.9.0.0/24'; Site = '' }) }
    $all = @('dc1.ex.lan', 'dc2.ex.lan', 'rodc.ex.lan')
    $writable = @('dc1.ex.lan', 'dc2.ex.lan')
    function New-TestSrv([string[]]$Targets, [string]$State = 'Answered') { [pscustomobject]@{ State = $(if ($State -eq 'Answered' -and -not $Targets.Count) { 'NoRecords' } else { $State }); Text = 'NOERROR'; Targets = @($Targets); Addresses = @{} } }
    function New-TestItem([string]$Name, [string[]]$Expected, $Answer, $Branch = @{}) { [pscustomobject]@{ Name = $Name; Expected = @($Expected); Answer = $Answer; Branch = $Branch } }
    It 'builds site and domain-wide names with the DCs expected to answer' {
        $names = @(Get-AuditLocatorNames $topology)
        ($names | Where-Object Name -eq '_ldap._tcp.Hub._sites.dc._msdcs.ex.lan').Expected -join ',' | Should Be 'dc1.ex.lan,dc2.ex.lan'
        ($names | Where-Object Name -eq '_ldap._tcp.Hub._sites.gc._msdcs.ex.lan').Expected -join ',' | Should Be 'dc1.ex.lan'
        @(($names | Where-Object Name -eq '_kerberos._tcp.Empty._sites.dc._msdcs.ex.lan').Expected).Count | Should Be 0
        # RODCs do not register domain-wide records
        ($names | Where-Object Name -eq '_ldap._tcp.dc._msdcs.ex.lan').Expected -join ',' | Should Be 'dc1.ex.lan,dc2.ex.lan'
    }
    It 'reads SRV targets and glue addresses from an answer' {
        $result = [pscustomobject]@{ Status = 'Answered'; Message = [pscustomobject]@{ Rcode = 'NOERROR'
            Answer = @([pscustomobject]@{ Type = 'SRV'; Data = '0 100 389 DC1.ex.lan.' }, [pscustomobject]@{ Type = 'SRV'; Data = '0 100 389 dc2.ex.lan.' })
            Additional = @([pscustomobject]@{ Name = 'dc1.ex.lan.'; Type = 'A'; Data = '10.0.0.1' }) } }
        $answer = Get-AuditSrvAnswer $result
        $answer.Targets -join ',' | Should Be 'dc1.ex.lan,dc2.ex.lan'
        $answer.Addresses['dc1.ex.lan'] | Should Be '10.0.0.1'
        (Get-AuditSrvAnswer ([pscustomobject]@{ Status = 'Answered'; Message = [pscustomobject]@{ Rcode = 'NXDOMAIN'; Answer = @(); Additional = @() } })).State | Should Be 'NoRecords'
        (Get-AuditSrvAnswer ([pscustomobject]@{ Status = 'Answered'; Ms = 1; Size = 30; Message = [pscustomobject]@{ Rcode = 'SERVFAIL'; Answer = @(); Additional = @(); Authority = @() } })).State | Should Be 'Failed'
        (Get-AuditSrvAnswer ([pscustomobject]@{ Status = 'Timeout'; Ms = 2000 })).State | Should Be 'Failed'
    }
    It 'names the worst problem of a site' {
        $ok = @(New-TestItem 'a' @('dc1.ex.lan', 'dc2.ex.lan') (New-TestSrv @('dc1.ex.lan', 'dc2.ex.lan')))
        (Get-AuditLocatorSiteFinding 'Hub' $ok $all @('dc1.ex.lan', 'dc2.ex.lan') 1 @{} @{} '' $writable).Check | Should Be 'DC Locator: records match the sites'
        $missing = @(New-TestItem 'a' @('dc1.ex.lan', 'dc2.ex.lan') (New-TestSrv @('dc1.ex.lan')))
        $row = Get-AuditLocatorSiteFinding 'Hub' $missing $all @('dc1.ex.lan', 'dc2.ex.lan') 1 @{} @{} '' $writable
        $row.Severity | Should Be 'Warning'
        $row.Check | Should Be 'DC Locator: DC missing from the records'
        $row.Details | Should Match 'Missing: dc2\.ex\.lan'
        $stale = @(New-TestItem 'a' @('dc1.ex.lan') (New-TestSrv @('dc1.ex.lan', 'old-dc.ex.lan')))
        (Get-AuditLocatorSiteFinding 'Hub' $stale $all @('dc1.ex.lan') 1 @{} @{} '' $writable).Check | Should Be 'DC Locator: records point to a server that is not a DC'
        $empty = @(New-TestItem 'a' @() (New-TestSrv @()))
        (Get-AuditLocatorSiteFinding 'Empty' $empty $all @() 1 @{} @{} '' $writable).Check | Should Be 'DC Locator: site without DC and without covering DC'
        $covered = @(New-TestItem 'a' @() (New-TestSrv @('dc1.ex.lan')))
        (Get-AuditLocatorSiteFinding 'Empty' $covered $all @() 1 @{} @{} '' $writable).Severity | Should Be 'Information'
        $failed = @(New-TestItem 'a' @('dc1.ex.lan') (New-TestSrv @() 'Failed'))
        (Get-AuditLocatorSiteFinding 'Hub' $failed $all @('dc1.ex.lan') 1 @{} @{} '' $writable).Severity | Should Be 'Not verified'
    }
    It 'treats writable DCs in an RODC-only site as normal coverage, other DCs as review' {
        $rodc = @(New-TestItem 'a' @('rodc.ex.lan') (New-TestSrv @('dc1.ex.lan', 'rodc.ex.lan')))
        $row = Get-AuditLocatorSiteFinding 'Branch' $rodc $all @('rodc.ex.lan') 1 @{} @{} '' $writable
        $row.Check | Should Be 'DC Locator: RODC site is also covered by writable DCs'
        $other = @(New-TestItem 'a' @('dc1.ex.lan') (New-TestSrv @('dc1.ex.lan', 'rodc.ex.lan')))
        (Get-AuditLocatorSiteFinding 'Hub' $other $all @('dc1.ex.lan') 1 @{} @{} '' $writable).Check | Should Be 'DC Locator: records list DCs of other sites'
    }
    It 'reports a site DNS server with other records and unreachable DCs' {
        $branch = @{ 'rodc.ex.lan' = (New-TestSrv @()) }
        $items = @(New-TestItem 'a' @('rodc.ex.lan') (New-TestSrv @('rodc.ex.lan')) $branch)
        $row = Get-AuditLocatorSiteFinding 'Branch' $items $all @('rodc.ex.lan') 1 @{} @{} '' $writable
        $row.Check | Should Be 'DC Locator: site DNS server returns other records'
        $row.Details | Should Match 'Site DNS server: rodc\.ex\.lan -> no records'
        $items = @(New-TestItem 'a' @('rodc.ex.lan') (New-TestSrv @('rodc.ex.lan')))
        $row = Get-AuditLocatorSiteFinding 'Branch' $items $all @('rodc.ex.lan') 1 @{ 'rodc.ex.lan' = '10.9.0.5 LDAP 389 timeout' } @{ 'rodc.ex.lan' = $true } 'rodc.ex.lan (site Branch)' $writable
        $row.Check | Should Be 'DC Locator: DC not reachable from this computer'
        $row.Details | Should Match 'Locator for the site \(from this computer\): rodc\.ex\.lan'
    }
    It 'finds subnets without a site and sites without subnets' {
        $rows = @(Get-AuditLocatorTopologyFindings $topology)
        @($rows | Where-Object Check -eq 'Subnet is not linked to a site')[0].Details | Should Match '10\.9\.0\.0/24'
        @($rows | Where-Object Check -eq 'Site has no subnets' | ForEach-Object Object) -join ',' | Should Be 'Site Branch,Site Empty'
    }
    It 'tests TCP ports in parallel' {
        $listener = New-Object Net.Sockets.TcpListener([ipaddress]'127.0.0.1', 0)
        $listener.Start()
        try {
            $port = $listener.LocalEndpoint.Port
            $state = Test-AuditTcpPorts @([pscustomobject]@{ Address = '127.0.0.1'; Port = $port }, [pscustomobject]@{ Address = '127.0.0.1'; Port = 1 }) 1000
            $state["127.0.0.1:$port"] | Should Be 'OK'
            $state['127.0.0.1:1'] | Should Not Be 'OK'
        }
        finally { $listener.Stop() }
    }
}
Describe 'Baseline of answers between runs' {
    $ok = { param($Data, $Ttl = 300) [pscustomobject]@{ Status = 'Answered'; Message = [pscustomobject]@{ Rcode = 'NOERROR'
        Answer = @($Data | ForEach-Object { [pscustomobject]@{ Type = 'A'; Data = $_; Ttl = $Ttl } }) } } }
    It 'normalizes an answer: sorted records, smallest TTL, transport failures as codes' {
        $answer = ConvertTo-AuditBaselineAnswer (& $ok @('10.0.0.2', '10.0.0.1')) 'A'
        $answer.Data | Should Be 'A 10.0.0.1; A 10.0.0.2'
        $answer.Ttl | Should Be '300'
        (ConvertTo-AuditBaselineAnswer ([pscustomobject]@{ Status = 'Timeout' }) 'A').Code | Should Be 'TIMEOUT'
        (ConvertTo-AuditBaselineAnswer ([pscustomobject]@{ Status = 'Refused' }) 'A').Code | Should Be 'PORTCLOSED'
    }
    It 'records control queries of a run once, and not while repeating a baseline' {
        $AuditRunId = [guid]::NewGuid().ToString('N')
        $Zone = 'a.lan'
        Mock Invoke-AuditDnsExchange { & $ok @('10.0.0.1') }
        Mock Invoke-AuditSplitQueryOnce { [pscustomobject]@{ Code = 'NOERROR'; Data = '10.0.0.5'; Ttl = '60'; Error = '' } }
        $null = Invoke-AuditDnsQuery '10.0.0.53' 'www.a.lan.' 'A'
        $null = Invoke-AuditDnsQuery '10.0.0.53' 'WWW.a.lan' 'A'
        $null = Invoke-AuditSplitQuery '10.0.0.53' 'www.a.lan' 'A'
        $run = $null
        (Get-AuditBaselineRuns).TryGetValue($AuditRunId, [ref]$run) | Should Be $true
        $run.Entries.Count | Should Be 2
        @($run.Entries.Values | Where-Object Method -eq 'Split')[0].Data | Should Be '10.0.0.5'
        @($run.Entries.Values)[0].Zone | Should Be 'a.lan'
        $null = Invoke-AuditBaselineEntry ([pscustomobject]@{ Method = 'Client'; Server = '10.0.0.54'; Name = 'x.a.lan'; Type = 'A'; Recurse = $false })
        $run.Entries.Count | Should Be 2
        # no run id (not started from the dialog): nothing is kept
        $AuditRunId = ''
        $null = Invoke-AuditDnsQuery '10.0.0.53' 'y.a.lan' 'A'
        $run.Entries.Count | Should Be 2
    }
    It 'classifies a repeated answer' {
        $entry = [pscustomobject]@{ Code = 'NOERROR'; Data = 'A 10.0.0.1'; Ttl = '300'; Recurse = $false }
        Compare-AuditBaselineAnswer $entry ([pscustomobject]@{ Code = 'NOERROR'; Data = 'A 10.0.0.1'; Ttl = '300' }) | Should Be 'Same'
        Compare-AuditBaselineAnswer $entry ([pscustomobject]@{ Code = 'NOERROR'; Data = 'A 10.0.0.1'; Ttl = '60' }) | Should Be 'TtlOnly'
        Compare-AuditBaselineAnswer $entry ([pscustomobject]@{ Code = 'SERVFAIL'; Data = ''; Ttl = '' }) | Should Be 'Broken'
        Compare-AuditBaselineAnswer $entry ([pscustomobject]@{ Code = 'NOERROR'; Data = 'A 10.0.0.9'; Ttl = '300' }) | Should Be 'Changed'
        Compare-AuditBaselineAnswer ([pscustomobject]@{ Code = 'TIMEOUT'; Data = ''; Ttl = ''; Recurse = $false }) $entry | Should Be 'Fixed'
        # through a resolver the TTL counts down in its cache
        Compare-AuditBaselineAnswer ([pscustomobject]@{ Code = 'NOERROR'; Data = 'A 10.0.0.1'; Ttl = '300'; Recurse = $true }) ([pscustomobject]@{ Code = 'NOERROR'; Data = 'A 10.0.0.1'; Ttl = '12' }) | Should Be 'Same'
    }
    It 'reports changes, TTL-only changes, another computer and a summary' {
        $baseline = [pscustomobject]@{ Created = '2026-12-12 02:00:00'; Computer = 'PC1'; Addresses = @('10.1.1.1'); Server = 'dc1'
            Entries = @([pscustomobject]@{ Method = 'Client'; Server = '10.0.0.53'; Name = 'a.lan'; Type = 'A'; Recurse = $false; Zone = 'a.lan'; Code = 'NOERROR'; Data = 'A 10.0.0.1'; Ttl = '300' },
                [pscustomobject]@{ Method = 'Client'; Server = '10.0.0.53'; Name = 'b.a.lan'; Type = 'A'; Recurse = $false; Zone = 'a.lan'; Code = 'NOERROR'; Data = 'A 10.0.0.2'; Ttl = '300' },
                [pscustomobject]@{ Method = 'Split'; Server = '10.0.0.53'; Name = 'c.a.lan'; Type = 'A'; Recurse = $false; Zone = 'a.lan'; Code = 'NOERROR'; Data = '10.0.0.3'; Ttl = '300' },
                [pscustomobject]@{ Method = 'Client'; Server = '10.0.0.53'; Name = 'd.a.lan'; Type = 'A'; Recurse = $false; Zone = 'a.lan'; Code = 'NOERROR'; Data = 'A 10.0.0.4'; Ttl = '300' }) }
        $answers = @{ 'a.lan' = [pscustomobject]@{ Code = 'NOERROR'; Data = 'A 10.0.0.1'; Ttl = '300' }; 'b.a.lan' = [pscustomobject]@{ Code = 'TIMEOUT'; Data = ''; Ttl = '' }
            'c.a.lan' = [pscustomobject]@{ Code = 'NOERROR'; Data = '10.0.0.3'; Ttl = '60' }; 'd.a.lan' = [pscustomobject]@{ Code = 'NOERROR'; Data = 'A 10.0.0.40'; Ttl = '300' } }
        $rows = @(Get-AuditBaselineFindings $baseline 'base.json' { param($entry) $answers[$entry.Name] } @('10.2.2.2'))
        $broken = @($rows | Where-Object Check -eq 'Baseline: query fails now')
        $broken[0].Severity | Should Be 'Warning'
        $broken[0].Zone | Should Be 'a.lan'
        $broken[0].Details | Should Match 'Now: TIMEOUT'
        @($rows | Where-Object Check -eq 'Baseline: answer changed')[0].Details | Should Match 'Baseline: NOERROR, A 10\.0\.0\.4, TTL 300'
        @($rows | Where-Object Check -eq 'Baseline: only TTL changed')[0].Details | Should Match 'c\.a\.lan A at 10\.0\.0\.53: TTL 300 -> 60'
        @($rows | Where-Object Check -eq 'Baseline was saved on another computer or address').Count | Should Be 1
        $summary = @($rows | Where-Object Check -eq 'Baseline recheck')[0]
        $summary.Severity | Should Be 'Warning'
        $summary.Details | Should Match 'Unchanged: 1'
        $summary.Zone | Should Be ''
        @(Get-AuditBaselineFindings $baseline 'base.json' { param($entry) $answers[$entry.Name] } @('10.1.1.1') | Where-Object Check -eq 'Baseline was saved on another computer or address').Count | Should Be 0
    }
    It 'saves a run to a file and reads it back' {
        $AuditRunId = [guid]::NewGuid().ToString('N')
        $Zone = 'b.lan'
        Add-AuditBaselineEntry 'Client' '10.0.0.53' 'b.lan.' 'SOA' $false ([pscustomobject]@{ Code = 'NOERROR'; Data = 'SOA ns1.b.lan.'; Ttl = '3600' })
        $file = Join-Path ([IO.Path]::GetTempPath()) "baseline-test-$AuditRunId.json"
        try {
            (Save-AuditBaseline $AuditRunId $file 'dc1').Check | Should Be 'Baseline saved'
            $read = Read-AuditBaseline $file
            @($read.Entries).Count | Should Be 1
            $read.Entries[0].Name | Should Be 'b.lan'
            $read.Server | Should Be 'dc1'
        }
        finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
        { Save-AuditBaseline 'no-such-run' $file 'dc1' } | Should Throw
        (Write-AuditBaselineRecheck 'C:\no\such\baseline.json').Severity | Should Be 'Not verified'
    }
}
Describe 'Review fixes 2026-12-12: baseline keeps the case of TXT, recheck in parts' {
    It 'keeps the case of text records and still ignores the case of names' {
        $txt = { param($Text) [pscustomobject]@{ Status = 'Answered'; Message = [pscustomobject]@{ Rcode = 'NOERROR'; Answer = @([pscustomobject]@{ Type = 'TXT'; Data = $Text; Ttl = 300 }) } } }
        $upper = ConvertTo-AuditBaselineAnswer (& $txt '"v=DKIM1; p=AbCd"') 'TXT'
        $lower = ConvertTo-AuditBaselineAnswer (& $txt '"v=DKIM1; p=abcd"') 'TXT'
        $upper.Data | Should BeExactly 'TXT "v=DKIM1; p=AbCd"'
        $entry = [pscustomobject]@{ Code = $upper.Code; Data = $upper.Data; Ttl = $upper.Ttl; Recurse = $false }
        Compare-AuditBaselineAnswer $entry $lower | Should Be 'Changed'
        # a version 1 baseline was saved in lower case: compared without case
        Compare-AuditBaselineAnswer $entry $lower $false | Should Be 'Same'
        $cname = [pscustomobject]@{ Status = 'Answered'; Message = [pscustomobject]@{ Rcode = 'NOERROR'; Answer = @([pscustomobject]@{ Type = 'CNAME'; Data = 'Web.Ex.Lan.'; Ttl = 300 }) } }
        (ConvertTo-AuditBaselineAnswer $cname 'A').Data | Should BeExactly 'CNAME web.ex.lan.'
        # Split DNS control query: Raw keeps the case for the baseline
        $split = ConvertTo-AuditBaselineSplit ([pscustomobject]@{ Code = 'NOERROR'; Data = 'p=abcd'; Ttl = '60'; Raw = 'p=AbCd' })
        $split.Data | Should BeExactly 'p=AbCd'
        (ConvertTo-AuditBaselineSplit ([pscustomobject]@{ Code = 'NOERROR'; Data = '10.0.0.1'; Ttl = '60'; Raw = $null })).Data | Should Be '10.0.0.1'
    }
    It 'repeats a baseline in parts and sums them up, also when stopped' {
        $file = Join-Path ([IO.Path]::GetTempPath()) "baseline-parts-$([guid]::NewGuid().ToString('N')).json"
        $entries = @(1..5 | ForEach-Object { [pscustomobject]@{ Method = 'Client'; Server = '10.0.0.53'; Name = "h$_.a.lan"; Type = 'A'; Recurse = $false; Zone = 'a.lan'; Code = 'NOERROR'; Data = "A 10.0.0.$_"; Ttl = '300' } })
        [IO.File]::WriteAllText($file, ([pscustomobject]@{ Version = 2; Created = 'x'; Computer = 'PC'; Addresses = @(Get-AuditLocalAddresses); Server = 'dc1'; Entries = $entries } | ConvertTo-Json -Depth 4))
        try {
            Mock Invoke-AuditBaselineEntry { if ($Entry.Name -eq 'h4.a.lan') { [pscustomobject]@{ Code = 'TIMEOUT'; Data = ''; Ttl = '' } } else { [pscustomobject]@{ Code = $Entry.Code; Data = $Entry.Data; Ttl = $Entry.Ttl } } }
            # count only: no query is repeated
            $info = @(Write-AuditBaselineBatch $file 0 0)
            $info.Count | Should Be 1
            $info[0].Total | Should Be 5
            $info[0].Done | Should Be 0
            Assert-MockCalled Invoke-AuditBaselineEntry -Times 0 -Exactly
            $first = @(Write-AuditBaselineBatch $file 0 3)
            $first[-1].Done | Should Be 3
            $first[-1].Same | Should Be 3
            $second = @(Write-AuditBaselineBatch $file 3 3)
            $second[-1].Done | Should Be 2
            $second[-1].Broken | Should Be 1
            @($second | Where-Object Check -eq 'Baseline: query fails now').Count | Should Be 1
            $summary = @(Write-AuditBaselineSummary $file '5,4,0,0,1,0' '')
            $summary[-1].Severity | Should Be 'Warning'
            $summary[-1].Details | Should Match 'Queries repeated: 5 of 5'
            $stopped = @(Write-AuditBaselineSummary $file '3,3,0,0,0,0' '')
            $stopped[-1].Severity | Should Be 'Review'
            $stopped[-1].Details | Should Match 'The recheck was stopped'
        }
        finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
    }
}
Describe 'DHCP leases and dynamic updates' {
    $identity = [pscustomobject]@{ Name = 'EX\DC1$'; Sid = 'S-1-5-21-1-2-3-1000'; Groups = @('S-1-5-21-1-2-3-516', 'S-1-5-18'); Error = '' }
    $data = [pscustomobject]@{ Server = 'dc1.ex.lan'; Error = ''; Identity = $identity; IsController = $true; CredentialUser = ''
        Settings = [pscustomobject]@{ DynamicUpdates = 'OnClientRequest'; DeleteOnExpiry = $true; OlderClients = $true; NameProtection = $false }
        Scopes = @([pscustomobject]@{ ScopeId = '10.0.0.0' })
        Leases = @(
            [pscustomobject]@{ Ip = '10.0.0.5'; Name = 'pc1.ex.lan'; State = 'Active'; Expiry = [datetime]::Now.AddDays(3); ClientId = 'aa'; ScopeId = '10.0.0.0'; DynamicUpdates = 'Always'; NameProtection = $false },
            [pscustomobject]@{ Ip = '10.0.0.6'; Name = 'pc2.ex.lan'; State = 'Active'; Expiry = [datetime]::Now.AddDays(3); ClientId = 'bb'; ScopeId = '10.0.0.0'; DynamicUpdates = 'Always'; NameProtection = $false },
            [pscustomobject]@{ Ip = '10.0.0.7'; Name = 'pc3.ex.lan'; State = 'Active'; Expiry = [datetime]::Now.AddDays(3); ClientId = 'cc'; ScopeId = '10.0.0.0'; DynamicUpdates = 'Always'; NameProtection = $false },
            [pscustomobject]@{ Ip = '10.0.0.8'; Name = 'other.ex.net'; State = 'Active'; Expiry = $null; ClientId = 'dd'; ScopeId = '10.0.0.0'; DynamicUpdates = 'Always'; NameProtection = $false }) }
    $a = { param($HostName, $Ip, $Stamp) [pscustomobject]@{ HostName = $HostName; RecordType = 'A'; Timestamp = $Stamp; RecordData = [pscustomobject]@{ IPv4Address = $Ip } } }
    It 'tells whether an account may change a DNS node' {
        $owned = @([pscustomobject]@{ Rule = 'Owner'; Sid = 'S-1-5-18'; Account = 'SYSTEM'; Rights = '' })
        Test-AuditDnsNodeWritable $owned $identity | Should Be $true
        $foreign = @([pscustomobject]@{ Rule = 'Owner'; Sid = 'S-1-5-21-1-2-3-2000'; Account = 'EX\PC2$'; Rights = '' },
            [pscustomobject]@{ Rule = 'AccessAllowed'; Sid = 'S-1-5-11'; Account = 'Authenticated Users'; Rights = 'GenericRead' })
        Test-AuditDnsNodeWritable $foreign $identity | Should Be $false
        $granted = $foreign + [pscustomobject]@{ Rule = 'AccessAllowed'; Sid = 'S-1-5-21-1-2-3-516'; Account = 'EX\Domain Controllers'; Rights = 'GenericAll' }
        Test-AuditDnsNodeWritable $granted $identity | Should Be $true
    }
    It 'compares leases with the zone and explains a record DHCP cannot update' {
        Mock Get-AuditDhcpServerNames { @('dc1.ex.lan') }
        Mock Get-AuditDhcpData { $data }
        Mock Get-AuditZoneDn { 'DC=ex.lan,CN=MicrosoftDNS,DC=DomainDnsZones,DC=ex,DC=lan' }
        $records = @((& $a 'pc1' '10.0.0.5' ([datetime]::Now)), (& $a 'pc2' '10.0.0.66' ([datetime]::Now.AddDays(-40))))
        $hosted = [pscustomobject]@{ ZoneName = 'ex.lan'; IsDsIntegrated = $false; DynamicUpdate = 'Secure' }
        $rows = @(Write-AuditDhcpLeases 'ex.lan' 'dc1' $records $hosted)
        $differs = @($rows | Where-Object Check -eq 'DNS record does not match the DHCP lease')
        $differs.Count | Should Be 1
        $differs[0].Object | Should Be 'pc2.ex.lan (A)'
        $differs[0].Details | Should Match 'In the zone: 10\.0\.0\.66'
        @($rows | Where-Object Check -eq 'DHCP lease has no DNS record')[0].Object | Should Be 'pc3.ex.lan (A)'
        $summary = @($rows | Where-Object Check -eq 'DHCP leases and DNS records')[0]
        $summary.Details | Should Match 'Leases with a name in the zone: 3'
        $summary.Details | Should Match 'Match: 1'
        # reverse zone: PTR of the lease address
        $ptr = [pscustomobject]@{ HostName = '5'; RecordType = 'PTR'; Timestamp = $null; RecordData = [pscustomobject]@{ PtrDomainName = 'old-name.ex.lan.' } }
        $rows = @(Write-AuditDhcpLeases '0.0.10.in-addr.arpa' 'dc1' @($ptr) ([pscustomobject]@{ ZoneName = '0.0.10.in-addr.arpa'; IsDsIntegrated = $false; DynamicUpdate = 'Secure' }))
        @($rows | Where-Object Check -eq 'DNS record does not match the DHCP lease')[0].Object | Should Be '10.0.0.5 (PTR)'
        @($rows | Where-Object Check -eq 'DHCP lease has no DNS record').Count | Should Be 3
    }
    It 'names the causes' {
        $lease = $data.Leases[1]
        $node = @(& $a 'pc2' '10.0.0.66' ([datetime]::Now.AddDays(-40)))
        $foreign = @([pscustomobject]@{ Rule = 'Owner'; Sid = 'S-1-5-21-1-2-3-2000'; Account = 'EX\PC2$'; Rights = '' })
        $reasons = (Get-AuditDhcpReasons $lease $data 'Secure' 'A' $node $foreign '') -join "`n"
        $reasons | Should Match 'The record is stale'
        $reasons | Should Match 'Owner of the DNS node: EX\\PC2\$'
        $reasons | Should Match 'DHCP has no write right on this node'
        (Get-AuditDhcpReasons $lease $data 'None' 'A' @() $null '') -join "`n" | Should Match 'does not accept dynamic updates'
        $client = [pscustomobject]@{ DynamicUpdates = 'OnClientRequest'; NameProtection = $true }
        $static = @([pscustomobject]@{ HostName = 'pc2'; RecordType = 'A'; Timestamp = $null; RecordData = [pscustomobject]@{ IPv4Address = '10.0.0.66' } })
        $text = (Get-AuditDhcpReasons $client $data 'Secure' 'A' $static $null 'denied') -join "`n"
        $text | Should Match 'a Windows client registers its own A record'
        $text | Should Match 'The record is static'
        $text | Should Match 'Name protection is on, but the name has no DHCID'
        $text | Should Match 'could not be read'
    }
    It 'warns about DHCP on a DC without its own account' {
        Mock Get-AuditDhcpServerNames { @('dc1.ex.lan') }
        Mock Get-AuditDhcpData { $data }
        $row = @(Write-AuditDhcpServerSettings 'dc1')[0]
        $row.Check | Should Be 'DHCP on a domain controller updates DNS as the DC itself'
        $row.Details | Should Match 'DNS updates as: EX\\DC1\$'
    }
}
Describe 'Split DNS answers from branches' {
    $rec = { param($Name, $Ip, $Type = 'A') [pscustomobject]@{ HostName = $Name; RecordType = $Type; RecordData = [pscustomobject]@{ IPv4Address = $Ip; HostNameAlias = $Ip } } }
    $baseline = [pscustomobject]@{ Version = 2; Created = '2026-12-12 10:00:00'; Computer = 'CENTER'; Addresses = @('172.20.1.5'); Server = 'dc1'
        Entries = @(
            [pscustomobject]@{ Method = 'Client'; Server = '10.0.0.53'; Name = 'app.example.ru'; Type = 'A'; Recurse = $false; Zone = 'example.ru'; Code = 'NOERROR'; Data = 'A 172.20.0.10'; Ttl = '300' },
            [pscustomobject]@{ Method = 'Split'; Server = '10.0.0.53'; Name = 'web.example.ru'; Type = 'A'; Recurse = $false; Zone = 'example.ru'; Code = 'NOERROR'; Data = '172.20.0.11'; Ttl = '300' },
            [pscustomobject]@{ Method = 'Client'; Server = '10.0.0.54'; Name = 'app.example.ru'; Type = 'A'; Recurse = $false; Zone = 'example.ru'; Code = 'NOERROR'; Data = 'A 172.20.0.10'; Ttl = '300' },
            [pscustomobject]@{ Method = 'Client'; Server = '8.8.8.8'; Name = 'www.example.com'; Type = 'A'; Recurse = $true; Zone = ''; Code = 'NOERROR'; Data = 'A 1.2.3.4'; Ttl = '50' }) }
    $answer = { param($Entry, $Code, $Data, $Source = '10.12.0.7') [pscustomobject]@{ Method = $Entry.Method; Server = $Entry.Server; Name = $Entry.Name; Type = $Entry.Type
        Recurse = $Entry.Recurse; Zone = $Entry.Zone; Code = $Code; Data = $Data; Ttl = '300'; Source = $Source } }
    $branch = { param($Answers) [pscustomobject]@{ Kind = 'BranchAnswers'; Computer = 'KZ-PC1'; Site = 'Astana'; Addresses = @('10.12.0.7'); Created = '2026-12-12 11:00:00'; Answers = $Answers } }
    $e = $baseline.Entries
    $policy = @{ 'example.ru' = @{
        Context = [pscustomobject]@{ Policies = @([pscustomobject]@{ Name = 'Branch'; Action = 'Allow'; Condition = 'And'; ProcessingOrder = 1
                Criteria = @([pscustomobject]@{ CriteriaType = 'ClientSubnet'; Criteria = 'EQ,Branches' }); Content = @([pscustomobject]@{ ScopeName = 'branch'; Weight = 1 }) })
            Networks = @{ Branches = [pscustomobject]@{ Name = 'Branches'; IPv4Subnet = @('10.12.0.0/16'); IPv6Subnet = @() } } }
        Records = [ordered]@{ 'example.ru' = @((& $rec 'app' '172.20.0.10'), (& $rec 'web' '172.20.0.11')); branch = @((& $rec 'app' '10.12.0.10'), (& $rec 'web' '10.12.0.11')) } } }

    It 'reads answer values of both query methods without record types' {
        (Get-AuditAnswerValues 'A 10.0.0.2; CNAME Host.example.ru.' 'Client') -join ',' | Should Be '10.0.0.2,host.example.ru'
        (Get-AuditAnswerValues '10.0.0.2, host.example.ru' 'Split') -join ',' | Should Be '10.0.0.2,host.example.ru'
    }
    It 'counts same answers, reports failures as warnings and other answers without policies for review' {
        $rows = @(Get-AuditBranchFindings $baseline @(& $branch @((& $answer $e[0] 'NOERROR' 'A 172.20.0.10'), (& $answer $e[1] 'TIMEOUT' ''),
            (& $answer $e[2] 'NOERROR' 'A 10.1.1.1'), (& $answer $e[3] 'NOERROR' 'A 1.2.3.5'))) @{} @())
        @($rows | Where-Object Check -eq 'Branch: query fails').Count | Should Be 1
        @($rows | Where-Object Check -eq 'Branch: answer differs from the center').Count | Should Be 2
        @($rows | Where-Object { $_.Details -match 'came through a resolver' }).Count | Should Be 1
        $summary = $rows | Where-Object Check -eq 'Branch answers'
        $summary.Severity | Should Be 'Warning'
        $summary.Object | Should Be 'KZ-PC1 / Astana'
        $summary.Details | Should Match 'Same as the center: 1'
        $summary.Details | Should Match 'Fail at the branch: 1'
    }
    It 'accepts the answer the Split DNS policies give to the branch address, only for the server the policies belong to' {
        $rows = @(Get-AuditBranchFindings $baseline @(& $branch @((& $answer $e[0] 'NOERROR' 'A 10.12.0.10'), (& $answer $e[1] 'NOERROR' '10.12.0.11'),
            (& $answer $e[2] 'NOERROR' 'A 10.12.0.10'))) $policy @('10.0.0.53'))
        $summary = $rows | Where-Object Check -eq 'Branch answers'
        $summary.Details | Should Match 'Other answer, as the policies give: 2'
        # 10.0.0.54 is another server: its policies were not read, the difference is left for review
        @($rows | Where-Object Check -eq 'Branch: answer differs from the center').Count | Should Be 1
        $summary.Severity | Should Be 'Review'
    }
    It 'warns when the branch gets the answer of another scope than its policy gives' {
        $rows = @(Get-AuditBranchFindings $baseline @(& $branch @((& $answer $e[0] 'NOERROR' 'A 172.20.0.10'))) $policy @('10.0.0.53'))
        $row = $rows | Where-Object Check -eq 'Branch: answer does not match the Split DNS policies'
        $row.Severity | Should Be 'Warning'
        $row.Details | Should Match 'Expected by the policies: NOERROR, 10.12.0.10'
        $row.Details | Should Match 'Policy: Branch'
        $row.Details | Should Match 'Scopes: branch'
        # a client of the center network gets the default scope: same as the center
        $center = @(Get-AuditBranchFindings $baseline @(& $branch @((& $answer $e[0] 'NOERROR' 'A 172.20.0.10' '172.20.1.5'))) $policy @('10.0.0.53'))
        ($center | Where-Object Check -eq 'Branch answers').Details | Should Match 'Same as the center: 1'
    }
    It 'writes script constants as PowerShell literals' {
        (ConvertTo-AuditPsLiteral @{ A = 1 }) | Should Be "@{ 'A' = 1 }"
        (ConvertTo-AuditPsLiteral @('TXT', "it's")) | Should Be "@('TXT', 'it''s')"
        (ConvertTo-AuditPsLiteral $true) | Should Be '$true'
    }
    It 'builds a standalone branch script with the DNS client and the baseline queries' {
        $text = New-AuditBranchScript $baseline 'C:\x\base.json'
        $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errors)
        $errors.Count | Should Be 0
        $names = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $false) | ForEach-Object Name)
        foreach ($name in 'Invoke-AuditBaselineEntry', 'Invoke-AuditDnsExchange', 'Invoke-AuditSplitQueryOnce', 'ConvertTo-AuditBaselineAnswer', 'Get-AuditBranchSource', 'Get-AuditLocalAddresses') {
            $names -contains $name | Should Be $true
        }
        # nothing that reads or changes the DNS server is copied
        @($names | Where-Object { $_ -match 'Write-|Save-|Get-AuditPolicy' }).Count | Should Be 0
        $text | Should Match '\$script:AuditDnsTypes = @\{'
        $text | Should Match 'www\.example\.com'
        $text | Should Not Match '172\.18\.0\.10'
    }
    It 'runs the generated script and saves the answers of the branch' {
        $dir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory -Path $dir)
        try {
            $one = [pscustomobject]@{ Version = 2; Created = 'x'; Computer = 'CENTER'; Addresses = @(); Server = ''
                Entries = @([pscustomobject]@{ Method = 'Client'; Server = '127.0.0.1'; Name = 'nothing.invalid'; Type = 'A'; Recurse = $false; Zone = '' }) }
            $script = Join-Path $dir 'branch.ps1'
            [IO.File]::WriteAllText($script, (New-AuditBranchScript $one 'base.json'), (New-Object Text.UTF8Encoding $true))
            $null = & "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $script -OutFile (Join-Path $dir 'out.json') 2>&1
            $result = [IO.File]::ReadAllText((Join-Path $dir 'out.json')) | ConvertFrom-Json
            $result.Kind | Should Be 'BranchAnswers'
            @($result.Answers).Count | Should Be 1
            @($result.Answers)[0].Source | Should Be '127.0.0.1'
            @($result.Answers)[0].Code | Should Not BeNullOrEmpty
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}
Describe 'DNSSEC key restore from PFX' {
    It 'turns certificate public keys into DNSKEY public keys (RSA without DER zeros, EC without the 04 prefix)' {
        $raw = [Convert]::FromBase64String('MIIBCgKCAQEA2hwP61pvANW64oVB3l+5wOlzkncA34fi/fDX69M/WFVmEOigZ2l3691S9UKNaETXpizHQC0ZPDmX6L2CzI5vt2nVTvobl1/NOwLhZyee64of3ooJg20NxH1RQNtORoR1E8ytp79w+N8sC6QyO2whVwMLRJjZwgyddTbn8lllyKxjgzBBqFbSlmnrmjj5E6ypATsh3gukeo0ov0LQ4zFyNsH9uB8wYAgwCJf9Hu4vWI+RnN7GQKg7sWM6oR7BOyoyrcbxux+YViF/9aKzcjKvW8D05RoC4Pzz4L89/n1IFN/XEABWoRmAjkenfTnYDrozs9Krb0B/EGlcYlDn+rnaBQIDAQAB')
        [Convert]::ToBase64String((ConvertTo-DnsSecPublicKey '1.2.840.113549.1.1.1' $raw)) |
            Should Be 'AwEAAdocD+tabwDVuuKFQd5fucDpc5J3AN+H4v3w1+vTP1hVZhDooGdpd+vdUvVCjWhE16Ysx0AtGTw5l+i9gsyOb7dp1U76G5dfzTsC4WcnnuuKH96KCYNtDcR9UUDbTkaEdRPMrae/cPjfLAukMjtsIVcDC0SY2cIMnXU25/JZZcisY4MwQahW0pZp65o4+ROsqQE7Id4LpHqNKL9C0OMxcjbB/bgfMGAIMAiX/R7uL1iPkZzexkCoO7FjOqEewTsqMq3G8bsfmFYhf/Wis3Iyr1vA9OUaAuD88+C/Pf59SBTf1xAAVqEZgI5Hp3052A66M7PSq29AfxBpXGJQ5/q52gU='
        $ec = [byte[]](@(4) + (1..64))
        (ConvertTo-DnsSecPublicKey '1.2.840.10045.2.1' $ec).Length | Should Be 64
        { ConvertTo-DnsSecPublicKey '1.2.3' $ec } | Should Throw
    }
    It 'matches PFX files with the DNSKEY records, the parent DS and the store, and lists keys without a file' {
        $ec1 = [byte[]](@(4) + (1..64)); $ec2 = [byte[]](@(4) + (65..128)); $ec3 = [byte[]](@(4) + (129..192))
        $key = { param($bytes, $role, $tag, $parent) [pscustomobject]@{ PublicKey = [Convert]::ToBase64String([byte[]]$bytes[1..64]); Role = $role; KeyTag = $tag; InParent = $parent; Revoked = $false } }
        $dnsKeys = @((& $key $ec1 'KSK' 100 $true), (& $key $ec2 'ZSK' 200 $false), (& $key $ec3 'ZSK' 300 $false))
        $file = { param($name, $bytes, $subject = 'CN=z.test DNSSEC', $inStore = $false, $imported = $false, $err = '') [pscustomobject]@{ File = "C:\b\$name"; Subject = $subject
            Thumbprint = 'T'; Oid = '1.2.840.10045.2.1'; Raw = [Convert]::ToBase64String($bytes); InStore = $inStore; Imported = $imported; Error = $err } }
        $report = Get-DnsSecRestoreReport 'z.test' @((& $file 'a.pfx' $ec1), (& $file 'b.pfx' $ec2 -inStore $true), (& $file 'c.pfx' $ec1 'CN=other.test'),
            (& $file 'd.pfx' ([byte[]](@(4) + (1..63) + 9))), (& $file 'e.pfx' $ec1 -err 'bad password')) $dnsKeys 'Local'
        $report.Usable | Should Be 2
        # d.pfx names the zone but holds no DNSKEY of it: it is never imported.
        $report.ToImport | Should Be 1
        @($report.ImportList | ForEach-Object File) -join ',' | Should Be 'C:\b\a.pfx'
        $text = $report.Lines -join "`n"
        $text | Should Match 'File: a\.pfx\n  Key: KSK 100\n  DS in the parent zone: Yes\n  In the store of the server: No'
        $text | Should Match 'File: b\.pfx\n  Key: ZSK 200\n  In the store of the server: Yes'
        $text | Should Match 'File: c\.pfx\n  Key of another zone: CN=other\.test'
        $text | Should Match 'File: d\.pfx\n  Not a key of the zone'
        $text | Should Match 'File: e\.pfx\n  Error: bad password'
        ($report.Lines -join "`n") | Should Match 'Zone keys without a PFX file: ZSK 300'
    }
    It 'reports failed imports and counts only keys that reached the store' {
        $ec1 = [byte[]](@(4) + (1..64)); $ec2 = [byte[]](@(4) + (65..128))
        $dnsKeys = @([pscustomobject]@{ PublicKey = [Convert]::ToBase64String([byte[]]$ec1[1..64]); Role = 'KSK'; KeyTag = 1; InParent = $true; Revoked = $false },
            [pscustomobject]@{ PublicKey = [Convert]::ToBase64String([byte[]]$ec2[1..64]); Role = 'ZSK'; KeyTag = 2; InParent = $false; Revoked = $false })
        $files = @([pscustomobject]@{ File = 'a.pfx'; Subject = 'CN=z.test'; Thumbprint = 'A'; Oid = '1.2.840.10045.2.1'; Raw = [Convert]::ToBase64String($ec1); InStore = $false; Imported = $true; Error = ''; ImportError = '' },
            [pscustomobject]@{ File = 'b.pfx'; Subject = 'CN=z.test'; Thumbprint = 'B'; Oid = '1.2.840.10045.2.1'; Raw = [Convert]::ToBase64String($ec2); InStore = $false; Imported = $false; Error = ''; ImportError = 'Access is denied' })
        $report = Get-DnsSecRestoreReport 'z.test' $files $dnsKeys 'Local'
        $report.Imported | Should Be 1
        $report.Failed | Should Be 1
        $report.ToImport | Should Be 0
        ($report.Lines -join "`n") | Should Match 'File: b\.pfx\n  Key: ZSK 2\n  In the store of the server: No\n  Import failed: Access is denied'
    }
}

Describe 'Zone transfer policies' {
    $networks = @{ Partners = [pscustomobject]@{ Name = 'Partners'; IPv4Subnet = @('10.99.0.0/16'); IPv6Subnet = @() } }
    $policy = { param($Level, $Name, $Action, $Order, $Subnet, $Enabled = $true) [pscustomobject]@{ Level = $Level; Name = $Name; ProcessingOrder = $Order; Enabled = $Enabled
        Action = $Action; Condition = 'AND'; ClientSubnet = $Subnet; ServerInterfaceIP = ''; TimeOfDay = ''; InternetProtocol = ''; TransportProtocol = ''; Criteria = '' } }
    $zone = [pscustomobject]@{ ZoneName = 'a.test'; SecureSecondaries = 'TransferToSecureServers'; SecondaryServers = @('10.99.0.5', '10.20.0.5'); NotifyServers = @('10.30.0.5') }
    It 'reads policy criteria of the server into one row per policy' {
        $row = ConvertTo-TransferPolicyRow ([pscustomobject]@{ Name = 'P'; ProcessingOrder = 2; IsEnabled = $true; Action = 'Deny'; Condition = 'Or'
            Criteria = @([pscustomobject]@{ CriteriaType = 'ClientSubnet'; Criteria = 'EQ,Partners' }, [pscustomobject]@{ CriteriaType = 'TimeOfDay'; Criteria = 'EQ,22:00-23:00' }) }) 'a.test'
        $row.Action | Should Be 'DENY'
        $row.Condition | Should Be 'OR'
        $row.ClientSubnet | Should Be 'EQ,Partners'
        $row.Criteria | Should Be 'ClientSubnet EQ,Partners; TimeOfDay EQ,22:00-23:00'
    }
    It 'shows which secondaries a policy refuses, server-level policies first' {
        $rows = @(Get-TransferSecondaryRows @($zone) @() @(& $policy 'a.test' 'NoPartners' 'DENY' 1 'EQ,Partners') $networks)
        ($rows | Where-Object Secondary -eq '10.99.0.5').Result | Should Be 'Refused by a policy'
        ($rows | Where-Object Secondary -eq '10.20.0.5').Result | Should Be 'Allowed'
        ($rows | Where-Object Secondary -eq '10.30.0.5').Result | Should Be 'Not in the transfer list of the zone'
        # an ALLOW on the server level is matched first
        $rows = @(Get-TransferSecondaryRows @($zone) @(& $policy 'Server' 'PartnersOk' 'ALLOW' 1 'EQ,Partners') @(& $policy 'a.test' 'NoPartners' 'DENY' 1 'EQ,Partners') $networks)
        ($rows | Where-Object Secondary -eq '10.99.0.5').Result | Should Be 'Allowed'
        # a disabled policy does nothing; an unknown network makes the result depend on the request
        @(Get-TransferSecondaryRows @($zone) @() @(& $policy 'a.test' 'Off' 'DENY' 1 'EQ,Partners' $false) $networks | Where-Object Result -ne 'Allowed' | Where-Object Secondary -ne '10.30.0.5').Count | Should Be 0
        (@(Get-TransferSecondaryRows @($zone) @() @(& $policy 'a.test' 'X' 'DENY' 1 'EQ,Missing') $networks) | Where-Object Secondary -eq '10.20.0.5').Result | Should Be 'Depends on the request'
    }
    It 'previews a change: secondaries that lose the transfer, and a removal that gives it back' {
        $state = [pscustomobject]@{ ServerRows = @(); ZoneRows = @(& $policy 'a.test' 'NoPartners' 'DENY' 1 'EQ,Partners') }
        $removal = [pscustomobject]@{ Row = (& $policy 'a.test' 'NoPartners' 'DENY' 1 'EQ,Partners'); Original = 'NoPartners'; OriginalLevel = 'a.test' }
        $after = Get-TransferPolicySet $state $removal -Remove
        $effects = @(Compare-TransferSecondaries @($zone) $state $after $networks)
        $effects.Count | Should Be 1
        $effects[0].Before | Should Be 'Refused by a policy'
        $effects[0].After | Should Be 'Allowed'
        $adding = [pscustomobject]@{ Row = (& $policy 'Server' 'All' 'IGNORE' 1 'NE,Partners'); Original = ''; OriginalLevel = '' }
        $effects = @(Compare-TransferSecondaries @($zone) $state (Get-TransferPolicySet $state $adding) $networks)
        ($effects | Where-Object Secondary -eq '10.20.0.5').After | Should Be 'Dropped by a policy'
    }
    It 'checks the editor values before anything is sent to the server' {
        $base = @{ Level = 'a.test'; Name = 'P1'; Action = 'DENY'; Condition = 'AND'; ProcessingOrder = 0; Enabled = $true; ClientSubnet = 'EQ,Partners' }
        (Read-TransferPolicyValues ($base | ConvertTo-Json)).Row.Criteria | Should Be 'ClientSubnet EQ,Partners'
        { Read-TransferPolicyValues (($base + @{}) | ForEach-Object { $_.ClientSubnet = ''; $_ } | ConvertTo-Json) } | Should Throw
        { Read-TransferPolicyValues (@{ Level = 'a.test'; Name = 'P1'; Action = 'DENY'; Condition = 'AND'; TimeOfDay = 'EQ,22:05-23:00' } | ConvertTo-Json) } | Should Throw
        { Read-TransferPolicyValues (@{ Level = 'a.test'; Name = 'P1'; Action = 'DENY'; Condition = 'AND'; TimeOfDay = 'EQ,22:00-24:00' } | ConvertTo-Json) } | Should Not Throw
        { Read-TransferPolicyValues (@{ Level = 'a.test'; Name = 'P1'; Action = 'DENY'; Condition = 'AND'; ClientSubnet = 'Partners' } | ConvertTo-Json) } | Should Throw
        { Read-TransferPolicyValues (@{ Level = 'a.test'; Name = 'bad name'; Action = 'DENY'; Condition = 'AND'; ClientSubnet = 'EQ,Partners' } | ConvertTo-Json) } | Should Throw
    }
    It 'reads 24:00 as the end of the day' {
        $request = @{ Time = (New-TimeSpan -Hours 23 -Minutes 30) }
        Test-DnsPolicyValue 'TimeOfDay' '22:00-24:00' $request @{} | Should Be $true
    }
}
Describe 'NAPTR records' {
    It 'reads the server layout of NAPTR data (little-endian numbers, counted strings, root replacement)' {
        (ConvertFrom-DnsNaptrData '64000A000153075349502B44325500185F7369702E5F7564702E6578616D706C652E6C6F63616C2E').Text |
            Should Be '100 10 "S" "SIP+D2U" "" _sip._udp.example.local.'
        $n = ConvertFrom-DnsNaptrData '640014000155074532552B7369701D215E2E2A24217369703A696E666F406578616D706C652E6C6F63616C2100'
        $n.Preference | Should Be 20
        $n.Regexp | Should Be '!^.*$!sip:info@example.local!'
        $n.Replacement | Should Be '.'
        { ConvertFrom-DnsNaptrData '6400' } | Should Throw
    }
    It 'parses typed NAPTR text and refuses what dnscmd or RFC 3403 would not take' {
        (ConvertTo-DnsNaptrFields '100 10 s SIP+D2U "" _sip._udp.example.com').Text | Should Be '100 10 "S" "SIP+D2U" "" _sip._udp.example.com.'
        { ConvertTo-DnsNaptrFields '100 10 S' } | Should Throw
        { ConvertTo-DnsNaptrFields '70000 10 S SIP+D2U "" x.example.com' } | Should Throw
        { ConvertTo-DnsNaptrFields '100 10 U E2U+sip "!^.*$!sip:a@b!" x.example.com' } | Should Throw
        { ConvertTo-DnsNaptrFields '100 10 U E2U+sip "a b" .' } | Should Throw
    }
    It 'builds dnscmd arguments with empty strings kept' {
        $fields = ConvertTo-DnsNaptrFields '100 10 S SIP+D2U "" _sip._udp.example.com'
        (Get-DnsNaptrCommand 'example.com' '@' 600 $fields) -join ' ' | Should Be '/recordadd example.com @ 600 NAPTR 100 10 "S" "SIP+D2U" "" _sip._udp.example.com.'
        (Get-DnsNaptrCommand 'example.com' 'sip' 0 $fields -Delete) -join ' ' | Should Be '/recorddelete example.com sip NAPTR 100 10 "S" "SIP+D2U" "" _sip._udp.example.com. /f'
    }
}
Describe 'Change journal' {
    $rec = { param($Ip, $Ttl = 600) [pscustomobject]@{ Name = 'www'; Type = 'A'; Ttl = $Ttl; Data = "IPv4Address=$Ip"; Fields = [pscustomobject]@{ IPv4Address = $Ip } } }
    It 'journals changes only, never read-only operations or key checks' {
        Test-JournalWrite 'Records' 'Add' '' | Should Be $true
        Test-JournalWrite 'Records' 'Read' '' | Should Be $false
        Test-JournalWrite 'TransferPolicies' 'Preview' '' | Should Be $false
        Test-JournalWrite 'DnsSec' 'Apply' 'CheckKeys' | Should Be $false
        Test-JournalWrite 'DnsSec' 'Apply' 'ImportKeys' | Should Be $true
        Test-JournalWrite 'DnsAudit' 'Apply' '' | Should Be $false
    }
    It 'keeps no passwords, not even inside JSON settings' {
        $kept = Get-JournalParameters @{ Page = 'DnsSec'; Name = 'ExportKeys'; Credential = 'x'; ZoneSettings = '{"Password":"secret-1","Directory":"d"}' }
        $kept.Keys -contains 'Credential' | Should Be $false
        $kept.Name | Should Be 'ExportKeys'
        $kept.ZoneSettings | Should Not Match 'secret-1'
        $kept.ZoneSettings | Should Match 'Directory'
    }
    It 'plans a rollback and refuses it when the name changed after the entry' {
        $entry = [pscustomobject]@{ Page = 'Records'; Result = 'OK'; Name = 'www'; Before = @(& $rec '10.0.0.1'); After = @(& $rec '10.0.0.2' 300) }
        $plan = Get-JournalRollbackPlan $entry @(& $rec '10.0.0.2' 300)
        $plan.Remove[0].Data | Should Be 'IPv4Address=10.0.0.2'
        $plan.Add[0].Data | Should Be 'IPv4Address=10.0.0.1'
        { Get-JournalRollbackPlan $entry @(& $rec '10.0.0.3') } | Should Throw
        { Get-JournalRollbackPlan ([pscustomobject]@{ Page = 'Policies'; Result = 'OK' }) @() } | Should Throw
        { Get-JournalRollbackPlan ([pscustomobject]@{ Page = 'Records'; Result = 'OK'; Name = 'www'; Before = @(& $rec '10.0.0.1'); After = @(& $rec '10.0.0.1') }) @(& $rec '10.0.0.1') } | Should Throw
        $caa = [pscustomobject]@{ Name = 'www'; Type = 'CAA'; Ttl = 60; Data = 'x'; Fields = [pscustomobject]@{} }
        { Get-JournalRollbackPlan ([pscustomobject]@{ Page = 'Records'; Result = 'OK'; Name = 'www'; Before = @(); After = @($caa) }) @($caa) } | Should Throw
    }
    It 'takes only a missing name as no records and refuses a rollback when the records are unknown' {
        Mock Get-DnsServerResourceRecord { throw (New-Object Management.Automation.ErrorRecord((New-Object Exception 'no name'), 'WIN32 9714,Get-DnsServerResourceRecord', 'ObjectNotFound', $null)) }
        @(Get-JournalNode @{ ZoneName = 'a.test' } 'www').Count | Should Be 0
        Mock Get-DnsServerResourceRecord { throw (New-Object Management.Automation.ErrorRecord((New-Object UnauthorizedAccessException 'Access denied'), 'WIN32 5,Get-DnsServerResourceRecord', 'PermissionDenied', $null)) }
        { Get-JournalNode @{ ZoneName = 'a.test' } 'www' } | Should Throw 'Records of the name could not be read: Access denied'
        $entry = [pscustomobject]@{ Page = 'Records'; Result = 'OK'; Name = 'www'; Before = @(); After = @(& $rec '10.0.0.2'); RecordsUnknown = 'Records before the change were not read: Access denied' }
        { Get-JournalRollbackPlan $entry @(& $rec '10.0.0.2') } | Should Throw 'rollback is refused'
    }
    It 'rolls back a change at the zone apex although the SOA serial moved' {
        $soa = { param($serial) [pscustomobject]@{ Name = '@'; Type = 'SOA'; Ttl = 3600; Data = "SerialNumber=$serial"; Fields = [pscustomobject]@{} } }
        $mx = { param($pref) [pscustomobject]@{ Name = '@'; Type = 'MX'; Ttl = 3600; Data = "MailExchange=mx., Preference=$pref"; Fields = [pscustomobject]@{ MailExchange = 'mx.'; Preference = $pref } } }
        $entry = [pscustomobject]@{ Page = 'Records'; Result = 'OK'; Name = '@'; Before = @((& $soa 1), (& $mx 10)); After = @((& $soa 2), (& $mx 20)) }
        $plan = Get-JournalRollbackPlan $entry @((& $soa 5), (& $mx 20))
        @($plan.Remove).Count | Should Be 1
        $plan.Add[0].Data | Should Be 'MailExchange=mx., Preference=10'
    }
    It 'writes undo and redo scripts' {
        $entry = [pscustomobject]@{ Id = '1'; Time = 't'; User = 'u'; Operation = 'Edit'; RecordType = 'A'; Name = 'www'; Zone = 'a.test'; Scope = ''; Server = 'dns1'
            Before = @(& $rec '10.0.0.1'); After = @(& $rec '10.0.0.2' 300) }
        $undo = Get-JournalScript $entry 'Undo'
        $undo | Should Match "Add-DnsServerResourceRecord -ComputerName 'dns1' -ZoneName 'a.test' -Name 'www' -A -IPv4Address '10.0.0.1' -TimeToLive \(\[timespan\]::FromSeconds\(600\)\)"
        $undo | Should Match "IPv4Address=10.0.0.2"
        Get-JournalScript $entry 'Redo' | Should Match "-IPv4Address '10.0.0.2'"
    }
    It 'appends entries to a monthly file and reads them back newest first' {
        $dir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
        $env:SPLITDNS_JOURNAL = $dir
        try {
            Write-JournalEntry ([pscustomobject]@{ Id = 'a'; Time = '2026-12-12T10:00:00'; Page = 'Records' })
            Write-JournalEntry ([pscustomobject]@{ Id = 'b'; Time = '2026-12-12T11:00:00'; Page = 'Records' })
            (@(Read-JournalEntries) | ForEach-Object Id) -join ',' | Should Be 'b,a'
            (Get-JournalEntry 'a').Time | Should Be '2026-12-12T10:00:00'
            Test-Path (Join-Path $dir 'journal-2026-12.jsonl') | Should Be $true
        }
        finally { Remove-Item Env:\SPLITDNS_JOURNAL; Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
Describe 'Replace wizard' {
    It 'checks the request before looking at the server' {
        $r = Read-ReplaceRequest '{"Mode":"Address","Old":" 10.0.0.01 ","New":"10.0.0.2"}'
        $r.Old | Should Be '10.0.0.1'
        { Read-ReplaceRequest '{"Mode":"Address","Old":"10.0.0.1","New":"::1"}' } | Should Throw
        { Read-ReplaceRequest '{"Mode":"Address","Old":"10.0.0.1","New":"10.0.0.1"}' } | Should Throw
        (Read-ReplaceRequest '{"Mode":"Name","Old":"Host.Example.com.","New":"host2.example.com"}').Old | Should Be 'host.example.com'
        { Read-ReplaceRequest '{"Mode":"Name","Old":"host","New":"host2.example.com"}' } | Should Throw
        { Read-ReplaceRequest '{"Mode":"Name","Old":"bad name.example.com","New":"host2.example.com"}' } | Should Throw
        { Read-ReplaceRequest '{"Mode":"Other","Old":"a","New":"b"}' } | Should Throw
    }
    It 'replaces an address in a list, keeps the order and drops a duplicate' {
        (Get-ReplacedList @('10.0.0.1', '10.0.0.7') '10.0.0.1' '10.0.0.2') -join ',' | Should Be '10.0.0.2,10.0.0.7'
        (Get-ReplacedList @('10.0.0.1', '10.0.0.2') '10.0.0.1' '10.0.0.2') -join ',' | Should Be '10.0.0.2'
        Test-ReplaceAddress '10.0.0.001' '10.0.0.1' | Should Be $true
    }
    It 'reads the address of a PTR owner' {
        Get-ReplacePtrAddress '5.21' '20.172.in-addr.arpa' | Should Be '172.20.21.5'
        Get-ReplacePtrAddress '5' '21.20.172.in-addr.arpa' | Should Be '172.20.21.5'
        Get-ReplacePtrAddress '5' 'example.com' | Should Be ''
    }
    It 'gives every place a stable id, so the apply step finds what the preview showed' {
        (New-ReplaceItem 'Record' 'a.test' '' 'www' 'A' '10.0.0.1' '10.0.0.2').Id | Should Be (New-ReplaceItem 'Record' 'a.test' '' 'www' 'A' '10.0.0.1' '10.0.0.9').Id
        (New-ReplaceItem 'Record' 'a.test' '' 'www' 'A' '10.0.0.1' '10.0.0.2').Id | Should Not Be (New-ReplaceItem 'Record' 'a.test' 'branch' 'www' 'A' '10.0.0.1' '10.0.0.2').Id
        # Two MX records with the same target and other preferences are two places.
        (New-ReplaceItem 'Record' 'a.test' '' '@' 'MX' 'mx.a.test' 'mx2.a.test' -Data 'MailExchange=mx.a.test., Preference=10').Id |
            Should Not Be (New-ReplaceItem 'Record' 'a.test' '' '@' 'MX' 'mx.a.test' 'mx2.a.test' -Data 'MailExchange=mx.a.test., Preference=20').Id
    }
}

Describe 'Review fixes 2026-12-12 evening: zone column and LDAP errors' {
    It 'puts the zone name, not the type name, into the Zone column' {
        $Zone = [pscustomobject]@{ ZoneName = 'company.example'; ZoneType = 'Secondary' }
        (New-DnsAuditFinding 'Information' 'x' 'y' '').Zone | Should Be 'company.example'
        $Zone = 'a.test'
        (New-DnsAuditFinding 'Information' 'x' 'y' '').Zone | Should Be 'a.test'
        $Zone = $null
        (New-DnsAuditFinding 'Information' 'x' 'y' '').Zone | Should Be ''
    }
    It 'gives the forwarder test row the zone it tested' {
        $Zone = 'corp.example.net'
        $result = [pscustomobject]@{ Status = 'Timeout'; Message = $null; ElapsedMs = 1 }
        (Get-AuditForwarderFinding 'company.example' @('10.0.0.1') $null 'pc' 'dc1' $result $null 'Secondary').Zone | Should Be 'company.example'
    }
    It 'reports a failed LDAP bind instead of an empty value' {
        $Credential = $null
        { Get-AuditDirectoryEntry 'LDAP://no-such-host-zz.invalid/RootDSE' } | Should Throw 'LDAP connection failed: LDAP://no-such-host-zz.invalid/RootDSE'
    }
}

Describe 'Audit dialog defaults and DKIM selectors per domain' {
    It 'reads DKIM selectors for every domain and for one domain' {
        $list = Get-AuditDkimSelectorList 'company.example' "s1 s2; company.example: mail, k1`nexample.org=sel9"
        ($list.Any -join ',') | Should Be 's1,s2'
        ($list.Domain -join ',') | Should Be 'mail,k1'
        (Get-AuditDkimSelectorList 'example.org' "s1; company.example: mail; example.org = sel9").Domain | Should Be 'sel9'
        @((Get-AuditDkimSelectorList 'other.ru' 'company.example: mail').Domain).Count | Should Be 0
    }
    It 'detects the server type from the server only, without queries to public DNS' {
        $Computer = 'ns1.example.ru'
        $Target = @{ ComputerName = 'ns1.example.ru' }
        Mock Get-DnsServerSetting { [pscustomobject]@{ DsAvailable = $false; ListeningIPAddress = @('172.21.10.2'); AllIPAddress = @('172.21.10.2') } }
        Mock Get-DnsServerZone { [pscustomobject]@{ ZoneName = 'example.ru'; IsAutoCreated = $false; IsDsIntegrated = $false; SecondaryServers = @('192.0.2.55'); MasterServers = @(); NotifyServers = @() } }
        Mock Get-AuditPublicZones { throw 'must not be called' }
        Mock Resolve-DnsName { throw 'must not be called' }
        Mock Get-DnsServerRecursion { [pscustomobject]@{ Enable = $false } }
        $d = Get-AuditDefaults $Target
        $d.Role | Should Be 'Public'
        $d.RoleReasons | Should Match 'Recursion is disabled'
        $d.RoleReasons | Should Match 'without a DNS name \(not compared\): 192\.0\.2\.55'
        Mock Get-DnsServerRecursion { [pscustomobject]@{ Enable = $true } }
        (Get-AuditDefaults $Target).Role | Should Be 'Internal'
        Assert-MockCalled Get-AuditPublicZones -Times 0 -Scope It
        Assert-MockCalled Resolve-DnsName -Times 0 -Scope It
    }
}
Describe 'Public DNS only on request' {
    It 'sends zone names to public DNS only with a resolver chosen by the user' {
        Mock Get-DnsServerZone { throw 'must not be called' }
        @(Get-AuditPublicZones @{ ComputerName = 'ns1' } '').Count | Should Be 0
        Assert-MockCalled Get-DnsServerZone -Times 0 -Scope It
    }
}
Describe 'Answer check statuses after a policy copy' {
    It 'separates a server error, another answer and a partial check from a policy that is not applied' {
        Mock Get-DnsServerQueryResolutionPolicy { if ($ZoneName) { [pscustomobject]@{ Name = 'branch'; ProcessingOrder = 1; IsEnabled = $true; Action = 'Allow'; Condition = 'And'; Level = 'Zone'
            AppliesOn = 'QueryProcessing'; Criteria = @([pscustomobject]@{ CriteriaType = 'ClientSubnet'; Criteria = 'EQ,Branch' }); Content = @([pscustomobject]@{ ScopeName = 'branch'; Weight = 1 }) } } }
        Mock Get-DnsServerClientSubnet { [pscustomobject]@{ Name = 'Branch'; IPv4Subnet = @('10.12.0.0/16'); IPv6Subnet = @() } }
        Mock Get-DnsServerZoneScope { [pscustomobject]@{ ZoneScope = 'example.ru' }, [pscustomobject]@{ ZoneScope = 'branch' } }
        Mock Get-DnsServerResourceRecord {
            $all = @([pscustomobject]@{ HostName = 'app'; RecordType = 'A'; RecordData = [pscustomobject]@{ IPv4Address = $(if ($ZoneScope -eq 'branch') { '10.12.0.10' } else { '194.0.0.10' }) } },
                [pscustomobject]@{ HostName = 'web'; RecordType = 'A'; RecordData = [pscustomobject]@{ IPv4Address = $(if ($ZoneScope -eq 'branch') { '10.12.0.11' } else { '194.0.0.11' }) } })
            if ($Name) { $all | Where-Object HostName -eq $Name } else { $all } }
        Mock Get-AuditSourceAddress { '10.12.0.5' }
        Mock Invoke-AuditSplitQueryOnce { [pscustomobject]@{ Code = 'SERVFAIL'; Data = ''; Ttl = ''; Error = 'Server failure' } }
        $row = Test-SplitPolicyEffect 'localhost' 'example.ru' @{} 'branch'
        $row.Check | Should Be 'Server returned an error'
        $row.'Check details' | Should Match 'Server errors: 2'
        Mock Invoke-AuditSplitQueryOnce { if ($Name -like 'app.*') { [pscustomobject]@{ Code = 'NOERROR'; Data = '10.12.0.10'; Ttl = '300'; Error = '' } }
            else { [pscustomobject]@{ Code = 'TIMEOUT'; Data = ''; Ttl = ''; Error = 'timeout' } } }
        $row = Test-SplitPolicyEffect 'localhost' 'example.ru' @{} 'branch'
        $row.Check | Should Be 'Partly verified'
        $row.Matched | Should Be 1
        $row.Asked | Should Be 2
        $row.'Check details' | Should Match 'No answer: 1'
        Mock Invoke-AuditSplitQueryOnce { [pscustomobject]@{ Code = 'NOERROR'; Data = '10.99.0.1'; Ttl = '300'; Error = '' } }
        Mock Get-AuditSplitDiffersHint { 'Zone scope on this server has other records: branch = 10.99.0.1' }
        $row = Test-SplitPolicyEffect 'localhost' 'example.ru' @{} 'branch'
        $row.Check | Should Be 'Answer differs'
        $row.'Check details' | Should Match 'does not fix this'
    }
}
Describe 'Short conclusions, coverage and navigation of findings' {
    It 'writes a conclusion from the detail lines and keeps the details as evidence' {
        $Computer = 'dc101.corp.example.net'
        $row = [pscustomobject]@{ Zone = 'example.ru'; Severity = 'Warning'; Check = 'Split DNS answer differs from the policy'; Object = 'app.example.ru A · dc106'
            Details = "Server: dc106.corp.example.net (10.0.0.6)`nNetwork: Branch`nPolicy: MCP-EDGE`nExpected answer: 10.12.0.10`nActual answer: 194.0.0.10`nPolicy is not on this server: MCP-EDGE`nDeploy the policies to this server."
            RecordName = '' }
        $out = Add-AuditPresentation $row
        $out.Conclusion | Should Be 'Policy {0} is missing on {1}: clients of {2} get {3} instead of {4}.'
        $out.ConclusionArgs | Should Be 'MCP-EDGE|dc106.corp.example.net (10.0.0.6)|Branch|194.0.0.10|10.12.0.10'
        $out.OpenPage | Should Be 'Replication'
        $out.Details | Should Match 'Deploy the policies'
    }
    It 'opens the policy of the connected server and marks partial checks' {
        $Computer = 'dc101.corp.example.net'
        $row = [pscustomobject]@{ Zone = 'example.ru'; Severity = 'Warning'; Check = 'Policy refers to a missing zone scope'; Object = 'BRANCH'
            Details = "Policy: BRANCH (zone)`nZone scope: gone"; RecordName = '' }
        $out = Add-AuditPresentation $row
        $out.OpenPage | Should Be 'Policies'
        $out.PolicyName | Should Be 'BRANCH'
        $out.ConclusionArgs | Should Be 'BRANCH (zone)|gone'
        $partial = Add-AuditPresentation ([pscustomobject]@{ Zone = 'example.ru'; Severity = 'Information'; Check = 'Split DNS answer: only simulation'; Object = 'x'; Details = ''; RecordName = '' })
        $partial.Coverage | Should Be 'Partial'
        (Add-AuditPresentation ([pscustomobject]@{ ScavengingState = 'True' })).ScavengingState | Should Be 'True'
    }
    It 'leaves a template out when a value is missing' {
        $out = Add-AuditPresentation ([pscustomobject]@{ Zone = 'example.ru'; Severity = 'Warning'; Check = 'Policy is missing on a server'; Object = 'P · ns2'; Details = 'Policy: P'; RecordName = '' })
        $out.PSObject.Properties['Conclusion'] | Should BeNullOrEmpty
    }
}
Describe 'Scenario: why do two DNS servers answer differently' {
    $view = { param($Server, $Serial, $Answer, $Policy)
        [pscustomobject]@{ Server = $Server; Address = '10.0.0.1'; Local = '10.12.0.5'; Serial = $Serial
            Decision = [pscustomobject]@{ Policy = $Policy; Action = 'Allow'; Scopes = @('example.ru'); State = $(if ($Policy) { 'Match' } else { 'Default' }) }
            Expected = [pscustomobject]@{ Code = 'NOERROR'; Data = $Answer; Alternatives = @() }
            Actual = [pscustomobject]@{ Code = 'NOERROR'; Data = $Answer; Ttl = '60'; Error = '' }; Verdict = 'Matches'; Hint = @(); Error = '' } }
    It 'names a stale zone copy first and lists the policy difference too' {
        $Computer = 'dc101.corp.example.net'
        Mock Get-DnsServerZone { [pscustomobject]@{ ZoneName = 'example.ru'; IsAutoCreated = $false } }
        Mock Open-PeerSession { throw 'no WinRM' }
        $script:views = @((& $view 'dc101.corp.example.net' '10' '10.12.0.10' 'BRANCH'), (& $view 'dc106' '9' '194.0.0.10' ''))
        Mock Get-AuditServerView { $v = $script:views[0]; $script:views = @($script:views | Select-Object -Skip 1); $v }
        $rows = @(Invoke-AuditAnswerCompare @{ ComputerName = 'dc101.corp.example.net' } 'app.example.ru' 'A' 'dc106')
        $rows.Count | Should Be 3
        $last = $rows[-1]
        $last.Check | Should Be 'Why the servers answer differently'
        $last.Conclusion | Should Match '^The zone copies differ'
        $last.Causes | Should Match 'The servers choose different policies'
        $last.Zone | Should Be 'example.ru'
    }
    It 'keeps only records of the asked name (the cmdlet also returns other names for @)' {
        $records = @([pscustomobject]@{ HostName = 'ns1' }, [pscustomobject]@{ HostName = '@' }, [pscustomobject]@{ HostName = 'app' })
        (@($records | Select-AuditOwnRecords '@')).Count | Should Be 1
        (@($records | Select-AuditOwnRecords 'app'))[0].HostName | Should Be 'app'
    }
    It 'says so when both servers give the same answer' {
        $Computer = 'dc101.corp.example.net'
        Mock Get-DnsServerZone { [pscustomobject]@{ ZoneName = 'example.ru'; IsAutoCreated = $false } }
        Mock Open-PeerSession { throw 'no WinRM' }
        $script:views = @((& $view 'dc101.corp.example.net' '10' '10.12.0.10' ''), (& $view 'dc106' '10' '10.12.0.10' ''))
        Mock Get-AuditServerView { $v = $script:views[0]; $script:views = @($script:views | Select-Object -Skip 1); $v }
        (@(Invoke-AuditAnswerCompare @{ ComputerName = 'dc101.corp.example.net' } 'app.example.ru' 'A' 'dc106'))[-1].Check | Should Be 'Servers answer the same'
        { Invoke-AuditAnswerCompare @{ ComputerName = 'dc101' } 'other.org' 'A' 'dc106' } | Should Throw 'No zone on the connected server holds the name'
    }
    It 'does not call two timeouts or two failures the same answer' {
        $Computer = 'dc101.corp.example.net'
        Mock Get-DnsServerZone { [pscustomobject]@{ ZoneName = 'example.ru'; IsAutoCreated = $false } }
        Mock Open-PeerSession { throw 'no WinRM' }
        $silent = { param($Server, $Code) $v = & $view $Server '10' '' ''; $v.Actual = [pscustomobject]@{ Code = $Code; Data = ''; Ttl = ''; Error = 'no answer' }; $v }
        $script:views = @((& $silent 'dc101.corp.example.net' 'TIMEOUT'), (& $silent 'dc106' 'TIMEOUT'))
        Mock Get-AuditServerView { $v = $script:views[0]; $script:views = @($script:views | Select-Object -Skip 1); $v }
        $last = (@(Invoke-AuditAnswerCompare @{ ComputerName = 'dc101.corp.example.net' } 'app.example.ru' 'A' 'dc106'))[-1]
        $last.Check | Should Be 'Both servers did not answer'
        $last.Severity | Should Be 'Not verified'
        $script:views = @((& $silent 'dc101.corp.example.net' 'SERVFAIL'), (& $silent 'dc106' 'SERVFAIL'))
        (@(Invoke-AuditAnswerCompare @{ ComputerName = 'dc101.corp.example.net' } 'app.example.ru' 'A' 'dc106'))[-1].Check | Should Be 'Both servers return an error'
        $script:views = @((& $silent 'dc101.corp.example.net' 'TIMEOUT'), (& $view 'dc106' '10' '10.0.0.1' ''))
        $last = (@(Invoke-AuditAnswerCompare @{ ComputerName = 'dc101.corp.example.net' } 'app.example.ru' 'A' 'dc106'))[-1]
        $last.Check | Should Be 'Why the servers answer differently'
        $last.Conclusion | Should Match 'does not answer'
    }
}
Describe 'Scenario: why did the client get this answer' {
    It 'names the client network, the policy and the scope, and simulates other client addresses' {
        $Computer = 'localhost'
        Mock Get-AuditSourceAddress { '10.9.9.9' }
        Mock Invoke-AuditSplitQueryOnce { throw 'only this computer can really be asked' }
        Mock Get-DnsServerZone { [pscustomobject]@{ ZoneName = 'example.ru'; ZoneType = 'Primary'; IsAutoCreated = $false } }
        Mock Get-DnsServerQueryResolutionPolicy { } -ParameterFilter { -not $ZoneName }
        Mock Get-DnsServerQueryResolutionPolicy {
            [pscustomobject]@{ Name = 'BRANCH-POLICY'; IsEnabled = $true; ProcessingOrder = 1; Action = 'Allow'; Condition = 'And'; Level = 'Zone'
                Criteria = @([pscustomobject]@{ CriteriaType = 'ClientSubnet'; Criteria = @('EQ,BRANCH') })
                Content = @([pscustomobject]@{ ScopeName = 'branch'; Weight = 1 }) }
        } -ParameterFilter { $ZoneName }
        Mock Get-DnsServerClientSubnet { [pscustomobject]@{ Name = 'BRANCH'; IPv4Subnet = @('10.12.0.0/16'); IPv6Subnet = @() } }
        Mock Get-DnsServerResourceRecord { [pscustomobject]@{ HostName = 'app'; RecordData = [pscustomobject]@{ IPv4Address = '10.12.0.10' } } } -ParameterFilter { $ZoneScope -eq 'branch' }
        Mock Get-DnsServerResourceRecord { [pscustomobject]@{ HostName = 'app'; RecordData = [pscustomobject]@{ IPv4Address = '194.0.0.10' } } } -ParameterFilter { -not $ZoneScope }
        $row = Invoke-AuditAnswerExplain @{ ComputerName = 'localhost' } 'app.example.ru' 'A' '10.12.0.5'
        $row.Check | Should Be 'Why the client gets this answer'
        $row.Conclusion | Should Match 'the address is in client network'
        $row.ConclusionArgs | Should Match 'BRANCH-POLICY'
        $row.ConclusionArgs | Should Match '10\.12\.0\.10'
        $row.Details | Should Match 'Only simulation'
        $row.Details | Should Match 'Policy matches: BRANCH-POLICY'
        $row.OpenPage | Should Be 'Policies'
        $row.PolicyName | Should Be 'BRANCH-POLICY'
        $other = Invoke-AuditAnswerExplain @{ ComputerName = 'localhost' } 'app.example.ru' 'A' '10.99.0.1'
        $other.Conclusion | Should Match 'no policy matches this client'
        $other.ConclusionArgs | Should Match '194\.0\.0\.10'
        $other.Details | Should Match 'Policy does not match: BRANCH-POLICY'
        { Invoke-AuditAnswerExplain @{ ComputerName = 'localhost' } 'app.example.ru' 'A' 'not-an-address' } | Should Throw 'Enter the IP address of the client'
    }
    It 'says when the server holds no zone for the name' {
        $Computer = 'localhost'
        Mock Get-AuditSourceAddress { '10.9.9.9' }
        Mock Get-DnsServerZone { [pscustomobject]@{ ZoneName = 'example.ru'; ZoneType = 'Primary'; IsAutoCreated = $false } }
        Mock Get-DnsServerForwarder { [pscustomobject]@{ IPAddress = @('8.8.8.8') } }
        $row = Invoke-AuditAnswerExplain @{ ComputerName = 'localhost' } 'www.other.org' 'A' '10.12.0.5'
        $row.Conclusion | Should Match 'holds no zone'
        $row.ConclusionArgs | Should Match '8\.8\.8\.8'
    }
}

Describe 'Scenario: why is the secondary zone not updated' {
    $now = Get-Date
    $zone = { param($Paused) [pscustomobject]@{ ZoneName = 'branch.ru'; ZoneType = 'Secondary'; IsAutoCreated = $false; MasterServers = @('10.0.0.1', '10.0.0.2')
        IsShutdown = $false; IsPaused = $Paused; IsReadOnly = $false; LastZoneTransferAttempt = $now; LastSuccessfulZoneTransfer = $now; LastZoneTransferResult = 0 } }
    It 'compares SOA serials with RFC 1982 arithmetic' {
        Compare-AuditSerial '1' '4294967295' | Should Be 1
        Compare-AuditSerial '5' '5' | Should Be 0
        Compare-AuditSerial '4294967295' '1' | Should Be -1
        Compare-AuditSerial '' '1' | Should Be $null
    }
    It 'gives every master its own conclusion and puts a reachable newer master before an unreachable one' {
        $Computer = 'localhost'
        $script:paused = $false
        Mock Get-DnsServerZone { & $zone $script:paused }
        Mock Get-DnsServerResourceRecord { [pscustomobject]@{ HostName = '@'; RecordData = [pscustomobject]@{ SerialNumber = 20 } } }
        Mock Test-AuditZoneTransfer { [pscustomobject]@{ Status = $(if ($Server -eq '10.0.0.1') { 'NoResponse' } else { 'Refused' }); Rcode = 5; Answers = 0 } }
        $script:serial2 = '21'
        Mock Get-AuditSoaAnswer {
            if ($Server -eq '10.0.0.1') { [pscustomobject]@{ Code = 'TIMEOUT'; Serial = ''; Refresh = ''; Error = 'timeout' } }
            else { [pscustomobject]@{ Code = 'NOERROR'; Serial = $script:serial2; Refresh = '900'; Error = '' } }
        }
        $script:masterZone = [pscustomobject]@{ State = 'NoAccess'; Zone = $null; Error = 'Access is denied.' }
        Mock Get-AuditMasterZone { $script:masterZone }
        $rows = @(Invoke-AuditSecondaryWhy @{ ComputerName = 'localhost' } 'branch.ru')
        $rows.Count | Should Be 3
        $rows[0].Check | Should Be 'Master server'
        $rows[0].Conclusion | Should Match 'did not answer this computer'
        $rows[0].Severity | Should Be 'Not verified'
        $rows[1].Conclusion | Should Match 'has a newer copy'
        $rows[1].Details | Should Match 'could not be read: Access is denied'
        $rows[-1].Conclusion | Should Match 'has a newer copy'
        $rows[-1].ConclusionArgs | Should Match '10\.0\.0\.2'
        $rows[-1].Severity | Should Be 'Review'
        $rows[-1].Causes | Should Match 'did not answer this computer'
        $rows[-1].Confirmed | Should Match 'SOA serial'
        # the copy itself first: a paused copy with the same serial is not "current"
        $script:paused = $true
        $script:serial2 = '20'
        $last = (@(Invoke-AuditSecondaryWhy @{ ComputerName = 'localhost' } 'branch.ru'))[-1]
        $last.Conclusion | Should Match 'is paused'
        $last.Severity | Should Be 'Warning'
        $last.Causes | Should Match 'is current'
    }
    It 'names a lower master serial, a missing transfer permission and a master without notify' {
        $Computer = 'localhost'
        Mock Get-DnsServerZone { $z = & $zone $false; $z.MasterServers = @('10.0.0.1'); $z }
        Mock Get-DnsServerResourceRecord { [pscustomobject]@{ HostName = '@'; RecordData = [pscustomobject]@{ SerialNumber = 20 } } }
        Mock Test-AuditZoneTransfer { [pscustomobject]@{ Status = 'Refused'; Rcode = 5; Answers = 0 } }
        $script:masterSerial = '10'
        $script:masterZone = [pscustomobject]@{ State = 'NoAccess'; Zone = $null; Error = 'no WinRM' }
        Mock Get-AuditSoaAnswer { [pscustomobject]@{ Code = 'NOERROR'; Serial = $script:masterSerial; Refresh = '900'; Error = '' } }
        Mock Get-AuditMasterZone { $script:masterZone }
        $rows = @(Invoke-AuditSecondaryWhy @{ ComputerName = 'localhost' } 'branch.ru')
        $rows.Count | Should Be 2
        $rows[-1].Check | Should Be 'Why the secondary zone is not updated'
        $rows[-1].Conclusion | Should Match 'is lower than on the secondary'
        $rows[-1].Severity | Should Be 'Warning'
        $script:masterSerial = '21'
        $script:masterZone = [pscustomobject]@{ State = 'Read'; Error = ''; Zone = [pscustomobject]@{ SecureSecondaries = 'TransferToSecureServers'; SecondaryServers = @('10.5.5.5'); Notify = 'NoNotify'; NotifyServers = @() } }
        $last = (@(Invoke-AuditSecondaryWhy @{ ComputerName = 'localhost' } 'branch.ru'))[-1]
        $last.Conclusion | Should Match 'is not in the list'
        $last.Severity | Should Be 'Warning'
        $allowed = @([Net.Dns]::GetHostAddresses('localhost') | ForEach-Object IPAddressToString)
        $script:masterZone = [pscustomobject]@{ State = 'Read'; Error = ''; Zone = [pscustomobject]@{ SecureSecondaries = 'TransferToSecureServers'; SecondaryServers = $allowed; Notify = 'NoNotify'; NotifyServers = @() } }
        $last = (@(Invoke-AuditSecondaryWhy @{ ComputerName = 'localhost' } 'branch.ru'))[-1]
        $last.Conclusion | Should Match 'does not notify secondaries'
        $last.Severity | Should Be 'Review'
        $script:masterSerial = '20'
        $last = (@(Invoke-AuditSecondaryWhy @{ ComputerName = 'localhost' } 'branch.ru'))[-1]
        $last.Conclusion | Should Match 'is current'
        $last.Severity | Should Be 'Information'
    }
    It 'does not advise another master when the master only refused this computer' {
        $Computer = 'localhost'
        Mock Get-DnsServerZone { $z = & $zone $false; $z.MasterServers = @('10.0.0.1'); $z }
        Mock Get-DnsServerResourceRecord { [pscustomobject]@{ HostName = '@'; RecordData = [pscustomobject]@{ SerialNumber = 20 } } }
        Mock Test-AuditZoneTransfer { [pscustomobject]@{ Status = 'Refused'; Rcode = 5; Answers = 0 } }
        Mock Get-AuditSoaAnswer { [pscustomobject]@{ Code = 'REFUSED'; Serial = ''; Refresh = ''; Error = 'refused' } }
        Mock Get-AuditMasterZone { [pscustomobject]@{ State = 'NoAccess'; Zone = $null; Error = 'no WinRM' } }
        $last = (@(Invoke-AuditSecondaryWhy @{ ComputerName = 'localhost' } 'branch.ru'))[-1]
        $last.Severity | Should Be 'Not verified'
        $last.Conclusion | Should Match 'No master of'
        $last.Causes | Should Match 'refused this computer'
        $last.Causes | Should Not Match 'point the secondary'
    }
}

Describe 'Scenario: the zone of a secondary cannot be read' {
    It 'tells a refused read from a missing zone' {
        $Computer = 'localhost'
        Mock Get-DnsServerZone { throw (New-Object Management.Automation.ErrorRecord((New-Object Exception 'Access is denied.'), 'WIN32 5,Get-DnsServerZone', 'PermissionDenied', $null)) }
        { Invoke-AuditSecondaryWhy @{ ComputerName = 'localhost' } 'branch.ru' } | Should Throw 'could not be read on the connected server'
    }
    It 'says when the zone is missing' {
        $Computer = 'localhost'
        Mock Get-DnsServerZone { throw (New-Object Management.Automation.ErrorRecord((New-Object Exception 'no zone'), 'WIN32 9601,Get-DnsServerZone', 'ObjectNotFound', $null)) }
        { Invoke-AuditSecondaryWhy @{ ComputerName = 'localhost' } 'branch.ru' } | Should Throw 'The zone is not on the connected server'
    }
}

Describe 'Expected answer of a name with a CNAME in the scope' {
    It 'expects the alias for an A query and does not call the alias a policy that is not applied' {
        Mock Get-DnsServerResourceRecord { throw (New-Object Management.Automation.ErrorRecord((New-Object Exception 'not found'), 'WIN32 9714,Get-DnsServerResourceRecord', 'ObjectNotFound', $null)) } -ParameterFilter { $RRType -eq 'A' }
        Mock Get-DnsServerResourceRecord { [pscustomobject]@{ HostName = 'app'; RecordData = [pscustomobject]@{ HostNameAlias = 'edge.example.ru.' } } } -ParameterFilter { $RRType -eq 'CNAME' }
        $data = Get-AuditScopeData @{} 'example.ru' @('example.ru', 'branch') 'app.example.ru' 'A'
        $data.Errors.Count | Should Be 0
        $data.Data['branch'] | Should Be 'edge.example.ru'
        $data.Cname['branch'] | Should Be $true
        $decision = [pscustomobject]@{ Policy = 'BRANCH'; Action = 'Allow'; Scopes = @('branch'); State = 'Match'; Level = 'Zone' }
        $expected = Get-AuditExpectedAnswer $decision $data.Data $data.Cname
        $expected.Cname | Should Be $true
        Test-AuditSplitAnswer $expected ([pscustomobject]@{ Code = 'NOERROR'; Data = '10.1.1.1, edge.example.ru' }) | Should Be 'Matches'
        Test-AuditSplitAnswer $expected ([pscustomobject]@{ Code = 'NOERROR'; Data = 'other.example.ru' }) | Should Be 'Differs'
    }
}

Describe 'Records of a zone scope that cannot be read' {
    It 'reports records that could not be read instead of no records' {
        Mock Get-DnsServerResourceRecord { throw (New-Object Management.Automation.ErrorRecord((New-Object Exception 'Access is denied.'), 'WIN32 5,Get-DnsServerResourceRecord', 'PermissionDenied', $null)) }
        $data = Get-AuditScopeData @{} 'example.ru' @('example.ru') 'app.example.ru' 'A'
        $data.Errors.Count | Should Be 1
        $data.Errors[0] | Should Match 'could not be read: example.ru - Access is denied'
    }
}

Describe 'Scenario: an answer that cannot be modeled' {
    It 'does not call a refused read "no policy matches" and still shows what DNS answered' {
        $Computer = 'localhost'
        Mock Get-AuditSourceAddress { '10.9.9.9' }
        Mock Invoke-AuditSplitQueryOnce { [pscustomobject]@{ Code = 'NOERROR'; Data = '10.12.0.10'; Ttl = '60'; Error = '' } }
        Mock Get-DnsServerZone { [pscustomobject]@{ ZoneName = 'example.ru'; ZoneType = 'Primary'; IsAutoCreated = $false } }
        Mock Get-DnsServerQueryResolutionPolicy { throw (New-Object Management.Automation.ErrorRecord((New-Object Exception 'Access is denied.'), 'WIN32 5,Get-DnsServerQueryResolutionPolicy', 'PermissionDenied', $null)) }
        Mock Get-DnsServerClientSubnet { }
        Mock Get-DnsServerResourceRecord { [pscustomobject]@{ HostName = 'app'; RecordData = [pscustomobject]@{ IPv4Address = '10.12.0.10' } } }
        $row = Invoke-AuditAnswerExplain @{ ComputerName = 'localhost' } 'app.example.ru' 'A' ''
        $row.Check | Should Be 'Could not model the answer'
        $row.Severity | Should Be 'Not verified'
        $row.Conclusion | Should Match 'could not be modeled'
        $row.Confirmed | Should Match '10\.12\.0\.10'
        $row.Details | Should Match 'Actual answer: 10\.12\.0\.10'
    }
}

Describe 'Scenario: a criterion that cannot be checked here' {
    It 'does not turn an unchecked Deny policy into a warning about the real answer' {
        $Computer = 'localhost'
        Mock Get-AuditSourceAddress { '10.9.9.9' }
        Mock Invoke-AuditSplitQueryOnce { [pscustomobject]@{ Code = 'NOERROR'; Data = '10.12.0.10'; Ttl = '60'; Error = '' } }
        Mock Get-DnsServerZone { [pscustomobject]@{ ZoneName = 'example.ru'; ZoneType = 'Primary'; IsAutoCreated = $false } }
        Mock Get-DnsServerQueryResolutionPolicy { } -ParameterFilter { -not $ZoneName }
        Mock Get-DnsServerQueryResolutionPolicy {
            [pscustomobject]@{ Name = 'DENY-IFACE'; IsEnabled = $true; ProcessingOrder = 1; Action = 'Deny'; Condition = 'And'; Level = 'Zone'
                Criteria = @([pscustomobject]@{ CriteriaType = 'ServerInterfaceIP'; Criteria = @('EQ,10.0.0.1') }); Content = @() }
        } -ParameterFilter { $ZoneName }
        Mock Get-DnsServerClientSubnet { }
        Mock Get-DnsServerResourceRecord { [pscustomobject]@{ HostName = 'app'; RecordData = [pscustomobject]@{ IPv4Address = '10.12.0.10' } } }
        $row = Invoke-AuditAnswerExplain @{ ComputerName = 'localhost' } 'app.example.ru' 'A' ''
        $row.Severity | Should Be 'Not verified'
        $row.Check | Should Be 'Could not model the answer'
        $row.Conclusion | Should Match 'cannot be checked here'
        $row.Confirmed | Should Match '10\.12\.0\.10'
    }
}

Describe 'Scenario: an AD zone is not a secondary copy' {
    It 'points to AD replication' {
        $Computer = 'localhost'
        Mock Get-DnsServerZone { [pscustomobject]@{ ZoneName = 'corp.example.net'; ZoneType = 'Primary'; IsDsIntegrated = $true; IsAutoCreated = $false } }
        $row = Invoke-AuditSecondaryWhy @{ ComputerName = 'localhost' } 'corp.example.net'
        $row.Check | Should Be 'Zone is not secondary'
        $row.OpenPage | Should Be 'Replication'
        { Mock Get-DnsServerZone { throw (New-Object Management.Automation.ErrorRecord((New-Object Exception 'not found'), 'WIN32 9601,Get-DnsServerZone', 'ObjectNotFound', $null)) }; Invoke-AuditSecondaryWhy @{ ComputerName = 'localhost' } 'none.ru' } | Should Throw 'The zone is not on the connected server'
    }
}

Describe 'Secondary copy without a transfer since the service started' {
    It 'takes a successful SOA check as a copy in sync, not as a copy that never got the zone' {
        $epoch = Get-Date -Year 1970 -Month 1 -Day 1
        $row = [pscustomobject]@{ Severity = 'Information'; SecondaryMasters = ''; TransferAttempt = ''; TransferSuccess = ''; TransferCode = ''; TransferState = ''; SecondaryState = ''; CanTransfer = $false }
        $zone = [pscustomobject]@{ MasterServers = @('172.20.10.101'); LastZoneTransferResult = 0; LastZoneTransferAttempt = $epoch; LastSuccessfulZoneTransfer = $epoch
            LastSuccessfulSOACheck = (Get-Date); IsShutdown = $false; IsPaused = $false; IsReadOnly = $false }
        Set-AuditSecondaryState $row $zone ''
        $row.TransferState | Should Be 'No transfer since the service started: the last SOA check succeeded'
        $row.Severity | Should Be 'Information'
        $row.SoaCheck | Should Not BeNullOrEmpty
        $zone.LastSuccessfulSOACheck = $epoch
        $row2 = [pscustomobject]@{ Severity = 'Information'; SecondaryMasters = ''; TransferAttempt = ''; TransferSuccess = ''; TransferCode = ''; TransferState = ''; SecondaryState = ''; CanTransfer = $false }
        Set-AuditSecondaryState $row2 $zone ''
        $row2.Severity | Should Be 'Critical'
    }
}

Describe 'Audit test head and LDAP bind names' {
    It 'does not repeat an address the server label already names' {
        $result = [pscustomobject]@{ Server = '10.41.193.30'; Source = '172.20.21.111' }
        (Format-AuditTestHead 'PC' 'app-cn.corp.example.net (10.41.193.30)' $result 'x A') | Should Match 'Server: app-cn\.corp\.example\.net \(10\.41\.193\.30\)\n'
        (Format-AuditTestHead 'PC' 'Resolver of this computer 10.41.193.30' $result 'x A') | Should Match 'Server: Resolver of this computer 10\.41\.193\.30\n'
        (Format-AuditTestHead 'PC' 'app-cn.corp.example.net' $result 'x A') | Should Match 'Server: app-cn\.corp\.example\.net \(10\.41\.193\.30\)\n'
        (Format-AuditTestHead 'PC' 'host 10.41.193.3' $result 'x A') | Should Match 'Server: host 10\.41\.193\.3 \(10\.41\.193\.30\)\n'
    }
    It 'binds user@NETBIOS as NETBIOS\user and keeps other names' {
        Get-AuditBindUser 'adm.jdoe@corp' | Should Be 'corp\adm.jdoe'
        Get-AuditBindUser 'adm.jdoe@corp.example.net' | Should Be 'adm.jdoe@corp.example.net'
        Get-AuditBindUser 'CORP\adm.jdoe' | Should Be 'CORP\adm.jdoe'
    }
}

Describe 'AD metadata of domain controllers and FSMO moves' {
    $dom = 'DC=corp,DC=test'; $cfg = "CN=Configuration,$dom"
    function New-TestDc([string]$Name, [string]$Site = 'HQ', [bool]$Rodc = $false, [int]$Days = 2) {
        $server = "CN=$Name,CN=Servers,CN=$Site,CN=Sites,$cfg"
        $account = "CN=$Name,OU=Domain Controllers,$dom"
        @{ Server = [pscustomobject]@{ distinguishedName = @($server); objectGUID = @([guid]::NewGuid().ToString()); dNSHostName = @("$($Name.ToLowerInvariant()).corp.test"); serverReference = @($account); whenCreated = @(); whenChanged = @() }
           Dsa = [pscustomobject]@{ distinguishedName = @("CN=NTDS Settings,$server"); objectGUID = @([guid]::NewGuid().ToString()); 'msDS-isRODC' = @($(if ($Rodc) { 'True' } else { 'False' })); whenCreated = @() }
           Account = [pscustomobject]@{ distinguishedName = @($account); name = @($Name); dNSHostName = @("$($Name.ToLowerInvariant()).corp.test"); lastLogonTimestamp = @((Get-Date).AddDays(-$Days).ToFileTime()); operatingSystem = @('Windows Server 2022'); serverReferenceBL = @($server) }
           Member = [pscustomobject]@{ distinguishedName = @("CN=$Name,CN=Topology,$dom"); objectGUID = @([guid]::NewGuid().ToString()); cn = @($Name); 'msDFSR-ComputerReference' = @($account); whenChanged = @() }
           Local = [pscustomobject]@{ distinguishedName = @("CN=DFSR-LocalSettings,$account"); 'msDFSR-Flags' = @('48') } }
    }
    function New-TestState($Dcs, $Fsmo) {
        [pscustomobject]@{ Server = 'dc1'; Config = $cfg; DomainNc = $dom; Schema = "CN=Schema,$cfg"
            Servers = @($Dcs | ForEach-Object { $_.Server }); Dsas = @($Dcs | ForEach-Object { $_.Dsa }); Connections = @(); Accounts = @($Dcs | ForEach-Object { $_.Account })
            Crossrefs = @([pscustomobject]@{ nCName = @("DC=DomainDnsZones,$dom"); dnsRoot = @('DomainDnsZones.corp.test'); systemFlags = @(5); 'msDS-NC-Replica-Locations' = @($Dcs | ForEach-Object { $_.Dsa.distinguishedName[0] }); 'msDS-NC-RO-Replica-Locations' = @() })
            MigrationFlags = '48'; DfsrMembers = @($Dcs | ForEach-Object { $_.Member }); DfsrLocal = @($Dcs | ForEach-Object { $_.Local })
            FrsSubscriptions = @(); FrsSets = @(); FrsMembers = @(); Fsmo = @($Fsmo); RecycleBin = $true }
    }
    $dc1 = New-TestDc 'DC1'; $dc2 = New-TestDc 'DC2' 'Branch'; $dc3 = New-TestDc 'DC3' 'Branch'; $ro = New-TestDc 'RO1' 'Branch' $true
    $dsa = @{}; foreach ($dc in $dc1, $dc2, $dc3, $ro) { $dsa[$dc.Account.name[0]] = $dc.Dsa.distinguishedName[0] }
    $roles = { param($Pdc, $Rid, $Infra, $Schema, $Naming, $DnsInfra)
        @([pscustomobject]@{ Role = 'PDC emulator'; Owner = $Pdc; Error = '' }, [pscustomobject]@{ Role = 'RID master'; Owner = $Rid; Error = '' },
          [pscustomobject]@{ Role = 'Infrastructure master'; Owner = $Infra; Error = '' }, [pscustomobject]@{ Role = 'Schema master'; Owner = $Schema; Error = '' },
          [pscustomobject]@{ Role = 'Domain naming master'; Owner = $Naming; Error = '' }, [pscustomobject]@{ Role = 'Infrastructure master of DomainDnsZones'; Owner = $DnsInfra; Error = ''; Base = "CN=Infrastructure,DC=DomainDnsZones,$dom"; Partition = "DC=DomainDnsZones,$dom" }) }

    It 'reports a consistent forest with only the summary row' {
        $state = New-TestState @($dc1, $dc2, $dc3, $ro) (& $roles $dsa.DC1 $dsa.DC1 $dsa.DC1 $dsa.DC1 $dsa.DC1 $dsa.DC1)
        $rows = @(Get-AdMetadataFindings $state (Get-Date) @())
        $rows.Count | Should Be 1
        $rows[0].Check | Should Be 'AD metadata of domain controllers is consistent'
        @(Get-AdCleanupCandidates $state @()).Count | Should Be 0
        @(Get-AdFsmoTransferPlan $state 'dc3.corp.test').Count | Should Be 0
    }
    It 'finds an orphan server object, a removed FSMO owner and a DFSR member without a DC' {
        $orphan = New-TestDc 'OLD'
        $gone = "CN=NTDS Settings`nDEL:1234,CN=OLD`nDEL:5678,CN=LostAndFoundConfig,$cfg"
        $state = New-TestState @($dc1, $dc2) (& $roles $dsa.DC1 $dsa.DC1 $dsa.DC1 $gone $dsa.DC1 $dsa.DC1)
        $state.Servers += $orphan.Server
        $state.DfsrMembers += $orphan.Member
        $checks = @(Get-AdMetadataFindings $state (Get-Date) @()).Check
        $checks -contains 'Site server object without NTDS Settings' | Should Be $true
        $checks -contains 'FSMO role is held by a removed DC' | Should Be $true
        $checks -contains 'SYSVOL replication member of a removed DC' | Should Be $true
        $kinds = @(Get-AdCleanupCandidates $state @() | Where-Object { -not $_.Blocker }).Kind
        $kinds -contains 'Site server object without NTDS Settings' | Should Be $true
        $kinds -contains 'SYSVOL replication member of a removed DC' | Should Be $true
    }
    It 'deletes the FRS set only when every DC is Eliminated' {
        $state = New-TestState @($dc1, $dc2) (& $roles $dsa.DC1 $dsa.DC1 $dsa.DC1 $dsa.DC1 $dsa.DC1 $dsa.DC1)
        $state.FrsSets = @([pscustomobject]@{ distinguishedName = @("CN=Domain System Volume (SYSVOL share),CN=File Replication Service,CN=System,$dom"); objectGUID = @([guid]::NewGuid().ToString()); cn = @('Domain System Volume (SYSVOL share)'); whenCreated = @(); whenChanged = @() })
        Get-AdMetaFrsBlocker $state | Should Be ''
        (@(Get-AdCleanupCandidates $state @())[0]).Blocker | Should Be ''
        $state.DfsrLocal[1].'msDFSR-Flags' = @('32')
        Get-AdMetaFrsBlocker $state | Should Match 'DC2 \(32\)'
        $state.DfsrLocal[1].'msDFSR-Flags' = @('48'); $state.MigrationFlags = '32'
        Get-AdMetaFrsBlocker $state | Should Match 'not finished'
        @(Get-AdMetadataFindings $state (Get-Date) @()).Check -contains 'SYSVOL still uses FRS' | Should Be $true
    }
    It 'proposes to keep domain roles with the PDC and to transfer, not seize, from a live DC' {
        $state = New-TestState @($dc1, $dc2, $dc3, $ro) (& $roles $dsa.DC1 $dsa.DC3 $dsa.DC3 $dsa.DC3 $dsa.DC3 $dsa.DC3)
        $moves = @(Get-AdFsmoTransferPlan $state 'dc3.corp.test')
        @($moves.Role) -join ',' | Should Be 'RID master,Infrastructure master,Infrastructure master of DomainDnsZones,Schema master,Domain naming master'
        @($moves | Where-Object Target -ne 'dc1.corp.test').Count | Should Be 0
        @($moves | Where-Object Gone).Count | Should Be 0
        $moves[0].Details | Should Match 'Move-ADDirectoryServerOperationMasterRole -Identity dc1 -OperationMasterRole RIDMaster\n'
        $moves[2].Details | Should Match "Set-ADObject 'CN=Infrastructure,DC=DomainDnsZones,DC=corp,DC=test'"
    }
    It 'seizes the roles of a removed DC on a writable DC of its site, never on a RODC or a silent DC' {
        $old = New-TestDc 'DC9' 'Branch'
        $silent = New-TestDc 'DC0' 'Branch' $false 200
        $state = New-TestState @($dc1, $silent, $dc2, $ro) (& $roles $dsa.DC1 $dsa.DC1 $dsa.DC1 $dsa.DC1 $dsa.DC1 $dsa.DC1)
        $state.Servers += $old.Server
        foreach ($index in 0, 1, 2, 5) { $state.Fsmo[$index].Owner = $old.Dsa.distinguishedName[0] }
        $move = @(Get-AdFsmoTransferPlan $state 'dc9')
        $move.Count | Should Be 4
        @($move | Where-Object { -not $_.Gone }).Count | Should Be 0
        @($move | Where-Object Target -ne 'dc2.corp.test').Count | Should Be 0
        $move[0].Details | Should Match '-Force'
        $move[0].Details | Should Match 'w32tm'
    }
}
Describe 'Russian dictionary fragment rules' {
    It 'compiles every re: rule (the first | separates the pattern from the replacement)' {
        $broken = @(foreach ($line in [IO.File]::ReadAllLines((Join-Path $PSScriptRoot 'DnsText.ru.txt'), [Text.Encoding]::UTF8)) {
            if (-not $line.StartsWith('re:')) { continue }
            $separator = $line.IndexOf('|')
            try { [void][regex]::new($line.Substring(3, $separator - 3)) } catch { $line }
        })
        $broken -join "`n" | Should BeNullOrEmpty
    }
}
Describe 'AD metadata review fixes' {
    It 'keeps a recent zone leftover: a zone move may still be running' {
        $now = Get-Date
        Get-AdCleanupQuietBlocker 'Zone left in progress in AD' $now.AddDays(-2) $now | Should Match 'may still be running'
        Get-AdCleanupQuietBlocker 'Zone left in progress in AD' $null $now | Should Match 'could not be read'
        Get-AdCleanupQuietBlocker 'Zone left in progress in AD' $now.AddDays(-400) $now | Should Be ''
        Get-AdCleanupQuietBlocker 'Site server object without NTDS Settings' $now $now | Should Be ''
    }
    It 'does not allow the FRS set when no DC account was read' {
        $state = [pscustomobject]@{ Accounts = @(); MigrationFlags = '48'; DfsrLocal = @(); FrsSubscriptions = @() }
        Get-AdMetaFrsBlocker $state | Should Match 'No DC computer account'
    }
    It 'checks every object of a restore, not only the root' {
        $item = [pscustomobject]@{ Dn = 'CN=Set,DC=t'; Guid = 'p'; Subtree = @([pscustomobject]@{ Dn = 'CN=Set,DC=t'; Guid = 'p'; Depth = 2 }, [pscustomobject]@{ Dn = 'CN=Member,CN=Set,DC=t'; Guid = 'c'; Depth = 3 }) }
        $gone = Get-AdRestoreState 'dc' $item { param($s, $g) if ($g -eq 'p') { 'Live:CN=Set,DC=t' } else { 'Missing' } }
        $gone.Action | Should Be 'Not available'
        $gone.Missing | Should Be 1
        $gone.Details | Should Match 'CN=Member,CN=Set,DC=t'
        (Get-AdRestoreState 'dc' $item { param($s, $g) if ($g -eq 'p') { 'Live:CN=Set,DC=t' } else { 'Deleted' } }).Action | Should Be 'Restore'
        (Get-AdRestoreState 'dc' $item { param($s, $g) if ($g -eq 'p') { 'Live:CN=Set,DC=t' } else { 'Live:CN=Member,CN=Set,DC=t' } }).Action | Should Be 'Already restored'
    }
    It 'reads a site server object without a DNS host name' {
        $state = [pscustomobject]@{ Dsas = @(); Accounts = @(); Servers = @([pscustomobject]@{ distinguishedName = @('CN=X,CN=Servers,CN=S,CN=Sites,CN=Configuration,DC=t'); dNSHostName = @() }) }
        (Get-AdMetaIndex $state).ServerName.Count | Should Be 1
    }
    It 'builds the DNS partition role command for its own partition and a DC that holds it' {
        $dom = 'DC=corp,DC=test'; $cfg = "CN=Configuration,$dom"
        $mk = { param($n) $s = "CN=$n,CN=Servers,CN=HQ,CN=Sites,$cfg"; $a = "CN=$n,OU=Domain Controllers,$dom"
            @{ S = [pscustomobject]@{ distinguishedName = @($s); dNSHostName = @("$($n.ToLowerInvariant()).corp.test"); serverReference = @($a) }
               D = [pscustomobject]@{ distinguishedName = @("CN=NTDS Settings,$s"); 'msDS-isRODC' = @('False') }
               A = [pscustomobject]@{ distinguishedName = @($a); name = @($n); lastLogonTimestamp = @((Get-Date).ToFileTime()); serverReferenceBL = @($s) } } }
        $a1 = & $mk 'DC1'; $a2 = & $mk 'DC2'; $old = & $mk 'OLD'
        $child = 'DC=DomainDnsZones,DC=child,DC=corp,DC=test'; $own = "DC=DomainDnsZones,$dom"
        $state = [pscustomobject]@{ DomainNc = $dom; Servers = @($a1.S, $a2.S, $old.S); Dsas = @($a1.D, $a2.D, $old.D); Accounts = @($a1.A, $a2.A, $old.A)
            Crossrefs = @([pscustomobject]@{ nCName = @($child); 'msDS-NC-Replica-Locations' = @($a1.D.distinguishedName[0]) },
                          [pscustomobject]@{ nCName = @($own); 'msDS-NC-Replica-Locations' = @($a2.D.distinguishedName[0], $old.D.distinguishedName[0]) })
            Fsmo = @([pscustomobject]@{ Role = 'PDC emulator'; Owner = $a1.D.distinguishedName[0]; Error = '' },
                     [pscustomobject]@{ Role = 'Infrastructure master of DomainDnsZones'; Owner = $old.D.distinguishedName[0]; Error = ''; Base = "CN=Infrastructure,$own"; Partition = $own }) }
        $move = @(Get-AdFsmoTransferPlan $state 'old.corp.test')
        $move.Count | Should Be 1
        $move[0].Target | Should Be 'dc2.corp.test'
        $move[0].Details | Should Match ([regex]::Escape("Set-ADObject 'CN=Infrastructure,$own'"))
        $move[0].Details | Should Not Match 'DC=child'
    }
}
Describe 'AD metadata review fixes, round 2' {
    $zoneDn = 'DC=..InProgress-1,CN=MicrosoftDNS,DC=ForestDnsZones,DC=t'
    $script:oldTree = @([pscustomobject]@{ Dn = $zoneDn; Guid = 'g-root'; Changed = (Get-Date).AddDays(-900); Depth = 4 })
    $script:freshChild = [pscustomobject]@{ Dn = "DC=new,$zoneDn"; Guid = 'g-new'; Changed = (Get-Date); Depth = 5 }
    $planEntry = @{ Row = (New-AdCleanupRow 'ForestDnsZones' 'Zone left in progress in AD' $zoneDn '' 'Delete' 'id1' ''); Dn = $zoneDn; Guid = 'g-root'; Kind = 'Zone left in progress in AD' }
    $MaintenanceValue = '{"Backup":"C:\\nowhere\\x.sdns-adcleanup.xml","Ids":["id1"]}'
    $Operation = 'Apply'; $Computer = 'dc1'
    # Lives in the backup module, not loaded by these tests: a stub to mock.
    function Write-BackupArchive { }
    Mock Get-AdCleanupPlan { $planEntry }
    Mock Write-BackupArchive { }
    Mock Remove-AdCleanupTree { }

    It 'does not delete when a child appears between the backup and the delete' {
        $script:subtreeCalls = 0
        Mock Get-AdCleanupSubtree { $script:subtreeCalls++; if ($script:subtreeCalls -eq 1) { $script:oldTree } else { @($script:oldTree) + $script:freshChild } }
        $rows = @(Invoke-DnsAdCleanup @{})
        $rows[0].Action | Should Be 'Failed'
        $rows[0].Details | Should Match 'subtree changed after the backup'
        Assert-MockCalled Remove-AdCleanupTree -Times 0 -Exactly -Scope It
    }
    It 'applies the 30-day rule to the subtree read for the backup' {
        Mock Get-AdCleanupSubtree { @($script:oldTree) + $script:freshChild }
        $rows = @(Invoke-DnsAdCleanup @{})
        $rows[0].Action | Should Be 'Not available'
        $rows[0].Details | Should Match 'may still be running'
        Assert-MockCalled Write-BackupArchive -Times 0 -Exactly -Scope It
        Assert-MockCalled Remove-AdCleanupTree -Times 0 -Exactly -Scope It
    }
    It 'blocks the FRS set when a DC of the domain in the topology has no account read' {
        $dom = 'DC=corp,DC=test'
        $s1 = "CN=DC1,CN=Servers,CN=HQ,CN=Sites,CN=Configuration,$dom"; $s2 = "CN=DC2,CN=Servers,CN=HQ,CN=Sites,CN=Configuration,$dom"
        $a1 = "CN=DC1,OU=Domain Controllers,$dom"; $a2 = "CN=DC2,OU=Domain Controllers,$dom"
        $state = [pscustomobject]@{ DomainNc = $dom; MigrationFlags = '48'; FrsSubscriptions = @()
            Servers = @([pscustomobject]@{ distinguishedName = @($s1); dNSHostName = @('dc1.corp.test'); serverReference = @($a1) }, [pscustomobject]@{ distinguishedName = @($s2); dNSHostName = @('dc2.corp.test'); serverReference = @($a2) })
            Dsas = @([pscustomobject]@{ distinguishedName = @("CN=NTDS Settings,$s1") }, [pscustomobject]@{ distinguishedName = @("CN=NTDS Settings,$s2") })
            Accounts = @([pscustomobject]@{ distinguishedName = @($a1); name = @('DC1') })
            DfsrLocal = @([pscustomobject]@{ distinguishedName = @("CN=DFSR-LocalSettings,$a1"); 'msDFSR-Flags' = @('48') }) }
        Get-AdMetaFrsBlocker $state | Should Match 'dc2\.corp\.test \(account not read\)'
        $state.Servers[1].serverReference = @()
        Get-AdMetaFrsBlocker $state | Should Match 'dc2\.corp\.test \(domain of the DC unknown\)'
        # A DC of another domain of the forest does not need an account here.
        $state.Servers[1].serverReference = @('CN=DC2,OU=Domain Controllers,DC=child,DC=corp,DC=test')
        Get-AdMetaFrsBlocker $state | Should Be ''
    }
    It 'shows an object with the right GUID under another DN as moved, not restored' {
        $item = [pscustomobject]@{ Dn = 'CN=Set,DC=t'; Guid = 'p'; Subtree = @([pscustomobject]@{ Dn = 'CN=Set,DC=t'; Guid = 'p'; Depth = 1 }) }
        $check = Get-AdRestoreState 'dc' $item { param($s, $g) 'Live:CN=Set,OU=Elsewhere,DC=t' }
        $check.Action | Should Be 'Moved'
        $check.Moved | Should Be 1
        $check.Details | Should Match 'CN=Set,DC=t -> CN=Set,OU=Elsewhere,DC=t'
        (Get-AdRestoreState 'dc' $item { param($s, $g) 'Live:cn=set,dc=t' }).Action | Should Be 'Already restored'
    }
}
Describe 'AD metadata review fixes, round 3' {
    $zoneDn = 'DC=..InProgress-1,CN=MicrosoftDNS,DC=ForestDnsZones,DC=t'
    $old = (Get-Date).AddDays(-900)
    $script:root = [pscustomobject]@{ Dn = $zoneDn; Guid = 'g-root'; Changed = $old; Depth = 4 }
    $script:kid = [pscustomobject]@{ Dn = "DC=a,$zoneDn"; Guid = 'g-a'; Changed = $old; Depth = 5 }
    $planEntry = @{ Row = (New-AdCleanupRow 'ForestDnsZones' 'Zone left in progress in AD' $zoneDn '' 'Delete' 'id1' ''); Dn = $zoneDn; Guid = 'g-root'; Kind = 'Zone left in progress in AD' }
    $MaintenanceValue = '{"Backup":"C:\\nowhere\\x.sdns-adcleanup.xml","Ids":["id1"]}'
    $Operation = 'Apply'; $Computer = 'dc1'
    function Write-BackupArchive { }
    Mock Get-AdCleanupPlan { $planEntry }
    Mock Remove-AdCleanupTree { }

    It 'checks the subtree after the last archive write, right before the delete' {
        # The child appears while the archive is written with the Started mark: the old order checked before that write.
        $script:tree = @($script:root, $script:kid)
        Mock Write-BackupArchive { if (-not $NewOnly -and $script:tree.Count -eq 2) { $script:tree = @($script:tree) + [pscustomobject]@{ Dn = "DC=late,$zoneDn"; Guid = 'g-late'; Changed = $old; Depth = 5 } } }
        Mock Get-AdCleanupSubtree { $script:tree }
        $rows = @(Invoke-DnsAdCleanup @{})
        $rows[0].Action | Should Be 'Failed'
        $rows[0].Details | Should Match 'e\.g\. new DC=late'
        Assert-MockCalled Remove-AdCleanupTree -Times 0 -Exactly -Scope It
        # Backup written new, with the mark, and again without it after the stop.
        Assert-MockCalled Write-BackupArchive -Times 3 -Exactly -Scope It
    }
    It 'does not delete when a child of the backup was renamed or moved' {
        $script:calls = 0
        Mock Write-BackupArchive { }
        Mock Get-AdCleanupSubtree { $script:calls++; if ($script:calls -eq 1) { @($script:root, $script:kid) } else { @($script:root, [pscustomobject]@{ Dn = "DC=b,$zoneDn"; Guid = 'g-a'; Changed = $old; Depth = 5 }) } }
        $rows = @(Invoke-DnsAdCleanup @{})
        $rows[0].Action | Should Be 'Failed'
        $rows[0].Details | Should Match ([regex]::Escape("renamed or moved DC=a,$zoneDn -> DC=b,$zoneDn"))
        Assert-MockCalled Remove-AdCleanupTree -Times 0 -Exactly -Scope It
    }
    It 'finds new, renamed and gone objects by GUID and DN' {
        $changes = @(Get-AdCleanupSubtreeChanges @($script:root, $script:kid) @([pscustomobject]@{ Dn = $zoneDn.ToUpperInvariant(); Guid = 'G-ROOT' }, [pscustomobject]@{ Dn = 'DC=x,DC=t'; Guid = 'g-x' }))
        $changes.Count | Should Be 2
        ($changes -join ';') | Should Match "new DC=x,DC=t"
        ($changes -join ';') | Should Match "gone DC=a,"
        @(Get-AdCleanupSubtreeChanges @($script:root) @($script:root)).Count | Should Be 0
    }
    It 'treats an object of the subtree without a readable change time as unknown' {
        $noDate = [pscustomobject]@{ Dn = "DC=c,$zoneDn"; Guid = 'g-c'; Changed = $null; Depth = 5 }
        Get-AdCleanupNewest @($script:root, $noDate) | Should BeNullOrEmpty
        Get-AdCleanupNewest @() | Should BeNullOrEmpty
        (Get-AdCleanupNewest @($script:root, $script:kid)) -is [datetime] | Should Be $true
        Get-AdCleanupQuietBlocker 'Zone left in progress in AD' (Get-AdCleanupNewest @($script:root, $noDate)) | Should Match 'could not be read'
        Mock Write-BackupArchive { }
        Mock Get-AdCleanupSubtree { @($script:root, $noDate) }
        $rows = @(Invoke-DnsAdCleanup @{})
        $rows[0].Action | Should Be 'Not available'
        Assert-MockCalled Remove-AdCleanupTree -Times 0 -Exactly -Scope It
        Assert-MockCalled Write-BackupArchive -Times 0 -Exactly -Scope It
    }
}
Describe 'AD metadata review fixes, round 4' {
    $zoneDn = 'DC=..InProgress-1,CN=MicrosoftDNS,DC=ForestDnsZones,DC=t'
    $old = (Get-Date).AddDays(-900)
    $script:tree4 = @([pscustomobject]@{ Dn = $zoneDn; Guid = 'g-root'; Changed = $old; Depth = 4 },
                      [pscustomobject]@{ Dn = "DC=a,$zoneDn"; Guid = 'g-a'; Changed = $old; Depth = 5 },
                      [pscustomobject]@{ Dn = "DC=x,DC=a,$zoneDn"; Guid = 'g-x'; Changed = $old; Depth = 6 })
    $planEntry = @{ Row = (New-AdCleanupRow 'ForestDnsZones' 'Zone left in progress in AD' $zoneDn '' 'Delete' 'id1' ''); Dn = $zoneDn; Guid = 'g-root'; Kind = 'Zone left in progress in AD' }
    $MaintenanceValue = '{"Backup":"C:\\nowhere\\x.sdns-adcleanup.xml","Ids":["id1"]}'
    $Operation = 'Apply'; $Computer = 'dc1'
    function Write-BackupArchive { }
    Mock Get-AdCleanupPlan { $planEntry }
    Mock Write-BackupArchive { }
    Mock Get-AdCleanupSubtree { $script:tree4 }

    It 'deletes only the objects of the backup, children first' {
        @(Get-AdCleanupDeleteOrder $script:tree4 | ForEach-Object { $_.Guid }) | Should Be @('g-x', 'g-a', 'g-root')
        $order = @(Get-AdCleanupDeleteOrder @($script:tree4[0], $script:tree4[2], $script:tree4[1]))
        @($order | ForEach-Object { $_.Guid }) | Should Be @('g-x', 'g-a', 'g-root')
        # Each GUID goes with its DN from the backup, for the check right before its delete.
        $order[0].Dn | Should Be "DC=x,DC=a,$zoneDn"
        $order[2].Dn | Should Be $zoneDn
    }
    It 'keeps the started mark and says what is in the backup when the delete stops part way' {
        Mock Remove-AdCleanupTree { throw [InvalidOperationException]'Deletion stopped at the object 0f0f0f0f-0000-0000-0000-000000000001: it has a child that is not in the backup. Deleted before the stop: 2 of 3.' }
        $rows = @(Invoke-DnsAdCleanup @{})
        $rows[0].Action | Should Be 'Failed'
        $rows[0].Details | Should Match 'Deleted before the stop: 2 of 3'
        $rows[0].Details | Should Match 'Only objects of the backup were deleted'
        # New archive and the Started mark; no second write that would take the mark back.
        Assert-MockCalled Write-BackupArchive -Times 2 -Exactly -Scope It
    }
    It 'translates the stop messages' {
        # The dictionary applies every re: rule in file order (DnsText.cs): the same here.
        $texts = @('Deletion stopped at the object 0f0f0f0f-0000-0000-0000-000000000001: it has a child that is not in the backup. Deleted before the stop: 2 of 3.',
            'Deletion stopped at the object 0f0f0f0f-0000-0000-0000-000000000001: it was moved or renamed after the check (backup: DC=a,DC=t; now: DC=b,DC=t). Deleted before the stop: 2 of 3.',
            'Deletion stopped at the object 0f0f0f0f-0000-0000-0000-000000000001: another object was deleted under its DN DC=a,DC=t (it is in the Recycle Bin); this object is now DC=b,DC=t. Deleted before the stop: 2 of 3.')
        foreach ($text in $texts) {
        foreach ($line in [IO.File]::ReadAllLines((Join-Path $PSScriptRoot 'DnsText.ru.txt'), [Text.Encoding]::UTF8)) {
            if (-not $line.StartsWith('re:')) { continue }
            $separator = $line.IndexOf('|')
            $text = [regex]::Replace($text, $line.Substring(3, $separator - 3), $line.Substring($separator + 1))
        }
        # No English left (the generic rule would keep "it has a child"), numbers in place. ASCII only: this file has no BOM.
        $text | Should Not Match 'Deletion stopped|it has a child|moved or renamed|backup:|another object|Recycle Bin|Deleted before'
        $text | Should Match '0f0f0f0f-0000-0000-0000-000000000001: .+: 2 .+ 3\.$'
        }
    }
}
Describe 'Policy copy targets: zone NS servers and every DC/RODC' {
    It 'adds domain controllers that are not NS of the zone, once, without the source' {
        $Computer = 'hq-dc101.corp.example.net'
        Mock Get-ZoneNsPeers { 'hq-dc102.corp.example.net', 'br-dc106.corp.example.net' }
        Mock Get-DomainControllerNames { 'hq-dc101.corp.example.net', 'hq-dc102.corp.example.net', 'br1-rodc.corp.example.net', 'br-dc106.corp.example.net' }
        $peers = @(Get-PolicyDeploymentPeers @{ ZoneName = 'example.test' })
        ($peers -join ',') | Should Be 'br1-rodc.corp.example.net,br-dc106.corp.example.net,hq-dc102.corp.example.net'
    }
    It 'keeps the NS list when the directory cannot be read' {
        $Computer = 'hq-dc101.corp.example.net'
        Mock Get-ZoneNsPeers { 'hq-dc102.corp.example.net' }
        Mock Get-DomainControllerNames { @() }
        @(Get-PolicyDeploymentPeers @{ ZoneName = 'example.test' }) -join ',' | Should Be 'hq-dc102.corp.example.net'
    }
    It 'does not list a DC twice when the NS record uses its short name' {
        $Computer = 'hq-dc101.corp.example.net'
        Mock Get-ZoneNsPeers { 'br1-rodc' }
        Mock Get-DomainControllerNames { 'br1-rodc.corp.example.net' }
        @(Get-PolicyDeploymentPeers @{ ZoneName = 'example.test' }) -join ',' | Should Be 'br1-rodc'
    }
    It 'refuses the source server and names that are not DNS host names' {
        $Computer = 'hq-dc101.corp.example.net'; $Zone = 'example.test'; $Name = 'Edge'; $Operation = 'Preview'
        foreach ($bad in @('hq-dc101.corp.example.net', 'bad name')) {
            $Peer = $bad
            { Invoke-PolicyDeployment @{ ZoneName = $Zone } } | Should Throw 'other than the source server'
        }
    }
    It 'refuses Verify on a server that does not host the zone' {
        $Computer = 'hq-dc101.corp.example.net'; $Zone = 'example.test'; $Name = 'Edge'; $Operation = 'Verify'; $Peer = 'app-cn.corp.example.net'
        Mock Open-PeerSession { 'session' }
        Mock Remove-CimSession { }
        function Get-DnsServerZone { param($CimSession) [pscustomobject]@{ ZoneName = 'other.test' } }
        Mock Test-SplitPolicyEffect { 'checked' }
        { Invoke-PolicyDeployment @{ ZoneName = $Zone } } | Should Throw "is not hosted on app-cn.corp.example.net"
        Assert-MockCalled Test-SplitPolicyEffect -Times 0 -Scope It
    }
}

Describe 'Policy copy targets: review fixes (short source name, other-domain NS, LDAP fallback)' {
    It 'refuses the short name of a source connected by its full name, before any session' {
        $Computer = 'dc101.corp.test'; $Zone = 'example.test'; $Name = 'Edge'
        Mock Open-PeerSession { throw 'must not open a session' }
        foreach ($op in @('RestartDns', 'Verify', 'Preview', 'Apply')) {
            $Operation = $op; $Peer = 'dc101'
            { Invoke-PolicyDeployment @{ ZoneName = $Zone } } | Should Throw 'other than the source server'
        }
        Assert-MockCalled Open-PeerSession -Times 0 -Scope It
    }
    It 'refuses the full name of a source connected by its short name and a trailing dot' {
        $Computer = 'dc101'; $Zone = 'example.test'; $Name = 'Edge'; $Operation = 'RestartDns'
        foreach ($bad in @('dc101.corp.test', 'DC101.corp.test.')) {
            $Peer = $bad
            { Invoke-PolicyDeployment @{ ZoneName = $Zone } } | Should Throw 'other than the source server'
        }
    }
    It 'refuses the source in client network copy too' {
        $Computer = 'dc101.corp.test'; $Name = 'Office'; $Operation = 'Preview'; $Peer = 'dc101'
        { Invoke-NetworkDeployment @{} } | Should Throw 'other than the source DNS server'
    }
    It 'keeps a DC whose short name equals an NS of another domain' {
        $Computer = 'dc101.corp.test'
        Mock Get-ZoneNsPeers { 'dc102.partner.test' }
        Mock Get-DomainControllerNames { 'dc101.corp.test', 'dc102.corp.test' }
        (@(Get-PolicyDeploymentPeers @{ ZoneName = 'example.test' }) -join ',') | Should Be 'dc102.corp.test,dc102.partner.test'
    }
}

Describe 'Policy copy targets: DC list only from the connected server' {
    It 'reads DCs only from the connected server and never from the workstation domain' {
        $Computer = 'dc101.corp.test'
        Mock Open-DcDirectoryEntry { throw 'LDAP down' }
        @(Get-DomainControllerNames).Count | Should Be 0
        Assert-MockCalled Open-DcDirectoryEntry -Times 1 -Exactly -Scope It -ParameterFilter { $Path -eq 'LDAP://dc101.corp.test/RootDSE' }
        Assert-MockCalled Open-DcDirectoryEntry -Times 0 -Scope It -ParameterFilter { $Path -eq 'LDAP://RootDSE' }
    }
    It 'matches server names: full names exactly, short name to the first label' {
        Test-SameServerName 'dc102.partner.test' 'dc102.corp.test' | Should Be $false
        Test-SameServerName 'dc102' 'dc102.corp.test' | Should Be $true
        Test-SameServerName 'DC102.corp.test.' 'dc102.corp.test' | Should Be $true
        Test-SameServerName '' 'dc102' | Should Be $false
    }
}
