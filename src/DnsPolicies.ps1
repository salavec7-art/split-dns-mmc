function Get-PolicyValues($Policy) {
    if (-not $Policy) { return [ordered]@{} }
    return [ordered]@{
        Action = [string]$Policy.Action
        Enabled = [string]$Policy.IsEnabled
        Order = [string]$Policy.ProcessingOrder
        Condition = [string]$Policy.Condition
        'Applies on' = [string]$Policy.AppliesOn
        Criteria = (($Policy.Criteria | ForEach-Object { Format-DnsValue $_ } | Sort-Object) -join ' | ')
        Scopes = (($Policy.Content | ForEach-Object { '{0},{1}' -f $_.ScopeName, $_.Weight } | Sort-Object) -join ';')
    }
}

function Test-DnsClientPrefix([ipaddress]$Address, [string]$Prefix) {
    $parts = $Prefix -split '/', 2
    $network = $null
    $length = 0
    if ($parts.Count -ne 2 -or -not [ipaddress]::TryParse($parts[0], [ref]$network) -or
        -not [int]::TryParse($parts[1], [ref]$length) -or $length -lt 0) { return $null }
    if ($network.AddressFamily -ne $Address.AddressFamily) { return $false }
    $left = $Address.GetAddressBytes()
    $right = $network.GetAddressBytes()
    if ($length -gt 8 * $left.Length) { return $null }
    for ($index = 0; $length -gt 0; $index++) {
        $bits = [Math]::Min($length, 8)
        $mask = 255 -band (255 -shl (8 - $bits))
        if (($left[$index] -band $mask) -ne ($right[$index] -band $mask)) { return $false }
        $length -= $bits
    }
    return $true
}

function Test-DnsPolicyValue([string]$Type, [string]$Value, $Request, $Networks) {
    switch ($Type) {
        'QType' { return $Value -eq $Request.Type }
        'Fqdn' {
            $pattern = ([regex]::Escape($Value.TrimEnd('.'))).Replace('\*', '.*')
            return $Request.Name -match ('\A' + $pattern + '\z')
        }
        'InternetProtocol' { return $Value -eq $Request.Protocol }
        'ClientSubnet' {
            $network = $Networks[$Value]
            if (-not $network) { return $null }
            $matches = @(foreach ($prefix in (@($network.IPv4Subnet) + @($network.IPv6Subnet) | Where-Object { $_ })) {
                Test-DnsClientPrefix $Request.Address $prefix
            })
            if ($true -in $matches) { return $true }
            if ($null -in $matches) { return $null }
            return $false
        }
        'TimeOfDay' {
            $range = [regex]::Match($Value, '^(\d{1,2}:\d{2})-(\d{1,2}:\d{2})$')
            if (-not $range.Success) { return $null }
            $start = [timespan]::Zero
            $end = [timespan]::Zero
            $formats = [string[]]@('h\:mm', 'hh\:mm')
            if (-not [timespan]::TryParseExact($range.Groups[1].Value, $formats, [Globalization.CultureInfo]::InvariantCulture, [ref]$start)) { return $null }
            # The server writes the end of the day as 24:00
            if ($range.Groups[2].Value -eq '24:00') { $end = [timespan]::FromDays(1) }
            elseif (-not [timespan]::TryParseExact($range.Groups[2].Value, $formats, [Globalization.CultureInfo]::InvariantCulture, [ref]$end)) { return $null }
            if ($start -gt $end -or $Request.Time -in @($start,$end)) { return $null }
            return $Request.Time -gt $start -and $Request.Time -lt $end
        }
        default { return $null }
    }
}

function Invoke-DnsPolicySimulation($Target) {
    $inputValues = ConvertFrom-Json -InputObject $MaintenanceValue
    $address = $null
    $time = [timespan]::Zero
    $name = ([string]$inputValues.Name).Trim().TrimEnd('.')
    if (-not [ipaddress]::TryParse($inputValues.Address, [ref]$address) -or [Uri]::CheckHostName($name) -ne 'Dns' -or
        -not [timespan]::TryParseExact($inputValues.Time, 'hh\:mm', [Globalization.CultureInfo]::InvariantCulture, [ref]$time)) {
        throw 'Enter a valid client IP, DNS name and server-local time (HH:mm).'
    }
    $request = @{ Name = $name; Type = $inputValues.Type; Time = $time; Address = $address
        Protocol = if ($address.AddressFamily -eq 'InterNetwork') { 'IPv4' } else { 'IPv6' } }
    $zoneInfo = Get-DnsServerZone @Target | Where-Object {
        $name -eq $_.ZoneName -or $name.EndsWith(".$($_.ZoneName)", [StringComparison]::OrdinalIgnoreCase)
    } | Sort-Object { $_.ZoneName.Length } -Descending | Select-Object -First 1
    $zoneName = if ($zoneInfo.ZoneType -in @('Primary','Secondary')) { [string]$zoneInfo.ZoneName } else { '' }
    if ($zoneName -and $name -ne $zoneName) {
        $delegations = @(Get-DnsServerZoneDelegation @Target -Name $zoneName | ForEach-Object { ([string]$_.ChildZoneName).TrimEnd('.') })
        foreach ($child in ($delegations | Where-Object { $_ })) {
            $fqdn = if ($child.EndsWith(".$zoneName", [StringComparison]::OrdinalIgnoreCase)) { $child } else { "$child.$zoneName" }
            if ($name -eq $fqdn -or $name.EndsWith(".$fqdn", [StringComparison]::OrdinalIgnoreCase)) { $zoneName = ''; break }
        }
    }
    $networks = @{}
    Get-DnsServerClientSubnet @Target | ForEach-Object { $networks[$_.Name] = $_ }
    $policies = @(Get-DnsServerQueryResolutionPolicy @Target | Where-Object { $_.IsEnabled -and $_.AppliesOn -notmatch 'Recursion' } | Sort-Object ProcessingOrder)
    if ($zoneName) { $policies += @(Get-DnsServerQueryResolutionPolicy @Target -ZoneName $zoneName | Where-Object IsEnabled | Sort-Object ProcessingOrder) }
    foreach ($policy in $policies) {
        $states = @(foreach ($entry in ($policy.Criteria | Group-Object CriteriaType)) {
            $and = @(foreach ($clause in ($entry.Group.Criteria -join ';' -split ';')) {
                $parts = @($clause -split ',' | ForEach-Object Trim)
                if ($parts.Count -lt 2 -or $parts[0] -notin @('EQ','NE')) { $null; continue }
                $matchesValues = @(foreach ($value in $parts[1..($parts.Length - 1)]) {
                    Test-DnsPolicyValue $entry.Name $value $request $networks
                })
                if ($true -in $matchesValues) { $parts[0] -eq 'EQ' }
                elseif ($null -in $matchesValues) { $null }
                else { $parts[0] -eq 'NE' }
            })
            if ($false -in $and) { $false } elseif ($null -in $and -or -not $and.Count) { $null } else { $true }
        })
        $state = if ($policy.Condition -eq 'Or') {
            if ($true -in $states) { 'Match' } elseif ($null -in $states -or -not $states.Count) { 'Not verified' } else { 'Does not match' }
        }
        else {
            if ($false -in $states) { 'Does not match' } elseif ($null -in $states) { 'Not verified' } else { 'Match' }
        }
        $scopes = if ($policy.Action -eq 'Allow' -and $policy.Level -eq 'Zone') {
            @($policy.Content | ForEach-Object { "$($_.ScopeName) ($($_.Weight))" }) -join ', '
        }
        [pscustomobject]@{ Zone = $zoneName; Policy = $policy.Name; Level = [string]$policy.Level; Order = $policy.ProcessingOrder
            Status = $state; Action = [string]$policy.Action; 'Zone Scopes' = $scopes; Criteria = Format-DnsValue $policy.Criteria }
        if ($state -ne 'Does not match') { return }
    }
    [pscustomobject]@{ Zone = $zoneName; Policy = ''; Level = ''; Order = ''; Status = if ($zoneName) { 'Default scope' } else { 'Not authoritative for query' }
        Action = ''; 'Zone Scopes' = $zoneName; Criteria = '' }
}

function Get-PolicyNetworkReferences($Policy) {
    foreach ($criterion in ($Policy.Criteria | Where-Object CriteriaType -eq 'ClientSubnet')) {
        foreach ($match in [regex]::Matches(($criterion.Criteria -join ';'),
            '(?:^|[;,])\s*(EQ|NE)\s*,\s*([^;]*?)(?=;|,\s*(?:EQ|NE)\s*,|$)', 'IgnoreCase')) {
            foreach ($network in ($match.Groups[2].Value -split ',')) {
                if ($network.Trim()) {
                    [pscustomobject]@{ Name = $network.Trim(); Operator = $match.Groups[1].Value.ToUpperInvariant() }
                }
            }
        }
    }
}

function Get-NetworkPrefixes($Network) {
    (@($Network.IPv4Subnet) + @($Network.IPv6Subnet) |
        Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object -Unique) -join ', '
}

function Get-NetworkPrefixArguments($Network) {
    $result = @{}
    foreach ($family in @('IPv4Subnet', 'IPv6Subnet')) {
        $prefixes = @($Network.$family | Where-Object { $_ })
        if ($prefixes.Count) { $result[$family] = $prefixes }
    }
    return $result
}

function Get-EnabledNetworkReferences($Rules) {
    $references = @{}
    foreach ($rule in ($Rules | Where-Object IsEnabled)) {
        foreach ($reference in (Get-PolicyNetworkReferences $rule)) {
            $references[$reference.Name] = @($references[$reference.Name] | Where-Object { $_ }) +
                "$($rule.Name) ($($reference.Operator))"
        }
    }
    return $references
}

function Compare-ZoneNetworks($SourceTarget, $PeerTarget, $SourceRules, $PeerRules) {
    $sourceReferences = Get-EnabledNetworkReferences $SourceRules
    $peerReferences = Get-EnabledNetworkReferences $PeerRules
    $names = @(($sourceReferences.Keys + $peerReferences.Keys) | Sort-Object -Unique)
    if (-not $names.Count) { return }
    $sourceArgs = @{}
    if ($SourceTarget.CimSession) { $sourceArgs.CimSession = $SourceTarget.CimSession }
    $sourceDefs = @{}
    $peerDefs = @{}
    Get-DnsServerClientSubnet @sourceArgs | ForEach-Object { $sourceDefs[$_.Name] = $_ }
    Get-DnsServerClientSubnet -CimSession $PeerTarget.CimSession | ForEach-Object { $peerDefs[$_.Name] = $_ }
    foreach ($network in $names) {
        $source = Get-NetworkPrefixes $sourceDefs[$network]
        $peer = Get-NetworkPrefixes $peerDefs[$network]
        $state = if (-not $peerDefs.ContainsKey($network)) { 'Missing on NS' }
        elseif (-not $sourceReferences.ContainsKey($network)) { 'NS policy only' }
        elseif (-not $sourceDefs.ContainsKey($network)) { 'Missing on source' }
        elseif ($source -ne $peer) { 'Different' }
        else { 'Match' }
        [pscustomobject]@{
            Network = $network; Status = $state; 'Source CIDRs' = $source; 'NS CIDRs' = $peer
            'Source policies' = @($sourceReferences[$network]) -join ', '
            'NS policies' = @($peerReferences[$network]) -join ', '
        }
    }
}

function Set-NetworkPrefixes($Target, $Current, $Prefixes) {
    $replace = @{}
    $remove = @{}
    foreach ($family in @('IPv4Subnet', 'IPv6Subnet')) {
        $existing = @($Current.$family | Where-Object { $_ })
        if ($Prefixes.ContainsKey($family)) {
            if (($existing -join ',') -ne ($Prefixes[$family] -join ',')) { $replace[$family] = $Prefixes[$family] }
        }
        elseif ($existing.Count) { $remove[$family] = $existing }
    }
    if ($replace.Count) { Set-DnsServerClientSubnet @Target @replace -Name $Current.Name -Action Replace }
    if ($remove.Count) {
        try { Set-DnsServerClientSubnet @Target @remove -Name $Current.Name -Action Remove }
        catch {
            if ($replace.Count) { throw "Prefixes were replaced, but clearing the other address family failed. $($_.Exception.Message)" }
            throw
        }
    }
}

function Get-DeploymentToken($Values) {
    $payload = ConvertTo-Json -InputObject $Values -Depth 8 -Compress
    $hash = [Security.Cryptography.SHA256]::Create()
    try { [Convert]::ToBase64String($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($payload))) }
    finally { $hash.Dispose() }
}

function Get-NetworkRenameChanges($Target) {
    $zoneNames = @('') + @(Get-DnsServerZone @Target | Where-Object ZoneType -in @('Primary', 'Secondary') | ForEach-Object ZoneName)
    foreach ($zoneName in $zoneNames) {
        $zoneArgs = @{}
        if ($zoneName) { $zoneArgs.ZoneName = $zoneName }
        foreach ($rule in (Get-DnsServerQueryResolutionPolicy @Target @zoneArgs)) {
            if (-not @(Get-PolicyNetworkReferences $rule | Where-Object Name -eq $Name).Count) { continue }
            $current = (($rule.Criteria | Where-Object CriteriaType -eq 'ClientSubnet' | ForEach-Object Criteria) -join ';')
            $updated = [regex]::Replace($current,
                '(^|[;,])(\s*(?:EQ|NE)\s*,\s*)([^;]*?)(?=;|,\s*(?:EQ|NE)\s*,|$)',
                [Text.RegularExpressions.MatchEvaluator]{
                    param($match)
                    $values = $match.Groups[3].Value -split ',' | ForEach-Object {
                        if ($_.Trim() -eq $Name) { $NewName } else { $_ }
                    }
                    $match.Groups[1].Value + $match.Groups[2].Value + ($values -join ',')
                }, [Text.RegularExpressions.RegexOptions]::IgnoreCase)
            [pscustomobject]@{ Zone = $zoneName; Name = $rule.Name; Original = $current; Updated = $updated }
        }
    }
}

function Rename-ClientNetwork($Target, $Prefixes) {
    if (-not $NewName -or $NewName -eq $Name -or $NewName -match '[,;]') {
        throw 'Enter a different client network name without commas or semicolons.'
    }
    $networks = @(Get-DnsServerClientSubnet @Target)
    if ($Name -notin $networks.Name) { throw "Client network '$Name' no longer exists." }
    if ($NewName -in $networks.Name) { throw "Client network '$NewName' already exists." }
    $changes = @(Get-NetworkRenameChanges $Target)
    Add-DnsServerClientSubnet @Target @Prefixes -Name $NewName
    $updatedCount = 0
    try {
        foreach ($change in $changes) {
            $zoneArgs = @{}
            if ($change.Zone) { $zoneArgs.ZoneName = $change.Zone }
            $rule = Get-DnsServerQueryResolutionPolicy @Target @zoneArgs -Name $change.Name
            $actual = (($rule.Criteria | Where-Object CriteriaType -eq 'ClientSubnet' | ForEach-Object Criteria) -join ';')
            if ($actual -cne $change.Original) { throw "Policy '$($change.Name)' changed during rename." }
            Set-DnsServerQueryResolutionPolicy @Target @zoneArgs -Name $change.Name -ClientSubnet $change.Updated
            $updatedCount++
        }
        if (@(Get-NetworkRenameChanges $Target).Count) { throw 'One or more policies still reference the old name.' }
        Remove-DnsServerClientSubnet @Target -Name $Name -Force
    }
    catch {
        throw "Rename stopped after updating $updatedCount policies. Check both '$Name' and '$NewName' in Client networks. $($_.Exception.Message)"
    }
}

function Read-ZoneNetworks($Target) {
    $references = foreach ($rule in (Get-DnsServerQueryResolutionPolicy @Target -ErrorAction Stop)) {
        foreach ($reference in (Get-PolicyNetworkReferences $rule)) {
            [pscustomobject]@{ Name = $reference.Name; Policy = $rule.Name }
        }
    }
    foreach ($network in ($references | Group-Object Name | Sort-Object Name)) {
        [pscustomobject]@{
            Name = $network.Name
            Policies = ($network.Group | ForEach-Object Policy | Sort-Object -Unique) -join ', '
        }
    }
}

function Read-NetworkPolicies($Target) {
    if ($Zone) {
        $zoneNames = @($Zone)
    }
    else {
        $network = Get-DnsServerClientSubnet @Target -Name $Scope
        if (-not $network) { throw "Client network '$Scope' no longer exists." }
        $zones = @(Get-DnsServerZone @Target | Where-Object ZoneType -in @('Primary', 'Secondary') | Sort-Object ZoneName)
        $zoneNames = @('') + @($zones | ForEach-Object ZoneName)
    }
    foreach ($zoneName in $zoneNames) {
        $zoneArgs = $Target.Clone()
        if ($zoneName) { $zoneArgs.ZoneName = $zoneName }
        $displayZone = if ($zoneName) { $zoneName } else { '(Server-wide)' }
        try {
            foreach ($rule in (Get-DnsServerQueryResolutionPolicy @zoneArgs -ErrorAction Stop | Sort-Object ProcessingOrder)) {
                $networkRefs = @(Get-PolicyNetworkReferences $rule | Where-Object Name -eq $Scope)
                if (-not $networkRefs.Count) { continue }
                $values = Get-PolicyValues $rule
                [pscustomobject]@{
                    Zone = $displayZone; Policy = $rule.Name; 'Network criterion' = ($networkRefs.Operator | Sort-Object -Unique) -join ' / '
                    Enabled = $rule.IsEnabled; Order = $rule.ProcessingOrder; Action = [string]$rule.Action
                    'Zone / recursion scopes' = $values.Scopes; 'Criteria (AND / OR)' = $values.Condition + ': ' + $values.Criteria
                }
            }
        }
        catch {
            [pscustomobject]@{
                Zone = $displayZone; Policy = '(Could not read policies)'; 'Network criterion' = ''; Enabled = ''; Order = ''
                Action = ''; 'Zone / recursion scopes' = ''; 'Criteria (AND / OR)' = $_.Exception.Message
            }
        }
    }
}

function Get-ZoneNsPeers($Target) {
    # Servers named in the zone apex NS records (without the source). Zone creation, scope rename and record repair stay on these.
    $source = if ($Computer) { $Computer.TrimEnd('.') } else { $env:COMPUTERNAME }
    $names = Get-DnsServerResourceRecord @Target -RRType NS -Name '@' -Node | Where-Object {
        $_.HostName -in @('@', '.', $Zone)
    } | ForEach-Object { ([string]$_.RecordData.NameServer).TrimEnd('.') }
    Get-SnapshotPeers @{ NameServers = @($names | Where-Object { $_ } | Sort-Object -Unique) } $source
}

function Open-DcDirectoryEntry([string]$Path) {
    if ($Credential) { New-Object DirectoryServices.DirectoryEntry($Path, (Get-AuditBindUser $Credential.UserName), $Credential.GetNetworkCredential().Password) }
    else { New-Object DirectoryServices.DirectoryEntry($Path) }
}

function Get-DomainControllerNames {
    # Every DC and RODC of the domain of the connected server (primaryGroupID 516 / 521), read over LDAP from that server only.
    # Client networks and policies are kept per DNS server, so clients of a DC or RODC that is not an NS of the zone
    # still need them there. Returns nothing when the connected server's directory cannot be read (never falls back to the
    # domain of this workstation: that could offer DCs of another domain).
    $server = if ($Computer) { $Computer.TrimEnd('.') } else { $env:COMPUTERNAME }
    try {
        $naming = [string](Open-DcDirectoryEntry "LDAP://$server/RootDSE").Properties['defaultNamingContext'].Value
        if (-not $naming) { return @() }
        $searcher = New-Object DirectoryServices.DirectorySearcher((Open-DcDirectoryEntry "LDAP://$server/$naming"), '(&(objectCategory=computer)(|(primaryGroupID=516)(primaryGroupID=521)))')
        $searcher.PageSize = 500
        [void]$searcher.PropertiesToLoad.Add('dNSHostName')
        $found = $searcher.FindAll()
        try { @($found | ForEach-Object { [string]$_.Properties['dnshostname'][0] } | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() }) }
        finally { $found.Dispose() }
    }
    catch { @() }
}

function Test-SameServerName([string]$Left, [string]$Right) {
    # Full names must match exactly; a short name matches the first label of a full name.
    $a = $Left.TrimEnd('.'); $b = $Right.TrimEnd('.')
    if (-not $a -or -not $b) { return $false }
    if ($a -eq $b) { return $true }
    if (-not $a.Contains('.') -or -not $b.Contains('.')) { return ($a -split '\.', 2)[0] -eq ($b -split '\.', 2)[0] }
    $false
}

function Test-IsSourceServer([string]$Peer) {
    # The source server under any spelling: same name, short vs full name, or a name that resolves to one of its addresses.
    $source = if ($Computer) { $Computer.TrimEnd('.') } else { $env:COMPUTERNAME }
    if (Test-SameServerName $source $Peer) { return $true }
    try {
        $mine = @([Net.Dns]::GetHostAddresses($source) | ForEach-Object { $_.IPAddressToString })
        $theirs = @([Net.Dns]::GetHostAddresses($Peer.TrimEnd('.')) | ForEach-Object { $_.IPAddressToString })
        return [bool]@($theirs | Where-Object { $mine -contains $_ }).Count
    }
    catch { return $false }
}

function Get-PolicyDeploymentPeers($Target) {
    # Targets for copying policies and client networks: the zone NS servers plus every DC and RODC of the domain.
    $source = if ($Computer) { $Computer.TrimEnd('.') } else { $env:COMPUTERNAME }
    $ns = @(Get-ZoneNsPeers $Target)
    $dcs = @(Get-DomainControllerNames | Where-Object { -not (Test-SameServerName $source $_) })
    # a DC is already listed only when an NS has the same full name, or the NS is its short name (dc102.partner.test is not dc102.corp.test)
    $extra = @($dcs | Where-Object { $name = $_; -not @($ns | Where-Object { Test-SameServerName $_ $name }).Count })
    @(@($ns) + $extra | Where-Object { $_ } | Sort-Object -Unique)
}

function Get-PolicyDeploymentPlan($Source, $Destination) {
    $sourcePolicy = Get-DnsServerQueryResolutionPolicy @Source | Where-Object Name -eq $Name
    if (-not $sourcePolicy) { throw "Source policy '$Name' no longer exists." }
    $peerZone = Get-HostedZone $Destination
    if ($peerZone.ZoneType -notin @('Primary', 'Secondary')) { throw "The target is a $($peerZone.ZoneType) zone." }
    $peerPolicies = @(Get-DnsServerQueryResolutionPolicy @Destination)
    $peerPolicy = $peerPolicies | Where-Object Name -eq $Name
    $sourceValues = Get-PolicyValues $sourcePolicy
    $peerValues = Get-PolicyValues $peerPolicy
    $peerScopes = @(Get-ZoneScopes $Destination)
    $requiredScopes = @($sourcePolicy.Content | ForEach-Object ScopeName | Where-Object { $_ } | Sort-Object -Unique)
    $missingScopes = @($requiredScopes | Where-Object { $_ -notin $peerScopes })
    $scopeCopies = [ordered]@{}
    $canCopyScopes = $peerZone.ZoneType -eq 'Primary' -and $CreateMissingScopes -eq 'True'
    if ($canCopyScopes) {
        $sourceScopes = @(Get-ZoneScopes $Source)
        foreach ($scopeName in $missingScopes) {
            if ($scopeName -in $sourceScopes -and $scopeName -ne $Zone) {
                $scopeCopies[$scopeName] = Get-ScopeRenameRecordToken $Source $scopeName
            }
        }
    }

    $networkNames = @(Get-PolicyNetworkReferences $sourcePolicy | ForEach-Object Name | Sort-Object -Unique)
    $missingNetworks = @()
    $networksToCreate = @()
    $differentNetworks = @()
    $networkReplacements = @()
    $unknownSource = @()
    $networkDefinitions = [ordered]@{}
    if ($networkNames.Count) {
        $sourceArgs = @{}
        if ($Source.CimSession) { $sourceArgs.CimSession = $Source.CimSession }
        $sourceNetworks = @(Get-DnsServerClientSubnet @sourceArgs)
        $peerNetworks = @(Get-DnsServerClientSubnet -CimSession $Destination.CimSession)
        foreach ($networkName in $networkNames) {
            $left = $sourceNetworks | Where-Object Name -eq $networkName
            $right = $peerNetworks | Where-Object Name -eq $networkName
            $leftPrefixes = Get-NetworkPrefixes $left
            $rightPrefixes = Get-NetworkPrefixes $right
            $networkDefinitions[$networkName] = @($leftPrefixes, $rightPrefixes)
            if (-not $left) { $unknownSource += $networkName }
            if (-not $right) {
                $missingNetworks += $networkName
                if ($left) { $networksToCreate += $left }
            }
            elseif ($left -and $leftPrefixes -ne $rightPrefixes) {
                $differentNetworks += "$networkName (source: $leftPrefixes; NS: $rightPrefixes)"
                $networkReplacements += @{ Current = $right; Source = $left }
            }
        }
    }

    $differences = @(foreach ($field in $sourceValues.Keys) {
        if ($sourceValues[$field] -cne $peerValues[$field]) {
            '{0}: {1} → {2}' -f $field, $peerValues[$field], $sourceValues[$field]
        }
    })
    $orders = @($peerPolicies | Sort-Object Name | ForEach-Object { '{0}={1}' -f $_.Name, $_.ProcessingOrder })
    $orderCollision = @($peerPolicies | Where-Object { $_.Name -ne $Name -and $_.ProcessingOrder -eq $sourcePolicy.ProcessingOrder })
    $notes = @()
    if ($orderCollision.Count) { $notes += 'Windows DNS may shift order of: ' + ($orderCollision.Name -join ', ') }
    if ($unknownSource.Count) { $notes += 'Networks missing on source: ' + ($unknownSource -join ', ') }
    if ($missingScopes.Count) {
        if ($scopeCopies.Count) { $notes += 'Copy Zone Scopes and their records: ' + ($scopeCopies.Keys -join ', ') }
        if ($peerZone.ZoneType -ne 'Primary') { $notes += 'Missing Zone Scopes can be created on primary zones only.' }
        elseif (-not $canCopyScopes) { $notes += 'Enable Copy missing Zone Scopes and preview again.' }
        elseif ($scopeCopies.Count -ne $missingScopes.Count) {
            $notes += 'Scopes unavailable on the source: ' + (($missingScopes | Where-Object { $_ -notin $scopeCopies.Keys }) -join ', ')
        }
    }
    if ($missingNetworks.Count) {
        if ($CreateMissingNetworks -eq 'True') {
            $notes += @($networksToCreate | ForEach-Object { "Create $($_.Name): $(Get-NetworkPrefixes $_)" })
        }
        else { $notes += 'Enable Create missing client networks and preview again to add them with the source CIDRs.' }
    }
    if (@($sourcePolicy.Criteria | Where-Object CriteriaType -match '^ServerInterface').Count) {
        $notes += 'The source policy uses a DNS interface criterion. Check that it applies on this NS.'
    }
    $status = if (($missingNetworks.Count -and $CreateMissingNetworks -ne 'True') -or $unknownSource.Count -or $missingScopes.Count -ne $scopeCopies.Count) { 'Blocked' }
    elseif ($differentNetworks.Count) { 'Review CIDRs' }
    elseif (-not $peerPolicy) { 'Create' }
    elseif ($differences.Count -or $networksToCreate.Count -or $scopeCopies.Count) { 'Update' }
    else { 'Identical' }
    $token = Get-DeploymentToken @($Zone, $Name, $Peer, $sourceValues, $peerValues, $peerScopes, $networkDefinitions, $orders, $CreateMissingNetworks, $scopeCopies)
    return @{
        SourcePolicy = $sourcePolicy; DestinationPolicy = $peerPolicy
        Source = $Source; ScopeCopies = $scopeCopies
        NetworksToCreate = $networksToCreate; NetworkReplacements = $networkReplacements; PolicyChanged = $differences.Count -gt 0
        Row = [pscustomobject]@{
            Server = $Peer; Status = $status; Differences = $differences -join [Environment]::NewLine
            'Missing networks' = $missingNetworks -join ', '; 'Different networks' = $differentNetworks -join [Environment]::NewLine
            'Missing scopes' = $missingScopes -join ', '; Details = $notes -join [Environment]::NewLine
            _Plan = $token
        }
    }
}

function Get-ZonePolicyCreationArguments($Policy) {
    $arguments = @{
        Name = [string]$Policy.Name; Action = [string]$Policy.Action; Disable = $true
    }
    if ($Policy.Condition) { $arguments.Condition = [string]$Policy.Condition }
    if ($Policy.ProcessingOrder) { $arguments.ProcessingOrder = [uint32]$Policy.ProcessingOrder }
    foreach ($criterion in ($Policy.Criteria | Where-Object CriteriaType)) {
        $key = [string]$criterion.CriteriaType
        if ($key -eq 'ServerInterface') { $key = 'ServerInterfaceIP' }
        if ($key -notin @('ClientSubnet', 'ServerInterfaceIP', 'Fqdn', 'QType', 'TransportProtocol', 'InternetProtocol', 'Ecs', 'TimeOfDay')) {
            throw "Unsupported zone policy criterion '$key'."
        }
        $value = ($criterion.Criteria -join ',') -replace ';\s*(?=(?:EQ|NE)\s*,)', ','
        if ($arguments.ContainsKey($key)) { $arguments[$key] += ',' + $value }
        else { $arguments[$key] = $value }
    }
    $scopes = @($Policy.Content | Where-Object ScopeName | ForEach-Object { '{0},{1}' -f $_.ScopeName, $_.Weight })
    if ($scopes.Count) { $arguments.ZoneScope = $scopes -join ';' }
    $arguments
}

function Apply-PolicyDeploymentPlan($destination, $plan) {
        $session = $destination.CimSession
        $Name = $plan.SourcePolicy.Name
        if ($plan.Row.Status -eq 'Review CIDRs' -and $CidrResolution -notin @('Keep', 'Replace')) {
            throw 'Choose whether to keep the current CIDRs or replace them with the source CIDRs.'
        }
        if ($plan.Row.Status -notin @('Create', 'Update', 'Review CIDRs')) { throw 'This NS is no longer ready for a policy change.' }
        if (-not $plan.DestinationPolicy) { $creationArgs = Get-ZonePolicyCreationArguments $plan.SourcePolicy }

        foreach ($scopeName in $plan.ScopeCopies.Keys) {
            $scopeCreated = $false
            try {
                $null = New-ZoneScopeWithRecords $destination -DestinationName $scopeName -SourceName $scopeName -SourceTarget $plan.Source -Created ([ref]$scopeCreated)
                if ((Get-ScopeRenameRecordToken $destination $scopeName) -cne $plan.ScopeCopies[$scopeName]) {
                    throw 'The copied records differ from the preview.'
                }
            }
            catch {
                $reason = $_.Exception.Message
                if ($scopeCreated) {
                    try {
                        if (Get-DnsServerQueryResolutionPolicy @destination | Where-Object { $_.Content.ScopeName -contains $scopeName }) {
                            throw 'The scope is already referenced by a policy.'
                        }
                        Remove-DnsServerZoneScope @destination -Name $scopeName -Force
                    }
                    catch { throw "Scope '$scopeName' could not be verified or cleaned up. $reason $($_.Exception.Message)" }
                }
                throw "Could not copy Zone Scope '$scopeName'. $reason"
            }
        }
        $created = @()
        $replaced = @()
        try {
            foreach ($network in $plan.NetworksToCreate) {
                $prefixes = Get-NetworkPrefixArguments $network
                Add-DnsServerClientSubnet -CimSession $session @prefixes -Name $network.Name
                $created += $network.Name
            }
            if ($CidrResolution -eq 'Replace') {
                foreach ($change in $plan.NetworkReplacements) {
                    $prefixes = Get-NetworkPrefixArguments $change.Source
                    Set-NetworkPrefixes @{ CimSession = $session } $change.Current $prefixes
                    $written = Get-DnsServerClientSubnet -CimSession $session -Name $change.Source.Name
                    if ((Get-NetworkPrefixes $written) -ne (Get-NetworkPrefixes $change.Source)) {
                        throw "Could not verify the replaced CIDRs for '$($change.Source.Name)'."
                    }
                    $replaced += $change.Source.Name
                }
            }
        }
        catch { throw ("Could not prepare client networks. Created: " + ($created -join ', ') +
            ". Replaced: " + ($replaced -join ', ') + ". " + $_.Exception.Message) }
        $step = 'Read target policy'
        try {
            if ($plan.DestinationPolicy -and $plan.PolicyChanged) {
                $step = 'Update policy with Set-DnsServerQueryResolutionPolicy'
                Set-DnsServerQueryResolutionPolicy @destination -InputObject $plan.SourcePolicy | Out-Null
            }
            elseif (-not $plan.DestinationPolicy) {
                $step = 'Create policy with Add-DnsServerQueryResolutionPolicy'
                Add-DnsServerQueryResolutionPolicy @destination @creationArgs | Out-Null
            }
            $step = 'Read target policy'
            $copied = Get-DnsServerQueryResolutionPolicy @destination | Where-Object Name -eq $Name
            if ($copied -and [bool]$copied.IsEnabled -ne [bool]$plan.SourcePolicy.IsEnabled) {
                $step = 'Set policy enabled state'
                if ($plan.SourcePolicy.IsEnabled) { Enable-DnsServerPolicy @destination -Name $Name -Level Zone -Force }
                else { Disable-DnsServerPolicy @destination -Name $Name -Level Zone -Force }
                $step = 'Read policy after setting enabled state'
                $copied = Get-DnsServerQueryResolutionPolicy @destination | Where-Object Name -eq $Name
            }
        }
        catch {
            throw "$step on ${Peer}: $($_.Exception.Message) [$($_.FullyQualifiedErrorId)]"
        }
        if ((ConvertTo-Json -InputObject (Get-PolicyValues $copied) -Compress) -cne
            (ConvertTo-Json -InputObject (Get-PolicyValues $plan.SourcePolicy) -Compress)) {
            throw 'The server accepted a change, but the resulting policy differs from the source. Preview again to see the remaining differences.'
        }
        $plan.Row.Status = 'Applied'
        if ($plan.NetworkReplacements.Count) {
            $message = if ($CidrResolution -eq 'Replace') { 'Replaced CIDRs: ' + ($replaced -join ', ') }
            else { 'Kept the existing CIDRs for the listed networks.' }
            $plan.Row.Details = (@($plan.Row.Details, $message) | Where-Object { $_ }) -join [Environment]::NewLine
        }
        $plan.Row
}

function Invoke-BulkPolicyDeployment($Target, $Destination) {
    $plans = @(foreach ($policy in (Get-DnsServerQueryResolutionPolicy @Target | Sort-Object ProcessingOrder, Name)) {
        $Name = $policy.Name
        Get-PolicyDeploymentPlan $Target $Destination
    })
    $ready = @($plans | Where-Object { $_.Row.Status -in @('Create', 'Update', 'Review CIDRs') })
    $blocked = @($plans | Where-Object { $_.Row.Status -eq 'Blocked' })
    if ($SelectZonePolicies -eq 'True') {
        if ($Operation -eq 'Preview') {
            foreach ($plan in ($plans | Where-Object { $_.Row.Status -ne 'Identical' })) {
                # This label describes existence even when a dependency blocks the copy.
                $presence = if ($plan.DestinationPolicy) { 'Different' } else { 'Missing on NS' }
                $plan.Row | Add-Member -NotePropertyMembers @{ Policy = $plan.SourcePolicy.Name; Presence = $presence }
                $plan.Row
            }
            $sourceNames = @($plans | ForEach-Object { $_.SourcePolicy.Name })
            Get-DnsServerQueryResolutionPolicy @Destination | Where-Object Name -notin $sourceNames | ForEach-Object {
                [pscustomobject]@{ Policy = $_.Name; Presence = 'Only on NS'; Status = 'Manual review' }
            }
            return
        }
        $tokens = @($SelectedPolicyPlans -split ',' | Where-Object { $_ })
        $ready = @($ready | Where-Object { $_.Row._Plan -cin $tokens })
        if (-not $tokens.Count -or $ready.Count -ne $tokens.Count) { throw 'The selected policies or dependencies changed. Preview again.' }
    }
    $lines = @(foreach ($plan in $plans) {
        $state = $plan.Row.Status
        if ($state -eq 'Review CIDRs') {
            $state = if ($plan.DestinationPolicy) { 'Update after CIDR choice' } else { 'Create after CIDR choice' }
        }
        "$($plan.SourcePolicy.Name) — $state"
        if ($plan.Row.Differences) { $plan.Row.Differences }
        if ($plan.Row.'Missing networks') { "Missing networks: $($plan.Row.'Missing networks')" }
        if ($plan.Row.'Different networks') { "Different CIDRs: $($plan.Row.'Different networks')" }
        if ($plan.Row.'Missing scopes') { "Missing Zone Scopes: $($plan.Row.'Missing scopes')" }
        if ($plan.Row.Details) { $plan.Row.Details }
        ''
    })
    $state = if (@($ready | Where-Object { $_.Row.Status -eq 'Review CIDRs' }).Count) { 'Review CIDRs' }
    elseif ($ready.Count) { 'Update' }
    elseif ($blocked.Count) { 'Blocked' }
    else { 'Identical' }
    $fingerprint = Get-DeploymentToken @($Zone, $Peer, @($plans | ForEach-Object { $_.Row._Plan }), $CreateMissingNetworks)
    $row = [pscustomobject]@{
        Server = $Peer; Status = $state; Differences = $lines -join [Environment]::NewLine
        'Missing networks' = (($plans | ForEach-Object { $_.Row.'Missing networks' } | Where-Object { $_ }) -join '; ')
        'Different networks' = (($plans | ForEach-Object { $_.Row.'Different networks' } | Where-Object { $_ }) -join [Environment]::NewLine)
        'Missing scopes' = (($plans | ForEach-Object { $_.Row.'Missing scopes' } | Where-Object { $_ }) -join '; ')
        'Policy count' = $ready.Count; Details = "$($ready.Count) ready; $($blocked.Count) blocked."
        _Plan = $fingerprint
    }
    if ($Operation -eq 'Preview') { $row; return }
    if ($SelectZonePolicies -ne 'True' -and (-not $ExpectedPlan -or $ExpectedPlan -cne $fingerprint)) {
        throw 'Policies or dependencies changed since preview. Preview again.'
    }
    if ($state -eq 'Review CIDRs' -and $CidrResolution -notin @('Keep', 'Replace')) { throw 'Choose how to handle different CIDRs.' }
    if (-not $ready.Count) { throw 'No policies are ready for this NS.' }
    $completed = @()
    $failed = @()
    foreach ($item in $ready) {
        $Name = $item.SourcePolicy.Name
        try {
            $current = Get-PolicyDeploymentPlan $Target $Destination
            if ((Get-DeploymentToken (Get-PolicyValues $current.SourcePolicy)) -ne
                (Get-DeploymentToken (Get-PolicyValues $item.SourcePolicy))) { throw 'Source policy changed during copy.' }
            foreach ($scopeName in $item.ScopeCopies.Keys) {
                $scopeToken = if ($current.ScopeCopies.Contains($scopeName)) { $current.ScopeCopies[$scopeName] }
                    else { Get-ScopeRenameRecordToken $Destination $scopeName }
                if ($scopeToken -cne $item.ScopeCopies[$scopeName]) { throw "Scope '$scopeName' changed since preview." }
            }
            foreach ($scopeName in $current.ScopeCopies.Keys) {
                if (-not $item.ScopeCopies.Contains($scopeName)) { throw "Scope '$scopeName' became missing since preview." }
            }
            if ($current.Row.Status -ne 'Identical') { $null = Apply-PolicyDeploymentPlan $Destination $current }
            $completed += $Name
        }
        catch { $failed += "$Name — $($_.Exception.Message)" }
    }
    foreach ($nameToVerify in $completed) {
        $expected = ($ready | Where-Object { $_.SourcePolicy.Name -eq $nameToVerify }).SourcePolicy
        $actual = Get-DnsServerQueryResolutionPolicy @Destination | Where-Object Name -eq $nameToVerify
        if ((Get-DeploymentToken (Get-PolicyValues $actual)) -ne (Get-DeploymentToken (Get-PolicyValues $expected))) {
            $failed += "$nameToVerify — final policy differs from source."
        }
    }
    $row.Status = if ($failed.Count) { 'Failed' } else { 'Applied' }
    $summary = @()
    if ($completed.Count) { $summary += "Finished: $($completed -join ', ')." }
    if ($blocked.Count -and $SelectZonePolicies -ne 'True') { $summary += "Skipped (blocked): $($blocked.SourcePolicy.Name -join ', ')." }
    $row.Details = ($summary + $failed) -join [Environment]::NewLine
    $row
}

function Invoke-MissingZoneDeployment($Source, $Destination) {
    $zoneInfo = Get-HostedZone $Source
    $row = [pscustomobject]@{ Server = $Peer; Status = 'Blocked'; 'Missing zone' = $Zone; Details = ''; Differences = ''; _Plan = '' }
    if ($zoneInfo.ZoneType -ne 'Primary' -or $zoneInfo.IsReverseLookupZone -or $zoneInfo.IsSigned) {
        $row.Details = 'Provisioning requires an unsigned primary forward zone on the source.'
        return $row
    }
    if ($zoneInfo.IsDsIntegrated) {
        $computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem -CimSession $Destination.CimSession
        if (-not $computerSystem -or $computerSystem.DomainRole -ge 4) {
            $row.Details = 'Use Active Directory replication for this zone on domain controllers.'
            return $row
        }
    }
    $policies = @(Get-DnsServerQueryResolutionPolicy @Source | Sort-Object ProcessingOrder, Name)
    $scopeRecords = [ordered]@{}
    foreach ($scopeName in (Get-ZoneScopes $Source)) {
        $scopeArgs = @{}
        if ($scopeName -ne $Zone) { $scopeArgs.ZoneScope = $scopeName }
        $scopeRecords[$scopeName] = @(Get-DnsServerResourceRecord @Source @scopeArgs | Where-Object {
            $_.RecordType -notin @('SOA','DNSKEY','RRSIG','NSEC','NSEC3','NSEC3PARAM')
        } | Sort-Object HostName, RecordType, @{ Expression = { Get-BackupRecordKey $_ } })
    }
    $sourceArgs = @{}
    if ($Source.CimSession) { $sourceArgs.CimSession = $Source.CimSession }
    $destArgs = @{ CimSession = $Destination.CimSession }
    $sourceNetworks = @(Get-DnsServerClientSubnet @sourceArgs)
    $destNetworks = @(Get-DnsServerClientSubnet @destArgs)
    $networkNames = @($policies | ForEach-Object { Get-PolicyNetworkReferences $_ } | ForEach-Object Name | Sort-Object -Unique)
    $networkPlans = @(foreach ($networkName in $networkNames) {
        $sourceNetwork = $sourceNetworks | Where-Object Name -eq $networkName
        $destNetwork = $destNetworks | Where-Object Name -eq $networkName
        if (-not $sourceNetwork) { throw "Referenced client network '$networkName' is missing on the source." }
        $sourceCidrs = Get-NetworkPrefixes $sourceNetwork
        $destCidrs = Get-NetworkPrefixes $destNetwork
        [pscustomobject]@{ Name = $networkName; Source = $sourceNetwork; Target = $destNetwork; SourceCidrs = $sourceCidrs; TargetCidrs = $destCidrs
            State = if (-not $destNetwork) { 'Create' } elseif ($sourceCidrs -ne $destCidrs) { 'Review CIDRs' } else { 'Reuse' } }
    })
    $policyPlans = @(foreach ($policy in $policies) {
        foreach ($requiredScope in ($policy.Content | ForEach-Object ScopeName | Where-Object { $_ })) {
            if ($requiredScope -notin $scopeRecords.Keys) { throw "Policy '$($policy.Name)' references missing scope '$requiredScope'." }
        }
        @{ Policy = $policy; Arguments = Get-ZonePolicyCreationArguments $policy }
    })
    $recordState = @(foreach ($scopeName in $scopeRecords.Keys) {
        @($scopeName, @($scopeRecords[$scopeName] | ForEach-Object { Get-BackupRecordKey $_ }))
    })
    $policyState = @(foreach ($policy in $policies) { @($policy.Name, (Get-PolicyValues $policy)) })
    $networkState = @(foreach ($networkPlan in $networkPlans) { @($networkPlan.Name, $networkPlan.State, $networkPlan.SourceCidrs, $networkPlan.TargetCidrs) })
    $row._Plan = Get-DeploymentToken @($Zone, $Peer, $CreateMissingZones, $recordState, $policyState, $networkState)
    $lines = @("Create zone: $Zone (file-backed primary)")
    foreach ($scopeName in $scopeRecords.Keys) {
        $lines += "Scope: $scopeName ($($scopeRecords[$scopeName].Count) records)"
        $lines += @($scopeRecords[$scopeName] | ForEach-Object { "  $($_.HostName) $($_.RecordType) $(Format-DnsValue $_.RecordData) · TTL $($_.TimeToLive)" })
    }
    foreach ($networkPlan in $networkPlans) {
        $lines += "Client network: $($networkPlan.Name) — $($networkPlan.State) · $($networkPlan.SourceCidrs)"
        if ($networkPlan.State -eq 'Review CIDRs') { $lines += "  Target CIDRs: $($networkPlan.TargetCidrs)" }
    }
    foreach ($policy in $policies) {
        $values = Get-PolicyValues $policy
        $lines += "Policy: $($policy.Name) · $($values.Action) · $($values.Criteria) · $($values.Scopes)"
    }
    $row.Differences = $lines -join [Environment]::NewLine
    $row.Details = if ($CreateMissingZones -eq 'True') { 'The target generates its own SOA. Existing server-level policies are preserved.' }
        else { 'Enable Create missing zones and preview again.' }
    if ($CreateMissingZones -ne 'True') { return $row }
    $row.Status = if (@($networkPlans | Where-Object State -eq 'Review CIDRs').Count) { 'Review CIDRs' } else { 'Create' }
    if ($Operation -eq 'Preview') { return $row }
    if ($ExpectedPlan -cne $row._Plan) { throw 'The source or target changed since preview. Preview again before applying.' }
    if ($row.Status -eq 'Review CIDRs' -and $CidrResolution -notin @('Keep','Replace')) { throw 'Choose how to handle different CIDRs.' }
    $stage = "Create zone '$Zone'"
    try {
        Add-DnsServerPrimaryZone @destArgs -Name $Zone -ZoneFile "$Zone.dns" -DynamicUpdate None | Out-Null
        foreach ($scopeName in $scopeRecords.Keys) {
            $stage = "Copy records to scope '$scopeName'"
            $scopeArgs = @{}
            if ($scopeName -ne $Zone) {
                Add-DnsServerZoneScope @Destination -Name $scopeName | Out-Null
                $scopeArgs.ZoneScope = $scopeName
            }
            $current = @(Get-DnsServerResourceRecord @Destination @scopeArgs | ForEach-Object { Get-BackupRecordKey $_ })
            foreach ($record in $scopeRecords[$scopeName]) {
                if ((Get-BackupRecordKey $record) -cnotin $current) {
                    Add-DnsServerResourceRecord @Destination @scopeArgs -InputObject $record | Out-Null
                }
            }
            $actual = @(Get-DnsServerResourceRecord @Destination @scopeArgs | ForEach-Object { Get-BackupRecordKey $_ })
            foreach ($record in $scopeRecords[$scopeName]) {
                if ((Get-BackupRecordKey $record) -cnotin $actual) { throw "Record '$($record.HostName)' did not match after copy." }
            }
        }
        foreach ($networkPlan in $networkPlans) {
            $stage = "Configure client network '$($networkPlan.Name)'"
            $prefixes = Get-NetworkPrefixArguments $networkPlan.Source
            if ($networkPlan.State -eq 'Create') {
                Add-DnsServerClientSubnet @destArgs @prefixes -Name $networkPlan.Name | Out-Null
            }
            elseif ($networkPlan.State -eq 'Review CIDRs' -and $CidrResolution -eq 'Replace') {
                Set-NetworkPrefixes $destArgs $networkPlan.Target $prefixes | Out-Null
            }
            $expectedCidrs = if ($networkPlan.State -eq 'Review CIDRs' -and $CidrResolution -eq 'Keep') { $networkPlan.TargetCidrs }
                else { $networkPlan.SourceCidrs }
            if ($expectedCidrs -ne (Get-NetworkPrefixes (Get-DnsServerClientSubnet @destArgs -Name $networkPlan.Name))) {
                throw 'Target CIDRs did not match the confirmed plan.'
            }
        }
        foreach ($item in $policyPlans) {
            $stage = "Copy policy '$($item.Policy.Name)'"
            $arguments = $item.Arguments
            Add-DnsServerQueryResolutionPolicy @Destination @arguments | Out-Null
        }
        foreach ($item in $policyPlans) {
            $stage = "Verify policy '$($item.Policy.Name)'"
            if ($item.Policy.IsEnabled) { Enable-DnsServerPolicy @Destination -Name $item.Policy.Name -Level Zone -Force | Out-Null }
            $actualPolicy = Get-DnsServerQueryResolutionPolicy @Destination -Name $item.Policy.Name
            if ((Get-DeploymentToken (Get-PolicyValues $actualPolicy)) -cne (Get-DeploymentToken (Get-PolicyValues $item.Policy))) {
                throw 'Target policy did not match the source.'
            }
        }
    }
    catch { throw "$stage failed on ${Peer}. The zone may be partially created. $($_.Exception.Message)" }
    $row.Status = 'Applied'
    $row.Details = 'Zone created. Records, client networks and policies verified.'
    $row
}

function Invoke-PolicyDeployment($Target) {
    if (-not $Zone -or (-not $Name -and $BulkZonePolicies -ne 'True')) { throw 'Choose a zone policy to copy.' }
    if ($Operation -eq 'Read') {
        # zone NS servers and every DC/RODC of the domain; other servers can be added by name in the dialog
        Get-PolicyDeploymentPeers $Target | ForEach-Object { [pscustomobject]@{ Server = $_ } }
        return
    }
    if ($Operation -notin @('Preview', 'Apply', 'Verify', 'RestartDns')) { throw 'Unsupported policy copy operation.' }
    # before any session: a short name, another spelling or an alias of the source must not reach RestartDns or Apply
    if ([uri]::CheckHostName([string]$Peer) -ne [UriHostNameType]::Dns -or (Test-IsSourceServer $Peer)) {
        throw 'Choose a target DNS server other than the source server.'
    }
    if ($Operation -in @('Verify', 'RestartDns')) {
        # After a copy: does the target answer by its policies? A restart of its DNS service when it does not.
        $session = Open-PeerSession $Peer
        try {
            $peerArgs = @{ CimSession = $session }
            if (-not (Get-DnsServerZone -CimSession $session | Where-Object ZoneName -eq $Zone)) { throw "Zone '$Zone' is not hosted on $Peer." }
            if ($Operation -eq 'RestartDns') { Restart-DnsServerServiceOnTarget $peerArgs 90 $Peer $Zone }
            Test-SplitPolicyEffect $Peer $Zone $peerArgs $(if ($BulkZonePolicies -ne 'True') { $Name } else { '' })
        }
        finally { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue }
        return
    }
    if ($AllowZoneProvisioning -eq 'True' -and $Peer.TrimEnd('.') -eq $Computer.TrimEnd('.')) { throw 'Choose a target other than the source server.' }
    $session = Open-PeerSession $Peer
    try {
        $destination = @{ CimSession = $session; ZoneName = $Zone }
        if ($AllowZoneProvisioning -eq 'True' -and
            -not (Get-DnsServerZone -CimSession $session | Where-Object ZoneName -eq $Zone)) {
            Invoke-MissingZoneDeployment $Target $destination
            return
        }
        if ($BulkZonePolicies -eq 'True') { Invoke-BulkPolicyDeployment $Target $destination; return }
        $plan = Get-PolicyDeploymentPlan $Target $destination
        if ($Operation -eq 'Preview') { $plan.Row; return }
        if (-not $ExpectedPlan -or $ExpectedPlan -cne $plan.Row._Plan) {
            throw 'The source or target changed since preview. Preview again before applying.'
        }
        Apply-PolicyDeploymentPlan $destination $plan
    }
    finally { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue }
}

function Invoke-MissingNetworkDeployment($Source, $Destination) {
    $sourceDefs = @(Get-DnsServerClientSubnet @Source | Sort-Object Name)
    $destinationDefs = @(Get-DnsServerClientSubnet @Destination)
    $missing = @($sourceDefs | Where-Object { $_.Name -notin $destinationDefs.Name })
    $preview = @($missing | ForEach-Object { '{0}: {1}' -f $_.Name, (Get-NetworkPrefixes $_) })
    $token = Get-DeploymentToken @('MissingNetworks', $Peer, $preview)
    $row = [pscustomobject]@{
        Server = $Peer; Status = if ($missing.Count) { 'Create' } else { 'Nothing missing' }
        Differences = $preview -join [Environment]::NewLine
        'Missing networks' = ($missing.Name -join ', ')
        'Network count' = $missing.Count
        Details = 'Existing networks and their CIDRs are preserved.'
        _Plan = $token
    }
    if ($Operation -eq 'Preview') { $row; return }
    if ($ExpectedPlan -cne $token -or -not $missing.Count) { throw 'The list of missing networks changed. Preview again.' }
    $created = @()
    foreach ($network in $missing) {
        try {
            $prefixes = Get-NetworkPrefixArguments $network
            Add-DnsServerClientSubnet @Destination @prefixes -Name $network.Name
            $created += $network.Name
            $written = Get-DnsServerClientSubnet @Destination -Name $network.Name
            if ((Get-NetworkPrefixes $written) -ne (Get-NetworkPrefixes $network)) {
                throw 'The resulting CIDRs differ from the source.'
            }
        }
        catch {
            throw "Stopped at '$($network.Name)'. Created: $($created -join ', '). $($_.Exception.Message)"
        }
    }
    $row.Status = 'Applied'
    $row
}

function Invoke-NetworkDeployment($Target) {
    if (-not $Name -and $BulkMissingNetworks -ne 'True') { throw 'Choose a client network to copy.' }
    if ($Operation -eq 'Read') {
        if ($Zone) { Get-PolicyDeploymentPeers $Target | ForEach-Object { [pscustomobject]@{ Server = $_ } } }
        return
    }
    if ($Operation -notin @('Preview', 'Apply')) { throw 'Unsupported client network copy operation.' }
    if ([uri]::CheckHostName([string]$Peer) -ne [UriHostNameType]::Dns -or (Test-IsSourceServer $Peer)) {
        throw 'Choose a target other than the source DNS server.'
    }
    $session = Open-PeerSession $Peer
    try {
        $destination = @{ CimSession = $session }
        if ($BulkMissingNetworks -eq 'True') { Invoke-MissingNetworkDeployment $Target $destination; return }
        $source = Get-DnsServerClientSubnet @Target -Name $Name
        if (-not $source) { throw "Source client network '$Name' no longer exists." }
        $current = Get-DnsServerClientSubnet @destination | Where-Object Name -eq $Name
        $left = Get-NetworkPrefixes $source
        $right = Get-NetworkPrefixes $current
        $state = if (-not $current) { 'Create' } elseif ($left -ne $right) { 'Update' } else { 'Identical' }
        $token = Get-DeploymentToken @($Name, $Peer, [bool]$current, $left, $right)
        $row = [pscustomobject]@{
            Server = $Peer; Status = $state; Differences = "Current NS CIDRs: $right`nSource CIDRs: $left"
            'Missing networks' = if (-not $current) { $Name } else { '' }
            'Different networks' = if ($state -eq 'Update') { $Name } else { '' }
            Details = if ($state -eq 'Update') { 'Replacing the CIDRs changes the network for every policy on this NS that references it.' } else { '' }
            _Plan = $token
        }
        if ($Operation -eq 'Preview') { $row; return }
        if ($ExpectedPlan -cne $token -or $state -eq 'Identical') { throw 'The network changed since preview. Preview again.' }
        $prefixes = Get-NetworkPrefixArguments $source
        if ($current) { Set-NetworkPrefixes $destination $current $prefixes }
        else { Add-DnsServerClientSubnet @destination @prefixes -Name $Name }
        $written = Get-DnsServerClientSubnet @destination -Name $Name
        if (-not $written -or (Get-NetworkPrefixes $written) -ne $left) {
            throw 'The resulting network prefixes differ from the source. Preview again.'
        }
        $row.Status = 'Applied'
        $row
    }
    finally { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue }
}

