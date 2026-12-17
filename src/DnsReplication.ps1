function Get-SnapshotPeers($Snapshot, [string]$Source) {
    $Snapshot.NameServers | Where-Object {
        -not (Test-SameServerName $_ $Source)
    }
}

function New-RecordComparisonRow($ScopeName, $SourceRecord, $PeerRecord, [string]$Status) {
    $record = if ($SourceRecord) { $SourceRecord } else { $PeerRecord }
    [pscustomobject]@{
        Scope = $ScopeName; Name = $record.Name; Type = $record.Type; Status = $Status
        'Source TTL' = $SourceRecord.TTL; 'NS TTL' = $PeerRecord.TTL
        'Source data' = $SourceRecord.Data; 'NS data' = $PeerRecord.Data
    }
}

# -AdApexNs: both copies are AD-integrated. Each DC adds its own NS record at the apex when it loads the zone,
# so a different apex NS set is replication in progress, not a different zone: status "NS replicating".
function Compare-SnapshotRecords($Baseline, $Replica, [switch]$IncludeMatches, [switch]$IgnoreSoa, [switch]$AdApexNs) {
    foreach ($set in (($Baseline.Scopes.Keys + $Replica.Scopes.Keys) | Sort-Object -Unique)) {
        $left = @($Baseline.Scopes[$set] | Where-Object { $_ })
        $right = @($Replica.Scopes[$set] | Where-Object { $_ })
        if ($IgnoreSoa) {
            $left = @($left | Where-Object Type -ne 'SOA')
            $right = @($right | Where-Object Type -ne 'SOA')
        }
        $peerKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        $sourceKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($record in $right) { $null = $peerKeys.Add($record.Key) }
        foreach ($record in $left) { $null = $sourceKeys.Add($record.Key) }
        if (-not $Baseline.Scopes.ContainsKey($set) -or -not $Replica.Scopes.ContainsKey($set)) {
            $status = if ($Baseline.Scopes.ContainsKey($set)) { 'Missing scope on NS' } else { 'Scope only on NS' }
            New-RecordComparisonRow $set $null $null $status
        }
        if ($IncludeMatches) {
            foreach ($record in ($left | Where-Object { $peerKeys.Contains($_.Key) })) {
                New-RecordComparisonRow $set $record $record 'Match'
            }
        }
        $leftGroups = @{}
        $rightGroups = @{}
        foreach ($record in ($left | Where-Object { -not $peerKeys.Contains($_.Key) })) {
            $leftGroups["$($record.Type):$($record.Name)"] += @($record)
        }
        foreach ($record in ($right | Where-Object { -not $sourceKeys.Contains($_.Key) })) {
            $rightGroups["$($record.Type):$($record.Name)"] += @($record)
        }
        foreach ($key in (($leftGroups.Keys + $rightGroups.Keys) | Sort-Object -Unique)) {
            $sourceRecords = $leftGroups[$key]
            $peerRecords = $rightGroups[$key]
            if ($AdApexNs -and $key -ceq 'NS:@') {
                foreach ($record in $sourceRecords) { New-RecordComparisonRow $set $record $null 'NS replicating' }
                foreach ($record in $peerRecords) { New-RecordComparisonRow $set $null $record 'NS replicating' }
                continue
            }
            if ($sourceRecords.Count -eq 1 -and $peerRecords.Count -eq 1) {
                $status = if ($sourceRecords[0].DataKey -ceq $peerRecords[0].DataKey) { 'TTL differs' } else { 'Data differs' }
                New-RecordComparisonRow $set $sourceRecords[0] $peerRecords[0] $status
                continue
            }
            foreach ($record in $sourceRecords) { New-RecordComparisonRow $set $record $null 'Missing on NS' }
            foreach ($record in $peerRecords) { New-RecordComparisonRow $set $null $record 'Only on NS' }
        }
    }
}

function Compare-ZoneOnNameServers($Target) {
    $source = if ($Computer) { $Computer.TrimEnd('.') } else { $env:COMPUTERNAME }
    $sourceZone = Get-HostedZone $Target
    $baseline = Get-ZoneSnapshot $Target
    $sourcePolicy = Get-PolicySnapshot $Target $baseline
    $sourceRole = Get-ZoneRole $sourceZone
    $peers = @(Get-SnapshotPeers $baseline $source)
    $sourceNote = @($sourcePolicy.Note; if ($peers.Count -eq 0) { 'No other NS found in the zone.' }) -join ' '
    [pscustomobject]@{
        Server = $source; 'Zone type' = $sourceRole; 'Split DNS' = $sourcePolicy.Status; Records = 'Source'
        Policies = 'Reference'; 'Client networks' = 'Reference'; 'SOA serial' = $baseline.Serial; Details = $sourceNote.Trim()
        _Peer = $false; _Sync = if ($sourceRole -eq 'Secondary') { 'Transfer' } else { '' }; _Partition = ''
        _MissingCount = 0; _ExtraCount = 0; _ChangedCount = 0; _ScopeDiffCount = 0; _IgnoreSoa = $false; _NsPendingCount = 0
    }
    foreach ($peer in $peers) {
        $peerSession = $null
        $peerRole = ''
        $peerSerial = $null
        $splitStatus = 'Not verified'
        $policyStatus = 'Not verified'
        $recordStatus = 'Not verified'
        $networkStatus = 'Not verified'
        $sync = ''
        $partition = ''
        $ignoreSoa = $false
        $missing = $extra = $changed = $scopeDiff = $nsPending = 0
        $notes = @()
        try {
            $peerSession = Open-PeerSession $peer
            $peerTarget = @{ CimSession = $peerSession; ZoneName = $Zone }
            $peerZone = Get-HostedZone $peerTarget
            $ignoreSoa = $sourceZone.IsDsIntegrated -and $peerZone.IsDsIntegrated
            $peerRole = Get-ZoneRole $peerZone
            if ($peerRole -eq 'Secondary') { $sync = 'Transfer' }
            elseif ($peerRole -eq 'AD primary' -and $sourceRole -eq 'AD primary') {
                $partition = [string](Get-PartitionDn $sourceZone)
                if (-not $partition -or $partition -ne (Get-PartitionDn $peerZone)) {
                    $notes += 'Matching AD partition could not be identified.'
                }
                else { $sync = 'AD' }
            }
            if ($peerZone.ZoneType -notin @('Primary', 'Secondary')) {
                $recordStatus = 'Not applicable'
                $networkStatus = 'Not applicable'
                $notes += 'This server does not host a full copy of the zone.'
            }
            else {
                $replica = Get-ZoneSnapshot $peerTarget
                $peerSerial = $replica.Serial
                $differences = @(Compare-SnapshotRecords $baseline $replica -IgnoreSoa:$ignoreSoa -AdApexNs:$ignoreSoa)
                $missing = @($differences | Where-Object Status -eq 'Missing on NS').Count
                $extra = @($differences | Where-Object Status -eq 'Only on NS').Count
                $changed = @($differences | Where-Object Status -in @('TTL differs','Data differs')).Count
                $scopeDiff = @($differences | Where-Object Type -eq '').Count
                $nsPending = @($differences | Where-Object Status -eq 'NS replicating').Count
                $recordStatus = if ($differences.Count -gt $nsPending) { 'Different' } elseif ($nsPending) { 'NS replicating' } else { 'Match' }
                $policy = Get-PolicySnapshot $peerTarget $replica
                $splitStatus = $policy.Status
                if ($policy.Available -and $sourcePolicy.Available) {
                    $policyStatus = if ($policy.Definitions -ceq $sourcePolicy.Definitions) { 'Match' } else { 'Different' }
                    try {
                        $networkChecks = @(Compare-ZoneNetworks $Target $peerTarget $sourcePolicy.Rules $policy.Rules)
                        $missingNetworks = @($networkChecks | Where-Object Status -eq 'Missing on NS').Count
                        $differentNetworks = @($networkChecks | Where-Object Status -eq 'Different').Count
                        $missingSource = @($networkChecks | Where-Object Status -eq 'Missing on source').Count
                        $networkStatus = if ($missingNetworks) { 'Missing on NS' }
                        elseif ($differentNetworks -or $missingSource) { 'Different' }
                        elseif (@($networkChecks | Where-Object Status -eq 'NS policy only').Count) { 'NS policy only' }
                        elseif ($networkChecks.Count) { 'Match' } else { 'None referenced' }
                        if ($missingNetworks -or $differentNetworks -or $missingSource) {
                            $notes += "Networks: $missingNetworks missing on NS; $differentNetworks different CIDRs; $missingSource missing on source."
                        }
                    }
                    catch { $notes += 'Client networks: ' + $_.Exception.Message }
                }
                if ($policy.Note) { $notes += $policy.Note }
            }
        }
        catch { $notes += $_.Exception.Message }
        finally {
            if ($peerSession) { Remove-CimSession -CimSession $peerSession -ErrorAction SilentlyContinue }
        }
        [pscustomobject]@{
            Server = $peer; 'Zone type' = $peerRole; 'Split DNS' = $splitStatus; Records = $recordStatus
            Policies = $policyStatus; 'Client networks' = $networkStatus; 'SOA serial' = $peerSerial; Details = $notes -join ' '
            _Peer = $recordStatus -in @('Match', 'Different', 'NS replicating'); _Sync = $sync; _Partition = $partition
            _MissingCount = $missing; _ExtraCount = $extra; _ChangedCount = $changed; _ScopeDiffCount = $scopeDiff
            _IgnoreSoa = $ignoreSoa; _NsPendingCount = $nsPending
        }
    }
}

function Read-ZoneReplicationDetails($Target) {
    $sourceZone = Get-HostedZone $Target
    $baseline = Get-ZoneSnapshot $Target -IncludeDisplayData
    $peerSession = Open-PeerSession $Name
    try {
        $peerTarget = @{ CimSession = $peerSession; ZoneName = $Zone }
        $peerZone = Get-HostedZone $peerTarget
        $replica = Get-ZoneSnapshot $peerTarget -IncludeDisplayData
        $bothInAd = $sourceZone.IsDsIntegrated -and $peerZone.IsDsIntegrated
        Compare-SnapshotRecords $baseline $replica -IncludeMatches -IgnoreSoa:$bothInAd -AdApexNs:$bothInAd
    }
    finally { Remove-CimSession -CimSession $peerSession -ErrorAction SilentlyContinue }
}

function Read-ZoneReplicationNetworks($Target) {
    $peerSession = Open-PeerSession $Name
    try {
        $peerTarget = @{ CimSession = $peerSession; ZoneName = $Zone }
        $sourceRules = @(Get-DnsServerQueryResolutionPolicy @Target)
        $peerRules = @(Get-DnsServerQueryResolutionPolicy @peerTarget)
        Compare-ZoneNetworks $Target $peerTarget $sourceRules $peerRules
    }
    finally { Remove-CimSession -CimSession $peerSession -ErrorAction SilentlyContinue }
}

function Start-SelectedZoneSync($Target) {
    $source = if ($Computer) { $Computer.TrimEnd('.') } else { $env:COMPUTERNAME }
    $hostedZone = Get-HostedZone $Target
    if ($Name -eq $source -and $SyncKind -eq 'Transfer' -and (Get-ZoneRole $hostedZone) -eq 'Secondary') {
        $sessionArgs = @{}
        if ($Target.CimSession) { $sessionArgs.CimSession = $Target.CimSession }
        Start-DnsServerZoneTransfer @sessionArgs -Name $Zone -FullTransfer
        return
    }
    $baseline = Get-ZoneSnapshot $Target
    if ($Name -notin @(Get-SnapshotPeers $baseline $source)) { throw 'The destination is not a peer listed in the zone NS records.' }
    $peerSession = Open-PeerSession $Name
    try {
        $peerTarget = @{ CimSession = $peerSession; ZoneName = $Zone }
        $peer = Get-HostedZone $peerTarget
        if ($SyncKind -eq 'Transfer' -and (Get-ZoneRole $peer) -eq 'Secondary') {
            Start-DnsServerZoneTransfer -CimSession $peerSession -Name $Zone -FullTransfer
            return
        }
        if ($SyncKind -eq 'AD' -and (Get-ZoneRole $hostedZone) -eq 'AD primary' -and (Get-ZoneRole $peer) -eq 'AD primary') {
            $partition = Get-PartitionDn $hostedZone
            if (-not $partition -or $partition -ne $ExpectedPartition -or $partition -ne (Get-PartitionDn $peer)) {
                throw 'The AD partition changed or does not match. Refresh before starting replication.'
            }
            [SplitDns.AdReplication]::Synchronize($source, $Name, $partition, $Credential)
            return
        }
        throw 'This server no longer supports the selected update for this zone. Refresh the comparison.'
    }
    finally { Remove-CimSession -CimSession $peerSession -ErrorAction SilentlyContinue }
}

function Invoke-DnsZoneMoveCheck($Target) {
    if (-not $Zone) { throw 'Select a DNS zone.' }
    if ($Operation -eq 'Read') {
        $source = if ($Computer) { $Computer } else { $env:COMPUTERNAME }
        $contexts = [SplitDns.AdReplication]::ReadDnsMovePartitions($source, $Credential)
        $hosted = Get-HostedZone $Target
        $partition = Get-PartitionDn $hosted
        if (-not $hosted.IsDsIntegrated -or $partition -notin $contexts[0..1] -or $Name -notin @('Domain','Forest')) {
            throw 'Select an AD zone moving between Domain and Forest.'
        }
        $destination = if ($Name -eq 'Domain') { $contexts[0] } else { $contexts[1] }
        $serverName = if ($contexts[3]) { $contexts[3] } else { $source }
        $peers = @(Get-DnsServerResourceRecord @Target -Name '@' -Node -RRType NS |
            ForEach-Object { ([string]$_.RecordData.NameServer).TrimEnd('.') } |
            Where-Object { $_ -and $_ -ne $source -and $_ -ne $serverName } | Sort-Object -Unique)
        [pscustomobject]@{ Source = $serverName; Servers = @($serverName) + $peers
            Origin = $partition; Destination = $destination; Partitions = $contexts[0..2] }
        return
    }
    if ($Operation -notin @('Verify','Sync') -or -not $Peer) { throw 'Unsupported DNS move check operation.' }
    $plan = ConvertFrom-Json -InputObject $ZoneSettings
    $desired = [string]$ExpectedPartition
    if ($Operation -eq 'Sync') {
        Start-DnsMoveReplication $Target $plan $desired
        return
    }
    $row = [ordered]@{ Server = $Peer; 'DNS partition' = ''; 'Zone objects in AD' = ''; 'Move replication' = 'Not verified'
        'In-progress objects' = ''; Details = ''; ZoneId = '' }
    $session = $null
    $outsideAd = $false
    $dnsRead = $false
    $loadedPartition = ''
    $notes = @()
    try {
        $serverArgs = @{}
        if ($Peer -eq $plan.Source) {
            if ($Target.CimSession) { $serverArgs.CimSession = $Target.CimSession }
        }
        else {
            $session = Open-PeerSession $Peer
            $serverArgs.CimSession = $session
        }
        $zoneOnPeer = Get-DnsServerZone @serverArgs | Where-Object ZoneName -eq $Zone | Select-Object -First 1
        $dnsRead = $true
        if (-not $zoneOnPeer) { $row['DNS partition'] = 'Zone not loaded' }
        elseif ($zoneOnPeer.IsDsIntegrated) {
            $loadedPartition = [string](Get-PartitionDn $zoneOnPeer)
            $row['DNS partition'] = if ($loadedPartition) { $loadedPartition } else { 'Not verified' }
        }
        else {
            $outsideAd = $true
            $row['DNS partition'] = Get-ZoneRole $zoneOnPeer
        }
        if ($SyncKind -eq 'CompareMoveRecords') {
            try {
                if ($Peer -eq $plan.Source) {
                    if (-not $zoneOnPeer.IsDsIntegrated -or $loadedPartition -ne $desired) {
                        throw 'The source DNS server has not loaded the zone from the target partition.'
                    }
                    $records = Get-ZoneSnapshot $Target -IncludeDisplayData -DefaultOnly:$zoneOnPeer.IsReverseLookupZone
                    $row['RecordBaseline'] = ConvertTo-Json -InputObject $records.Scopes -Compress -Depth 7
                    $row['Record comparison'] = 'Reference'
                }
                elseif (-not $zoneOnPeer) { $row['Record comparison'] = 'Zone not loaded' }
                elseif (-not $MoveRecordBaseline) { $row['Record comparison'] = 'Source records not verified' }
                else {
                    $sets = @{}
                    foreach ($scopeProperty in (ConvertFrom-Json -InputObject $MoveRecordBaseline).PSObject.Properties) {
                        $sets[$scopeProperty.Name] = @($scopeProperty.Value)
                    }
                    $peerTarget = $serverArgs.Clone()
                    $peerTarget.ZoneName = $Zone
                    $defaultOnly = $zoneOnPeer.IsReverseLookupZone -or $zoneOnPeer.ZoneType -ne 'Primary'
                    $replica = Get-ZoneSnapshot $peerTarget -IncludeDisplayData -DefaultOnly:$defaultOnly
                    $row['RecordDifferences'] = @(Compare-SnapshotRecords @{ Scopes = $sets } $replica -IgnoreSoa:$zoneOnPeer.IsDsIntegrated)
                    $row['Record comparison'] = if ($row.RecordDifferences.Count) { 'Different' } else { 'Match' }
                }
            }
            catch {
                $row['Record comparison'] = 'Not verified'
                $row['RecordError'] = $_.Exception.Message
                $notes += $_.Exception.Message
            }
        }
    }
    catch { $notes += $_.Exception.Message }
    finally { if ($session) { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue } }
    try {
        $states = @([SplitDns.AdReplication]::ReadDnsMoveState($Peer, $Zone, [string[]]$plan.Partitions, $Credential))
        $objects = @($states | Where-Object ZoneId)
        $destination = $states | Where-Object Partition -eq $desired | Select-Object -First 1
        $markers = @($states | ForEach-Object { $_.InProgress } | Where-Object { $_ })
        $unknownMarkers = ($states | Measure-Object -Property UnattributedMarkers -Sum).Sum
        $stateErrors = @($states | Where-Object Error)
        $row['Zone objects in AD'] = if ($objects.Count) { $objects.Partition -join [Environment]::NewLine } else { 'None found' }
        $row['In-progress objects'] = if ($markers.Count) { $markers -join [Environment]::NewLine } else { 'None found' }
        if ($stateErrors.Count) {
            $notes += @($stateErrors | ForEach-Object { "$($_.Partition) · $($_.Error)" })
            if (-not $objects.Count) { $row['Zone objects in AD'] = 'Not verified' }
            if (-not $markers.Count) { $row['In-progress objects'] = 'Not verified' }
        }
        if ($unknownMarkers) {
            $row['UnattributedMarkers'] = [int]$unknownMarkers
            if (-not $markers.Count) { $row['In-progress objects'] = 'Unattributed move objects' }
        }
        if ($destination.ZoneId) { $row.ZoneId = $destination.ZoneId }
        $row['CanReplicate'] = $Peer -ne $plan.Source -and $dnsRead -and -not $outsideAd -and $destination.Hosted -and -not $destination.Error
        $row['Move replication'] = if ($outsideAd) { 'Outside AD replication' }
            elseif ($markers.Count -or $objects.Count -gt 1) { 'Move conflicts found' }
            elseif (-not $dnsRead -or $stateErrors.Count -or ($zoneOnPeer -and -not $loadedPartition)) { 'Not verified' }
            elseif (-not $destination.Hosted) { 'Target partition not hosted' }
            elseif (-not $destination.ZoneId -or $loadedPartition -ne $desired) { 'Awaiting AD or DNS' }
            elseif ($Peer -eq $plan.Source -or ($Name -and $destination.ZoneId -eq $Name)) { 'Zone copy verified' }
            elseif (-not $Name) { 'Source zone copy not verified' }
            else { 'Zone object GUID differs' }
        $row['CanRepair'] = $row.CanReplicate -and $row['Move replication'] -eq 'Zone copy verified' -and
            $zoneOnPeer.ZoneType -eq 'Primary' -and -not $zoneOnPeer.IsReadOnly
    }
    catch {
        $notes += $_.Exception.Message
        $row['Zone objects in AD'] = $row['In-progress objects'] = 'Not verified'
        if ($outsideAd) { $row['Move replication'] = 'Outside AD replication' }
    }
    $row.Details = $notes -join [Environment]::NewLine
    [pscustomobject]$row
}

function Start-DnsMoveReplication($Target, $Plan, [string]$Partition) {
    $connected = if ($Computer) { $Computer } else { $env:COMPUTERNAME }
    $contexts = [SplitDns.AdReplication]::ReadDnsMovePartitions($connected, $Credential)
    $source = if ($contexts[3]) { $contexts[3] } else { $connected }
    $hosted = Get-HostedZone $Target
    if ($Plan.Source -ne $source -or $Peer -eq $source -or $Partition -notin $contexts[0..1] -or
        -not $hosted.IsDsIntegrated -or (Get-PartitionDn $hosted) -ne $Partition) {
        throw 'The AD partition changed or does not match. Refresh before starting replication.'
    }
    $peers = @(Get-DnsServerResourceRecord @Target -Name '@' -Node -RRType NS |
        ForEach-Object { ([string]$_.RecordData.NameServer).TrimEnd('.') })
    if ($Peer -notin $peers) { throw 'The destination is not a peer listed in the zone NS records.' }
    $sourceState = [SplitDns.AdReplication]::ReadDnsMoveState($source, $Zone, [string[]]$contexts[0..1], $Credential) |
        Where-Object Partition -eq $Partition
    if (-not $sourceState.ZoneId -or $sourceState.Error) {
        throw 'The source DNS server has not loaded the zone from the target partition.'
    }
    $session = Open-PeerSession $Peer
    try {
        $peerZone = Get-DnsServerZone -CimSession $session | Where-Object ZoneName -eq $Zone | Select-Object -First 1
        if ($peerZone -and -not $peerZone.IsDsIntegrated) {
            throw 'This server no longer supports the selected update for this zone. Refresh the comparison.'
        }
        $peerState = [SplitDns.AdReplication]::ReadDnsMoveState($Peer, $Zone, [string[]]$contexts[0..1], $Credential) |
            Where-Object Partition -eq $Partition
        if (-not $peerState.Hosted -or $peerState.Error) {
            throw 'The selected NS does not have a verified replica of the target AD partition.'
        }
        [SplitDns.AdReplication]::Synchronize($source, $Peer, $Partition, $Credential)
    }
    finally { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue }
}

