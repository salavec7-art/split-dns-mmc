param(
    [string]$Computer,
    [pscredential]$Credential,
    [Parameter(Mandatory)][ValidateSet('ForwardZones', 'ReverseZones', 'ConditionalForwarders', 'DnsMaintenance', 'ScopeDirectory', 'PolicyDirectory', 'Scopes', 'ScopedNames', 'ScopedNameDetails', 'Records', 'Policies', 'Replication', 'ReplicationDetails', 'ReplicationNetworks', 'ClientSubnets', 'ZoneNetworks', 'NetworkPolicies', 'PolicyDeployment', 'NetworkDeployment', 'DeploymentProbe', 'ScopeDeployment', 'RecordRepair', 'RecursionScopes', 'ServerInterfaces', 'QueryTypes', 'Backup', 'SplitSetup', 'ZoneProperties', 'DnsMoveCheck', 'DnsAudit', 'DnsSec', 'TransferPolicies', 'Journal', 'ReplaceWizard')][string]$Page,
    [string]$Zone,
    [string]$Scope,
    [ValidateSet('Read', 'Add', 'Edit', 'Remove', 'Enable', 'Disable', 'Sync', 'Preview', 'Prepare', 'Apply', 'Export', 'Rename', 'Verify', 'RestartDns', 'Defaults', 'CompareAnswers', 'ExplainAnswer', 'SecondaryWhy', 'BaselineSave', 'BaselineCompare', 'BaselineSummary', 'BranchScript', 'BranchImport')][string]$Operation = 'Read',
    [string]$Name,
    [string]$RecordType,
    [string]$OriginalData,
    [string]$OriginalTtlSeconds,
    [string]$RecordValue,
    [ValidateSet('True', 'False')][string]$CreatePtr = 'False',
    [string]$TtlSeconds,
    [string]$Preference,
    [string]$Priority,
    [string]$Weight,
    [string]$Port,
    [string]$PolicyScopes,
    [string]$PolicyAction,
    [string]$PolicyCondition,
    [string]$PolicyAppliesOn,
    [string]$RecursionScope,
    [string]$ClientSubnet,
    [string]$ServerInterfaceIP,
    [string]$Fqdn,
    [string]$QType,
    [string]$TransportProtocol,
    [string]$InternetProtocol,
    [string]$Ecs,
    [string]$TimeOfDay,
    [string]$ProcessingOrder,
    [string]$IPv4Prefixes,
    [string]$IPv6Prefixes,
    [string]$SyncKind,
    [string]$ExpectedPartition,
    [string]$MoveRecordBaseline,
    [string]$Peer,
    [string]$ClientAddress,
    [string]$ExpectedPlan,
    [string]$RestoreNetworkReplacements,
    [string]$SelectedRecordChanges,
    [string]$SelectedPolicyPlans,
    [ValidateSet('True', 'False')][string]$IncludeDefaultNames = 'False',
    [ValidateSet('True', 'False')][string]$ListFolderContents = 'False',
    [ValidateSet('Existing', 'File', 'AD')][string]$SetupZoneMode = 'Existing',
    [ValidateSet('True', 'False')][string]$SetupSplit = 'True',
    [string]$SetupCheckName,
    [string]$ZoneSettings,
    [string]$AuditMinTtl,
    [string]$AuditMaxTtl,
    [string]$AuditLeaseHours,
    [string]$AuditDirectoryServer,
    [string]$ForwarderScope,
    [string]$ForwarderAddresses,
    [string]$MaintenanceValue,
    [string]$AuditPublicResolver,
    [ValidateSet('True', 'False')][string]$AuditCustomScopes = 'False',
    [ValidateSet('True', 'False')][string]$AuditAddressPairs = 'False',
    [string]$AuditLogDays = '7',
    [string]$AuditCompareServers,
    [ValidateSet('True', 'False')][string]$AuditActiveTests = 'False',
    [ValidateSet('True', 'False')][string]$AuditMailDns = 'False',
    [string]$AuditDkimSelectors,
    [ValidateSet('True', 'False')][string]$AuditDkimProbe = 'False',
    [string]$AuditServices,
    [string]$AuditRunId,
    [ValidateSet('True', 'False')][string]$AuditDhcp = 'False',
    [string]$AuditDhcpServers,
    [string]$AuditBaselinePath,
    [string]$AuditBaselineStart = '0',
    [string]$AuditBaselineCount = '',
    [string]$AuditBaselineCounts,
    [string]$AuditBaselineTtl,
    [string]$AuditBranchFiles,
    [ValidateSet('True', 'False')][string]$SetupCreateNetwork = 'False',
    [ValidateSet('True', 'False')][string]$SetupEnable = 'False',
    [string]$SetupHost,
    [string]$SetupDefaultAddress,
    [string]$SetupScopeAddress,
    [ValidateSet('True', 'False')][string]$SelectZonePolicies = 'False',
    [string]$BackupPath,
    [ValidateSet('Zone', 'Networks', 'Policies')][string]$BackupKind = 'Zone',
    [string]$NewName,
    [ValidateSet('True', 'False')][string]$CreateMissingNetworks = 'False',
    [ValidateSet('True', 'False')][string]$CreateMissingScopes = 'False',
    [ValidateSet('True', 'False')][string]$AllowZoneProvisioning = 'False',
    [ValidateSet('True', 'False')][string]$CreateMissingZones = 'False',
    [ValidateSet('Undecided', 'Keep', 'Replace')][string]$CidrResolution = 'Undecided',
    [ValidateSet('True', 'False')][string]$BulkMissingNetworks = 'False',
    [ValidateSet('True', 'False')][string]$BulkZonePolicies = 'False',
    [ValidateSet('True', 'False')][string]$CopyDefaultRecords = 'False'
)

$ErrorActionPreference = 'Stop'
Import-Module DnsServer -ErrorAction Stop
$recordFields = @{
    A = 'IPv4Address'
    AAAA = 'IPv6Address'
    CNAME = 'HostNameAlias'
    DNAME = 'DomainNameAlias'
    PTR = 'PtrDomainName'
    TXT = 'DescriptiveText'
    MX = 'MailExchange'
    SRV = 'DomainName'
    NS = 'NameServer'
}

# Reverse lookup zones (and other zones that cannot have scopes) refuse Get-DnsServerZoneScope with WIN32 9603
# ("the zone does not support scopes"): they have only the default scope, which is not an error.
function Test-ScopesUnsupported($ErrorRecord) { [string]$ErrorRecord.FullyQualifiedErrorId -match 'WIN32 9603' }

function Get-ZoneScopes($Target) {
    $Zone
    try { $scopes = @(Get-DnsServerZoneScope @Target -ErrorAction Stop) }
    catch { if (Test-ScopesUnsupported $_) { return } throw }
    $scopes | Where-Object { $_.ZoneScope -and $_.ZoneScope -ne $Zone } |
        Sort-Object ZoneScope -Unique | ForEach-Object { $_.ZoneScope }
}

function Read-ZoneNavigation($Target) {
    $directory = $Page -in @('ScopeDirectory', 'PolicyDirectory')
    $reverse = $Page -eq 'ReverseZones'
    $zones = Get-DnsServerZone @Target | Where-Object { $directory -or [bool]$_.IsReverseLookupZone -eq $reverse } | Sort-Object ZoneName
    foreach ($entry in $zones) {
        $authoritative = $entry.ZoneType -in @('Primary', 'Secondary')
        $zoneArgs = @{ ZoneName = $entry.ZoneName }
        if ($Target.CimSession) { $zoneArgs.CimSession = $Target.CimSession }
        if ($directory) {
            if (-not $authoritative -or $entry.ZoneName -eq 'TrustAnchors') { continue }
            try {
                if ($Page -eq 'ScopeDirectory') {
                    $Zone = $entry.ZoneName
                    foreach ($scopeName in (Get-ZoneScopes $zoneArgs)) {
                        [pscustomobject]@{ Zone = $entry.ZoneName; Scope = $scopeName; Default = $scopeName -eq $entry.ZoneName; Status = '' }
                    }
                }
                else {
                    $policies = @(Get-DnsServerQueryResolutionPolicy @zoneArgs | Sort-Object ProcessingOrder, Name)
                    if (-not $policies.Count) {
                        [pscustomobject]@{ Zone = $entry.ZoneName; Policy = ''; Enabled = $null; Action = ''; Status = 'No policies' }
                    }
                    foreach ($policy in $policies) {
                        [pscustomobject]@{ Zone = $entry.ZoneName; Policy = $policy.Name; Enabled = $policy.IsEnabled; Action = [string]$policy.Action; Status = '' }
                    }
                }
            }
            catch {
                $row = if ($Page -eq 'ScopeDirectory') { [ordered]@{ Zone = $entry.ZoneName; Scope = ''; Default = $null } }
                    else { [ordered]@{ Zone = $entry.ZoneName; Policy = ''; Enabled = $null; Action = '' } }
                $row.Status = $_.Exception.Message
                [pscustomobject]$row
            }
            continue
        }
        $status = ''
        if ($authoritative -and $entry.ZoneName -ne 'TrustAnchors') {
            try {
                $scopes = @(Get-DnsServerZoneScope @zoneArgs -ErrorAction Stop | ForEach-Object ZoneScope | Where-Object { $_ -and $_ -ne $entry.ZoneName })
                $status = 'Default only'
                if ($scopes.Count) {
                    $active = @(Get-DnsServerQueryResolutionPolicy @zoneArgs | Where-Object {
                        $_.IsEnabled -and $_.Action -eq 'Allow' -and @($_.Content | Where-Object ScopeName -in $scopes).Count
                    })
                    $status = if ($active.Count) { 'Configured' } else { 'Scopes only' }
                }
            }
            catch { $status = if (Test-ScopesUnsupported $_) { 'Scopes not supported' } else { 'Not verified' } }
        }
        [pscustomobject]@{
            Zone = $entry.ZoneName; Type = [string]$entry.ZoneType; 'AD integrated' = [bool]$entry.IsDsIntegrated
            'Split DNS' = $status; Authoritative = $authoritative
            _RecordsWritable = $entry.ZoneType -eq 'Primary' -and -not $entry.IsReadOnly
        }
    }
}

function Read-TrustAnchorDetails($Target) {
    # TrustAnchors is a DNSSEC store. Its trust points are not Zone Scopes.
    $serverArgs = @{}
    if ($Target.CimSession) { $serverArgs.CimSession = $Target.CimSession }
    if ($Target.ComputerName) { $serverArgs.ComputerName = $Target.ComputerName }
    try {
        $points = @(Get-DnsServerTrustPoint @serverArgs -ErrorAction Stop | Sort-Object TrustPointName)
    }
    catch {
        $points = @()
        [pscustomobject]@{ Item = 'Not verified'; Name = $Zone; 'Scope / policy' = ''; Type = 'DNSSEC'; Details = $_.Exception.Message }
    }
    foreach ($point in $points) {
        $name = $point.TrustPointName
        try {
            foreach ($anchor in (Get-DnsServerTrustAnchor @serverArgs -Name $name -ErrorAction Stop)) {
                [pscustomobject]@{
                    Item = 'Trust anchor'; Name = $name; 'Scope / policy' = ''; Type = ([string]$anchor.TrustAnchorType).ToUpperInvariant()
                    Details = Format-DnsValue $anchor
                }
            }
        }
        catch {
            [pscustomobject]@{ Item = 'Not verified'; Name = $name; 'Scope / policy' = ''; Type = 'DNSSEC'; Details = $_.Exception.Message }
        }
    }
    # Some servers also expose ordinary records such as NS in this store.
    try {
        Get-DnsServerResourceRecord @Target -ErrorAction Stop | Where-Object RecordType -notin @('DS', 'DNSKEY') |
            ForEach-Object {
                [pscustomobject]@{
                    Item = 'Record'; Name = $_.HostName; 'Scope / policy' = ''; Type = [string]$_.RecordType
                    Details = "$(Format-DnsValue $_.RecordData) · TTL $($_.TimeToLive)"
                }
            }
    }
    catch {
        [pscustomobject]@{ Item = 'Not verified'; Name = $Zone; 'Scope / policy' = ''; Type = ''; Details = $_.Exception.Message }
    }
}

function Read-ScopedNameDetails($Target) {
    if ($Zone -eq 'TrustAnchors') {
        Read-TrustAnchorDetails $Target
        return
    }
    $fqdn = if ($Scope) { $Scope } else { $Zone }
    $recordScopes = @()
    $queryNames = @($fqdn)
    foreach ($scopeName in (Get-ZoneScopes $Target)) {
        $scopeArgs = @{}
        if ($scopeName -ne $Zone) { $scopeArgs.ZoneScope = $scopeName }
        foreach ($record in (Get-DnsServerResourceRecord @Target @scopeArgs)) {
            $owner = ([string]$record.HostName).TrimEnd('.')
            $name = if ($owner -in @('', '@', $Zone)) { $Zone }
                elseif ($owner.EndsWith(".$Zone", [StringComparison]::OrdinalIgnoreCase)) { $owner }
                else { "$owner.$Zone" }
            if ($name -ne $fqdn) {
                $suffix = ".$fqdn"
                if ($ListFolderContents -ne 'True' -or -not $name.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase) -or
                    $name.Substring(0, $name.Length - $suffix.Length).Contains('.')) { continue }
            }
            if ($scopeName -notin $recordScopes) { $recordScopes += $scopeName }
            if ($name -notin $queryNames) { $queryNames += $name }
            [pscustomobject]@{
                Item = 'Record'; Name = $name; 'Scope / policy' = $scopeName; Type = [string]$record.RecordType
                Details = "$(Format-DnsValue $record.RecordData) · TTL $($record.TimeToLive)"
                _Scope = if ($scopeName -ne $Zone) { $scopeName }; _Owner = $record.HostName
                _Record = Convert-DnsRecordRow $record
            }
        }
    }
    $serverArgs = @{}
    if ($Target.CimSession) { $serverArgs.CimSession = $Target.CimSession }
    foreach ($level in @('Zone', 'Server')) {
        $policyArgs = if ($level -eq 'Zone') { $Target } else { $serverArgs }
        foreach ($policy in (Get-DnsServerQueryResolutionPolicy @policyArgs)) {
            $criteria = @($policy.Criteria | Where-Object CriteriaType -eq 'Fqdn')
            $scopeMatch = $level -eq 'Zone' -and @($policy.Content | Where-Object ScopeName -in $recordScopes).Count -gt 0
            $included = @()
            $excluded = @()
            foreach ($criterion in $criteria) {
                $operator = ''
                foreach ($value in (($criterion.Criteria -join ',') -split '[,;]')) {
                    $part = $value.Trim().TrimEnd('.')
                    if ($part -in @('EQ', 'NE')) { $operator = $part; continue }
                    if ($part) {
                        if ($operator -eq 'EQ') { $included += @($queryNames -like $part) }
                        if ($operator -eq 'NE') { $excluded += @($queryNames -like $part) }
                    }
                }
            }
            if (@($included | Where-Object { $_ -notin $excluded }).Count -or ($scopeMatch -and -not $criteria.Count)) {
                [pscustomobject]@{
                    Item = 'Policy'; Name = $policy.Name; 'Scope / policy' = $level; Type = [string]$policy.Action
                    Details = "Enabled: $($policy.IsEnabled) · $(Format-DnsValue $policy.Criteria) $(Format-DnsValue $policy.Content)"
                    _Scope = $null; _Owner = $null
                }
            }
        }
    }
}

function Convert-DnsRecordRow($Record) {
    $field = $recordFields[[string]$Record.RecordType]
    $value = if ($field) { $Record.RecordData.$field -join [Environment]::NewLine }
    $text = Format-DnsValue $Record.RecordData
    if ([string]$Record.RecordType -eq 'NAPTR' -and $Record.RecordData.Data) {
        try { $value = (ConvertFrom-DnsNaptrData ([string]$Record.RecordData.Data)).Text; $text = $value } catch { }
    }
    [pscustomobject]@{
        Name = $Record.HostName; Type = [string]$Record.RecordType; TTL = [string]$Record.TimeToLive
        Data = $text; RecordValue = [string]$value
        TtlSeconds = [long]$Record.TimeToLive.TotalSeconds; Preference = $Record.RecordData.Preference
        Priority = $Record.RecordData.Priority; Weight = $Record.RecordData.Weight; Port = $Record.RecordData.Port
        SerialNumber = $Record.RecordData.SerialNumber; PrimaryServer = $Record.RecordData.PrimaryServer
        ResponsiblePerson = $Record.RecordData.ResponsiblePerson
        RefreshInterval = $Record.RecordData.RefreshInterval.TotalSeconds; RetryDelay = $Record.RecordData.RetryDelay.TotalSeconds
        ExpireLimit = $Record.RecordData.ExpireLimit.TotalSeconds; MinimumTimeToLive = $Record.RecordData.MinimumTimeToLive.TotalSeconds
        RecordTtl = [long]$Record.TimeToLive.TotalSeconds
    }
}

function Read-PolicyQueryNames($Target) {
    $serverArgs = @{}
    if ($Target.CimSession) { $serverArgs.CimSession = $Target.CimSession }
    foreach ($arguments in @($Target, $serverArgs)) {
        foreach ($policy in (Get-DnsServerQueryResolutionPolicy @arguments | Where-Object IsEnabled)) {
            foreach ($criterion in ($policy.Criteria | Where-Object CriteriaType -eq 'Fqdn')) {
                $operator = ''
                foreach ($value in (($criterion.Criteria -join ',') -split '[,;]')) {
                    $part = $value.Trim().TrimEnd('.')
                    if ($part -in @('EQ', 'NE')) { $operator = $part; continue }
                    if ($operator -eq 'EQ' -and $part -notmatch '[*?\[\]]' -and
                        $part.EndsWith(".$Zone", [StringComparison]::OrdinalIgnoreCase)) {
                        [pscustomobject]@{ Name = $part; Scope = ''; 'Record types' = ''; _Owner = '' }
                    }
                }
            }
        }
    }
}

function Get-ZoneSnapshot($Target, [switch]$IncludeDisplayData, [switch]$DefaultOnly) {
    $sets = @{}
    $names = @()
    $serial = $null
    $scopeNames = if ($DefaultOnly) { $Zone } else { Get-ZoneScopes $Target }
    foreach ($zoneScope in $scopeNames) {
        $scopeArgs = @{}
        if ($zoneScope -ne $Zone) { $scopeArgs.ZoneScope = $zoneScope }
        $records = @(Get-DnsServerResourceRecord @Target @scopeArgs | ForEach-Object {
            $record = $_
            $type = ([string]$record.RecordType).ToUpperInvariant()
            $apex = $record.HostName -in @('@', '.', $Zone)
            $hostKey = if ($apex) { '@' } else { ([string]$record.HostName).ToLowerInvariant() }
            $data = $record.RecordData
            if ($apex -and $type -eq 'NS' -and $data.NameServer) {
                $names += ([string]$data.NameServer).TrimEnd('.')
            }
            if ($type -eq 'SOA' -and $apex -and $zoneScope -eq $Zone) {
                $serial = $data.SerialNumber
            }
            $comparableData = Get-ComparableRecordData $record
            $key = [pscustomobject]@{
                Name = $hostKey
                Type = $type
                TTL = [string]$record.TimeToLive
                Data = $comparableData
            } | ConvertTo-Json -Compress -Depth 6
            [pscustomobject]@{
                Key = $key
                Name = $hostKey
                Type = $type
                TTL = [string]$record.TimeToLive
                Data = if ($IncludeDisplayData) { Format-DnsValue $record.RecordData };
                DataKey = (ConvertTo-Json -InputObject $comparableData -Compress -Depth 6)
            }
        })
        $sets[$zoneScope] = $records
    }
    return @{ Scopes = $sets; NameServers = @($names | Where-Object { $_ } | Sort-Object -Unique); Serial = $serial }
}

function New-ZoneScopeWithRecords($Target, [string]$DestinationName = $Name, [string]$SourceName, $SourceTarget = $Target, [ref]$Created) {
    $sourceArgs = @{}
    if ($SourceName) { $sourceArgs.ZoneScope = $SourceName }
    $source = @(Get-DnsServerResourceRecord @SourceTarget @sourceArgs)
    Add-DnsServerZoneScope @Target -Name $DestinationName
    if ($Created) { $Created.Value = $true }

    $destination = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    try {
        Get-DnsServerResourceRecord @Target -ZoneScope $DestinationName | ForEach-Object {
            $destination[(Get-ScopeCopyKey $_)] = $_
        }
    }
    catch {
        throw "Scope '$DestinationName' was created, but its initial records could not be read. $($_.Exception.Message)"
    }

    $copied = $updated = $alreadyPresent = 0
    $errors = New-Object 'System.Collections.Generic.List[string]'
    foreach ($record in $source) {
        $key = Get-ScopeCopyKey $record
        try {
            if (-not $destination.ContainsKey($key)) {
                Add-DnsServerResourceRecord @Target -ZoneScope $DestinationName -InputObject $record
                $copied++
                continue
            }
            $current = $destination[$key]
            $isSoa = $record.RecordType -eq 'SOA'
            $soaChanged = $isSoa -and ((Get-ComparableRecordData $record | ConvertTo-Json -Compress -Depth 6) -cne
                (Get-ComparableRecordData $current | ConvertTo-Json -Compress -Depth 6))
            if ($record.TimeToLive -eq $current.TimeToLive -and -not $soaChanged) {
                $alreadyPresent++
                continue
            }
            $newRecord = New-Object Microsoft.Management.Infrastructure.CimInstance -ArgumentList $current
            $newRecord.TimeToLive = $record.TimeToLive
            if ($soaChanged) {
                $soa = New-Object Microsoft.Management.Infrastructure.CimInstance -ArgumentList $record.RecordData
                $soa.SerialNumber = $current.RecordData.SerialNumber
                $newRecord.RecordData = $soa
            }
            Set-DnsServerResourceRecord @Target -ZoneScope $DestinationName -OldInputObject $current -NewInputObject $newRecord
            $updated++
        }
        catch {
            $errors.Add(('{0} ({1}): {2}' -f $record.HostName, $record.RecordType, $_.Exception.Message))
        }
    }
    if ($errors.Count) {
        $details = ($errors | Select-Object -First 8) -join [Environment]::NewLine
        throw "Scope '$DestinationName' was created. Copied: $copied. Updated: $updated. Already present: $alreadyPresent. Failed: $($errors.Count).`n$details"
    }
    [pscustomobject]@{ Copied = $copied; Updated = $updated; AlreadyPresent = $alreadyPresent }
}

function Get-ScopeRenameRecordToken($Target, [string]$ScopeName, $Records = @(Get-DnsServerResourceRecord @Target -ZoneScope $ScopeName)) {
    $keys = @($Records | ForEach-Object {
        ConvertTo-Json -InputObject @((Get-ScopeCopyKey $_), [string]$_.TimeToLive, [string]$_.Timestamp,
            (Get-ComparableRecordData $_)) -Depth 8 -Compress
    })
    [array]::Sort($keys, [StringComparer]::Ordinal)
    Get-DeploymentToken $keys
}

function Get-ScopeRenamePlan($Target) {
    if ([string]::IsNullOrWhiteSpace($NewName) -or $NewName -match '[,;\s]' -or $NewName -eq $Name) {
        throw 'Enter a different scope name without spaces, commas or semicolons.'
    }
    if (-not $Zone -or $Name -eq $Zone -or $NewName -eq $Zone) { throw 'The default scope is managed by the zone.' }
    if ((Get-HostedZone $Target).ZoneType -ne 'Primary') { throw 'Zone Scope rename requires a primary zone.' }
    $scopes = @(Get-ZoneScopes $Target)
    $policies = @(Get-DnsServerQueryResolutionPolicy @Target | Where-Object { $_.Content.ScopeName -contains $Name } | Sort-Object Name)
    $existing = $NewName -in $scopes
    if ($Name -notin $scopes) {
        if ($existing -and -not $policies.Count) {
            return @{ Row = [pscustomobject]@{ Server = $Peer; Status = 'Identical'; Details = "Scope '$NewName' exists and no policies reference '$Name'." } }
        }
        throw "Source scope '$Name' does not exist on this server."
    }
    $records = @(Get-DnsServerResourceRecord @Target -ZoneScope $Name)
    $recordToken = Get-ScopeRenameRecordToken $Target $Name -Records $records
    if ($existing -and $recordToken -cne (Get-ScopeRenameRecordToken $Target $NewName)) {
        throw "Scope '$NewName' already exists with different records. Compare the scopes before retrying."
    }
    $policyLines = @(foreach ($policy in $policies) {
        if ($policy.Content.ScopeName -contains $NewName) { throw "Policy '$($policy.Name)' references both scopes. Resolve its weights first." }
        $weights = $policy.Content | Where-Object ScopeName -eq $Name | ForEach-Object { $_.Weight }
        "$($policy.Name): $Name → $NewName (weight $($weights -join ', '))"
    })
    $recordLines = @(foreach ($record in $records) {
        "$($record.HostName)  $($record.RecordType)  $($record.TimeToLive)  $(Format-DnsValue $record.RecordData)"
    })
    $policyState = @(foreach ($policy in $policies) { @($policy.Name, (Get-PolicyValues $policy)) })
    $details = if ($existing) { "Reuse verified scope '$NewName'." } else { "Create scope '$NewName' and copy its records." }
    @{
        Existing = $existing; RecordToken = $recordToken; Policies = $policies
        Row = [pscustomobject]@{
            Server = $Peer; Status = 'Update'; 'Policy count' = $policies.Count
            Details = $details + " Delete '$Name' after verification."
            Differences = (@("Records ($($records.Count))") + $recordLines + @('', "Policies ($($policies.Count))") + $policyLines) -join [Environment]::NewLine
            _Plan = Get-DeploymentToken @($Zone, $Peer, $Name, $NewName, $recordToken, $policyState)
        }
    }
}

function Prepare-ZoneScopeRename($Target, $Plan) {
    if ($Plan.Row.Status -ne 'Update') { throw 'No scope rename is ready for this server.' }
    $updated = 0
    try {
        if (-not $Plan.Existing) { $null = New-ZoneScopeWithRecords $Target -DestinationName $NewName -SourceName $Name }
        $records = $Plan.RecordToken
        if ($records -cne (Get-ScopeRenameRecordToken $Target $Name) -or
            $records -cne (Get-ScopeRenameRecordToken $Target $NewName)) { throw 'The scopes differ from the preview.' }
        foreach ($policy in $Plan.Policies) {
            $original = Get-PolicyValues $policy
            $actual = Get-DnsServerQueryResolutionPolicy @Target -Name $policy.Name
            if (-not $actual -or (Get-DeploymentToken (Get-PolicyValues $actual)) -cne (Get-DeploymentToken $original)) {
                throw "Policy '$($policy.Name)' changed during rename."
            }
            $weights = @($policy.Content | ForEach-Object {
                $scopeName = if ($_.ScopeName -eq $Name) { $NewName } else { $_.ScopeName }
                '{0},{1}' -f $scopeName, $_.Weight
            })
            Set-DnsServerQueryResolutionPolicy @Target -Name $policy.Name -ZoneScope ($weights -join ';') | Out-Null
            $original.Scopes = ($weights | Sort-Object) -join ';'
            $actual = Get-DnsServerQueryResolutionPolicy @Target -Name $policy.Name
            if (-not $actual -or (Get-DeploymentToken (Get-PolicyValues $actual)) -cne (Get-DeploymentToken $original)) {
                throw "Policy '$($policy.Name)' could not be verified."
            }
            $updated++
        }
        if (Get-DnsServerQueryResolutionPolicy @Target | Where-Object { $_.Content.ScopeName -contains $Name }) {
            throw 'A policy still references the old scope.'
        }
        if ($records -cne (Get-ScopeRenameRecordToken $Target $Name) -or
            $records -cne (Get-ScopeRenameRecordToken $Target $NewName)) {
            throw 'Records changed during rename.'
        }
    }
    catch {
        throw "Rename stopped after verifying $updated policy updates. Refresh the zone to check both scopes and policy references. $($_.Exception.Message)"
    }
    $Plan.Row.Status = 'Prepared'
    $Plan.Row.Details = "Scope '$NewName' verified. Policies updated: $updated."
    $Plan.Row._Plan = Get-DeploymentToken @($Zone, $Peer, $Name, $NewName, $records)
    $Plan.Row
}

function Get-HostedZone($Target) {
    $argsForZone = @{ Name = $Zone }
    if ($Target.CimSession) { $argsForZone.CimSession = $Target.CimSession }
    $hostedZone = Get-DnsServerZone @argsForZone
    if (-not $hostedZone) { throw "Zone '$Zone' is not hosted on this server." }
    return $hostedZone
}

function Get-PartitionDn($HostedZone) {
    $dn = [string]$HostedZone.DistinguishedName
    if ($dn -match ',CN=MicrosoftDNS,(?:CN=System,)?((?:DC=[a-z0-9-]+,)*DC=[a-z0-9-]+)$') { return $Matches[1] }
    $partition = ([string]$HostedZone.DirectoryPartitionName).TrimEnd('.')
    if ($partition -match '^[a-z0-9-]+(?:\.[a-z0-9-]+)+$') {
        return (($partition -split '\.' | ForEach-Object { 'DC=' + $_ }) -join ',')
    }
}

function Get-ZoneRole($HostedZone) {
    if ($HostedZone.IsDsIntegrated -and $HostedZone.ZoneType -eq 'Primary') { return 'AD primary' }
    if ($HostedZone.ZoneType -eq 'Primary') { return 'File primary' }
    return [string]$HostedZone.ZoneType
}

function Get-PolicySnapshot($Target, $Snapshot) {
    try {
        $rules = @(Get-DnsServerQueryResolutionPolicy @Target)
        $definitions = @($rules | Sort-Object ProcessingOrder, Name | ForEach-Object {
            [pscustomobject]@{
                Name = $_.Name; Action = [string]$_.Action; Enabled = $_.IsEnabled; Order = $_.ProcessingOrder
                Condition = [string]$_.Condition; AppliesOn = [string]$_.AppliesOn
                Criteria = @(($_.Criteria | ForEach-Object { Format-DnsValue $_ }) | Sort-Object)
                Scopes = @(($_.Content | ForEach-Object { Format-DnsValue $_ }) | Sort-Object)
            } | ConvertTo-Json -Compress -Depth 6
        })
        $active = @($rules | Where-Object {
            $_.IsEnabled -and $_.Action -eq 'ALLOW' -and @($_.Content | Where-Object {
                $_.ScopeName -and $_.ScopeName -ne $Zone -and $Snapshot.Scopes.ContainsKey($_.ScopeName)
            }).Count -gt 0
        })
        $missing = @($rules | Where-Object { $_.IsEnabled -and $_.Action -eq 'ALLOW' } |
            ForEach-Object { $_.Content } | Where-Object {
                $_.ScopeName -and $_.ScopeName -ne $Zone -and -not $Snapshot.Scopes.ContainsKey($_.ScopeName)
            } | ForEach-Object ScopeName | Sort-Object -Unique)
        $splitStatus = if ($missing.Count) { 'Missing policy scope' }
        elseif ($active.Count) { 'Configured' }
        elseif ($Snapshot.Scopes.Count -gt 1) { 'Scopes only' }
        else { 'Default only' }
        return @{
            Status = $splitStatus; Definitions = $definitions -join "`n"; Available = $true; Rules = $rules
            Note = if ($missing.Count) { 'Missing policy scopes: ' + ($missing -join ', ') }
            elseif ($active.Count) { 'Enabled split policies: ' + ($active.Name -join ', ') }
        }
    }
    catch {
        return @{ Status = 'Not verified'; Available = $false; Note = $_.Exception.Message }
    }
}

function Open-PeerSession([string]$Server) {
    if ([uri]::CheckHostName($Server) -ne [UriHostNameType]::Dns) { throw 'The NS target is not a DNS host name.' }
    $connection = @{ ComputerName = $Server; Authentication = 'Kerberos'; OperationTimeoutSec = 15 }
    if ($Credential) { $connection.Credential = $Credential }
    New-CimSession @connection
}

function Export-ZoneBackup($Target) {
    $hosted = Get-HostedZone $Target
    if ($BackupKind -eq 'Zone' -and $hosted.ZoneType -ne 'Primary') { throw 'Select a primary zone to back up.' }
    $scopeData = [ordered]@{}
    if ($BackupKind -eq 'Zone') {
        foreach ($scopeName in (Get-ZoneScopes $Target)) {
            $argsForScope = @{}
            if ($scopeName -ne $Zone) { $argsForScope.ZoneScope = $scopeName }
            $scopeData[$scopeName] = @(Get-DnsServerResourceRecord @Target @argsForScope)
        }
    }
    $policies = @(Get-DnsServerQueryResolutionPolicy @Target)
    $networkNames = @($policies | ForEach-Object { Get-PolicyNetworkReferences $_ } | ForEach-Object Name | Sort-Object -Unique)
    $networkArgs = @{}
    if ($Target.CimSession) { $networkArgs.CimSession = $Target.CimSession }
    $networks = @(Get-DnsServerClientSubnet @networkArgs | Where-Object Name -in $networkNames | ForEach-Object {
        [pscustomobject]@{ Name = $_.Name; IPv4Subnet = @($_.IPv4Subnet | Where-Object { $_ }); IPv6Subnet = @($_.IPv6Subnet | Where-Object { $_ }) }
    })
    $archive = @{
        Format = if ($BackupKind -eq 'Policies') { 'SplitDns.ZonePolicies' } else { 'SplitDns.Zone' }
        Version = 1; Zone = $Zone; Role = Get-ZoneRole $hosted
        CreatedUtc = [datetime]::UtcNow; Scopes = $scopeData; Policies = $policies; Networks = $networks
    }
    Write-BackupArchive $archive
    [pscustomobject]@{ Zone = $Zone; Scopes = $scopeData.Count; Policies = $policies.Count; Networks = $networks.Count }
}

function Write-BackupArchive($Archive, [switch]$NewOnly) {
    $file = [IO.Path]::GetFullPath($BackupPath)
    $staged = Join-Path ([IO.Path]::GetDirectoryName($file)) ('.splitdns-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        Export-Clixml -InputObject $archive -Depth 12 -LiteralPath $staged
        if (-not $NewOnly -and [IO.File]::Exists($file)) { [IO.File]::Replace($staged, $file, [NullString]::Value) }
        else { [IO.File]::Move($staged, $file) }
    }
    finally { if ([IO.File]::Exists($staged)) { [IO.File]::Delete($staged) } }
}

function Invoke-NetworkBackup($Target, $Archive, [string]$FileHash) {
    $networkArgs = @{}
    if ($Target.CimSession) { $networkArgs.CimSession = $Target.CimSession }
    $current = @{}
    foreach ($network in (Get-DnsServerClientSubnet @networkArgs)) { $current[$network.Name] = $network }
    if ($Operation -eq 'Export') {
        $networks = @($current.Values | Sort-Object Name | ForEach-Object {
            [pscustomobject]@{ Name = $_.Name; IPv4Subnet = @($_.IPv4Subnet | Where-Object { $_ }); IPv6Subnet = @($_.IPv6Subnet | Where-Object { $_ }) }
        })
        Write-BackupArchive @{ Format = 'SplitDns.ClientNetworks'; Version = 1; CreatedUtc = [datetime]::UtcNow; Networks = $networks }
        return
    }
    if ($Archive.Networks -isnot [Collections.IList]) { throw 'Invalid client network backup.' }
    $seen = @{}
    $missing = @()
    $conflicts = @()
    $details = @()
    $networkRows = foreach ($network in $Archive.Networks) {
        $name = $network.Name
        $prefixes = Get-NetworkPrefixes $network
        if ($name -isnot [string] -or [string]::IsNullOrWhiteSpace($name) -or $name -match '[\r\n]' -or $seen.ContainsKey($name) -or -not $prefixes) {
            throw 'Invalid client network in the backup.'
        }
        $seen[$name] = $true
        if (-not $current.ContainsKey($name)) {
            $missing += $network
            $details += "+ ${name}: $prefixes"
            [pscustomobject]@{ Network = $name; Current = ''; Backup = $prefixes; Action = 'Add' }
        }
        else {
            $existing = Get-NetworkPrefixes $current[$name]
            if ($existing -ne $prefixes) {
                $conflicts += $name
                $details += "! ${name}: backup $prefixes; current $existing"
                [pscustomobject]@{ Network = $name; Current = $existing; Backup = $prefixes; Action = 'Keep current' }
            }
        }
    }
    $token = Get-DeploymentToken @($FileHash, $details, $conflicts)
    if ($Operation -eq 'Preview') {
        if (-not $details.Count) { $details = @('All networks in the backup already match.') }
        [pscustomobject]@{
            Zone = 'Client networks'; ChangeCount = $missing.Count; ConflictCount = $conflicts.Count; Kind = 'Networks'
            Details = $details -join [Environment]::NewLine; _Plan = $token
        }
        $networkRows
        return
    }
    if (-not $ExpectedPlan -or $ExpectedPlan -cne $token) { throw 'The backup or target changed. Preview again before restoring.' }
    $replacements = @($RestoreNetworkReplacements -split '\n' | Where-Object { $_ } | Sort-Object -Unique)
    foreach ($name in $replacements) {
        if ($name -notin $conflicts) { throw "Network '$name' is not available for replacement. Preview again." }
    }
    $added = 0
    $updated = 0
    foreach ($network in @($missing) + @($Archive.Networks | Where-Object Name -in $replacements)) {
        try {
            $arguments = Get-NetworkPrefixArguments $network
            if ($network.Name -in $replacements) {
                Set-NetworkPrefixes $networkArgs $current[$network.Name] $arguments | Out-Null
                $updated++
            }
            else {
                Add-DnsServerClientSubnet @networkArgs @arguments -Name $network.Name | Out-Null
                $added++
            }
        }
        catch { throw "Added $added and updated $updated networks, then stopped at '$($network.Name)'. $($_.Exception.Message)" }
    }
    [pscustomobject]@{ Zone = 'Client networks'; Added = $added; Updated = $updated; ConflictCount = $conflicts.Count - $updated }
}

function Get-BackupRecordKey($Record) {
    return (Get-ScopeCopyKey $Record) + '|' + [string]$Record.TimeToLive
}

function Get-RecordRepairIndex($Records) {
    $index = @{}
    foreach ($record in $Records) {
        $owner = if ($record.HostName -in @('@', '.', $Zone)) { '@' } else { $record.HostName }
        if (-not $index.ContainsKey($owner)) { $index[$owner] = @{} }
        $index[$owner][[string]$record.RecordType] += @($record)
    }
    $index
}

function Get-RecordRepairPlan($Source, $Destination, [switch]$DefaultOnly, [string]$GuardToken) {
    $peerScopes = if ($DefaultOnly) { @($Zone) } else { @(Get-ZoneScopes $Destination) }
    $sourceScopes = if ($DefaultOnly) { @($Zone) } else { @(Get-ZoneScopes $Source) }
    foreach ($scopeName in ($sourceScopes | Where-Object { $_ -in $peerScopes })) {
        $scopeArgs = @{}
        if ($scopeName -ne $Zone) { $scopeArgs.ZoneScope = $scopeName }
        $sourceIndex = Get-RecordRepairIndex @(Get-DnsServerResourceRecord @Source @scopeArgs)
        $peerIndex = Get-RecordRepairIndex @(Get-DnsServerResourceRecord @Destination @scopeArgs)
        foreach ($owner in ($sourceIndex.Keys | Sort-Object)) {
            $peerOwner = $peerIndex[$owner]
            foreach ($type in ($sourceIndex[$owner].Keys | Sort-Object)) {
                if ($type -in @('SOA', 'RRSIG', 'NSEC', 'NSEC3', 'NSEC3PARAM', 'DNSKEY')) { continue }
                $sourceSet = $sourceIndex[$owner][$type]
                $peerSet = if ($peerOwner) { $peerOwner[$type] }
                $sourceKeys = @($sourceSet | ForEach-Object { Get-ScopeCopyKey $_ })
                foreach ($record in $sourceSet) {
                    $key = Get-ScopeCopyKey $record
                    $matching = @($peerSet | Where-Object { (Get-ScopeCopyKey $_) -ceq $key })
                    $current = $null
                    $action = 'Add'
                    if ($matching.Count -eq 1) {
                        $current = $matching[0]
                        if ($current.TimeToLive -eq $record.TimeToLive) { continue }
                        $action = if (@($peerSet).Count -eq 1 -and $sourceSet.Count -eq 1) { 'Update TTL' } else { 'Review manually' }
                    }
                    elseif ($matching.Count -gt 1) { $action = 'Review manually' }
                    elseif (@($peerSet | Where-Object { (Get-ScopeCopyKey $_) -cnotin $sourceKeys }).Count) {
                        if ($sourceSet.Count -eq 1 -and @($peerSet).Count -eq 1) {
                            $action = 'Update value'
                            $current = @($peerSet)[0]
                        }
                        else { $action = 'Review manually' }
                    }
                    elseif ($peerOwner -and ($peerOwner.ContainsKey('CNAME') -or ($type -eq 'CNAME' -and $peerOwner.Count))) {
                        $action = 'Review manually'
                    }
                    $id = if ($action -ne 'Review manually') {
                        $peerKeys = @($peerSet | ForEach-Object { Get-BackupRecordKey $_ })
                        [array]::Sort($peerKeys, [StringComparer]::Ordinal)
                        Get-DeploymentToken @($Zone, $Peer, $scopeName, $action, (Get-BackupRecordKey $record), $peerKeys, $GuardToken)
                    }
                    $displayCurrent = if ($current) { $current } elseif ($action -eq 'Review manually') { $peerSet }
                    @{
                        SourceRecord = $record; TargetRecord = $current; ScopeArgs = $scopeArgs
                        Row = [pscustomobject]@{
                            Server = $Peer; Scope = $scopeName; Name = $owner; Type = $type; Action = $action; Id = $id
                            Current = (@($displayCurrent | Where-Object { $_ } | ForEach-Object { "$(Format-DnsValue $_.RecordData) (TTL $($_.TimeToLive))" }) -join ' | ')
                            Proposed = "$(Format-DnsValue $record.RecordData) (TTL $($record.TimeToLive))"
                        }
                    }
                }
            }
        }
    }
}

function Get-MoveRecordRepairGuard($SourceZone, $PeerZone) {
    $connected = if ($Computer) { $Computer } else { $env:COMPUTERNAME }
    $contexts = [SplitDns.AdReplication]::ReadDnsMovePartitions($connected, $Credential)
    if ($ExpectedPartition -notin $contexts[0..1] -or -not $SourceZone.IsDsIntegrated -or -not $PeerZone.IsDsIntegrated -or
        (Get-PartitionDn $SourceZone) -ne $ExpectedPartition -or (Get-PartitionDn $PeerZone) -ne $ExpectedPartition) {
        throw 'The AD partition changed or does not match. Refresh before repairing records.'
    }
    $source = if ($contexts[3]) { $contexts[3] } else { $connected }
    $zoneId = ''
    foreach ($serverName in @($source, $Peer)) {
        $states = @([SplitDns.AdReplication]::ReadDnsMoveState($serverName, $Zone, [string[]]$contexts[0..2], $Credential))
        $zoneObjects = @($states | Where-Object ZoneId)
        if (@($states | Where-Object { $_.Error -or @($_.InProgress | Where-Object { $_ }).Count }).Count -or
            $zoneObjects.Count -ne 1 -or $zoneObjects[0].Partition -ne $ExpectedPartition -or
            ($zoneId -and $zoneId -ne $zoneObjects[0].ZoneId)) {
            throw 'The zone move has not been verified on both servers. Refresh before repairing records.'
        }
        $zoneId = $zoneObjects[0].ZoneId
    }
    return "$ExpectedPartition|$zoneId"
}

function Invoke-RecordRepair($Target) {
    if (-not $Zone -or $Peer -notin @(Get-ZoneNsPeers $Target)) { throw 'Choose a current NS for this zone.' }
    if ($Operation -notin @('Preview', 'Apply')) { throw 'Unsupported record repair operation.' }
    $session = Open-PeerSession $Peer
    try {
        $destination = @{ CimSession = $session; ZoneName = $Zone }
        $peerZone = Get-HostedZone $destination
        if ($peerZone.ZoneType -ne 'Primary' -or $peerZone.IsReadOnly) { throw 'Record repair requires a primary zone on the target.' }
        $guardToken = if ($ExpectedPartition) { Get-MoveRecordRepairGuard (Get-HostedZone $Target) $peerZone }
        $plan = @(Get-RecordRepairPlan $Target $destination -DefaultOnly:$peerZone.IsReverseLookupZone -GuardToken $guardToken)
        if ($Operation -eq 'Preview') { $plan | ForEach-Object { $_.Row }; return }
        $ids = @($SelectedRecordChanges -split ',' | Where-Object { $_ })
        $selected = @($plan | Where-Object { $_.Row.Id -and $_.Row.Id -cin $ids })
        if (-not $ids.Count -or $selected.Count -ne $ids.Count) { throw 'Selected records changed. Preview this NS again.' }
        $applied = 0
        foreach ($change in $selected) {
            $scopeArgs = $change.ScopeArgs
            try {
                if ($change.TargetRecord) {
                    $updated = New-Object Microsoft.Management.Infrastructure.CimInstance -ArgumentList $change.TargetRecord
                    $updated.TimeToLive = $change.SourceRecord.TimeToLive
                    if ($change.Row.Action -eq 'Update value') {
                        $updated.RecordData = New-Object Microsoft.Management.Infrastructure.CimInstance -ArgumentList $change.SourceRecord.RecordData
                    }
                    Set-DnsServerResourceRecord @destination @scopeArgs -OldInputObject $change.TargetRecord -NewInputObject $updated | Out-Null
                }
                else { Add-DnsServerResourceRecord @destination @scopeArgs -InputObject $change.SourceRecord | Out-Null }
                $applied++
            }
            catch { throw "Applied $applied changes before stopping at $($change.Row.Scope) / $($change.Row.Name) ($($change.Row.Type)). $($_.Exception.Message)" }
        }
        [pscustomobject]@{ Applied = $applied }
    }
    finally { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue }
}

function Get-BackupRestorePlan($Target, $Archive, [string]$FileHash) {
    $currentZone = Get-HostedZone $Target
    if ($currentZone.ZoneType -ne 'Primary') { throw 'The target must host an existing primary zone with the backup name.' }
    $knownScopes = @(Get-ZoneScopes $Target)
    $availableScopes = @($knownScopes) + @($Archive.Scopes.Keys)
    $networkArgs = @{}
    if ($Target.CimSession) { $networkArgs.CimSession = $Target.CimSession }
    $currentNetworks = @(Get-DnsServerClientSubnet @networkArgs)
    $availableNetworks = @{}
    foreach ($net in $currentNetworks) { $availableNetworks[$net.Name] = $true }
    $changes = New-Object 'System.Collections.Generic.List[object]'
    $conflicts = New-Object 'System.Collections.Generic.List[string]'
    foreach ($net in ($Archive.Networks | Sort-Object Name)) {
        $existing = $currentNetworks | Where-Object Name -eq $net.Name
        if (-not $existing) {
            $changes.Add(@{ Kind = 'Network'; Label = "Client network: $($net.Name)"; Data = $net })
            $availableNetworks[$net.Name] = $true
        }
        elseif ((Get-NetworkPrefixes $existing) -ne (Get-NetworkPrefixes $net)) {
            $conflicts.Add("Client network $($net.Name): CIDR prefixes differ.")
            $availableNetworks[$net.Name] = $false
        }
    }
    foreach ($scopeName in ($Archive.Scopes.Keys | Sort-Object)) {
        $existingRecords = @()
        if ($scopeName -notin $knownScopes) {
            $changes.Add(@{ Kind = 'Scope'; Label = "Zone Scope: $scopeName"; Scope = $scopeName })
        }
        else {
            $argsForScope = @{}
            if ($scopeName -ne $Zone) { $argsForScope.ZoneScope = $scopeName }
            $existingRecords = @(Get-DnsServerResourceRecord @Target @argsForScope)
        }
        $archivedRecords = @($Archive.Scopes[$scopeName] | Where-Object RecordType -ne 'SOA')
        $archivedKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        $existingKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($record in $archivedRecords) { $null = $archivedKeys.Add((Get-BackupRecordKey $record)) }
        foreach ($record in $existingRecords) { $null = $existingKeys.Add((Get-BackupRecordKey $record)) }
        $recordGroups = $existingRecords | Group-Object {
            if ($_.HostName -in @('@', '.', $Zone)) { '@' } else { [string]$_.HostName }
        } -AsHashTable -AsString
        if (-not $recordGroups) { $recordGroups = @{} }
        foreach ($record in $archivedRecords) {
            $key = Get-BackupRecordKey $record
            if ($existingKeys.Contains($key)) { continue }
            $owner = if ($record.HostName -in @('@', '.', $Zone)) { '@' } else { [string]$record.HostName }
            $obstacles = @($recordGroups[$owner] | Where-Object {
                (($_.RecordType -eq $record.RecordType) -and -not $archivedKeys.Contains((Get-BackupRecordKey $_))) -or
                    ($_.RecordType -ne $record.RecordType -and ($_.RecordType -eq 'CNAME' -or $record.RecordType -eq 'CNAME'))
            })
            $label = "$scopeName / $owner $($record.RecordType) $(Format-DnsValue $record.RecordData)"
            if ($obstacles.Count) { $conflicts.Add("Record conflict: $label") }
            else { $changes.Add(@{ Kind = 'Record'; Label = $label; Scope = $scopeName; Data = $record; Key = $key }) }
        }
    }
    $currentPolicies = @(Get-DnsServerQueryResolutionPolicy @Target)
    foreach ($policy in ($Archive.Policies | Sort-Object ProcessingOrder, Name)) {
        $existing = $currentPolicies | Where-Object Name -eq $policy.Name
        $same = $existing -and ((ConvertTo-Json -InputObject (Get-PolicyValues $existing) -Compress) -ceq
            (ConvertTo-Json -InputObject (Get-PolicyValues $policy) -Compress))
        if ($same) { continue }
        if ($existing) { $conflicts.Add("Policy $($policy.Name): existing settings differ."); continue }
        $missingNetworks = @(Get-PolicyNetworkReferences $policy | Where-Object { -not $availableNetworks[$_.Name] } | ForEach-Object Name)
        $missingScopes = @($policy.Content | ForEach-Object ScopeName | Where-Object { $_ -and $_ -notin $availableScopes })
        $orderTaken = @($currentPolicies | Where-Object ProcessingOrder -eq $policy.ProcessingOrder).Count -gt 0
        if ($missingNetworks.Count -or $missingScopes.Count -or $orderTaken) {
            $details = @()
            if ($missingNetworks.Count) { $details += 'unavailable networks ' + ($missingNetworks -join ', ') }
            if ($missingScopes.Count) { $details += 'missing scopes ' + ($missingScopes -join ', ') }
            if ($orderTaken) { $details += 'processing order already in use' }
            $conflicts.Add("Policy $($policy.Name): " + ($details -join '; '))
        }
        else { $changes.Add(@{ Kind = 'Policy'; Label = "Policy: $($policy.Name)"; Data = $policy }) }
    }
    $planText = ConvertTo-Json -InputObject @($FileHash, @($changes | ForEach-Object {
        '{0}|{1}|{2}|{3}' -f $_.Kind, $_.Scope, $_.Label, $_.Key
    }), @($conflicts | Sort-Object -Unique)) -Compress -Depth 5
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $token = [Convert]::ToBase64String($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($planText))) }
    finally { $hash.Dispose() }
    return @{ Changes = $changes; Conflicts = $conflicts; Token = $token }
}

function Invoke-ZoneBackup($Target) {
    if (-not $BackupPath) { throw 'Choose a backup file.' }
    if ($Operation -eq 'Export') {
        if ($BackupKind -eq 'Networks') { Invoke-NetworkBackup $Target }
        else { Export-ZoneBackup $Target }
        return
    }
    if ($Operation -notin @('Preview', 'Apply')) { throw 'Unsupported backup operation.' }
    $fileHash = (Get-FileHash -LiteralPath $BackupPath -Algorithm SHA256).Hash
    $archive = Import-Clixml -LiteralPath $BackupPath
    if ($fileHash -ne (Get-FileHash -LiteralPath $BackupPath -Algorithm SHA256).Hash) { throw 'Backup file changed while it was being read.' }
    if ($archive -is [Collections.IDictionary] -and $archive.Format -ceq 'SplitDns.ClientNetworks' -and $archive.Version -eq 1) {
        Invoke-NetworkBackup $Target $archive $fileHash
        return
    }
    if ($archive -isnot [Collections.IDictionary] -or $archive.Format -cnotin @('SplitDns.Zone', 'SplitDns.ZonePolicies') -or $archive.Version -ne 1 -or
        [string]::IsNullOrWhiteSpace($archive.Zone) -or $archive.Scopes -isnot [Collections.IDictionary] -or
        ($archive.Format -ceq 'SplitDns.Zone' -and $archive.Zone -notin $archive.Scopes.Keys) -or
        ($archive.Format -ceq 'SplitDns.ZonePolicies' -and $archive.Scopes.Count -ne 0)) {
        throw 'Unsupported or invalid Split DNS backup file.'
    }
    foreach ($set in $archive.Scopes.Values) {
        foreach ($record in $set) {
            if ($record -isnot [Microsoft.Management.Infrastructure.CimInstance] -or
                $record.CimSystemProperties.ClassName -ne 'DnsServerResourceRecord') { throw 'Invalid DNS record in the backup.' }
        }
    }
    foreach ($policy in $archive.Policies) {
        if ($policy -isnot [Microsoft.Management.Infrastructure.CimInstance] -or
            $policy.CimSystemProperties.ClassName -ne 'DnsServerPolicy') { throw 'Invalid DNS policy in the backup.' }
    }
    $Zone = [string]$archive.Zone
    $Target.ZoneName = $Zone
    $plan = Get-BackupRestorePlan $Target $archive $fileHash
    if ($Operation -eq 'Preview') {
        $details = @($plan.Changes | Select-Object -First 120 | ForEach-Object { '+ ' + $_.Label })
        if ($plan.Changes.Count -gt 120) { $details += "… and $($plan.Changes.Count - 120) more additions." }
        $details += @($plan.Conflicts | Select-Object -First 120 | ForEach-Object { '! ' + $_ })
        if ($plan.Conflicts.Count -gt 120) { $details += "… and $($plan.Conflicts.Count - 120) more conflicts." }
        [pscustomobject]@{
            Zone = $Zone
            ScopeLabel = if ($archive.Format -ceq 'SplitDns.ZonePolicies') { "$Zone / Zone policies" } else { $Zone }
            ChangeCount = $plan.Changes.Count; ConflictCount = $plan.Conflicts.Count
            Details = $details -join [Environment]::NewLine; _Plan = $plan.Token
        }
        return
    }
    if (-not $ExpectedPlan -or $ExpectedPlan -cne $plan.Token) { throw 'The backup or target changed. Preview again before restoring.' }
    $networkArgs = @{}
    if ($Target.CimSession) { $networkArgs.CimSession = $Target.CimSession }
    $added = 0
    $createdScopeRecords = @{}
    foreach ($change in $plan.Changes) {
        try {
            switch ($change.Kind) {
                'Network' {
                    $prefixes = @{}
                    if ($change.Data.IPv4Subnet.Count) { $prefixes.IPv4Subnet = $change.Data.IPv4Subnet }
                    if ($change.Data.IPv6Subnet.Count) { $prefixes.IPv6Subnet = $change.Data.IPv6Subnet }
                    Add-DnsServerClientSubnet @networkArgs @prefixes -Name $change.Data.Name
                }
                'Scope' {
                    Add-DnsServerZoneScope @Target -Name $change.Scope
                    $createdScopeRecords[$change.Scope] = @(Get-DnsServerResourceRecord @Target -ZoneScope $change.Scope |
                        ForEach-Object { Get-BackupRecordKey $_ })
                }
                'Record' {
                    if ($createdScopeRecords[$change.Scope] -ccontains $change.Key) { continue }
                    $recordArgs = @{}
                    if ($change.Scope -ne $Zone) { $recordArgs.ZoneScope = $change.Scope }
                    Add-DnsServerResourceRecord @Target @recordArgs -InputObject $change.Data
                }
                'Policy' {
                    $creationArgs = Get-ZonePolicyCreationArguments $change.Data
                    Add-DnsServerQueryResolutionPolicy @Target @creationArgs
                    $loaded = Get-DnsServerQueryResolutionPolicy @Target | Where-Object Name -eq $change.Data.Name
                    if ($loaded -and [bool]$loaded.IsEnabled -ne [bool]$change.Data.IsEnabled) {
                        if ($change.Data.IsEnabled) { Enable-DnsServerPolicy @Target -Name $change.Data.Name -Level Zone -Force }
                        else { Disable-DnsServerPolicy @Target -Name $change.Data.Name -Level Zone -Force }
                        $loaded = Get-DnsServerQueryResolutionPolicy @Target | Where-Object Name -eq $change.Data.Name
                    }
                    if ((ConvertTo-Json -InputObject (Get-PolicyValues $loaded) -Compress) -cne
                        (ConvertTo-Json -InputObject (Get-PolicyValues $change.Data) -Compress)) {
                        throw 'DNS accepted the policy, but its settings differ from the backup. Preview the zone again.'
                    }
                }
            }
            $added++
        }
        catch { throw "Restored $added additions, then stopped at '$($change.Label)'. $($_.Exception.Message)" }
    }
    [pscustomobject]@{ Zone = $Zone; Added = $added; ConflictCount = $plan.Conflicts.Count }
}

function Get-SplitSetupPlan($Target) {
    if ($Zone -notmatch '\A(?=.{1,253}\z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z' -or
        $Zone -match '(?:^|\.)(?:in-addr|ip6)\.arpa$') { throw 'Enter a forward DNS zone name such as example.com.' }
    $server = @{}
    if ($Target.CimSession) { $server.CimSession = $Target.CimSession }
    $zone = Get-DnsServerZone @server | Where-Object ZoneName -eq $Zone
    if ($SetupSplit -eq 'False') {
        if ($SetupZoneMode -eq 'Existing' -or $zone) { throw 'Enter an unused name for the new zone.' }
        return @{ Server = $server; Token = Get-DeploymentToken @($Computer, $Zone, $SetupZoneMode, $SetupSplit) }
    }
    if ($Scope -notmatch '\A[a-z0-9][a-z0-9_.-]{0,62}\z' -or $Scope -eq $Zone) { throw 'Enter a valid custom scope name.' }
    if ([string]::IsNullOrWhiteSpace($Name) -or $Name -match '[\r\n]' -or
        [string]::IsNullOrWhiteSpace($ClientSubnet) -or $ClientSubnet -match '[,;\r\n]') { throw 'Enter valid policy and client network names.' }
    $policies = @()
    $records = @()
    if ($SetupZoneMode -eq 'Existing') {
        if (-not $zone -or $zone.ZoneType -ne 'Primary' -or $zone.IsReverseLookupZone) {
            throw 'Select an existing primary forward lookup zone.'
        }
        if ($Scope -in @(Get-ZoneScopes $Target)) { throw "Zone Scope '$Scope' already exists." }
        $policies = @(Get-DnsServerQueryResolutionPolicy @Target | Sort-Object ProcessingOrder, Name)
        if (@($policies | Where-Object {
                    $_.IsEnabled -and $_.Action -eq 'Allow' -and @($_.Content | Where-Object { $_.ScopeName -and $_.ScopeName -ne $Zone }).Count
                }).Count) {
            throw 'Split DNS is already configured for this zone. Use zone policies or NS diagnostics.'
        }
        if ($Name -in $policies.Name) { throw "Policy '$Name' already exists." }
        if ($CopyDefaultRecords -eq 'True' -or $SetupHost) {
            $records = @(Get-DnsServerResourceRecord @Target)
        }
    }
    elseif ($zone) { throw "Zone '$Zone' already exists. Use the existing-zone option." }
    $network = Get-DnsServerClientSubnet @server | Where-Object Name -eq $ClientSubnet
    $prefixes = @{}
    if ($SetupCreateNetwork -eq 'True') {
        if ($network) { throw "Client network '$ClientSubnet' already exists." }
        $prefixes = Read-ClientNetworkPrefixes $IPv4Prefixes $IPv6Prefixes
    }
    elseif (-not $network) { throw 'Select an existing client network.' }
    $testAddresses = @()
    if ($SetupHost -or $SetupDefaultAddress -or $SetupScopeAddress) {
        if ($SetupHost -notmatch '\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z' -or
            @($records | Where-Object { $_.HostName -in @($SetupHost, "$SetupHost.$Zone") }).Count) {
            throw 'Enter an unused single-label test record name.'
        }
        foreach ($inputAddress in @($SetupDefaultAddress, $SetupScopeAddress)) {
            $address = $null
            if (-not [Net.IPAddress]::TryParse($inputAddress, [ref]$address)) { throw 'Enter both test IP addresses.' }
            $testAddresses += $address
        }
        if ($testAddresses[0].Equals($testAddresses[1])) { throw 'Enter different IP addresses for the two views.' }
    }
    if ($SetupEnable -eq 'True' -and -not $testAddresses.Count -and
        ($CopyDefaultRecords -ne 'True' -or -not @($records | Where-Object RecordType -notin @('SOA','NS')).Count)) {
        throw 'Keep the policy disabled until the custom scope has records, or add a test record.'
    }
    $recordState = @($records | ForEach-Object { Get-BackupRecordKey $_ })
    [array]::Sort($recordState, [StringComparer]::Ordinal)
    $state = @(foreach ($policy in $policies) { @($policy.Name, (Get-PolicyValues $policy)) })
    $cidrs = if ($network) { Get-NetworkPrefixes $network } else { (@($prefixes.IPv4Subnet) + @($prefixes.IPv6Subnet) | Where-Object { $_ }) -join ', ' }
    @{
        Server = $server; Prefixes = $prefixes; Addresses = $testAddresses; ExistingPolicies = $policies.Count; Cidrs = $cidrs
        Token = Get-DeploymentToken @($Computer, $Zone, $Scope, $Name, $ClientSubnet, $SetupZoneMode, $SetupEnable,
            $SetupCreateNetwork, $CopyDefaultRecords, $SetupHost, $SetupDefaultAddress, $SetupScopeAddress, $cidrs, $state, $recordState)
    }
}

function Read-SplitSetupAnswers($Target) {
    $query = ([string]$SetupCheckName).Trim().TrimEnd('.')
    if (-not $query -or $query -eq '@') { $query = $Zone }
    elseif ($query -ne $Zone -and -not $query.EndsWith(".$Zone", [StringComparison]::OrdinalIgnoreCase)) {
        if ($query.Contains('.')) { throw 'Enter a DNS name inside this zone, or a single relative label.' }
        $query = "$query.$Zone"
    }
    $rules = @(Get-DnsServerQueryResolutionPolicy @Target)
    $policy = $rules | Where-Object Name -eq $Name
    if (-not $policy -or $Scope -notin $policy.Content.ScopeName) { throw 'The configured policy or its custom scope could not be found.' }
    $matchesTestName = -not $SetupHost -or $query -eq "$SetupHost.$Zone"
    $custom = $policy.IsEnabled -and $matchesTestName
    $answers = @{}
    foreach ($scopeName in @($Zone, $Scope)) {
        $arguments = @{}
        if ($scopeName -ne $Zone) { $arguments.ZoneScope = $scopeName }
        $records = @(Get-DnsServerResourceRecord @Target @arguments | Where-Object {
            $owner = ([string]$_.HostName).TrimEnd('.')
            $fqdn = if ($owner -in @('', '@', $Zone)) { $Zone }
                elseif ($owner.EndsWith(".$Zone", [StringComparison]::OrdinalIgnoreCase)) { $owner }
                else { "$owner.$Zone" }
            $fqdn -eq $query -and $_.RecordType -notin @('SOA', 'NS', 'RRSIG', 'NSEC', 'NSEC3', 'DNSKEY')
        })
        $answers[$scopeName] = ($records | ForEach-Object { "$($_.RecordType)  $(Format-DnsValue $_.RecordData)" }) -join [Environment]::NewLine
    }
    [pscustomobject]@{
        Query = $query; Standard = $answers[$Zone]; Custom = $answers[$Scope]
        SelectedScope = if ($custom) { $Scope } else { $Zone }
        Enabled = [bool]$policy.IsEnabled; MatchesTestName = [bool]$matchesTestName
        EarlierPolicies = @($rules | Where-Object { $_.IsEnabled -and $_.ProcessingOrder -lt $policy.ProcessingOrder }).Count
    }
}

function Invoke-SplitSetup($Target) {
    if ($Operation -eq 'Verify') { Read-SplitSetupAnswers $Target; return }
    if ($Operation -eq 'Remove') {
        if (-not $Zone -or $Name -cne $Zone) { throw 'Confirm the exact zone name before deleting it.' }
        $null = Get-HostedZone $Target
        $serverArgs = @{}
        if ($Target.CimSession) { $serverArgs.CimSession = $Target.CimSession }
        Remove-DnsServerZone @serverArgs -Name $Zone -Force | Out-Null
        return
    }
    if ($Operation -notin @('Preview', 'Apply')) { throw 'Unsupported Split DNS setup operation.' }
    $plan = Get-SplitSetupPlan $Target
    if ($Operation -eq 'Preview') {
        [pscustomobject]@{ _Plan = $plan.Token; Cidrs = $plan.Cidrs; ExistingPolicies = $plan.ExistingPolicies }
        return
    }
    if (-not $ExpectedPlan -or $ExpectedPlan -cne $plan.Token) { throw 'The configuration changed. Preview again.' }
    $server = $plan.Server
    $completed = @()
    try {
        if ($SetupZoneMode -eq 'AD') {
            Add-DnsServerPrimaryZone @server -Name $Zone -ReplicationScope Domain -DynamicUpdate None | Out-Null
            $completed += $Zone
        }
        elseif ($SetupZoneMode -eq 'File') {
            Add-DnsServerPrimaryZone @server -Name $Zone -ZoneFile "$Zone.dns" -DynamicUpdate None | Out-Null
            $completed += $Zone
        }
        if ($SetupSplit -eq 'False') {
            $null = Get-HostedZone $Target
            [pscustomobject]@{ Zone = $Zone }
            return
        }
        if ($CopyDefaultRecords -eq 'True' -and $SetupZoneMode -eq 'Existing') {
            $null = New-ZoneScopeWithRecords $Target -DestinationName $Scope
        }
        else { Add-DnsServerZoneScope @Target -Name $Scope | Out-Null }
        $completed += $Scope
        if ($SetupCreateNetwork -eq 'True') {
            $prefixArgs = $plan.Prefixes
            Add-DnsServerClientSubnet @server @prefixArgs -Name $ClientSubnet | Out-Null
            $completed += $ClientSubnet
        }
        if ($plan.Addresses.Count) {
            for ($index = 0; $index -lt 2; $index++) {
                $address = $plan.Addresses[$index]
                $recordArgs = if ($address.AddressFamily -eq 'InterNetwork') { @{ A = $true; IPv4Address = $address } }
                    else { @{ AAAA = $true; IPv6Address = $address } }
                if ($index -eq 1) { $recordArgs.ZoneScope = $Scope }
                Add-DnsServerResourceRecord @Target @recordArgs -Name $SetupHost -TimeToLive ([timespan]::FromMinutes(5)) | Out-Null
            }
            $completed += $SetupHost
        }
        $policyArgs = @{ Name = $Name; Action = 'Allow'; ClientSubnet = "EQ,$ClientSubnet"; ZoneScope = "$Scope,1"; Disable = $true }
        if ($SetupHost) { $policyArgs.Fqdn = "EQ,$SetupHost.$Zone" }
        Add-DnsServerQueryResolutionPolicy @Target @policyArgs | Out-Null
        $completed += $Name
        if ($SetupEnable -eq 'True') { Enable-DnsServerPolicy @Target -Name $Name -Level Zone -Force | Out-Null }
        $policy = Get-DnsServerQueryResolutionPolicy @Target -Name $Name
        if (-not $policy -or [bool]$policy.IsEnabled -ne ($SetupEnable -eq 'True') -or $Scope -notin $policy.Content.ScopeName) {
            throw 'The resulting policy could not be verified.'
        }
        [pscustomobject]@{ Zone = $Zone; Policy = $Name; Enabled = [bool]$policy.IsEnabled }
    }
    catch { throw "Split DNS setup stopped. Completed: $($completed -join ', '). $($_.Exception.Message)" }
}

# BEGIN DNS MODULES
. (Join-Path $PSScriptRoot 'DnsCommon.ps1')
. (Join-Path $PSScriptRoot 'DnsPolicies.ps1')
. (Join-Path $PSScriptRoot 'DnsReplication.ps1')
. (Join-Path $PSScriptRoot 'DnsZoneProperties.ps1')
. (Join-Path $PSScriptRoot 'DnsAudit.ps1')
. (Join-Path $PSScriptRoot 'DnsSec.ps1')
. (Join-Path $PSScriptRoot 'DnsTransfer.ps1')
. (Join-Path $PSScriptRoot 'DnsJournal.ps1')
. (Join-Path $PSScriptRoot 'DnsReplace.ps1')
. (Join-Path $PSScriptRoot 'DnsMaintenance.ps1')
. (Join-Path $PSScriptRoot 'DnsDcCleanup.ps1')
. (Join-Path $PSScriptRoot 'DnsAdMetadata.ps1')
# END DNS MODULES
function Invoke-DnsOperation($target) {
    if ($Page -eq 'DnsMaintenance') { Invoke-DnsMaintenance $target; return }
    if ($Page -eq 'ConditionalForwarders') { Invoke-ConditionalForwarders $target; return }
    if ($Page -eq 'DnsAudit') { Invoke-DnsAudit $target | ForEach-Object { Add-AuditPresentation $_ }; return }
    if ($Page -eq 'DnsSec') { Invoke-DnsSec $target; return }
    if ($Page -eq 'TransferPolicies') { Invoke-TransferPolicies $target; return }
    if ($Page -eq 'Journal') { Invoke-Journal $target; return }
    if ($Page -eq 'ReplaceWizard') { Invoke-ReplaceWizard $target; return }
    if ($Page -eq 'DnsMoveCheck') { Invoke-DnsZoneMoveCheck $target; return }
    if ($Page -eq 'ZoneProperties') { Invoke-ZoneProperties $target; return }
    if ($Page -eq 'SplitSetup') { Invoke-SplitSetup $target; return }
    if ($Page -eq 'RecordRepair') { Invoke-RecordRepair $target; return }
    if ($Page -eq 'ScopeDeployment') {
        if ($Operation -eq 'Read') {
            Get-ZoneNsPeers $target | ForEach-Object { [pscustomobject]@{ Server = $_ } }
            return
        }
        if ($Operation -notin @('Preview', 'Prepare', 'Apply')) { throw 'Unsupported scope deployment operation.' }
        $destination = $target
        $peerSession = $null
        try {
            if ($Peer) {
                if ($Peer -notin @(Get-ZoneNsPeers $target)) { throw 'Choose a server from the current zone apex NS records.' }
                $peerSession = Open-PeerSession $Peer
                $destination = @{ CimSession = $peerSession; ZoneName = $Zone }
            }
            if ($Operation -eq 'Apply') {
                $scopes = @(Get-ZoneScopes $destination)
                if (-not $ExpectedPlan -or $NewName -notin $scopes -or $Name -eq $Zone -or $Name -eq $NewName -or
                    (Get-DnsServerQueryResolutionPolicy @destination | Where-Object { $_.Content.ScopeName -contains $Name })) {
                    throw 'The prepared records or policy references changed. Preview again.'
                }
                $recordToken = Get-ScopeRenameRecordToken $destination $NewName
                if ($ExpectedPlan -cne (Get-DeploymentToken @($Zone, $Peer, $Name, $NewName, $recordToken))) {
                    throw 'Destination records changed after preparation.'
                }
                if ($Name -in $scopes) {
                    if ($recordToken -cne (Get-ScopeRenameRecordToken $destination $Name)) { throw 'Source records changed after preparation.' }
                    Remove-DnsServerZoneScope @destination -Name $Name -Force
                }
                [pscustomobject]@{ Server = $Peer; Status = 'Applied'; Details = "Scope '$NewName' verified. Scope '$Name' is absent." }
                return
            }
            $plan = Get-ScopeRenamePlan $destination
            if ($Operation -eq 'Preview') { $plan.Row; return }
            if ($plan.Row.Status -eq 'Identical' -or -not $ExpectedPlan -or $ExpectedPlan -cne $plan.Row._Plan) {
                throw 'The target changed since preview. Preview again.'
            }
            Prepare-ZoneScopeRename $destination $plan
        }
        finally {
            if ($peerSession) { Remove-CimSession -CimSession $peerSession -ErrorAction SilentlyContinue }
        }
        return
    }
    if ($Page -eq 'NetworkDeployment') {
        Invoke-NetworkDeployment $target
        return
    }
    if ($Page -eq 'Backup') {
        Invoke-ZoneBackup $target
        return
    }
    if ($Page -eq 'PolicyDeployment') {
        Invoke-PolicyDeployment $target
        return
    }
    if ($Operation -ne 'Read') {
        if ([string]::IsNullOrWhiteSpace($Name)) { throw 'Enter a name.' }

        switch ($Page) {
            'Replication' {
                if ($Operation -ne 'Sync') { throw 'Unsupported DNS replication operation.' }
                Start-SelectedZoneSync $target
            }
            'ClientSubnets' {
                if ($Name -match '[,;]') { throw 'A client network name cannot contain commas or semicolons.' }
                if ($Operation -eq 'Remove') {
                    Remove-DnsServerClientSubnet @target -Name $Name -Force
                    return
                }
                if ($Operation -notin @('Add', 'Edit', 'Rename')) { throw 'Unsupported client subnet operation.' }
                $prefixes = Read-ClientNetworkPrefixes $IPv4Prefixes $IPv6Prefixes
                if ($Operation -eq 'Rename') { Rename-ClientNetwork $target $prefixes; return }
                if ($Operation -eq 'Add') {
                    Add-DnsServerClientSubnet @target @prefixes -Name $Name
                    return
                }
                $current = Get-DnsServerClientSubnet @target -Name $Name
                if (-not $current) { throw "Client network '$Name' no longer exists." }
                Set-NetworkPrefixes $target $current $prefixes
            }
            'Scopes' {
                if (-not $Zone -or $Name -eq $Zone) { throw 'The default scope is managed by the zone.' }
                if ($Operation -eq 'Add') {
                    if ($CopyDefaultRecords -eq 'True') { New-ZoneScopeWithRecords $target }
                    else { Add-DnsServerZoneScope @target -Name $Name }
                }
                elseif ($Operation -eq 'Remove') {
                    $references = Get-DnsServerQueryResolutionPolicy @target |
                        Where-Object { $_.Content.ScopeName -contains $Name }
                    if ($references) {
                        throw ('Change or remove the policies that use this scope first: ' + ($references.Name -join ', '))
                    }
                    Remove-DnsServerZoneScope @target -Name $Name -Force
                }
                else { throw 'Unsupported zone scope operation.' }
            }
            'Records' {
                if (-not $Zone) { throw 'Select a zone scope.' }
                if ($Scope) { $target.ZoneScope = $Scope }
                $type = $RecordType.ToUpperInvariant()
                if ($type -eq 'SOA') {
                    if ($Operation -ne 'Edit') { throw 'SOA records can only be changed.' }
                    $hosted = Get-HostedZone $target
                    if ($hosted.ZoneType -ne 'Primary' -or $hosted.IsReadOnly) { throw 'Select a writable primary zone to edit SOA.' }
                    Set-SelectedSoaRecord $target $Name (ConvertFrom-Json -InputObject $ZoneSettings)
                    return
                }
                if ($type -eq 'NAPTR') {
                    # dnscmd adds and removes NAPTR in the default scope only; the module only reads it.
                    if ($Scope -and $Scope -ne $Zone) { throw 'NAPTR records can be changed only in the default zone scope.' }
                    $node = if ($Name -in @('', '@', '.', $Zone)) { '@' } else { $Name }
                    $seconds = 0
                    if ($Operation -in @('Add', 'Edit')) {
                        $fields = ConvertTo-DnsNaptrFields $RecordValue
                        if (-not [int]::TryParse($TtlSeconds, [ref]$seconds) -or $seconds -lt 0) { throw 'Enter TTL as a nonnegative number of seconds.' }
                    }
                    if ($Operation -eq 'Add') { Invoke-DnsNaptrAdd $Zone $node $seconds $fields; return }
                    if ($Operation -notin @('Edit', 'Remove')) { throw 'Unsupported DNS record operation.' }
                    $matches = @(Get-DnsServerResourceRecord @target -Name $Name -Node | Where-Object {
                        [string]$_.RecordType -eq 'NAPTR' -and ($OriginalData -ceq (Format-DnsValue $_.RecordData) -or
                            $OriginalData -ceq $(try { (ConvertFrom-DnsNaptrData ([string]$_.RecordData.Data)).Text } catch { '' }))
                    })
                    if ($matches.Count -ne 1) { throw 'The selected record changed or is ambiguous. Refresh and select it again.' }
                    $current = $matches[0]
                    Invoke-DnsNaptrRemove $Zone $node (ConvertFrom-DnsNaptrData ([string]$current.RecordData.Data))
                    if ($Operation -eq 'Edit') {
                        try { Invoke-DnsNaptrAdd $Zone $node $seconds $fields }
                        catch {
                            $message = $_.Exception.Message
                            Invoke-DnsNaptrAdd $Zone $node ([int]$current.TimeToLive.TotalSeconds) (ConvertFrom-DnsNaptrData ([string]$current.RecordData.Data))
                            throw "The new NAPTR was refused, the old one was put back: $message"
                        }
                    }
                    return
                }
                if ($Operation -in @('Add', 'Edit')) {
                    if (-not $recordFields.ContainsKey($type)) { throw 'Select a supported DNS record type.' }
                    if ($type -ne 'TXT' -and [string]::IsNullOrWhiteSpace($RecordValue)) { throw 'Enter an address or target.' }
                    if ($type -in @('A', 'AAAA')) {
                        $address = $null
                        $family = if ($type -eq 'A') { 'InterNetwork' } else { 'InterNetworkV6' }
                        if (-not [ipaddress]::TryParse($RecordValue, [ref]$address) -or $address.AddressFamily -ne $family) {
                            throw "Enter an address of the correct family for $type."
                        }
                        $RecordValue = [string]$address
                    }
                    elseif ($type -in @('CNAME', 'DNAME', 'PTR', 'MX', 'SRV', 'NS')) {
                        $RecordValue = $RecordValue.TrimEnd('.') + '.'
                    }
                    $data = @{}
                    $data[$recordFields[$type]] = $RecordValue
                    $numbers = switch ($type) {
                        'MX' { @{ Preference = $Preference } }
                        'SRV' { @{ Priority = $Priority; Weight = $Weight; Port = $Port } }
                        default { @{} }
                    }
                    foreach ($field in $numbers.Keys) {
                        $number = [uint16]0
                        if (-not [uint16]::TryParse($numbers[$field], [ref]$number)) {
                            throw "$field must be an integer from 0 to 65535."
                        }
                        $data[$field] = $number
                    }
                    $seconds = 0
                    if (-not [int]::TryParse($TtlSeconds, [ref]$seconds) -or $seconds -lt 0) {
                        throw 'Enter TTL as a nonnegative number of seconds.'
                    }
                }
                if ($Operation -eq 'Add') {
                    if ($Name -eq '@') { $Name = '.' }
                    $recordArgs = @{ Name = $Name; TimeToLive = [timespan]::FromSeconds($seconds) }
                    $recordArgs[$type] = $true
                    if ($type -eq 'A' -and $CreatePtr -eq 'True') { $recordArgs.CreatePtr = $true }
                    Add-DnsServerResourceRecord @target @recordArgs @data
                }
                elseif ($Operation -in @('Edit', 'Remove')) {
                    $matches = @(Get-DnsServerResourceRecord @target -Name $Name -Node |
                        Where-Object {
                            ($_.HostName -eq $Name -or ($_.HostName -in @('@','.', $Zone) -and $Name -in @('@','.', $Zone))) -and $_.RecordType -eq $type -and
                                (Format-DnsValue $_.RecordData) -ceq $OriginalData
                        })
                    if ($matches.Count -ne 1) { throw 'The selected record changed or is ambiguous. Refresh and select it again.' }
                    $current = $matches[0]
                    if ($Operation -eq 'Remove') {
                        Remove-DnsServerResourceRecord @target -InputObject $current -Force
                    }
                    else {
                        $updated = New-Object Microsoft.Management.Infrastructure.CimInstance -ArgumentList $current
                        $updated.RecordData = New-Object Microsoft.Management.Infrastructure.CimInstance -ArgumentList $current.RecordData
                        foreach ($field in $data.Keys) {
                            $property = $updated.RecordData.CimInstanceProperties[$field]
                            $property.Value = if ($property.CimType -eq 'StringArray') {
                                ,([string[]]($data[$field] -split '\r?\n'))
                            }
                            else { $data[$field] }
                        }
                        $updated.TimeToLive = [timespan]::FromSeconds($seconds)
                        Set-DnsServerResourceRecord @target -OldInputObject $current -NewInputObject $updated
                    }
                }
                else { throw 'Unsupported DNS record operation.' }
            }
            'Policies' {
                if ($Operation -in @('Add', 'Edit')) {
                    $policyArgs = @{}
                    $criteria = @{
                        ClientSubnet = $ClientSubnet; ServerInterfaceIP = $ServerInterfaceIP; Fqdn = $Fqdn
                        QType = $QType; TransportProtocol = $TransportProtocol; InternetProtocol = $InternetProtocol
                        ECS = $Ecs; TimeOfDay = $TimeOfDay
                    }
                    foreach ($entry in $criteria.GetEnumerator()) {
                        if ($entry.Value) { $policyArgs[$entry.Key] = $entry.Value }
                    }
                    $hasCriterion = $policyArgs.Count -gt 0
                    if ($Zone -and $PolicyScopes) { $policyArgs.ZoneScope = $PolicyScopes }
                    if (-not $Zone -and $RecursionScope) { $policyArgs.RecursionScope = $RecursionScope }
                    if ($PolicyCondition) {
                        if ($PolicyCondition -notin @('AND', 'OR')) { throw 'Condition must be AND or OR.' }
                        $policyArgs.Condition = $PolicyCondition
                    }
                    if ($ProcessingOrder) {
                        $order = [uint32]0
                        if (-not [uint32]::TryParse($ProcessingOrder, [ref]$order) -or $order -eq 0) {
                            throw 'Processing order must be a positive integer.'
                        }
                        $policyArgs.ProcessingOrder = $order
                    }
                    if ($Operation -eq 'Add') {
                        if ($PolicyAction -notin @('ALLOW', 'DENY', 'IGNORE')) { throw 'Choose ALLOW, DENY or IGNORE.' }
                        if (-not $hasCriterion) { throw 'Enter at least one criterion.' }
                        if (-not $Zone -and $PolicyAppliesOn -eq 'Recursion') { $policyArgs.ApplyOnRecursion = $true }
                        if ($PolicyAction -eq 'ALLOW') {
                            if ($Zone -and -not $PolicyScopes) { throw 'Enter a zone scope with its weight.' }
                            if (-not $Zone -and (-not $policyArgs.ApplyOnRecursion -or -not $RecursionScope)) {
                                throw 'Server-level ALLOW requires recursion and a recursion scope.'
                            }
                        }
                        Add-DnsServerQueryResolutionPolicy @target @policyArgs -Name $Name -Action $PolicyAction -Disable
                    }
                    else {
                        if ($policyArgs.Count -eq 0) { throw 'Enter at least one setting to update.' }
                        Set-DnsServerQueryResolutionPolicy @target @policyArgs -Name $Name
                    }
                }
                elseif ($Operation -eq 'Remove') { Remove-DnsServerQueryResolutionPolicy @target -Name $Name -Force }
                elseif ($Operation -in @('Enable', 'Disable')) {
                    $level = if ($Zone) { 'Zone' } else { 'Server' }
                    if ($Operation -eq 'Enable') { Enable-DnsServerPolicy @target -Name $Name -Level $level -Force }
                    else { Disable-DnsServerPolicy @target -Name $Name -Level $level -Force }
                }
                else { throw 'Unsupported DNS policy operation.' }
            }
            default { throw 'Select a scope, DNS record or policy to manage.' }
        }
        return
    }

    switch ($Page) {
        'ZoneNetworks' {
            Read-ZoneNetworks $target
        }
        'NetworkPolicies' {
            Read-NetworkPolicies $target
        }
        'RecursionScopes' {
            Get-DnsServerRecursionScope @target | Sort-Object Name | ForEach-Object {
                [pscustomobject]@{ Name = $_.Name }
            }
        }
        'ServerInterfaces' {
            $settings = Get-DnsServerSetting @target -All
            $addresses = @($settings.ListeningIPAddress | Where-Object { $_ })
            if (-not $addresses.Count -or '0.0.0.0' -in $addresses -or '::' -in $addresses) {
                $addresses = @($settings.AllIPAddress | Where-Object { $_ })
            }
            $addresses | ForEach-Object { [string]$_ } | Sort-Object -Unique | ForEach-Object {
                [pscustomobject]@{ Name = $_ }
            }
        }
        'QueryTypes' {
            $typeParameter = (Get-Command Get-DnsServerResourceRecord).Parameters['RRType']
            $values = @($typeParameter.Attributes | Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] } |
                ForEach-Object { $_.ValidValues })
            (@('ANY', 'A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT') + $values) |
                ForEach-Object { $_.ToUpperInvariant() } | Sort-Object -Unique | ForEach-Object {
                    [pscustomobject]@{ Name = $_ }
                }
        }
        'ClientSubnets' {
            Get-DnsServerClientSubnet @target | Sort-Object Name | ForEach-Object {
                [pscustomobject]@{
                    Name = $_.Name
                    IPv4 = $_.IPv4Subnet -join ', '
                    IPv6 = $_.IPv6Subnet -join ', '
                }
            }
        }
        { $_ -in @('ForwardZones', 'ReverseZones', 'ScopeDirectory', 'PolicyDirectory') } {
            Read-ZoneNavigation $target
        }
        'Scopes' {
            Get-ZoneScopes $target | ForEach-Object { [pscustomobject]@{ Scope = $_; Default = $_ -eq $Zone } }
        }
        'ScopedNames' {
            foreach ($scopeName in (Get-ZoneScopes $target | Where-Object { $_ -ne $Zone -or $IncludeDefaultNames -eq 'True' })) {
                $scopeArgs = @{}
                if ($scopeName -ne $Zone) { $scopeArgs.ZoneScope = $scopeName }
                Get-DnsServerResourceRecord @target @scopeArgs |
                    Where-Object { $_.HostName -and $_.HostName -notin @('@', '.', $Zone) } |
                    Group-Object HostName | Sort-Object Name | ForEach-Object {
                        $owner = $_.Name.TrimEnd('.')
                        $fqdn = if ($owner.EndsWith(".$Zone", [StringComparison]::OrdinalIgnoreCase)) { $owner }
                            else { "$owner.$Zone" }
                        [pscustomobject]@{
                            Name = $fqdn; Scope = $scopeName
                            'Record types' = ($_.Group.RecordType | Sort-Object -Unique) -join ', '
                            _Owner = $_.Name
                        }
                    }
            }
            Read-PolicyQueryNames $target
        }
        'ScopedNameDetails' {
            Read-ScopedNameDetails $target
        }
        'Replication' {
            Compare-ZoneOnNameServers $target
        }
        'ReplicationDetails' {
            Read-ZoneReplicationDetails $target
        }
        'ReplicationNetworks' {
            Read-ZoneReplicationNetworks $target
        }
        'Records' {
            if ($Scope) { $target.ZoneScope = $Scope }
            Get-DnsServerResourceRecord @target | Sort-Object HostName, RecordType | ForEach-Object { Convert-DnsRecordRow $_ }
        }
        'Policies' {
            Get-DnsServerQueryResolutionPolicy @target | Sort-Object ProcessingOrder | ForEach-Object {
                $policy = $_
                $settings = @{}
                foreach ($criterion in $policy.Criteria) {
                    if ($null -eq $criterion -or -not $criterion.CriteriaType) { continue }
                    $key = [string]$criterion.CriteriaType
                    if ($key -eq 'ServerInterface') { $key = 'ServerInterfaceIP' }
                    $settings[$key] = $criterion.Criteria -join ';'
                }
                if ($Zone) {
                    $settings.PolicyScopes = ($policy.Content | Where-Object ScopeName |
                        ForEach-Object { '{0},{1}' -f $_.ScopeName, $_.Weight }) -join ';'
                }
                elseif ($policy.AppliesOn -eq 'Recursion') {
                    $settings.RecursionScope = ($policy.Content | Select-Object -First 1).ScopeName
                }
                [pscustomobject]@{
                    Name = $_.Name
                    Order = $_.ProcessingOrder
                    Enabled = $_.IsEnabled
                    Action = [string]$_.Action
                    'Applies on' = [string]$_.AppliesOn
                    Condition = [string]$_.Condition
                    Criteria = Format-DnsValue $_.Criteria
                    'Scopes and weights' = Format-DnsValue $_.Content
                    _PolicySettings = $settings
                }
            }
        }
    }
}

$target = @{}
if ($Zone) { $target.ZoneName = $Zone }
if ($Page -eq 'DeploymentProbe') {
    if ([uri]::CheckHostName($Peer) -ne [UriHostNameType]::Dns) { throw 'Enter a valid DNS server name.' }
    $probeArgs = @{ ComputerName = $Peer; Authentication = 'Kerberos'; OperationTimeoutSec = 5; SkipTestConnection = $true }
    if ($Credential) { $probeArgs.Credential = $Credential }
    $probe = New-CimSession @probeArgs
    try {
        if ($Zone) { $null = Get-HostedZone @{ CimSession = $probe; ZoneName = $Zone } }
        else { $null = Get-DnsServerSetting -CimSession $probe }
        [pscustomobject]@{ Server = $Peer; Status = 'Available' }
    }
    finally { Remove-CimSession -CimSession $probe -ErrorAction SilentlyContinue }
    return
}
# Every change goes into the change journal on this computer (DnsJournal.ps1).
$script:JournalBound = @{} + $PSBoundParameters
function Invoke-DnsOperationJournaled($target) {
    if (-not (Test-JournalWrite $Page $Operation $Name)) { Invoke-DnsOperation $target; return }
    Invoke-JournaledChange $target $script:JournalBound { Invoke-DnsOperation $target }
}

# A baseline recheck queries DNS from this computer only: no session to the server (it runs in many parts).
if (-not $Computer -or ($Page -eq 'DnsAudit' -and $Operation -in @('BaselineCompare', 'BaselineSummary', 'BaselineSave', 'BranchScript'))) {
    Invoke-DnsOperationJournaled $target
    return
}

if ([uri]::CheckHostName($Computer) -ne [UriHostNameType]::Dns) {
    throw 'Enter the server DNS name, for example dc01.example.com.'
}
$connection = @{ ComputerName = $Computer; Authentication = 'Kerberos' }
if ($Credential) {
    if ($Credential.UserName -notmatch '\A[^@\\\s]+@[^@\\\s]+\z') {
        throw 'Enter the account UPN, for example dnsadmin@example.com.'
    }
    $connection.Credential = $Credential
}
$session = New-CimSession @connection
try {
    $target.CimSession = $session
    Invoke-DnsOperationJournaled $target
}
finally {
    Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue
}
