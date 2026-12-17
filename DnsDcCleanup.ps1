function Get-DcCleanupServer {
    if ($Computer) { return $Computer.TrimEnd('.').ToLowerInvariant() }
    return $env:COMPUTERNAME.ToLowerInvariant()
}

function Get-DcCleanupRequest($Request) {
    $controller = ([string]$Request.Controller).Trim().TrimEnd('.')
    if ([Uri]::CheckHostName($controller) -ne 'Dns') { throw 'Enter the DNS name of the retired domain controller.' }
    $guid = [guid]::Empty
    if ($Request.Guid -and -not [guid]::TryParse([string]$Request.Guid, [ref]$guid)) { throw 'Enter a valid controller GUID.' }
    $addresses = @(Read-ZonePropertyAddresses $Request.Addresses | ForEach-Object ToString | Sort-Object -Unique)
    $directory = if ($Request.Directory) { [string]$Request.Directory } else { Get-DcCleanupServer }
    $active = @()
    $errorText = ''
    try { $active = @([SplitDns.AdReplication]::ReadForestControllers($directory, $Credential)) }
    catch { $errorText = $_.Exception.Message }
    if (@($active | Where-Object { Test-DcCleanupName $_ $controller }).Count) {
        $errorText = 'The controller is still listed in AD.'
    }
    if (-not $errorText -and -not $active.Count) { $errorText = 'The AD controller inventory is empty.' }
    return @{ Controller = $controller; Guid = $guid; Addresses = $addresses; Active = $active; Error = $errorText; Directory = $directory }
}

function Test-DcCleanupName([string]$Value, [string]$Controller) {
    $name = $Value.TrimEnd('.')
    return $name -eq $Controller -or (-not $Controller.Contains('.') -and ($name -split '\.', 2)[0] -eq $Controller)
}

function Get-DcCleanupRecordKey($Record, [string]$Zone) {
    return Get-BackupRecordKey $Record
}

function Get-DcCleanupTimestamp($Record) {
    if ($Record.Timestamp -is [datetime]) { return $Record.Timestamp.Ticks }
    return ''
}

function New-DcCleanupRow([string]$ZoneName, [string]$ScopeName, [string]$Kind, [string]$Item, [string]$Current,
    [string]$Action, [string]$Id = '', [string]$Details = '') {
    [pscustomobject]@{ Zone = $ZoneName; Scope = $ScopeName; Type = $Kind; Name = $Item
        Current = $Current; Action = $Action; Details = $Details; Id = $Id }
}

function Get-DcCleanupSettings($HostedZone) {
    [ordered]@{ Type = [string]$HostedZone.ZoneType; TransferMode = [string]$HostedZone.SecureSecondaries
        NotifyMode = [string]$HostedZone.Notify; SecondaryServers = @($HostedZone.SecondaryServers | ForEach-Object { [string]$_ } | Where-Object { $_ })
        NotifyServers = @($HostedZone.NotifyServers | ForEach-Object { [string]$_ } | Where-Object { $_ })
        MasterServers = @($HostedZone.MasterServers | ForEach-Object { [string]$_ } | Where-Object { $_ }) }
}

function Get-DcCleanupSettingsToken($Settings) {
    Get-DeploymentToken @([string]$Settings.Type, [string]$Settings.TransferMode, [string]$Settings.NotifyMode,
        @($Settings.SecondaryServers), @($Settings.NotifyServers), @($Settings.MasterServers))
}

function Get-DcCleanupZoneToken($HostedZone) {
    Get-DeploymentToken @([string]$HostedZone.ZoneType, [bool]$HostedZone.IsDsIntegrated,
        [string]$HostedZone.DistinguishedName, [string]$HostedZone.DirectoryPartitionName, [string]$HostedZone.ZoneFile)
}

function Get-DcCleanupPtrAddress([string]$Owner) {
    if ($Owner -match '^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.in-addr\.arpa$') {
        return '{0}.{1}.{2}.{3}' -f $Matches[4], $Matches[3], $Matches[2], $Matches[1]
    }
    if ($Owner -match '^(?:[a-f0-9]\.){32}ip6\.arpa$') {
        $digits = $Owner.Substring(0, 63).Split('.')
        [array]::Reverse($digits)
        $hex = $digits -join ''
        $segments = for ($index = 0; $index -lt $hex.Length; $index += 4) { $hex.Substring($index, 4) }
        return [string]([ipaddress]::Parse($segments -join ':'))
    }
}

function Get-DcCleanupPlan($Target, $Identity) {
    $plan = [System.Collections.Generic.List[object]]::new()
    $liveAddresses = @{}
    if ($Identity.Error) {
        $plan.Add(@{ Row = New-DcCleanupRow '' '' 'AD' $Identity.Controller '' 'Not verified' '' $Identity.Error })
    }    # FSMO roles: shown with a proposed new holder and the command; moving a role is left to the administrator.
    if ($Identity.Directory) {
        try {
            foreach ($move in @(Get-AdFsmoTransferPlan (Get-AdMetadataState $Identity.Directory) $Identity.Controller)) {
                $plan.Add(@{ Row = New-DcCleanupRow '' '' 'FSMO role' $move.Role $move.Owner $(if (-not $move.Target) { 'Review manually' } elseif ($move.Gone) { 'Seize the role' } else { 'Transfer the role' }) '' $move.Details })
            }
        }
        catch { $plan.Add(@{ Row = New-DcCleanupRow '' '' 'FSMO role' '' '' 'Not verified' '' $_.Exception.Message }) }
    }
    foreach ($entry in (Get-DnsServerZone @Target | Where-Object { -not $_.IsAutoCreated -or $_.ZoneName -eq 'TrustAnchors' } | Sort-Object ZoneName)) {
        $Zone = [string]$entry.ZoneName
        $zoneToken = Get-DcCleanupZoneToken $entry
        $settings = Get-DcCleanupSettings $entry
        $configFields = [ordered]@{
            SecondaryServers = $entry.ZoneType -eq 'Primary' -and $settings.TransferMode -eq 'TransferToSecureServers'
            NotifyServers = $entry.ZoneType -eq 'Primary' -and $settings.NotifyMode -eq 'NotifyServers'
            MasterServers = $entry.ZoneType -eq 'Forwarder'
        }
        foreach ($field in $configFields.Keys) {
            $addresses = $settings[$field]
            foreach ($address in ($addresses | Select-Object -Unique)) {
                $ipValue = $null
                if (-not [ipaddress]::TryParse($address, [ref]$ipValue) -or [string]$ipValue -notin $Identity.Addresses) { continue }
                $id = ''
                $details = ''
                if (-not $configFields[$field] -or $entry.IsReadOnly) { $details = 'The address list is inactive or read-only.' }
                elseif ($addresses.Count -eq 1) { $details = 'The last configured address must be replaced in zone properties.' }
                elseif (-not $Identity.Error) { $id = Get-DeploymentToken @('CleanupSetting', $Zone, $field, $address, $zoneToken, (Get-DcCleanupSettingsToken $settings)) }
                $action = if ($id) { 'Remove address' } else { 'Review manually' }
                $plan.Add(@{ Row = New-DcCleanupRow $Zone '' $field $address ($addresses -join ', ') $action $id $details
                    Kind = 'Settings'; Field = $field; Address = $address; Settings = $settings; ZoneToken = $zoneToken; MatchedIp = [string]$ipValue })
            }
        }
        if ($entry.ZoneType -notin @('Primary','Secondary') -and $Zone -ne 'TrustAnchors') { continue }
        $scopes = @($Zone)
        if ($entry.ZoneType -eq 'Primary' -and -not $entry.IsReverseLookupZone -and
            $Zone -notmatch '(?:^|\.)(?:in-addr|ip6)\.arpa$' -and $Zone -ne 'TrustAnchors') {
            try {
                $scopes += @(Get-DnsServerZoneScope @Target -ZoneName $Zone | Where-Object { $_.ZoneScope -and $_.ZoneScope -ne $Zone } | ForEach-Object ZoneScope)
            }
            catch { $plan.Add(@{ Row = New-DcCleanupRow $Zone '' 'Zone Scopes' '' '' 'Not verified' '' $_.Exception.Message }) }
        }
        foreach ($scopeName in $scopes) {
            $scopeArgs = @{}
            if ($scopeName -ne $Zone) { $scopeArgs.ZoneScope = $scopeName }
            try { $records = @(Get-DnsServerResourceRecord @Target @scopeArgs -ZoneName $Zone) }
            catch {
                $plan.Add(@{ Row = New-DcCleanupRow $Zone $scopeName 'Records' '' '' 'Not verified' '' $_.Exception.Message })
                continue
            }
            $nodeRecords = @{}
            foreach ($record in $records) {
                $owner = Get-AuditOwnerName $record.HostName
                $nodeRecords[$owner] += @($record)
            }
            foreach ($record in ($records | Where-Object RecordType -in @('NS','SRV','A','AAAA','CNAME','PTR','DNAME','MX'))) {
                $type = [string]$record.RecordType
                $owner = Get-AuditOwnerName $record.HostName
                $field = $recordFields[$type]
                $value = ([string]$record.RecordData.$field).TrimEnd('.')
                $matchedIp = ''
                $matchedByName = $false
                $liveTarget = $false
                if ($type -in @('A','AAAA')) {
                    $address = $null
                    if ([ipaddress]::TryParse($value, [ref]$address) -and [string]$address -in $Identity.Addresses) {
                        $matchedIp = [string]$address
                    }
                    $matchedByName = Test-DcCleanupName $owner $Identity.Controller
                    $liveTarget = $owner -in $Identity.Active
                    if ($liveTarget -and $matchedIp) { $liveAddresses[$matchedIp] = $true }
                }
                else {
                    $matchedByName = Test-DcCleanupName $value $Identity.Controller
                    $address = $null
                    if ($type -eq 'NS' -and [ipaddress]::TryParse($value, [ref]$address) -and [string]$address -in $Identity.Addresses) {
                        $matchedIp = [string]$address
                    }
                    if ($type -eq 'PTR') {
                        $address = Get-DcCleanupPtrAddress $owner
                        if ($address -and $address -in $Identity.Addresses) { $matchedIp = $address }
                    }
                    $liveTarget = $value -in $Identity.Active
                }
                $guidMatch = $type -eq 'CNAME' -and $Identity.Guid -ne [guid]::Empty -and
                    $owner.StartsWith("$($Identity.Guid)._msdcs.", [StringComparison]::OrdinalIgnoreCase)
                if (-not ($matchedByName -or $matchedIp -or $guidMatch)) { continue }
                $id = ''
                $details = ''
                $key = Get-DcCleanupRecordKey $record $Zone
                $node = @($nodeRecords[$owner])
                if ($liveTarget) { $details = 'This record references a controller still listed in AD.' }
                elseif ($entry.IsReadOnly -or $entry.ZoneType -eq 'Secondary') { $details = 'The zone is read-only on this server.' }
                elseif (@($node | Where-Object { (Get-DcCleanupRecordKey $_ $Zone) -ceq $key }).Count -ne 1) { $details = 'The record identity is ambiguous.' }
                elseif (-not $Identity.Error) {
                    $id = Get-DeploymentToken @('CleanupRecord', $Zone, $scopeName, $key, $zoneToken, (Get-DcCleanupTimestamp $record))
                }
                $action = if ($id) { 'Remove record' } else { 'Review manually' }
                $plan.Add(@{ Row = New-DcCleanupRow $Zone $scopeName $type $record.HostName (Format-DnsValue $record.RecordData) $action $id $details
                    Kind = 'Record'; Record = $record; Key = $key; Node = $node; ZoneToken = $zoneToken; MatchedIp = $matchedIp; MatchedByName = $matchedByName })
            }
        }
    }
    foreach ($item in $plan) {
        if ($item.MatchedIp -and -not $item.MatchedByName -and $liveAddresses.ContainsKey($item.MatchedIp)) {
            $item.Row.Id = ''
            $item.Row.Action = 'Review manually'
            $item.Row.Details = 'The same address is registered to an active domain controller.'
        }
        $item
    }
}

function Get-DcCleanupNode($Target, $Group) {
    $argsForNode = @{ ZoneName = [string]$Group.Zone; Name = [string]$Group.Owner; Node = $true }
    if ($Target.CimSession) { $argsForNode.CimSession = $Target.CimSession }
    if ($Group.Scope -and $Group.Scope -ne $Group.Zone) { $argsForNode.ZoneScope = [string]$Group.Scope }
    try { Get-DnsServerResourceRecord @argsForNode }
    catch {
        if ($_.FullyQualifiedErrorId -notmatch '(?:\b97(?:01|14)\b|DNS_ERROR_(?:RECORD|NAME)_DOES_NOT_EXIST)') { throw }
    }
}

function Get-DcCleanupNodeKeys($Records, [string]$Zone) {
    @($Records | Where-Object RecordType -ne 'SOA' | ForEach-Object { Get-DcCleanupRecordKey $_ $Zone } | Sort-Object -CaseSensitive)
}

function Set-DcCleanupSettings($Target, [string]$ZoneName, $Before, $After) {
    $arguments = @{ Name = $ZoneName }
    if ($Target.CimSession) { $arguments.CimSession = $Target.CimSession }
    if ($Before.Type -eq 'Forwarder') {
        Set-DnsServerConditionalForwarderZone @arguments -MasterServers ([ipaddress[]]$After.MasterServers) | Out-Null
        return
    }
    $changes = @{}
    if ((Get-DeploymentToken @($Before.SecondaryServers)) -ne (Get-DeploymentToken @($After.SecondaryServers))) {
        $changes.SecureSecondaries = $After.TransferMode
        $changes.SecondaryServers = [ipaddress[]]$After.SecondaryServers
    }
    if ((Get-DeploymentToken @($Before.NotifyServers)) -ne (Get-DeploymentToken @($After.NotifyServers))) {
        $changes.Notify = $After.NotifyMode
        $changes.NotifyServers = [ipaddress[]]$After.NotifyServers
    }
    if ($changes.Count) { Set-DnsServerPrimaryZone @arguments @changes | Out-Null }
}

function New-DcCleanupArchive($Selected, $Identity) {
    $groups = @()
    foreach ($set in ($Selected | Where-Object Kind -eq 'Settings' | Group-Object { $_.Row.Zone })) {
        $original = $set.Group[0].Settings
        $updated = [ordered]@{}
        foreach ($key in $original.Keys) { $updated[$key] = $original[$key] }
        foreach ($fieldGroup in ($set.Group | Group-Object { $_.Field })) {
            $field = $fieldGroup.Name
            $removed = @($fieldGroup.Group | ForEach-Object { $_.Address })
            $updated[$field] = @($original[$field] | Where-Object { $_ -notin $removed })
            if (-not $updated[$field].Count) { throw "Keep at least one configured address in $($set.Name) / $field." }
        }
        $groups += @{ Kind = 'Settings'; Zone = $set.Name; Scope = ''; Owner = ''; Before = $original; After = $updated
            Id = Get-DeploymentToken @('Settings', $set.Name); Rows = @($set.Group.Row); Started = $false; ZoneToken = $set.Group[0].ZoneToken }
    }
    foreach ($set in ($Selected | Where-Object Kind -eq 'Record' | Group-Object { "$($_.Row.Zone)|$($_.Row.Scope)|$($_.Row.Name)" })) {
        $first = $set.Group[0]
        $apexNs = @($first.Node | Where-Object RecordType -eq 'NS')
        $removingNs = @($set.Group | Where-Object { $_.Record.RecordType -eq 'NS' })
        if ($first.Row.Zone -ne 'TrustAnchors' -and $first.Row.Name -in @('@','.', $first.Row.Zone) -and
            $removingNs.Count -and $removingNs.Count -eq $apexNs.Count) {
            throw "Keep at least one apex NS in $($first.Row.Zone) / $($first.Row.Scope)."
        }
        $groups += @{ Kind = 'Records'; Zone = $first.Row.Zone; Scope = $first.Row.Scope; Owner = $first.Row.Name
            Id = Get-DeploymentToken @('Records', $set.Name); Rows = @($set.Group.Row); Started = $false; ZoneToken = $first.ZoneToken
            BeforeKeys = @(Get-DcCleanupNodeKeys $first.Node $first.Row.Zone)
            Records = @($set.Group | ForEach-Object { $_.Record }); AttemptedKeys = @() }
    }
    return @{ Format = 'SplitDns.DcCleanup'; Version = 1; Server = Get-DcCleanupServer; Controller = $Identity.Controller
        CreatedUtc = [datetime]::UtcNow; Groups = $groups }
}

function Get-DcCleanupZone($Target, $Group) {
    $zone = Get-DnsServerZone @Target -Name $Group.Zone
    if (-not $zone -or $zone.IsReadOnly -or $zone.ZoneType -eq 'Secondary') { throw 'The destination zone is missing or read-only.' }
    if ((Get-DcCleanupZoneToken $zone) -ne $Group.ZoneToken) { throw 'The zone type, storage or AD partition changed.' }
    return $zone
}

function Set-DcCleanupGroup($Target, $Group, [scriptblock]$BeforeWrite) {
    $zone = Get-DcCleanupZone $Target $Group
    if ($Group.Kind -eq 'Settings') {
        $current = Get-DcCleanupSettings $zone
        if ((Get-DcCleanupSettingsToken $current) -cne (Get-DcCleanupSettingsToken $Group.Before)) { throw 'Zone settings changed. Preview again.' }
        & $BeforeWrite $Group ''
        Set-DcCleanupSettings $Target $Group.Zone $Group.Before $Group.After
        $actual = Get-DcCleanupSettings (Get-DcCleanupZone $Target $Group)
        if ((Get-DcCleanupSettingsToken $actual) -cne (Get-DcCleanupSettingsToken $Group.After)) { throw 'The changed DNS settings could not be verified.' }
        return
    }
    $currentRecords = @(Get-DcCleanupNode $Target $Group)
    if ((Get-DeploymentToken @(Get-DcCleanupNodeKeys $currentRecords $Group.Zone)) -cne (Get-DeploymentToken @($Group.BeforeKeys))) {
        throw 'The DNS node changed. Preview again.'
    }
    $recordArgs = @{ ZoneName = $Group.Zone }
    if ($Target.CimSession) { $recordArgs.CimSession = $Target.CimSession }
    if ($Group.Scope -and $Group.Scope -ne $Group.Zone) { $recordArgs.ZoneScope = $Group.Scope }
    $matches = @(foreach ($record in $Group.Records) {
        $key = Get-DcCleanupRecordKey $record $Group.Zone
        $timestamp = Get-DcCleanupTimestamp $record
        $found = @($currentRecords | Where-Object {
            (Get-DcCleanupRecordKey $_ $Group.Zone) -ceq $key -and (Get-DcCleanupTimestamp $_) -eq $timestamp
        })
        if ($found.Count -ne 1) { throw 'The DNS node changed. Preview again.' }
        $found[0]
    })
    foreach ($record in $matches) {
        & $BeforeWrite $Group (Get-DcCleanupRecordKey $record $Group.Zone)
        Remove-DnsServerResourceRecord @recordArgs -InputObject $record -Force | Out-Null
    }
    $keys = @(Get-DcCleanupNodeKeys @(Get-DcCleanupNode $Target $Group) $Group.Zone)
    if (@($Group.AttemptedKeys | Where-Object { $_ -cin $keys }).Count) { throw 'The deletion could not be verified on the DNS server.' }
}

function Get-DcCleanupRestoreState($Target, $Group) {
    if (-not $Group.Started) { return 'Never applied' }
    $zone = Get-DcCleanupZone $Target $Group
    if ($Group.Kind -eq 'Settings') {
        $current = Get-DcCleanupSettingsToken (Get-DcCleanupSettings $zone)
        if ($current -ceq (Get-DcCleanupSettingsToken $Group.Before)) { return 'Already restored' }
        if ($current -ceq (Get-DcCleanupSettingsToken $Group.After)) { return 'Restore settings' }
        return 'Changed since cleanup'
    }
    if ($Group.Kind -ne 'Records') { throw 'Unsupported cleanup backup entry.' }
    $keys = @(Get-DcCleanupNodeKeys @(Get-DcCleanupNode $Target $Group) $Group.Zone)
    if ((Get-DeploymentToken $keys) -ceq (Get-DeploymentToken @($Group.BeforeKeys))) { return 'Already restored' }
    $survivors = @($Group.BeforeKeys | Where-Object { $_ -cnotin $Group.AttemptedKeys })
    if (@($keys | Where-Object { $_ -cnotin $Group.BeforeKeys }).Count -or @($survivors | Where-Object { $_ -cnotin $keys }).Count) {
        return 'Changed since cleanup'
    }
    return 'Restore records'
}

function Restore-DcCleanupGroup($Target, $Group) {
    $state = Get-DcCleanupRestoreState $Target $Group
    if ($state -eq 'Already restored') { return $state }
    if ($state -eq 'Restore settings') {
        Set-DcCleanupSettings $Target $Group.Zone $Group.After $Group.Before
    }
    elseif ($state -eq 'Restore records') {
        $keys = @(Get-DcCleanupNodeKeys @(Get-DcCleanupNode $Target $Group) $Group.Zone)
        $argsForRecord = @{ ZoneName = $Group.Zone }
        if ($Target.CimSession) { $argsForRecord.CimSession = $Target.CimSession }
        if ($Group.Scope -and $Group.Scope -ne $Group.Zone) { $argsForRecord.ZoneScope = $Group.Scope }
        foreach ($record in $Group.Records) {
            $recordKey = Get-DcCleanupRecordKey $record $Group.Zone
            if ($recordKey -cin $Group.AttemptedKeys -and $recordKey -cnotin $keys) {
                Add-DnsServerResourceRecord @argsForRecord -InputObject $record | Out-Null
            }
        }
    }
    else { throw 'The backup no longer matches the current DNS state.' }
    if ((Get-DcCleanupRestoreState $Target $Group) -ne 'Already restored') { throw 'The rollback could not be verified on the DNS server.' }
    return 'Restored'
}

function Invoke-DnsDcCleanup($Target) {
    $request = ConvertFrom-Json -InputObject $MaintenanceValue
    if ($request.Backup) { $BackupPath = [string]$request.Backup }
    $selectedIds = @($request.Ids | Where-Object { $_ } | Sort-Object -Unique)
    if ($request.Restore) {
        if (-not $BackupPath) { throw 'Choose a backup file.' }
        $fileHash = (Get-FileHash -LiteralPath $BackupPath -Algorithm SHA256).Hash
        if ($Operation -eq 'Apply' -and (-not $ExpectedPlan -or $fileHash -ne $ExpectedPlan)) {
            throw 'The backup file changed. Preview it again.'
        }
        $archive = Import-Clixml -LiteralPath $BackupPath
        if ((Get-FileHash -LiteralPath $BackupPath -Algorithm SHA256).Hash -ne $fileHash) { throw 'The backup file changed. Preview it again.' }
        if ($archive.Format -ne 'SplitDns.DcCleanup' -or $archive.Version -ne 1 -or $archive.Server -ne (Get-DcCleanupServer)) {
            throw 'Choose a DC cleanup backup from this DNS server.'
        }
        if ($Operation -eq 'Preview') {
            [pscustomobject]@{ Token = $fileHash }
            foreach ($group in $archive.Groups) {
                try { $state = Get-DcCleanupRestoreState $Target $group; $details = '' }
                catch { $state = 'Not verified'; $details = $_.Exception.Message }
                $id = if ($state -in @('Restore settings','Restore records')) { $group.Id } else { '' }
                New-DcCleanupRow $group.Zone $group.Scope $group.Kind $group.Owner (($group.Rows | ForEach-Object {
                    "$($_.Type) $($_.Name) · $($_.Current)"
                }) -join [Environment]::NewLine) $state $id $details
            }
            return
        }
        if ($Operation -ne 'Apply') { throw 'Unsupported DC cleanup operation.' }
        $groups = @($archive.Groups | Where-Object { $_.Id -cin $selectedIds })
        if (-not $selectedIds.Count -or $groups.Count -ne $selectedIds.Count) { throw 'Select entries from the current preview.' }
        foreach ($group in $groups) {
            try {
                $state = Restore-DcCleanupGroup $Target $group
                New-DcCleanupRow $group.Zone $group.Scope $group.Kind $group.Owner '' $state
            }
            catch { New-DcCleanupRow $group.Zone $group.Scope $group.Kind $group.Owner '' 'Failed' '' $_.Exception.Message }
        }
        return
    }

    $identity = Get-DcCleanupRequest $request
    if ($Operation -eq 'Apply' -and $identity.Error) { throw $identity.Error }
    $plan = @(Get-DcCleanupPlan $Target $identity)
    if ($Operation -eq 'Preview') { $plan | ForEach-Object { $_.Row }; return }
    if ($Operation -ne 'Apply' -or -not $BackupPath) { throw 'Choose a backup file before applying cleanup.' }
    $chosen = @($plan | Where-Object { $_.Row.Id -and $_.Row.Id -cin $selectedIds })
    if (-not $selectedIds.Count -or $chosen.Count -ne $selectedIds.Count) { throw 'Selected changes no longer match. Preview again.' }
    $archive = New-DcCleanupArchive $chosen $identity
    Write-BackupArchive $archive -NewOnly
    $beforeWrite = {
        param($group, [string]$key)
        $group.Started = $true
        if ($key) { $group.AttemptedKeys += @($key) }
        Write-BackupArchive $archive
    }
    foreach ($group in $archive.Groups) {
        try {
            Set-DcCleanupGroup $Target $group $beforeWrite
            New-DcCleanupRow $group.Zone $group.Scope $group.Kind $group.Owner '' 'Applied'
        }
        catch { New-DcCleanupRow $group.Zone $group.Scope $group.Kind $group.Owner '' 'Failed' '' $_.Exception.Message }
    }
}
