# Change journal: every change the snap-in sends is written to a JSON-lines file on this computer
# (%LOCALAPPDATA%\SplitDns\journal\journal-yyyy-MM.jsonl): who, when, server, zone, scope, what, result.
# Record changes also keep the records of the name before and after, so they can be checked on every name server
# of the zone, rolled back, or exported as PowerShell.

$script:JournalWriteOperations = @('Add', 'Edit', 'Remove', 'Enable', 'Disable', 'Sync', 'Apply', 'Rename', 'RestartDns')
$script:JournalRollbackTypes = @('A', 'AAAA', 'CNAME', 'DNAME', 'PTR', 'TXT', 'MX', 'SRV', 'NS', 'NAPTR')
# Values a journal must never keep
$script:JournalSecretPattern = 'Password|Secret|Credential|Pfx'

function Get-JournalDirectory {
    $base = if ($env:SPLITDNS_JOURNAL) { $env:SPLITDNS_JOURNAL } else { Join-Path $env:LOCALAPPDATA 'SplitDns\journal' }
    if (-not (Test-Path -LiteralPath $base)) { New-Item -ItemType Directory -Path $base -Force | Out-Null }
    $base
}

# Is this call a change? Read-only operations of pages that use Apply or Preview are left out.
function Test-JournalWrite([string]$Page, [string]$Operation, [string]$Name) {
    if ($Operation -notin $script:JournalWriteOperations) { return $false }
    # The replace wizard journals each place it changes itself.
    if ($Page -in @('DnsAudit', 'Journal', 'DeploymentProbe', 'DnsMoveCheck', 'ReplaceWizard')) { return $false }
    if ($Page -eq 'DnsSec' -and $Name -eq 'CheckKeys') { return $false }
    $true
}

# Parameters worth keeping, without secrets: JSON settings are parsed and their secret fields dropped.
function Get-JournalParameters($Bound) {
    $kept = [ordered]@{}
    foreach ($key in @($Bound.Keys | Sort-Object)) {
        if ($key -match $script:JournalSecretPattern -or $key -in @('Computer', 'Page', 'Operation', 'Zone', 'Scope')) { continue }
        $value = $Bound[$key]
        if ($null -eq $value -or [string]$value -eq '') { continue }
        if ($key -eq 'ZoneSettings') {
            try {
                $parsed = [string]$value | ConvertFrom-Json
                foreach ($property in @($parsed.PSObject.Properties)) { if ($property.Name -match $script:JournalSecretPattern) { $parsed.PSObject.Properties.Remove($property.Name) } }
                $value = $parsed | ConvertTo-Json -Compress -Depth 5
            }
            catch { $value = '(not kept)' }
        }
        $kept[$key] = [string]$value
    }
    $kept
}

# Records of one name as the journal keeps them: type, TTL, display text and the fields to add them back.
function ConvertTo-JournalRecord($Record) {
    $type = [string]$Record.RecordType
    $text = Format-DnsValue $Record.RecordData
    $fields = [ordered]@{}
    if ($type -eq 'NAPTR' -and $Record.RecordData.Data) { try { $text = (ConvertFrom-DnsNaptrData ([string]$Record.RecordData.Data)).Text } catch { } }
    elseif ($Record.RecordData -is [Microsoft.Management.Infrastructure.CimInstance]) {
        foreach ($property in $Record.RecordData.CimInstanceProperties) {
            if ($null -ne $property.Value -and ($property.Value -is [string] -or $property.Value -is [ValueType] -or $property.Value -is [string[]])) {
                $fields[$property.Name] = $(if ($property.Value -is [string[]]) { $property.Value -join "`n" } else { [string]$property.Value })
            }
        }
    }
    [pscustomobject]@{ Name = [string]$Record.HostName; Type = $type; Ttl = [long]$Record.TimeToLive.TotalSeconds; Data = [string]$text; Fields = $fields }
}

# Only "the name does not exist" (WIN32 9714) means no records. Any other failure (access denied, zone not found,
# server not answering) leaves the records unknown and is thrown: a rollback must not be planned on a guess.
function Test-JournalNameMissing($ErrorRecord) {
    [string]$ErrorRecord.FullyQualifiedErrorId -match '^WIN32 9714(,|$)'
}

# The server message of a failed read, without the label Get-JournalNode puts before it.
function Get-JournalReadError($ErrorRecord) {
    ([string]$ErrorRecord.Exception.Message) -replace '^Records of the name could not be read: ', ''
}

function Get-JournalNode($Target, [string]$Name) {
    if (-not $Name) { return @() }
    $node = if ($Name -in @('@', '.', [string]$Target.ZoneName)) { '@' } else { $Name }
    $records = try { @(Get-DnsServerResourceRecord @Target -Name $node -Node -ErrorAction Stop) }
        catch {
            if (Test-JournalNameMissing $_) { @() }
            else { throw "Records of the name could not be read: $($_.Exception.Message)" }
        }
    @($records | Where-Object { [string]$_.RecordType -notin @('RRSIG', 'NSEC', 'NSEC3', 'DNSKEY') } | ForEach-Object { ConvertTo-JournalRecord $_ })
}

function Write-JournalEntry($Entry) {
    $file = Join-Path (Get-JournalDirectory) ('journal-' + ([datetime]$Entry.Time).ToString('yyyy-MM') + '.jsonl')
    $line = ($Entry | ConvertTo-Json -Compress -Depth 6) + "`n"
    $bytes = (New-Object Text.UTF8Encoding $false).GetBytes($line)
    # Several snap-in calls may write at once: append with retries.
    for ($i = 0; $i -lt 20; $i++) {
        try {
            $stream = New-Object IO.FileStream($file, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read)
            try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
            return
        }
        catch [IO.IOException] { Start-Sleep -Milliseconds 50 }
    }
}

# Runs one change and journals it. $Run is the change itself; record pages keep the name before and after.
function Invoke-JournaledChange($Target, $Bound, [scriptblock]$Run) {
    $records = $Page -eq 'Records' -and $RecordType -ne 'SOA'
    $nodeTarget = $null
    if ($records) {
        $nodeTarget = @{} + $Target
        if ($Zone) { $nodeTarget.ZoneName = $Zone }
        if ($Scope -and $Scope -ne $Zone) { $nodeTarget.ZoneScope = $Scope }
    }
    $entry = [ordered]@{
        Id = [guid]::NewGuid().ToString('N'); Time = [datetime]::Now.ToString('yyyy-MM-ddTHH:mm:ss'); User = "$env:USERDOMAIN\$env:USERNAME"
        Workstation = $env:COMPUTERNAME; Server = $(if ($Computer) { $Computer } else { $env:COMPUTERNAME }); Page = $Page; Operation = $Operation
        Zone = [string]$Zone; Scope = [string]$Scope; Name = [string]$Name; RecordType = [string]$RecordType
        Parameters = (Get-JournalParameters $Bound); Before = @(); After = @(); Result = 'OK'; Error = ''; RollbackOf = ''; RecordsUnknown = ''
    }
    if (@($Bound.Keys) -contains 'JournalRollbackOf') { $entry.RollbackOf = [string]$Bound['JournalRollbackOf'] }
    # Records that could not be read are marked, not taken as empty: such an entry is never rolled back.
    if ($records) { try { $entry.Before = @(Get-JournalNode $nodeTarget $Name) } catch { $entry.RecordsUnknown = "Records before the change were not read: $(Get-JournalReadError $_)" } }
    try { & $Run }
    catch { $entry.Result = 'Error'; $entry.Error = $_.Exception.Message; throw }
    finally {
        if ($records) { try { $entry.After = @(Get-JournalNode $nodeTarget $Name) } catch { $entry.RecordsUnknown = (@($entry.RecordsUnknown, "Records after the change were not read: $(Get-JournalReadError $_)") | Where-Object { $_ }) -join "`n" } }
        try { Write-JournalEntry ([pscustomobject]$entry) } catch { }
    }
}

function Read-JournalEntries([int]$Limit = 2000) {
    $directory = Get-JournalDirectory
    $entries = New-Object Collections.Generic.List[object]
    foreach ($file in @(Get-ChildItem -LiteralPath $directory -Filter 'journal-*.jsonl' | Sort-Object Name -Descending)) {
        $lines = [IO.File]::ReadAllLines($file.FullName)
        for ($i = $lines.Count - 1; $i -ge 0 -and $entries.Count -lt $Limit; $i--) {
            if (-not $lines[$i].Trim()) { continue }
            try { $entries.Add(($lines[$i] | ConvertFrom-Json)) } catch { }
        }
        if ($entries.Count -ge $Limit) { break }
    }
    $entries.ToArray()
}

function Get-JournalEntry([string]$Id) {
    $entry = @(Read-JournalEntries 100000 | Where-Object Id -eq $Id) | Select-Object -First 1
    if (-not $entry) { throw "Journal entry not found: $Id" }
    $entry
}

function Format-JournalRecords($Records) {
    @(@($Records) | Where-Object { $_ } | ForEach-Object { "$($_.Name) $($_.Ttl) $($_.Type) $($_.Data)" }) -join "`n"
}

# Records only in $A (by type, data and TTL). SOA is left out: every change at the zone apex raises its serial,
# and SOA is changed on its own page, never by a record rollback.
function Get-JournalDifference($A, $B) {
    $keys = @{}
    foreach ($record in @($B | Where-Object { $_ })) { $keys["$($record.Type)|$($record.Data)|$($record.Ttl)"] = $true }
    @(@($A) | Where-Object { $_ -and $_.Type -ne 'SOA' -and -not $keys.ContainsKey("$($_.Type)|$($_.Data)|$($_.Ttl)") })
}

# What a rollback does: remove what the change added, add back what it removed. Refused if the name changed since.
function Get-JournalRollbackPlan($Entry, $Current) {
    if ($Entry.Page -ne 'Records' -or $Entry.Result -ne 'OK') { throw 'Only successful record changes can be rolled back; other changes are kept in the journal for reference.' }
    if ($Entry.RecordsUnknown) { throw "The records of the name were not read when the change was made, so the rollback is refused.`n$($Entry.RecordsUnknown)" }    $remove = @(Get-JournalDifference $Entry.After $Entry.Before)
    $add = @(Get-JournalDifference $Entry.Before $Entry.After)
    if (-not $remove.Count -and -not $add.Count) { throw 'The change did not alter the records of the name: nothing to roll back.' }
    $changed = @(Get-JournalDifference $Current $Entry.After) + @(Get-JournalDifference $Entry.After $Current)
    if ($changed.Count) { throw "The records of $($Entry.Name) changed after this entry. Roll back the later entries first or change the records by hand.`n$(Format-JournalRecords $changed)" }
    foreach ($record in @($remove) + @($add)) {
        if ($record.Type -notin $script:JournalRollbackTypes) { throw "Records of type $($record.Type) are not rolled back automatically." }
    }
    [pscustomobject]@{ Remove = $remove; Add = $add }
}

# PowerShell that makes the same change on the server (Redo) or undoes it (Undo).
function Get-JournalScript($Entry, [ValidateSet('Undo', 'Redo')][string]$Direction = 'Undo') {
    $lines = @("# $Direction of the change $($Entry.Id) ($($Entry.Time), $($Entry.User)): $($Entry.Operation) $($Entry.RecordType) $($Entry.Name) in $($Entry.Zone)")
    $server = "-ComputerName '$($Entry.Server)'"
    $scope = if ($Entry.Scope -and $Entry.Scope -ne $Entry.Zone) { " -ZoneScope '$($Entry.Scope)'" } else { '' }
    $remove = if ($Direction -eq 'Undo') { @(Get-JournalDifference $Entry.After $Entry.Before) } else { @(Get-JournalDifference $Entry.Before $Entry.After) }
    $add = if ($Direction -eq 'Undo') { @(Get-JournalDifference $Entry.Before $Entry.After) } else { @(Get-JournalDifference $Entry.After $Entry.Before) }
    foreach ($record in $remove) {
        $node = if ($record.Name -in @('@', '.')) { '@' } else { $record.Name }
        if ($record.Type -eq 'NAPTR') { $lines += "dnscmd $($Entry.Server) /recorddelete $($Entry.Zone) $node NAPTR $($record.Data) /f"; continue }
        $lines += "Get-DnsServerResourceRecord $server -ZoneName '$($Entry.Zone)'$scope -Name '$node' -RRType $($record.Type) | Where-Object { (`$_.RecordData.CimInstanceProperties | Where-Object Value | ForEach-Object { `"`$(`$_.Name)=`$(`$_.Value)`" }) -join ', ' -eq '$($record.Data.Replace("'", "''"))' } | Remove-DnsServerResourceRecord $server -ZoneName '$($Entry.Zone)'$scope -Force"
    }
    foreach ($record in $add) {
        $node = if ($record.Name -in @('@', '.')) { '@' } else { $record.Name }
        if ($record.Type -eq 'NAPTR') { $lines += "dnscmd $($Entry.Server) /recordadd $($Entry.Zone) $node $($record.Ttl) NAPTR $($record.Data)"; continue }
        $fields = @($record.Fields.PSObject.Properties | ForEach-Object { "-$($_.Name) '$(([string]$_.Value).Replace("'", "''"))'" }) -join ' '
        $lines += "Add-DnsServerResourceRecord $server -ZoneName '$($Entry.Zone)'$scope -Name '$node' -$($record.Type) $fields -TimeToLive ([timespan]::FromSeconds($($record.Ttl)))"
    }
    $lines -join "`r`n"
}

function Invoke-JournalRollback($Target, $Entry, $Plan) {
    $zoneTarget = @{} + $Target
    $zoneTarget.ZoneName = $Entry.Zone
    if ($Entry.Scope -and $Entry.Scope -ne $Entry.Zone) {
        if (@($Plan.Add + $Plan.Remove | Where-Object Type -eq 'NAPTR').Count) { throw 'NAPTR records are changed only in the default scope.' }
        $zoneTarget.ZoneScope = $Entry.Scope
    }
    $node = if ($Entry.Name -in @('@', '.', $Entry.Zone)) { '@' } else { $Entry.Name }
    foreach ($record in @($Plan.Remove)) {
        if ($record.Type -eq 'NAPTR') { Invoke-DnsNaptrRemove $Entry.Zone $node (ConvertTo-DnsNaptrFields $record.Data); continue }
        $current = @(Get-DnsServerResourceRecord @zoneTarget -Name $node -RRType $record.Type -ErrorAction Stop | Where-Object { (Format-DnsValue $_.RecordData) -ceq $record.Data })
        if ($current.Count -ne 1) { throw "The record to remove is not there any more: $($record.Type) $($record.Data)" }
        Remove-DnsServerResourceRecord @zoneTarget -InputObject $current[0] -Force -ErrorAction Stop
    }
    foreach ($record in @($Plan.Add)) {
        if ($record.Type -eq 'NAPTR') { Invoke-DnsNaptrAdd $Entry.Zone $node ([int]$record.Ttl) (ConvertTo-DnsNaptrFields $record.Data); continue }
        $arguments = @{ Name = $node; TimeToLive = [timespan]::FromSeconds([long]$record.Ttl); ErrorAction = 'Stop' }
        $arguments[$record.Type] = $true
        foreach ($property in @($record.Fields.PSObject.Properties)) {
            $value = [string]$property.Value
            $arguments[$property.Name] = switch -Regex ($property.Name) {
                '^(Preference|Priority|Weight|Port)$' { [uint16]$value }
                '^DescriptiveText$' { $value }
                default { $value }
            }
        }
        Add-DnsServerResourceRecord @zoneTarget @arguments
    }
}

# Answers of every name server of the zone for the changed name, compared with the records after the change.
function Get-JournalNameServerCheck($Target, $Entry) {
    $zoneTarget = @{} + $Target
    $zoneTarget.ZoneName = $Entry.Zone
    $servers = @(Get-DnsServerResourceRecord @zoneTarget -Name '@' -RRType NS -ErrorAction Stop | ForEach-Object { ([string]$_.RecordData.NameServer).TrimEnd('.') } | Sort-Object -Unique)
    $fqdn = if ($Entry.Name -in @('@', '.', $Entry.Zone)) { $Entry.Zone } else { "$($Entry.Name).$($Entry.Zone)" }
    $types = @(@($Entry.Before) + @($Entry.After) | ForEach-Object Type | Where-Object { $_ -in @('A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'NS', 'PTR') } | Sort-Object -Unique)
    if (-not $types.Count) { $types = @('A') }
    foreach ($server in $servers) {
        $addresses = @(try { [Net.Dns]::GetHostAddresses($server) | Where-Object AddressFamily -eq 'InterNetwork' | ForEach-Object { $_.ToString() } } catch { })
        if (-not $addresses.Count) { [pscustomobject]@{ Kind = 'NameServer'; Server = $server; Address = ''; Type = ''; Result = 'Name server address not found'; Answer = '' }; continue }
        foreach ($address in $addresses) {
            foreach ($type in $types) {
                $answer = ConvertTo-AuditBaselineAnswer (Invoke-AuditDnsQuery $address $fqdn $type) $type
                $expected = @(@($Entry.After) | Where-Object { $_.Type -eq $type -or $_.Type -eq 'CNAME' })
                $before = @(@($Entry.Before) | Where-Object { $_.Type -eq $type -or $_.Type -eq 'CNAME' })
                $values = @(Get-AuditAnswerValues $answer.Data 'Client')
                $want = @($expected | ForEach-Object { Get-JournalRecordValue $_ } | Sort-Object -Unique)
                $old = @($before | ForEach-Object { Get-JournalRecordValue $_ } | Sort-Object -Unique)
                $result = if ($answer.Code -notin @('NOERROR', 'NXDOMAIN')) { "No answer ($($answer.Code))" }
                    elseif (($values -join '|') -eq ($want -join '|')) { 'As after the change' }
                    elseif (($values -join '|') -eq ($old -join '|')) { 'Still the old answer' }
                    else { 'Other answer' }
                [pscustomobject]@{ Kind = 'NameServer'; Server = $server; Address = $address; Type = $type; Result = $result; Answer = (Format-AuditBaselineAnswer $answer) }
            }
        }
    }
}

# The value a DNS answer shows for a journal record (address, target name, text), lower case.
function Get-JournalRecordValue($Record) {
    $fields = $Record.Fields
    $value = switch ($Record.Type) {
        'A' { $fields.IPv4Address } 'AAAA' { $fields.IPv6Address } 'CNAME' { $fields.HostNameAlias } 'MX' { $fields.MailExchange }
        'SRV' { $fields.DomainName } 'NS' { $fields.NameServer } 'PTR' { $fields.PtrDomainName } 'TXT' { $fields.DescriptiveText }
        default { $Record.Data }
    }
    ([string]$value).TrimEnd('.').ToLowerInvariant()
}

function Invoke-Journal($Target) {
    switch ($Operation) {
        'Read' {
            foreach ($entry in @(Read-JournalEntries 2000)) {
                [pscustomobject]@{ Kind = 'Entry'; Id = $entry.Id; Time = ([string]$entry.Time).Replace('T', ' '); User = $entry.User; Server = $entry.Server; Page = $entry.Page
                    Operation = $entry.Operation; Zone = $entry.Zone; Scope = $entry.Scope; Name = $entry.Name; RecordType = $entry.RecordType; Result = $entry.Result
                    Error = $entry.Error; RecordsUnknown = [string]$entry.RecordsUnknown; RollbackOf = $entry.RollbackOf
                    Parameters = (@($entry.Parameters.PSObject.Properties | ForEach-Object { "$($_.Name): $($_.Value)" }) -join "`n")
                    Before = (Format-JournalRecords $entry.Before); After = (Format-JournalRecords $entry.After)
                    CanRollBack = ($entry.Page -eq 'Records' -and $entry.Result -eq 'OK' -and -not $entry.RecordsUnknown -and (@(Get-JournalDifference $entry.After $entry.Before).Count + @(Get-JournalDifference $entry.Before $entry.After).Count) -gt 0) }
            }
            return
        }
        'Verify' { return Get-JournalNameServerCheck $Target (Get-JournalEntry $Name) }
        'Export' { return [pscustomobject]@{ Kind = 'Script'; Script = (Get-JournalScript (Get-JournalEntry $Name) $(if ($RecordType -eq 'Redo') { 'Redo' } else { 'Undo' })) } }
        'Preview' {
            $entry = Get-JournalEntry $Name
            $zoneTarget = @{} + $Target
            $zoneTarget.ZoneName = $entry.Zone
            if ($entry.Scope -and $entry.Scope -ne $entry.Zone) { $zoneTarget.ZoneScope = $entry.Scope }
            $plan = Get-JournalRollbackPlan $entry (Get-JournalNode $zoneTarget $entry.Name)
            return [pscustomobject]@{ Kind = 'Plan'; Remove = (Format-JournalRecords $plan.Remove); Add = (Format-JournalRecords $plan.Add) }
        }
        'Apply' {
            $entry = Get-JournalEntry $Name
            $zoneTarget = @{} + $Target
            $zoneTarget.ZoneName = $entry.Zone
            if ($entry.Scope -and $entry.Scope -ne $entry.Zone) { $zoneTarget.ZoneScope = $entry.Scope }
            $plan = Get-JournalRollbackPlan $entry (Get-JournalNode $zoneTarget $entry.Name)
            # The rollback is journaled like any change, with a link to the entry it undoes.
            $script:Page = 'Records'; $script:Operation = 'Edit'; $script:Zone = $entry.Zone; $script:Scope = $entry.Scope
            $script:Name = $entry.Name; $script:RecordType = $entry.RecordType
            Invoke-JournaledChange $Target @{ JournalRollbackOf = $entry.Id } { Invoke-JournalRollback $Target $entry $plan }
            return [pscustomobject]@{ Kind = 'RolledBack'; Removed = @($plan.Remove).Count; Added = @($plan.Add).Count }
        }
        default { throw 'Unsupported journal operation.' }
    }
}
