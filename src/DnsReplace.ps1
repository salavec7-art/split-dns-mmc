# Replace wizard: one address or one host name replaced everywhere on the server.
# Address: A / AAAA records (all zones and zone scopes), forwarders, conditional forwarders, masters of secondary and stub zones,
#          transfer and NOTIFY lists of primary zones; PTR records of the old address are listed for review.
# Name:    targets of CNAME, MX, SRV, NS, PTR and DNAME records (the host's own records are not moved).
# Preview lists every place; Apply changes the selected ones, each record change journaled (and so can be rolled back).

$script:ReplaceTargetFields = @{ CNAME = 'HostNameAlias'; MX = 'MailExchange'; SRV = 'DomainName'; NS = 'NameServer'; PTR = 'PtrDomainName'; DNAME = 'DomainNameAlias' }

function Read-ReplaceRequest([string]$Json) {
    $values = $Json | ConvertFrom-Json
    $mode = [string]$values.Mode
    if ($mode -notin @('Address', 'Name')) { throw 'Choose an address or a host name to replace.' }
    $old = ([string]$values.Old).Trim(); $new = ([string]$values.New).Trim()
    if ($mode -eq 'Address') {
        $a = $null; $b = $null
        if (-not [ipaddress]::TryParse($old, [ref]$a) -or -not [ipaddress]::TryParse($new, [ref]$b)) { throw 'Enter the old and the new IP address.' }
        if ($a.AddressFamily -ne $b.AddressFamily) { throw 'The old and the new address must be both IPv4 or both IPv6.' }
        if ($a.Equals($b)) { throw 'The new address is the same as the old one.' }
        $old = $a.ToString(); $new = $b.ToString()
    }
    else {
        foreach ($name in $old, $new) { if ($name.TrimEnd('.') -notmatch '^([A-Za-z0-9_]([A-Za-z0-9_\-]{0,61}[A-Za-z0-9_])?\.)*[A-Za-z0-9_]([A-Za-z0-9_\-]{0,61}[A-Za-z0-9_])?$') { throw "Not a host name: $name" } }
        $old = $old.TrimEnd('.').ToLowerInvariant(); $new = $new.TrimEnd('.').ToLowerInvariant()
        if ($old -eq $new) { throw 'The new name is the same as the old one.' }
        if ($old -notmatch '\.') { throw 'Enter the full name (FQDN) of the old host.' }
    }
    [pscustomobject]@{ Mode = $mode; Old = $old; New = $new; Selected = @($values.Selected | ForEach-Object { [string]$_ }); Confirmed = [bool]$values.Confirmed }
}

function Test-ReplaceAddress([string]$Value, [string]$Old) {
    $parsed = $null
    [ipaddress]::TryParse(([string]$Value).Trim(), [ref]$parsed) -and $parsed.ToString() -eq $Old
}

# A list of addresses with the old one replaced, order kept, duplicates dropped.
function Get-ReplacedList($Values, [string]$Old, [string]$New) {
    $result = New-Object Collections.Generic.List[string]
    foreach ($value in @($Values)) {
        $text = if (Test-ReplaceAddress ([string]$value) $Old) { $New } else { [string]$value }
        if ($text -and -not $result.Contains($text)) { $result.Add($text) }
    }
    ,$result.ToArray()
}

# $Data: the whole record data (Format-DnsValue) for record places. It is part of the id, so records with the same target
# and other fields (MX preference, SRV priority and port) are different places, and the apply step finds the one record shown.
function New-ReplaceItem([string]$Kind, [string]$Zone, [string]$Scope, [string]$Name, [string]$Type, [string]$Current, [string]$Proposed, [bool]$Applicable = $true, [string]$Note = '', [string]$Data = '') {
    $key = "$Kind|$Zone|$Scope|$Name|$Type|$Current|$Data"
    $id = ([BitConverter]::ToString([Security.Cryptography.SHA1]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($key))) -replace '-', '').Substring(0, 16)
    [pscustomobject]@{ Kind = 'Item'; Id = $id; Place = $Kind; Zone = $Zone; Scope = $Scope; Name = $Name; Type = $Type; Current = $Current; Proposed = $Proposed; Applicable = $Applicable; Note = $Note; Data = $Data }
}

# Every place of the old value on the server. $Request from Read-ReplaceRequest.
function Get-ReplaceItems($Request) {
    $serverArgs = Get-AuditServerArgs
    $zones = @(Get-DnsServerZone @serverArgs | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' } | Sort-Object ZoneName)
    $old = $Request.Old; $new = $Request.New
    if ($Request.Mode -eq 'Address') {
        foreach ($forwarder in @(try { (Get-DnsServerForwarder @serverArgs -ErrorAction Stop).IPAddress } catch { })) {
            if (Test-ReplaceAddress ([string]$forwarder) $old) { New-ReplaceItem 'Forwarders' '' '' '' '' $old $new; break }
        }
    }
    foreach ($zone in $zones) {
        $name = [string]$zone.ZoneName
        $type = [string]$zone.ZoneType
        if ($Request.Mode -eq 'Address') {
            if ($type -eq 'Forwarder' -and @($zone.MasterServers | Where-Object { Test-ReplaceAddress ([string]$_) $old }).Count) { New-ReplaceItem 'Conditional forwarder' $name '' '' '' (@($zone.MasterServers) -join ', ') ((Get-ReplacedList $zone.MasterServers $old $new) -join ', ') }
            if ($type -in @('Secondary', 'Stub') -and @($zone.MasterServers | Where-Object { Test-ReplaceAddress ([string]$_) $old }).Count) { New-ReplaceItem "Masters of the $($type.ToLowerInvariant()) zone" $name '' '' $type (@($zone.MasterServers) -join ', ') ((Get-ReplacedList $zone.MasterServers $old $new) -join ', ') }
            if ($type -eq 'Primary') {
                if (@($zone.SecondaryServers | Where-Object { Test-ReplaceAddress ([string]$_) $old }).Count) { New-ReplaceItem 'Zone transfer list' $name '' '' '' (@($zone.SecondaryServers) -join ', ') ((Get-ReplacedList $zone.SecondaryServers $old $new) -join ', ') }
                if (@($zone.NotifyServers | Where-Object { Test-ReplaceAddress ([string]$_) $old }).Count) { New-ReplaceItem 'NOTIFY list' $name '' '' '' (@($zone.NotifyServers) -join ', ') ((Get-ReplacedList $zone.NotifyServers $old $new) -join ', ') }
            }
        }
        if ($type -ne 'Primary' -or $zone.IsReadOnly) { continue }
        $scopes = @('') + @(try { Get-DnsServerZoneScope @serverArgs -ZoneName $name -ErrorAction Stop | ForEach-Object { [string]$_.ZoneScope } | Where-Object { $_ -and $_ -ne $name } } catch { })
        foreach ($scope in $scopes) {
            $recordArgs = @{ ZoneName = $name; ErrorAction = 'Stop' }
            if ($scope) { $recordArgs.ZoneScope = $scope }
            $records = @(try { Get-DnsServerResourceRecord @serverArgs @recordArgs } catch { })
            foreach ($record in $records) {
                $recordType = [string]$record.RecordType
                $owner = [string]$record.HostName
                if ($Request.Mode -eq 'Address') {
                    if ($recordType -in @('A', 'AAAA')) {
                        $value = if ($recordType -eq 'A') { [string]$record.RecordData.IPv4Address } else { [string]$record.RecordData.IPv6Address }
                        if (Test-ReplaceAddress $value $old) { New-ReplaceItem 'Record' $name $scope $owner $recordType $value $new -Data (Format-DnsValue $record.RecordData) }
                    }
                    elseif ($recordType -eq 'PTR' -and $zone.IsReverseLookupZone -and (Get-ReplacePtrAddress $owner $name) -eq $old) {
                        New-ReplaceItem 'Record' $name $scope $owner 'PTR' ([string]$record.RecordData.PtrDomainName) '' $false 'PTR of the old address: create the PTR of the new address in its reverse zone and remove this one.' (Format-DnsValue $record.RecordData)
                    }
                }
                elseif ($script:ReplaceTargetFields.ContainsKey($recordType)) {
                    $value = ([string]$record.RecordData.($script:ReplaceTargetFields[$recordType])).TrimEnd('.')
                    if ($value.ToLowerInvariant() -eq $old) { New-ReplaceItem 'Record' $name $scope $owner $recordType $value $new -Data (Format-DnsValue $record.RecordData) }
                }
            }
        }
    }
}

# The address a PTR owner stands for: 4.3 in 2.1.in-addr.arpa -> 1.2.3.4 (IPv4 only).
function Get-ReplacePtrAddress([string]$Owner, [string]$ZoneName) {
    if ($ZoneName -notlike '*.in-addr.arpa') { return '' }
    $labels = @(@($Owner -split '\.' | Where-Object { $_ -and $_ -ne '@' }) + @(($ZoneName -replace '\.in-addr\.arpa$', '') -split '\.'))
    if ($labels.Count -ne 4) { return '' }
    [array]::Reverse($labels)
    $labels -join '.'
}

# Applies one item. Record changes go through the journal as record edits of their name, so the journal can roll them back.
function Invoke-ReplaceItem($Target, $Item, $Request) {
    $serverArgs = Get-AuditServerArgs
    $list = @($Item.Proposed -split ',\s*' | Where-Object { $_ })
    switch -Wildcard ($Item.Place) {
        'Forwarders' {
            $current = @((Get-DnsServerForwarder @serverArgs -ErrorAction Stop).IPAddress | ForEach-Object { [string]$_ })
            Set-DnsServerForwarder @serverArgs -IPAddress (Get-ReplacedList $current $Request.Old $Request.New) -ErrorAction Stop
        }
        'Conditional forwarder' { Set-DnsServerConditionalForwarderZone @serverArgs -Name $Item.Zone -MasterServers $list -ErrorAction Stop }
        'Masters of the secondary zone' { Set-DnsServerSecondaryZone @serverArgs -Name $Item.Zone -MasterServers $list -ErrorAction Stop }
        'Masters of the stub zone' { Set-DnsServerStubZone @serverArgs -Name $Item.Zone -MasterServers $list -ErrorAction Stop }
        'Zone transfer list' {
            $zone = Get-DnsServerZone @serverArgs -Name $Item.Zone -ErrorAction Stop
            Set-DnsServerPrimaryZone @serverArgs -Name $Item.Zone -SecureSecondaries $zone.SecureSecondaries -SecondaryServers $list -ErrorAction Stop
        }
        'NOTIFY list' {
            $zone = Get-DnsServerZone @serverArgs -Name $Item.Zone -ErrorAction Stop
            Set-DnsServerPrimaryZone @serverArgs -Name $Item.Zone -Notify $zone.Notify -NotifyServers $list -ErrorAction Stop
        }
        'Record' {
            $recordArgs = @{ ZoneName = $Item.Zone }
            if ($Item.Scope) { $recordArgs.ZoneScope = $Item.Scope }
            $field = switch ($Item.Type) { 'A' { 'IPv4Address' } 'AAAA' { 'IPv6Address' } default { $script:ReplaceTargetFields[$Item.Type] } }
            $node = if ($Item.Name -in @('@', '.')) { '@' } else { $Item.Name }
            $matches = @(Get-DnsServerResourceRecord @serverArgs @recordArgs -Name $node -RRType $Item.Type -ErrorAction Stop |
                Where-Object { ([string]$_.RecordData.$field).TrimEnd('.') -eq $Item.Current -and $_.HostName -eq $Item.Name -and (Format-DnsValue $_.RecordData) -ceq $Item.Data })
            if ($matches.Count -ne 1) { throw 'The record changed after the preview: run the preview again.' }
            $current = $matches[0]
            $updated = New-Object Microsoft.Management.Infrastructure.CimInstance -ArgumentList $current
            $updated.RecordData = New-Object Microsoft.Management.Infrastructure.CimInstance -ArgumentList $current.RecordData
            $updated.RecordData.CimInstanceProperties[$field].Value = $(if ($Item.Type -in @('A', 'AAAA')) { $Item.Proposed } else { $Item.Proposed.TrimEnd('.') + '.' })
            Set-DnsServerResourceRecord @serverArgs @recordArgs -OldInputObject $current -NewInputObject $updated -ErrorAction Stop
        }
        default { throw "This place is not changed automatically: $($Item.Place)" }
    }
}

function Invoke-ReplaceWizard($Target) {
    $request = Read-ReplaceRequest $ZoneSettings
    $items = @(Get-ReplaceItems $request)
    if ($Operation -eq 'Preview') { return $items }
    if ($Operation -ne 'Apply') { throw 'Unsupported replace operation.' }
    if (-not $request.Confirmed) { throw 'Confirm the replacement.' }
    $chosen = @($items | Where-Object { $_.Id -in $request.Selected -and $_.Applicable })
    if (-not $chosen.Count) { throw 'Nothing selected, or the selected places changed after the preview.' }
    foreach ($item in $chosen) {
        # Each place is one journal entry: records as record edits of their name (rollback works), lists with their values.
        $script:Page = $(if ($item.Place -eq 'Record') { 'Records' } else { 'ReplaceWizard' })
        $script:Operation = 'Edit'; $script:Zone = $item.Zone; $script:Scope = $item.Scope; $script:Name = $item.Name; $script:RecordType = $item.Type
        $result = 'Done'
        try { Invoke-JournaledChange $Target @{ Replace = "$($request.Mode) $($request.Old) -> $($request.New)"; Place = $item.Place; Was = $item.Current; Now = $item.Proposed } { Invoke-ReplaceItem $Target $item $request } }
        catch { $result = $_.Exception.Message }
        $item | Add-Member -NotePropertyName Result -NotePropertyValue $result -PassThru
    }
}
