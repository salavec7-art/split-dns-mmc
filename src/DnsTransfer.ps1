# Zone transfer policies (Windows Server 2016+): server and zone level, view, add, change, remove, enable and disable.
# Every change is previewed against the secondaries of the zones first: a policy that would refuse a configured
# secondary is applied only after a confirmation.

$script:TransferCriteria = @('ClientSubnet', 'ServerInterfaceIP', 'TimeOfDay', 'InternetProtocol', 'TransportProtocol')

function ConvertTo-TransferPolicyRow($Policy, [string]$Level) {
    $criteria = [ordered]@{}
    foreach ($name in $script:TransferCriteria) { $criteria[$name] = '' }
    foreach ($item in @($Policy.Criteria | Where-Object { $_ })) {
        $type = [string]$item.CriteriaType
        $text = (@($item.Criteria | ForEach-Object { [string]$_ }) -join ';')
        if ($criteria.Contains($type)) { $criteria[$type] = $(if ($criteria[$type]) { "$($criteria[$type]);$text" } else { $text }) }
    }
    [pscustomobject]@{
        Level = $Level; Name = [string]$Policy.Name; ProcessingOrder = [int]$Policy.ProcessingOrder
        Enabled = -not ($Policy.IsEnabled -eq $false -or [string]$Policy.IsEnabled -eq 'False')
        Action = ([string]$Policy.Action).ToUpperInvariant(); Condition = $(if ([string]$Policy.Condition) { ([string]$Policy.Condition).ToUpperInvariant() } else { 'AND' })
        ClientSubnet = $criteria.ClientSubnet; ServerInterfaceIP = $criteria.ServerInterfaceIP; TimeOfDay = $criteria.TimeOfDay
        InternetProtocol = $criteria.InternetProtocol; TransportProtocol = $criteria.TransportProtocol
        Criteria = (@($script:TransferCriteria | Where-Object { $criteria[$_] } | ForEach-Object { "$_ $($criteria[$_])" }) -join '; ')
    }
}

# Policy object in the shape the audit decision code reads (Criteria with CriteriaType / Criteria, Content empty).
function ConvertTo-TransferDecisionPolicy($Row) {
    [pscustomobject]@{
        Name = $Row.Name; Action = $Row.Action; Condition = $Row.Condition; ProcessingOrder = $Row.ProcessingOrder; IsEnabled = $Row.Enabled; Content = @()
        Criteria = @(foreach ($name in $script:TransferCriteria) { if ($Row.$name) { [pscustomobject]@{ CriteriaType = $name; Criteria = [string]$Row.$name } } })
    }
}

# Which secondaries may transfer the zone. Server-level policies are applied before zone-level ones, each by
# processing order; the first matching one decides. A transfer comes over TCP.
function Get-TransferDecision($ServerRows, $ZoneRows, [string]$ZoneName, [string]$Address, $Networks, [datetime]$Now = (Get-Date)) {
    $ordered = @(@($ServerRows | Where-Object Enabled | Sort-Object ProcessingOrder) + @($ZoneRows | Where-Object Enabled | Sort-Object ProcessingOrder)) |
        ForEach-Object { ConvertTo-TransferDecisionPolicy $_ }
    $ip = [ipaddress]$Address
    $request = @{ Name = $ZoneName; Type = 'AXFR'; Time = (New-TimeSpan -Hours $Now.Hour -Minutes $Now.Minute); Address = $ip; Transport = 'TCP'
        Protocol = $(if ($ip.AddressFamily -eq 'InterNetwork') { 'IPv4' } else { 'IPv6' }) }
    Get-AuditPolicyDecision $ordered $request $Networks $ZoneName
}

function Get-TransferNetworks {
    $serverArgs = Get-AuditServerArgs
    $networks = @{}
    foreach ($subnet in @(Get-DnsServerClientSubnet @serverArgs -ErrorAction SilentlyContinue)) {
        $networks[[string]$subnet.Name] = [pscustomobject]@{ Name = [string]$subnet.Name
            IPv4Subnet = @($subnet.IPv4Subnet | ForEach-Object { [string]$_ }); IPv6Subnet = @($subnet.IPv6Subnet | ForEach-Object { [string]$_ }) }
    }
    $networks
}

# Rows of the secondaries check: one per zone and secondary (the zone's transfer list and NOTIFY list).
function Get-TransferSecondaryRows($Zones, $ServerRows, $ZoneRows, $Networks) {
    foreach ($zone in @($Zones)) {
        $name = [string]$zone.ZoneName
        $mode = [string]$zone.SecureSecondaries
        $addresses = @(@($zone.SecondaryServers) + @($zone.NotifyServers) | ForEach-Object { [string]$_ } | Where-Object { $_ } | Sort-Object -Unique)
        $own = @($ZoneRows | Where-Object Level -eq $name)
        foreach ($address in $addresses) {
            $listed = $mode -ne 'TransferToSecureServers' -or $address -in @($zone.SecondaryServers | ForEach-Object { [string]$_ })
            $decision = Get-TransferDecision $ServerRows $own $name $address $Networks
            # Unknown: the policy depends on what the check cannot know (the server address the secondary asks, a missing network).
            $result = if (-not $listed -or $mode -eq 'NoTransfer') { 'Not in the transfer list of the zone' }
                elseif ($decision.State -eq 'Unknown' -and $decision.Action -ne 'Allow') { 'Depends on the request' }
                elseif ($decision.Action -eq 'Deny') { 'Refused by a policy' }
                elseif ($decision.Action -eq 'Ignore') { 'Dropped by a policy' }
                else { 'Allowed' }
            [pscustomobject]@{ Zone = $name; Secondary = $address; Mode = $mode; Result = $result; Policy = $decision.Policy
                Severity = $(if ($result -in @('Refused by a policy', 'Dropped by a policy')) { 'Warning' } elseif ($result -eq 'Allowed') { 'OK' } else { 'Review' }) }
        }
    }
}

function Read-TransferPolicies([string]$ZoneName) {
    $serverArgs = Get-AuditServerArgs
    $zones = @(Get-DnsServerZone @serverArgs | Where-Object { -not $_.IsAutoCreated -and [string]$_.ZoneType -eq 'Primary' -and $_.ZoneName -ne 'TrustAnchors' } | Sort-Object ZoneName)
    if ($ZoneName) { $zones = @($zones | Where-Object { $_.ZoneName -eq $ZoneName }) }
    $serverRows = @(Get-DnsServerZoneTransferPolicy @serverArgs -ErrorAction Stop | ForEach-Object { ConvertTo-TransferPolicyRow $_ 'Server' })
    $zoneRows = @(foreach ($zone in $zones) {
        try { Get-DnsServerZoneTransferPolicy @serverArgs -ZoneName $zone.ZoneName -ErrorAction Stop | ForEach-Object { ConvertTo-TransferPolicyRow $_ ([string]$zone.ZoneName) } } catch { }
    })
    [pscustomobject]@{ Zones = $zones; ServerRows = $serverRows; ZoneRows = $zoneRows; Networks = (Get-TransferNetworks) }
}

# Policy fields from the editor: Level (Server or a zone), Name, Action, Condition, ProcessingOrder, Enabled and the criteria.
function Read-TransferPolicyValues([string]$Json) {
    $values = $Json | ConvertFrom-Json
    if (-not $values.Name -or $values.Name -notmatch '^[\w\-\.]{1,256}$') { throw 'Enter a policy name: letters, digits, hyphens, dots and underscores.' }
    if (-not $values.Level) { throw 'Choose the server or a zone.' }
    if ([string]$values.Action -notin @('ALLOW', 'DENY', 'IGNORE')) { throw 'Choose Allow, Deny or Ignore.' }
    if ([string]$values.Condition -notin @('AND', 'OR')) { throw 'Choose AND or OR.' }
    $criteria = @($script:TransferCriteria | Where-Object { [string]$values.$_ })
    if (-not $criteria.Count) { throw 'A policy needs at least one criterion.' }
    foreach ($name in $criteria) {
        foreach ($clause in (([string]$values.$name) -split ';' | Where-Object { $_.Trim() })) {
            if ($clause.Trim() -notmatch '^(EQ|NE),\S') { throw "$name`: every clause starts with EQ, or NE, followed by values (EQ,value1,value2;NE,value3)." }
            if ($name -eq 'TimeOfDay') {
                foreach ($range in @($clause.Trim().Substring(3) -split ',')) {
                    # The server rounds the times to 15 minutes without asking: refuse other times instead of a silent change.
                    if ($range.Trim() -notmatch '^([01]?\d|2[0-3]):(00|15|30|45)-(([01]?\d|2[0-3]):(00|15|30|45)|24:00)$') { throw "TimeOfDay: use ranges like 22:00-06:00 in steps of 15 minutes ($range)." }
                }
            }
        }
    }
    $row = [pscustomobject]@{ Level = [string]$values.Level; Name = [string]$values.Name; ProcessingOrder = [int]$values.ProcessingOrder
        Enabled = [bool]$values.Enabled; Action = [string]$values.Action; Condition = [string]$values.Condition
        ClientSubnet = [string]$values.ClientSubnet; ServerInterfaceIP = [string]$values.ServerInterfaceIP; TimeOfDay = [string]$values.TimeOfDay
        InternetProtocol = [string]$values.InternetProtocol; TransportProtocol = [string]$values.TransportProtocol; Criteria = '' }
    $row.Criteria = (@($criteria | ForEach-Object { "$_ $($row.$_)" }) -join '; ')
    [pscustomobject]@{ Row = $row; Original = [string]$values.Original; OriginalLevel = [string]$values.OriginalLevel; Confirmed = [bool]$values.Confirmed; Operation = [string]$values.Operation }
}

# The policy set after the change: $Change.Row replaces the policy Original of OriginalLevel (or is added); $Remove drops it.
function Get-TransferPolicySet($State, $Change, [switch]$Remove) {
    $all = @($State.ServerRows) + @($State.ZoneRows)
    $key = if ($Change.Original) { "$($Change.OriginalLevel)|$($Change.Original)" } else { "$($Change.Row.Level)|$($Change.Row.Name)" }
    $kept = @($all | Where-Object { "$($_.Level)|$($_.Name)" -ne $key })
    if (-not $Remove) { $kept += $Change.Row }
    [pscustomobject]@{ ServerRows = @($kept | Where-Object Level -eq 'Server'); ZoneRows = @($kept | Where-Object Level -ne 'Server') }
}

# Secondaries whose result changes with the change: before -> after.
function Compare-TransferSecondaries($Zones, $Before, $After, $Networks) {
    $old = @{}
    foreach ($row in @(Get-TransferSecondaryRows $Zones $Before.ServerRows $Before.ZoneRows $Networks)) { $old["$($row.Zone)|$($row.Secondary)"] = $row }
    foreach ($row in @(Get-TransferSecondaryRows $Zones $After.ServerRows $After.ZoneRows $Networks)) {
        $was = $old["$($row.Zone)|$($row.Secondary)"]
        if ($was -and $was.Result -eq $row.Result) { continue }
        [pscustomobject]@{ Zone = $row.Zone; Secondary = $row.Secondary; Before = $(if ($was) { $was.Result } else { '' }); After = $row.Result; Policy = $row.Policy; Severity = $row.Severity }
    }
}

function Get-TransferPolicyArguments($Row) {
    # The server warns that times are rounded to 15 minutes even when they already are: the editor allows only such times.
    $arguments = @{ Name = $Row.Name; Action = $Row.Action; Condition = $Row.Condition; ErrorAction = 'Stop'; WarningAction = 'SilentlyContinue' }
    if ($Row.ProcessingOrder -gt 0) { $arguments.ProcessingOrder = [uint32]$Row.ProcessingOrder }
    if (-not $Row.Enabled) { $arguments.Disable = $true }
    if ($Row.Level -ne 'Server') { $arguments.ZoneName = $Row.Level }
    foreach ($name in $script:TransferCriteria) { if ($Row.$name) { $arguments[$name] = $Row.$name } }
    $arguments
}

function Invoke-TransferPolicies($Target) {
    $serverArgs = Get-AuditServerArgs
    $state = Read-TransferPolicies $Zone
    if ($Operation -eq 'Read') {
        foreach ($row in @($state.ServerRows) + @($state.ZoneRows)) { $row | Add-Member -NotePropertyName Kind -NotePropertyValue 'Policy' -PassThru }
        foreach ($row in @(Get-TransferSecondaryRows $state.Zones $state.ServerRows $state.ZoneRows $state.Networks)) { $row | Add-Member -NotePropertyName Kind -NotePropertyValue 'Secondary' -PassThru }
        foreach ($zone in $state.Zones) { [pscustomobject]@{ Kind = 'Zone'; Zone = [string]$zone.ZoneName; Mode = [string]$zone.SecureSecondaries } }
        foreach ($network in @($state.Networks.Keys | Sort-Object)) { [pscustomobject]@{ Kind = 'Network'; Name = $network } }
        return
    }
    $change = Read-TransferPolicyValues $ZoneSettings
    $row = $change.Row
    # A preview is made for the change the dialog is about to send (Operation in the values).
    $kind = if ($Operation -eq 'Preview') { $(if ($change.Operation) { $change.Operation } elseif ($change.Original) { 'Edit' } else { 'Add' }) } else { $Operation }
    $existing = @(@($state.ServerRows) + @($state.ZoneRows) | Where-Object { $_.Level -eq $(if ($change.Original) { $change.OriginalLevel } else { $row.Level }) -and $_.Name -eq $(if ($change.Original) { $change.Original } else { $row.Name }) }) | Select-Object -First 1
    if ($kind -eq 'Add' -and $existing) { throw "A transfer policy named $($row.Name) already exists there." }
    if ($kind -in @('Edit', 'Remove', 'Enable', 'Disable') -and -not $existing) { throw 'The policy is no longer on the server: refresh the list.' }
    if ($kind -in @('Enable', 'Disable')) { $row = $existing.PSObject.Copy(); $row.Enabled = $kind -eq 'Enable'; $change.Row = $row; $change.Original = $existing.Name; $change.OriginalLevel = $existing.Level }
    $after = Get-TransferPolicySet $state $change -Remove:($kind -eq 'Remove')
    $effects = @(Compare-TransferSecondaries $state.Zones $state $after $state.Networks)
    # Confirmation is needed when a secondary may lose the transfer, also when it depends on the request.
    $blocked = @($effects | Where-Object { $_.After -in @('Refused by a policy', 'Dropped by a policy', 'Depends on the request') })
    if ($Operation -eq 'Preview' -or ($blocked.Count -and -not $change.Confirmed)) {
        foreach ($effect in $effects) { $effect | Add-Member -NotePropertyName Kind -NotePropertyValue 'Effect' -PassThru }
        [pscustomobject]@{ Kind = 'Preview'; Blocked = $blocked.Count; Effects = $effects.Count; Applied = $false }
        return
    }
    $levelArgs = if ($existing -and $existing.Level -ne 'Server') { @{ ZoneName = $existing.Level } } else { @{} }
    switch ($Operation) {
        'Add' { $newArgs = Get-TransferPolicyArguments $row; Add-DnsServerZoneTransferPolicy @serverArgs @newArgs | Out-Null }
        'Remove' { Remove-DnsServerZoneTransferPolicy @serverArgs @levelArgs -Name $existing.Name -Force -ErrorAction Stop }
        { $_ -in @('Enable', 'Disable', 'Edit') } {
            # Set cannot change the action or clear a criterion: the policy is replaced, and put back if the new one is refused.
            Remove-DnsServerZoneTransferPolicy @serverArgs @levelArgs -Name $existing.Name -Force -ErrorAction Stop
            try { $newArgs = Get-TransferPolicyArguments $row; Add-DnsServerZoneTransferPolicy @serverArgs @newArgs | Out-Null }
            catch {
                $message = $_.Exception.Message
                try { $oldArgs = Get-TransferPolicyArguments $existing; Add-DnsServerZoneTransferPolicy @serverArgs @oldArgs | Out-Null; throw "The change was refused, the policy was restored: $message" }
                catch { if ($_.Exception.Message -like 'The change was refused*') { throw } throw "The change was refused and the old policy could not be restored: $message / $($_.Exception.Message)" }
            }
        }
    }
    foreach ($effect in $effects) { $effect | Add-Member -NotePropertyName Kind -NotePropertyValue 'Effect' -PassThru }
    [pscustomobject]@{ Kind = 'Preview'; Blocked = $blocked.Count; Effects = $effects.Count; Applied = $true }
}
