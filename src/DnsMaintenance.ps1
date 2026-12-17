function New-DnsSettingRow([string]$Label, $Value, [string]$Setting = '') {
    [pscustomobject]@{ Name = $Label; Value = $Value -join ', '; _Setting = $Setting }
}

function Read-DnsMaintenanceSettings($Target) {
    $reads = [ordered]@{
        'Server forwarders' = {
            $addresses = @((Get-DnsServerForwarder @Target).IPAddress | ForEach-Object { [string]$_ } | Where-Object { $_ })
            $row = New-DnsSettingRow 'Server forwarders' $addresses 'Forwarders'
            # Tooltip: which public resolver and filtering level each forwarder is (catalog in DnsAudit.ps1)
            $profiles = Format-AuditForwarderProfiles $addresses
            $row | Add-Member -NotePropertyMembers @{ _Help = ($profiles.Lines -join "`n"); _Warning = $profiles.Levels.Count -gt 1 }
            $row
        }
        'Recursion' = { New-DnsSettingRow 'Recursion' (Get-DnsServerRecursion @Target).Enable 'Recursion' }
        'Listening addresses' = { New-DnsSettingRow 'Listening addresses' (Get-DnsServerSetting @Target -All).ListeningIPAddress 'Interfaces' }
        'Global query block list' = {
            $block = Get-DnsServerGlobalQueryBlockList @Target
            New-DnsSettingRow 'Global query block list enabled' $block.Enable 'BlockEnabled'
            New-DnsSettingRow 'Global query block list' $block.List 'BlockList'
        }
        'DNS response rate limiting' = {
            $rrl = Get-DnsServerResponseRateLimiting @Target
            New-DnsSettingRow 'DNS response rate limiting' $rrl.Mode 'Rrl'
            New-DnsSettingRow 'Responses per second' $rrl.ResponsesPerSec 'RrlResponses'
            New-DnsSettingRow 'Errors per second' $rrl.ErrorsPerSec 'RrlErrors'
        }
        'Cache locking (%)' = {
            $value = (Get-DnsServerCache @Target).LockingPercent
            $row = New-DnsSettingRow 'Cache locking (%)' $value 'CacheLocking'
            if ($null -ne $value -and [int]$value -lt 100) {
                $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue 'Below 100 %: a cached record can be replaced before its TTL ends, which makes cache poisoning easier.'
            }
            $row
        }
        'Socket pool size' = {
            $setting = Get-DnsServerSetting @Target -All -WarningAction SilentlyContinue
            $value = $setting.SocketPoolSize
            $row = New-DnsSettingRow 'Socket pool size' $value
            $warning = if ([int]$setting.SendPort -ne 0) { 'SendPort is set: all outgoing queries leave from one fixed port and the socket pool is not used.' }
                elseif ($null -ne $value -and [int]$value -lt 2500) { 'Fewer than 2500 source ports: forged replies are easier to match, which makes cache poisoning easier.' }
            if ($warning) { $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue $warning }
            $ranges = @($setting.SocketPoolExcludedPortRanges | ForEach-Object { [string]$_ } | Where-Object { $_ })
            if ([int]$setting.SendPort -ne 0 -or $ranges.Count) {
                $help = @("Send port: $($setting.SendPort)")
                if ($ranges.Count) { $help += 'Excluded port ranges: ' + ($ranges -join ', ') }
                $row | Add-Member -NotePropertyName _Help -NotePropertyValue ($help -join "`n")
            }
            $row
        }
        'BIND secondaries' = {
            $setting = Get-DnsServerSetting @Target -All -WarningAction SilentlyContinue
            $row = New-DnsSettingRow 'BIND secondaries' $setting.BindSecondaries 'BindSecondaries'
            if ($row.Value -eq 'True') {
                $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue 'Zone transfers to non-Microsoft servers go one record per message. Needed only for BIND older than 4.9.4.'
            }
            $row
            $options = [uint32]$setting.UpdateOptions
            $row = New-DnsSettingRow 'Dynamic update restrictions' ('0x{0:X8}' -f $options) 'UpdateOptions'
            $secureOpen = @(1, 2, 4 | Where-Object { -not ($options -band ($_ -shl 8)) })
            if (@(1, 2, 4 | Where-Object { -not ($options -band $_) }).Count) {
                $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue 'Non-secure updates may change SOA or NS records or create delegations.'
            }
            elseif ($secureOpen.Count) {
                $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue 'Secure updates may change SOA or NS records or create delegations. Recommended 0x0000070F.'
            }
            $row
            New-DnsSettingRow 'Round robin' $setting.RoundRobin 'RoundRobin'
            New-DnsSettingRow 'Netmask ordering' $setting.LocalNetPriority 'LocalNetPriority'
            $prefix = ConvertTo-AuditNetmaskPrefix $setting.LocalNetPriorityMask
            $row = New-DnsSettingRow 'Netmask ordering prefix length' $(if ($null -ne $prefix) { $prefix } else { '0x{0:X8}' -f [uint32]$setting.LocalNetPriorityMask }) 'LocalNetPriorityMask'
            if ($null -eq $prefix) { $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue 'The mask is not a contiguous host part.' }
            $row
            $flag = [int]$setting.NameCheckFlag
            $row = New-DnsSettingRow 'Name checking' $(if ($flag -ge 0 -and $flag -lt 4) { $script:AuditNameCheckModes[$flag] } else { $flag }) 'NameCheckFlag'
            if ($flag -eq 0) { $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue 'Strict RFC rejects names with an underscore (AD SRV, DKIM, DMARC records).' }
            elseif ($flag -eq 3) { $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue 'Name checking is off.' }
            $row
            $timeout = Get-AuditTransferTimeoutState $setting
            $row = New-DnsSettingRow 'Zone transfer connect timeout (s)' $timeout.Connect 'XfrConnectTimeout'
            if ($timeout.ConnectProblem) { $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue $timeout.ConnectProblem }
            $row
            $row = New-DnsSettingRow 'Zone transfer throttle multiplier' $timeout.Throttle 'XfrThrottleMultiplier'
            if ($timeout.ThrottleProblem) { $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue $timeout.ThrottleProblem }
            $row
        }
        'EDNS0' = {
            $edns = Get-DnsServerEDns @Target
            $row = New-DnsSettingRow 'EDNS reception' $edns.EnableReception 'EdnsReception'
            if (-not $edns.EnableReception) { $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue 'Clients get UDP answers of 512 bytes at most and no DNSSEC records.' }
            $row
            $row = New-DnsSettingRow 'EDNS probes' $edns.EnableProbes 'EdnsProbes'
            if (-not $edns.EnableProbes) { $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue 'The server does not get DNSSEC records and large answers from other servers over UDP.' }
            $row
            $timeout = [int]([timespan]$edns.CacheTimeout).TotalSeconds
            $row = New-DnsSettingRow 'EDNS cache timeout (s)' $timeout 'EdnsCacheTimeout'
            if ($timeout -gt 86400) { $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue 'More than a day. Recommended 900 seconds.' }
            $row
            $udp = [int](Get-DnsServerSetting @Target -All -WarningAction SilentlyContinue).MaximumUdpPacketSize
            $row = New-DnsSettingRow 'Maximum UDP packet size (bytes)' $udp 'MaximumUdpPacketSize'
            if ($udp -le 512) { $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue '512 bytes or less, EDNS gives no larger answers.' }
            elseif ($udp -gt 1232) { $row | Add-Member -NotePropertyName _WarningText -NotePropertyValue 'Above 1232 bytes answers may be fragmented on the internet.' }
            $row
        }
        'Zone transfer policies' = { New-DnsSettingRow 'Zone transfer policies' @(Get-DnsServerZoneTransferPolicy @Target).Count }
        'Root hints' = {
            foreach ($hint in (Get-DnsServerRootHint @Target)) {
                $nameServer = [string]$hint.NameServer.RecordData.NameServer
                $addresses = @($hint.IPAddress | ForEach-Object { [string]$_.RecordData.IPv4Address + [string]$_.RecordData.IPv6Address } | Where-Object { $_ })
                New-DnsSettingRow "Root hint: $nameServer" $addresses "RootHint:$nameServer"
            }
            New-DnsSettingRow 'Add root hint...' '' 'RootHintAdd'
        }
        'Automatic scavenging' = {
            $scavenging = Get-DnsServerScavenging @Target
            New-DnsSettingRow 'Automatic scavenging' $scavenging.ScavengingState 'Scavenging'
            New-DnsSettingRow 'Scavenging interval (hours)' $scavenging.ScavengingInterval.TotalHours 'ScavengingInterval'
        }
    }
    foreach ($item in $reads.GetEnumerator()) {
        try { & $item.Value }
        catch { New-DnsSettingRow $item.Key $_.Exception.Message }
    }
}

# MaximumUdpPacketSize cannot be changed through the DNS API: Set-DnsServerSetting reports it as read-only and
# dnscmd /config returns 9553. The DNS service reads it from the registry at startup, so the value is written there
# through CIM (StdRegProv, no PowerShell remoting needed) and the service is restarted; the effective value is read back.
function Set-DnsMaximumUdpPacketSize($Target, [uint32]$Size) {
    $cim = @{ ErrorAction = 'Stop' }
    if ($Target.CimSession) { $cim.CimSession = $Target.CimSession }
    elseif ($Target.ComputerName) { $cim.ComputerName = $Target.ComputerName }
    $key = @{ hDefKey = [uint32]2147483650; sSubKeyName = 'SYSTEM\CurrentControlSet\Services\DNS\Parameters'; sValueName = 'MaximumUdpPacketSize' }
    $service = Get-CimInstance @cim -ClassName 'Win32_Service' -Filter "Name='DNS'"
    if (-not $service) { throw 'The DNS Server service was not found.' }
    # previous value, restored if the change does not take effect: 0 = read; no such value (Windows default 4000) is
    # 2 (ERROR_FILE_NOT_FOUND) by the documentation, StdRegProv also answers 1 for it in practice
    $read = Invoke-CimMethod @cim -Namespace 'root/default' -ClassName 'StdRegProv' -MethodName 'GetDWORDValue' -Arguments $key
    if ([int]$read.ReturnValue -notin @(0, 1, 2)) { throw "Registry read failed (code $([int]$read.ReturnValue))." }
    $previous = if ([int]$read.ReturnValue -eq 0) { [uint32]$read.uValue } else { $null }
    # DeleteValue: 0, or 2 (ERROR_FILE_NOT_FOUND) when the value is already absent; SetDWORDValue succeeds only with 0.
    $setValue = {
        param($Value)
        if ($null -eq $Value) {
            $call = Invoke-CimMethod @cim -Namespace 'root/default' -ClassName 'StdRegProv' -MethodName 'DeleteValue' -Arguments @{
                hDefKey = $key.hDefKey; sSubKeyName = $key.sSubKeyName; sValueName = $key.sValueName }
            if ([int]$call.ReturnValue -notin @(0, 2)) { throw "The registry value could not be removed (DeleteValue code $([int]$call.ReturnValue))." }
        } else {
            $call = Invoke-CimMethod @cim -Namespace 'root/default' -ClassName 'StdRegProv' -MethodName 'SetDWORDValue' -Arguments ($key + @{ uValue = [uint32]$Value })
            if ([int]$call.ReturnValue -ne 0) { throw "The registry value could not be written (SetDWORDValue code $([int]$call.ReturnValue))." }
        }
    }
    # Returns '' when the service reached the state, otherwise the reason.
    $step = {
        param($Method, $State)
        $svc = Get-CimInstance @cim -ClassName 'Win32_Service' -Filter "Name='DNS'"
        if ($svc.State -eq $State) { return '' }
        $result = Invoke-CimMethod -InputObject $svc -MethodName $Method -ErrorAction Stop
        if ([int]$result.ReturnValue -notin @(0, 10)) { return "$Method returned $([int]$result.ReturnValue)" }
        $deadline = [datetime]::Now.AddSeconds(60)
        do {
            Start-Sleep -Milliseconds 500
            $svc = Get-CimInstance @cim -ClassName 'Win32_Service' -Filter "Name='DNS'"
        } while ($svc.State -ne $State -and [datetime]::Now -lt $deadline)
        if ($svc.State -ne $State) { return "the service did not reach the state $State in 60 seconds (now $($svc.State))" }
        return ''
    }
    $previousText = if ($null -eq $previous) { 'not set (default 4000)' } else { [string]$previous }
    & $setValue $Size
    $readEffective = {
        $deadline = [datetime]::Now.AddSeconds(30)
        $value = $null
        do {
            try { $value = [int](Get-DnsServerSetting @Target -All -WarningAction SilentlyContinue -ErrorAction Stop).MaximumUdpPacketSize }
            catch { Start-Sleep -Seconds 1 }
        } while ($null -eq $value -and [datetime]::Now -lt $deadline)
        return $value
    }
    $problem = try { & $step 'StopService' 'Stopped' } catch { $_.Exception.Message }
    if (-not $problem) { $problem = try { & $step 'StartService' 'Running' } catch { $_.Exception.Message } }
    if (-not $problem) {
        $effective = & $readEffective
        if ($effective -ne [int]$Size) { $problem = "the DNS server uses $(if ($null -eq $effective) { 'an unknown value' } else { $effective }) after the restart" }
    }
    if ($problem) {
        # Put the previous value back and restart the service with it (start it if it is stopped), then say what state it is in.
        $restore = "The previous value ($previousText) was put back."
        try { & $setValue $previous } catch { $restore = "The previous value ($previousText) could not be put back: $($_.Exception.Message)" }
        $again = try {
            $svcState = (Get-CimInstance @cim -ClassName 'Win32_Service' -Filter "Name='DNS'").State
            $r = if ($svcState -eq 'Running') { & $step 'StopService' 'Stopped' } else { '' }
            if (-not $r) { $r = & $step 'StartService' 'Running' }
            $r
        } catch { $_.Exception.Message }
        $state = try { (Get-CimInstance @cim -ClassName 'Win32_Service' -Filter "Name='DNS'").State } catch { 'unknown' }
        $now = if ($state -eq 'Running') { & $readEffective } else { $null }
        throw ("DNS Server service with MaximumUdpPacketSize {0}: {1}. {2} DNS Server service now: {3}{4}{5}." -f
            $Size, $problem, $restore, $state, $(if ($null -ne $now) { ", UDP size in use $now" } else { '' }), $(if ($again) { " ($again)" } else { '' }))
    }
}

function Set-DnsMaintenanceSetting($Target) {
    switch ($Name) {
        { $_ -like 'RootHint:*' -or $_ -eq 'RootHintAdd' } {
            $serverName = if ($Name -eq 'RootHintAdd') { $Peer } else { $Name.Substring('RootHint:'.Length) }
            $serverName = $serverName.Trim().TrimEnd('.')
            if ([Uri]::CheckHostName($serverName) -ne 'Dns' -or -not $serverName.Contains('.')) { throw 'Enter a valid DNS name.' }
            $desired = @(Read-ZonePropertyAddresses $MaintenanceValue)
            if (-not $desired.Count) { throw 'Enter at least one IP address.' }
            $existing = Get-DnsServerRootHint @Target | Where-Object { ([string]$_.NameServer.RecordData.NameServer).TrimEnd('.') -eq $serverName }
            if ($Name -eq 'RootHintAdd' -and $existing) { throw 'The root hint already exists. Edit it in the list.' }
            $actual = @($existing.IPAddress | ForEach-Object { [string]$_.RecordData.IPv4Address + [string]$_.RecordData.IPv6Address } | Where-Object { $_ })
            $add = @($desired | Where-Object { [string]$_ -notin $actual } | Sort-Object -Unique)
            $remove = @($actual | Where-Object { [ipaddress]$_ -notin $desired })
            if ($add.Count) { Add-DnsServerRootHint @Target -NameServer "$serverName." -IPAddress $add | Out-Null }
            if ($remove.Count) { Remove-DnsServerRootHint @Target -NameServer "$serverName." -IPAddress $remove -Force | Out-Null }
        }
        { $_ -in @('EdnsReception','EdnsProbes') } {
            $enabled = [bool]::Parse($MaintenanceValue)
            if ($Name -eq 'EdnsReception') { Set-DnsServerEDns @Target -EnableReception $enabled }
            else { Set-DnsServerEDns @Target -EnableProbes $enabled }
        }
        { $_ -in @('EdnsCacheTimeout','MaximumUdpPacketSize') } {
            $number = [uint32]0
            if (-not [uint32]::TryParse($MaintenanceValue, [ref]$number)) { throw 'Enter a non-negative integer.' }
            if ($Name -eq 'EdnsCacheTimeout') {
                if ($number -lt 1 -or $number -gt 604800) { throw 'Enter an EDNS cache timeout from 1 to 604800 seconds.' }
                Set-DnsServerEDns @Target -CacheTimeout ([timespan]::FromSeconds($number))
            }
            else {
                if ($number -lt 512 -or $number -gt 16384) { throw 'Enter a UDP packet size from 512 to 16384 bytes.' }
                Set-DnsMaximumUdpPacketSize $Target $number
            }
        }
        'UpdateOptions' {
            $text = ([string]$MaintenanceValue).Trim()
            $options = [uint32]0
            $parsed = if ($text -match '^0x([0-9a-f]{1,8})$') { [uint32]::TryParse($Matches[1], [Globalization.NumberStyles]::HexNumber, $null, [ref]$options) }
                else { [uint32]::TryParse($text, [ref]$options) }
            if (-not $parsed) { throw 'Enter the value as a hexadecimal number (0x0000070F) or a decimal number.' }
            $settings = Get-DnsServerSetting @Target -All -WarningAction SilentlyContinue
            $settings.UpdateOptions = $options
            Set-DnsServerSetting @Target -InputObject $settings -WarningAction SilentlyContinue
        }
        'LocalNetPriorityMask' {
            $prefix = 0
            if (-not [int]::TryParse(([string]$MaintenanceValue).Trim().TrimStart('/'), [ref]$prefix) -or $prefix -lt 8 -or $prefix -gt 32) {
                throw 'Enter a prefix length from 8 to 32.'
            }
            $settings = Get-DnsServerSetting @Target -All -WarningAction SilentlyContinue
            $settings.LocalNetPriorityMask = ConvertFrom-AuditNetmaskPrefix $prefix
            Set-DnsServerSetting @Target -InputObject $settings -WarningAction SilentlyContinue
        }
        { $_ -in @('Recursion','BlockEnabled','Scavenging','BindSecondaries','RoundRobin','LocalNetPriority') } {
            $enabled = [bool]::Parse($MaintenanceValue)
            switch ($Name) {
                { $_ -in @('BindSecondaries','RoundRobin','LocalNetPriority') } {
                    $settings = Get-DnsServerSetting @Target -All -WarningAction SilentlyContinue
                    $settings.$Name = $enabled
                    Set-DnsServerSetting @Target -InputObject $settings -WarningAction SilentlyContinue
                }
                'Recursion' { Set-DnsServerRecursion @Target -Enable $enabled }
                'BlockEnabled' { Set-DnsServerGlobalQueryBlockList @Target -Enable $enabled }
                'Scavenging' { Set-DnsServerScavenging @Target -ScavengingState $enabled }
            }
        }
        { $_ -in @('Forwarders','Interfaces') } {
            $addresses = @(Read-ZonePropertyAddresses $MaintenanceValue)
            if (-not $addresses.Count) { throw 'Enter at least one IP address.' }
            if ($Name -eq 'Forwarders') { Set-DnsServerForwarder @Target -IPAddress $addresses }
            else {
                $settings = Get-DnsServerSetting @Target -All
                $settings.ListeningIPAddress = [string[]]$addresses
                Set-DnsServerSetting @Target -InputObject $settings
            }
        }
        'BlockList' {
            $names = @($MaintenanceValue -split '[,;\s]+' | Where-Object { $_ })
            if (@($names | Where-Object { [Uri]::CheckHostName($_) -ne 'Dns' }).Count) { throw 'Enter valid DNS names.' }
            Set-DnsServerGlobalQueryBlockList @Target -List ([string[]]$names)
        }
        'NameCheckFlag' {
            $flag = [array]::IndexOf([string[]]$script:AuditNameCheckModes, [string]$MaintenanceValue)
            if ($flag -lt 0) { throw 'Select a valid name checking mode.' }
            $settings = Get-DnsServerSetting @Target -All -WarningAction SilentlyContinue
            $settings.NameCheckFlag = [uint32]$flag
            Set-DnsServerSetting @Target -InputObject $settings -WarningAction SilentlyContinue
        }
        'Rrl' {
            if ($MaintenanceValue -notin @('Enable','Disable','LogOnly')) { throw 'Select a valid RRL mode.' }
            Set-DnsServerResponseRateLimiting @Target -Mode $MaintenanceValue -Force
        }
        { $_ -in @('RrlResponses','RrlErrors','CacheLocking','ScavengingInterval','XfrConnectTimeout','XfrThrottleMultiplier') } {
            $number = [uint32]0
            if (-not [uint32]::TryParse($MaintenanceValue, [ref]$number)) { throw 'Enter a non-negative integer.' }
            switch ($Name) {
                { $_ -in @('XfrConnectTimeout','XfrThrottleMultiplier') } {
                    if ($Name -eq 'XfrConnectTimeout' -and ($number -lt 5 -or $number -gt 120)) { throw 'Enter a zone transfer connect timeout from 5 to 120 seconds.' }
                    if ($Name -eq 'XfrThrottleMultiplier' -and $number -gt 100) { throw 'Enter a zone transfer throttle multiplier from 0 to 100.' }
                    $settings = Get-DnsServerSetting @Target -All -WarningAction SilentlyContinue
                    $settings.$Name = $number
                    Set-DnsServerSetting @Target -InputObject $settings -WarningAction SilentlyContinue
                }
                'RrlResponses' { Set-DnsServerResponseRateLimiting @Target -ResponsesPerSec $number -Force }
                'RrlErrors' { Set-DnsServerResponseRateLimiting @Target -ErrorsPerSec $number -Force }
                'CacheLocking' { Set-DnsServerCache @Target -LockingPercent $number }
                'ScavengingInterval' {
                    if ($number -lt 1 -or $number -gt 8760) { throw 'Enter a scavenging interval from 1 to 8760 hours.' }
                    Set-DnsServerScavenging @Target -ScavengingInterval ([timespan]::FromHours($number))
                }
            }
        }
        default { throw 'Select an editable DNS server setting.' }
    }
}

function Get-ScavengingSubnet($Record, [string]$ZoneName) {
    if ($Record.RecordType -eq 'A') { return ([string]$Record.RecordData.IPv4Address -replace '\.\d+$', '.0/24') }
    if ($Record.RecordType -eq 'AAAA') {
        $bytes = ([ipaddress]$Record.RecordData.IPv6Address).GetAddressBytes()
        [Array]::Clear($bytes, 8, 8)
        return ([ipaddress]::new([byte[]]$bytes)).ToString() + '/64'
    }
    if ($Record.RecordType -eq 'PTR' -and $ZoneName -like '*.in-addr.arpa') {
        $ownerName = if ($Record.HostName -in @('@','.', $ZoneName)) { $ZoneName }
            elseif (([string]$Record.HostName).TrimEnd('.').EndsWith(".$ZoneName", [StringComparison]::OrdinalIgnoreCase)) { ([string]$Record.HostName).TrimEnd('.') }
            else { "$($Record.HostName).$ZoneName" }
        if ($ownerName -match '^\d+\.(\d+)\.(\d+)\.(\d+)\.in-addr\.arpa$') { return "$($Matches[3]).$($Matches[2]).$($Matches[1]).0/24" }
    }
    return ''
}

function Read-DnsScavengingPreview($Target) {
    $now = [datetime]::UtcNow
    $hostName = if ($Computer) { $Computer } else { $env:COMPUTERNAME }
    $localAddresses = @(try { [Net.Dns]::GetHostAddresses($hostName) | ForEach-Object ToString } catch {})
    $candidateZones = Get-DnsServerZone @Target | Where-Object {
        $_.ZoneType -eq 'Primary' -and -not $_.IsAutoCreated -and -not $_.IsReadOnly -and -not $_.IsPaused -and -not $_.IsShutdown
    }
    foreach ($entry in ($candidateZones | Sort-Object ZoneName)) {
        $zoneName = $entry.ZoneName
        try {
            $aging = Get-DnsServerZoneAging @Target -Name $zoneName
            if (-not $aging.AgingEnabled) { continue }
            if ($aging.AvailForScavengeTime -is [datetime] -and $aging.AvailForScavengeTime.ToUniversalTime() -gt $now) { continue }
            $required = @($aging.ScavengeServers | ForEach-Object { [string]$_ } | Where-Object { $_ })
            if ($required.Count -and -not @($required | Where-Object { $_ -in $localAddresses }).Count) {
                if (-not $localAddresses.Count) { throw 'The allowed scavenging servers could not be verified.' }
                continue
            }
            $threshold = $now - ($aging.NoRefreshInterval + $aging.RefreshInterval)
            $scopes = @($zoneName)
            if (-not $entry.IsReverseLookupZone -and $zoneName -notmatch '(?:^|\.)(?:in-addr|ip6)\.arpa$' -and $zoneName -ne 'TrustAnchors') {
                $scopes += @(Get-DnsServerZoneScope @Target -ZoneName $zoneName | Where-Object { $_.ZoneScope -and $_.ZoneScope -ne $zoneName } |
                    ForEach-Object ZoneScope)
            }
            foreach ($scopeName in $scopes) {
                $scope = @{}
                if ($scopeName -ne $zoneName) { $scope.ZoneScope = $scopeName }
                $zoneRecords = Get-DnsServerResourceRecord @Target @scope -ZoneName $zoneName
                foreach ($record in ($zoneRecords | Where-Object {
                    $_.RecordType -notin @('SOA','NS','WINS','WINSR') -and $_.Timestamp -is [datetime] -and
                    $_.Timestamp.Year -gt 1601 -and $_.Timestamp.ToUniversalTime() -lt $threshold
                } | Sort-Object @{ Expression = { Get-ScavengingSubnet $_ $zoneName } }, HostName)) {
                    [pscustomobject]@{ Zone = $zoneName; Scope = $scopeName; Subnet = Get-ScavengingSubnet $record $zoneName; Name = $record.HostName
                        Type = [string]$record.RecordType; Status = 'Scavenging candidate'; Details = Format-DnsValue $record.RecordData
                        Timestamp = $record.Timestamp.ToString('u'); _PreviewKey = Get-DeploymentToken @($zoneName, $scopeName, (Get-BackupRecordKey $record), $record.Timestamp.Ticks) }
                }
            }
        }
        catch {
            [pscustomobject]@{ Zone = $zoneName; Scope = ''; Subnet = ''; Name = ''; Type = ''; Status = 'Not verified'; Details = $_.Exception.Message; Timestamp = ''; _PreviewKey = '' }
        }
    }
}

function Invoke-DnsMaintenance($Target) {
    if ($Name -eq 'DcCleanup') { Invoke-DnsDcCleanup $Target; return }
    if ($Name -eq 'AdCleanup') { Invoke-DnsAdCleanup $Target; return }
    if ($Name -eq 'RecordCsv' -and $Operation -in @('Preview','Apply')) { Invoke-DnsRecordCsv $Target; return }
    if ($Name -eq 'RecordSecurity' -and $Operation -eq 'Read') {
        $record = ConvertFrom-Json -InputObject $MaintenanceValue
        $zoneName = [string]$record.Zone
        $zoneInfo = Get-DnsServerZone @Target -Name $zoneName
        if (-not $zoneInfo.IsDsIntegrated -or [Uri]::CheckHostName($zoneName) -ne 'Dns') {
            throw 'AD record permissions are available for AD-integrated zones.'
        }
        $zoneDn = [string]$zoneInfo.DistinguishedName
        if (-not $zoneDn) {
            $partition = Get-PartitionDn $zoneInfo
            if (-not $partition) { throw 'Could not determine the AD partition for the DNS record.' }
            $container = if ($partition -match '^DC=(DomainDnsZones|ForestDnsZones),') { 'CN=MicrosoftDNS,' }
                else { 'CN=MicrosoftDNS,CN=System,' }
            $zoneDn = "DC=$zoneName,$container$partition"
        }
        $owner = [string]$record.Name
        if ($owner -in @('', '.', '@', $zoneName)) { $owner = '@' }
        elseif ($owner.EndsWith(".$zoneName", [StringComparison]::OrdinalIgnoreCase)) {
            $owner = $owner.Substring(0, $owner.Length - $zoneName.Length - 1)
        }
        $source = if ($Computer) { $Computer } else { $env:COMPUTERNAME }
        [SplitDns.AdReplication]::ReadDnsNodeSecurity($source, $zoneDn, $owner, $Credential) |
            Select-Object Account, Sid, Rule, Rights, Inherited
        return
    }
    if ($Name -eq 'PolicySimulation' -and $Operation -eq 'Read') { Invoke-DnsPolicySimulation $Target; return }
    if ($Name -eq 'Delegation' -and $Operation -in @('Preview','Apply')) { Invoke-DnsDelegationWizard $Target; return }
    if ($Name -eq 'ResponseTable' -and $Operation -eq 'Read') { Read-DnsResponseTable $Target; return }
    if ($Name -in @('Search','ControllerReferences') -and $Operation -eq 'Read') { Find-DnsMaintenanceReferences $Target; return }
    if ($Name -eq 'ServerOverview' -and $Operation -eq 'Read') { Read-DnsServerOverview $Target; return }
    if ($Name -eq 'ScavengingPreview' -and $Operation -in @('Preview','Sync')) {
        $rows = @(Read-DnsScavengingPreview $Target)
        $token = Get-DeploymentToken @($rows._PreviewKey | Sort-Object)
        if ($Operation -eq 'Preview') {
            [pscustomobject]@{ Token = $token; Ready = -not @($rows | Where-Object Status -eq 'Not verified').Count }
            $rows
            return
        }
        if (-not $ExpectedPlan -or $ExpectedPlan -ne $token -or @($rows | Where-Object Status -eq 'Not verified').Count) {
            throw 'Scavenging candidates changed or the scan was incomplete. Preview again.'
        }
        Start-DnsServerScavenging @Target
        return
    }
    if ($Operation -eq 'Apply') {
        if ($Name -eq 'ScavengingInterval' -or ($Name -eq 'Scavenging' -and $MaintenanceValue -eq 'True')) {
            $rows = @(Read-DnsScavengingPreview $Target)
            if (-not $ExpectedPlan -or $ExpectedPlan -ne (Get-DeploymentToken @($rows._PreviewKey | Sort-Object)) -or
                @($rows | Where-Object Status -eq 'Not verified').Count) {
                throw 'Scavenging candidates changed or the scan was incomplete. Preview again.'
            }
        }
        Set-DnsMaintenanceSetting $Target
        return
    }
    if ($Name -in @('Cache','EventLog') -and $Operation -in @('Read','Remove')) {
        Invoke-DnsMaintenanceOnServer
        return
    }
    if ($Operation -eq 'Read') { Read-DnsMaintenanceSettings $Target; return }
    throw 'Unsupported DNS server maintenance operation.'
}

function Invoke-DnsRecordCsv($Target) {
    $request = ConvertFrom-Json -InputObject $MaintenanceValue
    $Zone = ([string]$request.Zone).TrimEnd('.')
    $Scope = [string]$request.Scope
    if (-not $Zone) { throw 'Select a DNS zone.' }
    $recordTarget = $Target.Clone()
    $recordTarget.ZoneName = $Zone
    $hosted = Get-HostedZone $recordTarget
    if ($hosted.ZoneType -ne 'Primary' -or $hosted.IsReadOnly) { throw 'Select a writable primary zone.' }
    if ($Scope -and $Scope -ne $Zone) {
        if ($hosted.IsReverseLookupZone -or $Scope -notin @(Get-ZoneScopes $recordTarget)) { throw 'Select an existing DNS zone scope.' }
        $recordTarget.ZoneScope = $Scope
    }
    else { $Scope = '' }
    $sourceRows = @([string]$request.Csv | ConvertFrom-Csv)
    if (-not $sourceRows.Count -or @('Name','Type','Value','TTL' | Where-Object { -not $sourceRows[0].PSObject.Properties[$_] }).Count) {
        throw 'The CSV must contain Name, Type, Value and TTL columns.'
    }
    $index = Get-RecordRepairIndex @(Get-DnsServerResourceRecord @recordTarget)
    $plans = @()
    foreach ($item in $sourceRows) {
        if ($item.Escaped -eq '1') {
            foreach ($field in @('Name','Value')) {
                $text = [string]$item.$field
                if ($text.StartsWith("'")) { $item.$field = $text.Substring(1) }
            }
        }
        $owner = ([string]$item.Name).Trim()
        if ($owner -in @('.', $Zone)) { $owner = '@' }
        $type = ([string]$item.Type).ToUpperInvariant()
        $result = 'Add'
        $seconds = 0
        $address = $null
        $invalidNumbers = $false
        $numbers = if ($type -eq 'MX') { @('Preference') } elseif ($type -eq 'SRV') { @('Priority','Weight','Port') } else { @() }
        foreach ($field in $numbers) {
            $number = [uint16]0
            if (-not [uint16]::TryParse($item.$field, [ref]$number)) { $invalidNumbers = $true }
        }
        if ($owner -notmatch '^(?:@|(?:\*|[a-zA-Z0-9_-]+)(?:\.[a-zA-Z0-9_-]+)*)$' -or -not $recordFields.ContainsKey($type)) {
            $result = 'Unsupported record type or name'
        }
        elseif (-not [int]::TryParse($item.TTL, [ref]$seconds) -or $seconds -lt 0 -or $invalidNumbers -or
            ($type -ne 'TXT' -and [string]::IsNullOrWhiteSpace($item.Value)) -or
            ($type -in @('A','AAAA') -and (-not [ipaddress]::TryParse($item.Value, [ref]$address) -or
                (($type -eq 'A') -ne ($address.AddressFamily -eq 'InterNetwork'))))) {
            $result = 'Invalid record data or TTL'
        }
        elseif ($index.ContainsKey($owner) -and ($index[$owner].ContainsKey($type) -or
            $type -eq 'CNAME' -or $index[$owner].ContainsKey('CNAME'))) {
            $result = 'Existing record set skipped'
        }
        $plans += [pscustomobject]@{ Name = $owner; Type = $type; TTL = $item.TTL; Value = $item.Value; Status = $result; _Record = $item }
    }
    foreach ($group in ($plans | Where-Object Status -eq 'Add' | Group-Object Name)) {
        if ($group.Count -gt 1 -and @($group.Group | Where-Object Type -in @('CNAME','DNAME')).Count) {
            foreach ($plan in $group.Group) { $plan.Status = 'Conflicting CSV record set' }
        }
    }
    foreach ($dupes in ($plans | Where-Object Status -eq 'Add' | Group-Object Name, Type, Value)) {
        if ($dupes.Count -gt 1 -and $dupes.Group[0].Type -notin @('MX','SRV')) {
            $dupes.Group | Select-Object -Skip 1 | ForEach-Object { $_.Status = 'Duplicate CSV record skipped' }
        }
    }
    $ready = @($plans | Where-Object Status -eq 'Add')
    $token = Get-DeploymentToken @($Zone, $Scope, [string]$request.Csv, @($plans | ForEach-Object Status))
    if ($Operation -eq 'Preview') {
        [pscustomobject]@{ Token = $token; Ready = $ready.Count -gt 0 }
        $plans
        return
    }
    if (-not $ExpectedPlan -or $token -ne $ExpectedPlan) { throw 'The destination records changed. Preview the CSV again.' }
    $Page = 'Records'
    $Operation = 'Add'
    if ($recordTarget.ContainsKey('ZoneScope')) { $recordTarget.Remove('ZoneScope') }
    $completed = 0
    foreach ($plan in $ready) {
        $Name = $plan.Name
        $RecordType = $plan.Type
        $TtlSeconds = [string]$plan.TTL
        $RecordValue = [string]$plan.Value
        $Preference = [string]$plan._Record.Preference
        $Priority = [string]$plan._Record.Priority
        $Weight = [string]$plan._Record.Weight
        $Port = [string]$plan._Record.Port
        try { Invoke-DnsOperation $recordTarget | Out-Null; $completed++ }
        catch { throw "Imported $completed records before stopping at $Name ($RecordType). $($_.Exception.Message)" }
    }
    [pscustomobject]@{ Applied = $completed }
}

function Read-DnsResponseTable($Target) {
    $request = ConvertFrom-Json -InputObject $MaintenanceValue
    $source = if ($Computer) { $Computer } else { $env:COMPUTERNAME }
    $servers = @($source)
    $notes = @()
    $servers += @(([string]$request.Servers) -split '[,;\s]+' | Where-Object { $_ })
    try { $servers += [SplitDns.AdReplication]::ReadForestControllers($source, $Credential) }
    catch { $notes += $_.Exception.Message }
    try {
        $queryName = ([string]$request.Name).Trim().TrimEnd('.')
        $containing = Get-DnsServerZone @Target | Where-Object {
            $_.ZoneType -in @('Primary','Secondary') -and ($queryName -eq $_.ZoneName -or $queryName.EndsWith(".$($_.ZoneName)", [StringComparison]::OrdinalIgnoreCase))
        } | Sort-Object { $_.ZoneName.Length } -Descending | Select-Object -First 1
        if ($containing) {
            $servers += @(Get-DnsServerResourceRecord @Target -ZoneName $containing.ZoneName -Name '@' -Node -RRType NS |
                ForEach-Object { ([string]$_.RecordData.NameServer).TrimEnd('.') })
        }
    }
    catch { $notes += $_.Exception.Message }
    foreach ($note in $notes) {
        [pscustomobject]@{ Server = $source; Transport = ''; Recursion = ''; Code = 'Not verified'
            Section = ''; Name = ''; Type = ''; TTL = ''; Serial = ''; Data = $note }
    }
    $targets = @($servers | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('.') } | Sort-Object -Unique)
    [SplitDns.DnsResponseProbe]::Run($targets, [string]$request.Name, [string]$request.Type) |
        Select-Object Server, Transport, Recursion, Code, Section, Name, Type, TTL, Serial, Data
}

function Invoke-DnsDelegationWizard($Target) {
    $request = ConvertFrom-Json -InputObject $MaintenanceValue
    $parent = ([string]$request.Parent).Trim().TrimEnd('.')
    $child = ([string]$request.Child).Trim().TrimEnd('.')
    $serverName = ([string]$request.Server).Trim().TrimEnd('.')
    if ([Uri]::CheckHostName($parent) -ne 'Dns' -or [Uri]::CheckHostName($child) -ne 'Dns' -or
        [Uri]::CheckHostName($serverName) -ne 'Dns' -or -not $serverName.Contains('.') -or
        -not $child.EndsWith(".$parent", [StringComparison]::OrdinalIgnoreCase)) { throw 'Enter a child zone and a fully qualified name server.' }
    $relative = $child.Substring(0, $child.Length - $parent.Length - 1)
    $parentZone = Get-DnsServerZone @Target -Name $parent
    if ($parentZone.ZoneType -ne 'Primary' -or $parentZone.IsReadOnly) { throw 'Select a writable primary zone for delegation.' }
    $inChild = $serverName -eq $child -or $serverName.EndsWith(".$child", [StringComparison]::OrdinalIgnoreCase)
    $glue = @(Read-ZonePropertyAddresses $request.Glue)
    if ($inChild -and -not $glue.Count) { throw 'Enter glue addresses for the name server inside the delegated zone.' }
    if ($glue.Count -and -not ($serverName -eq $parent -or $serverName.EndsWith(".$parent", [StringComparison]::OrdinalIgnoreCase))) {
        throw 'Glue addresses must belong to a name in the parent DNS zone.'
    }
    $endpoints = if ($glue.Count) { @($glue | ForEach-Object ToString) } else { @($serverName) }
    $responses = @([SplitDns.DnsResponseProbe]::Run([string[]]$endpoints, $child, 'SOA') | Where-Object { -not $_.Recursion })
    $checks = @(foreach ($endpoint in $endpoints) {
        foreach ($transport in @('TCP','UDP')) {
            $answers = @($responses | Where-Object { $_.Server -eq $endpoint -and $_.Transport -eq $transport })
            $confirmed = @($answers | Where-Object {
                $_.Type -eq 'SOA' -and $_.Section -eq 'Answer' -and $_.Authoritative -and $_.Name.TrimEnd('.') -eq $child
            }).Count -gt 0
            [pscustomobject]@{ Zone = $child; Server = $serverName; Address = $endpoint; Transport = $transport
                Status = if ($confirmed) { 'Authoritative SOA confirmed' } else { 'Authoritative SOA not confirmed' }
                Details = ($answers.Code | Sort-Object -Unique) -join ', '; _Confirmed = $confirmed }
        }
    })
    if ($Operation -eq 'Preview') { $checks; return }
    if (-not $checks.Count -or @($checks | Where-Object { -not $_._Confirmed }).Count) {
        throw 'Authoritative SOA could not be verified for every delegation endpoint.'
    }
    $arguments = @{ Name = $parent; ChildZoneName = $relative; NameServer = "$serverName." }
    if ($glue.Count) { $arguments.IPAddress = $glue }
    Add-DnsServerZoneDelegation @Target @arguments | Out-Null
}

function Invoke-DnsMaintenanceOnServer {
    $command = {
        param([string]$Kind, [string]$Action, [string]$Value)
        if ($Kind -eq 'Cache') {
            $ownerName = $Value.Trim().TrimEnd('.')
            if ($ownerName.Length -gt 253 -or $ownerName -notmatch '^[a-z0-9_][a-z0-9_-]{0,62}(?:\.[a-z0-9_][a-z0-9_-]{0,62})*$') {
                throw 'Enter an exact DNS cache name.'
            }
            $commandPath = Join-Path $env:WINDIR 'System32\dnscmd.exe'
            $arguments = if ($Action -eq 'Remove') { @('/nodedelete', '..Cache', $ownerName, '/tree', '/f') }
                else { @('/enumrecords', '..Cache', $ownerName, '/node') }
            $lines = @(& $commandPath @arguments)
            if ($LASTEXITCODE -ne 0) { throw ($lines -join [Environment]::NewLine) }
            $lines | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Name = $ownerName; Details = $_ } }
            return
        }
        if ($Action -ne 'Read') { throw 'Unsupported DNS event log operation.' }
        $since = (Get-Date).AddDays(-7)
        foreach ($log in @('Microsoft-Windows-DNSServer/Audit','DNS Server')) {
            $filters = @{ LogName = $log; StartTime = $since }
            if ($log -eq 'DNS Server') { $filters.ID = @(4013,4015,6527,6702) }
            try {
                Get-WinEvent -FilterHashtable $filters -MaxEvents 200 -ErrorAction Stop | ForEach-Object {
                    [pscustomobject]@{ Log = $log; Time = $_.TimeCreated.ToUniversalTime().ToString('u'); Id = $_.Id
                        Account = [string]$_.UserId; Details = $_.Message }
                }
            }
            catch {
                if (($_.FullyQualifiedErrorId -split ',')[0] -ne 'NoMatchingEventsFound') {
                    [pscustomobject]@{ Log = $log; Time = ''; Id = ''; Account = ''; Details = $_.Exception.Message }
                }
            }
        }
    }
    if (-not $Computer) { & $command $Name $Operation $MaintenanceValue; return }
    $connection = @{ ComputerName = $Computer; Authentication = 'Kerberos'
        ArgumentList = @($Name, $Operation, $MaintenanceValue); ScriptBlock = $command }
    if ($Credential) { $connection.Credential = $Credential }
    Invoke-Command @connection | Select-Object -Property * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName
}

function Find-DnsMaintenanceReferences($Target) {
    $needles = @($MaintenanceValue -split '[,;\s]+' | ForEach-Object { $_.TrimEnd('.') } | Where-Object { $_ } | Sort-Object -Unique)
    if (-not $needles.Count) { throw 'Enter a DNS name or IP address to find.' }
    $controllerSearch = $Name -eq 'ControllerReferences'
    if ($controllerSearch) {
        $source = if ($Computer) { $Computer } else { $env:COMPUTERNAME }
        try {
            $active = [SplitDns.AdReplication]::ReadForestControllers($source, $Credential)
            foreach ($controller in ($active | Where-Object { $_ -in $needles -or ($_ -split '\.', 2)[0] -in $needles })) {
                [pscustomobject]@{ Zone = ''; Scope = ''; Name = $controller; Type = 'Active AD controller'; Details = '' }
            }
        }
        catch { [pscustomobject]@{ Zone = ''; Scope = ''; Name = ''; Type = 'Not verified'; Details = $_.Exception.Message } }
    }
    foreach ($entry in (Get-DnsServerZone @Target | Where-Object { -not $_.IsAutoCreated })) {
        $zoneName = $entry.ZoneName
        foreach ($field in @('SecondaryServers','NotifyServers','MasterServers')) {
            if (@($entry.$field | Where-Object { ([string]$_).TrimEnd('.') -in $needles }).Count) {
                [pscustomobject]@{ Zone = $zoneName; Scope = ''; Name = $zoneName; Type = $field; Details = $entry.$field -join ', ' }
            }
        }
        if ($entry.ZoneType -notin @('Primary','Secondary') -and $zoneName -ne 'TrustAnchors') { continue }
        $scopes = @($zoneName)
        if ($entry.ZoneType -eq 'Primary' -and -not $entry.IsReverseLookupZone -and $zoneName -ne 'TrustAnchors') {
            try {
                $scopes += @(Get-DnsServerZoneScope @Target -ZoneName $zoneName | Where-Object { $_.ZoneScope -and $_.ZoneScope -ne $zoneName } |
                    ForEach-Object ZoneScope)
            }
            catch { [pscustomobject]@{ Zone = $zoneName; Scope = ''; Name = ''; Type = 'Not verified'; Details = $_.Exception.Message } }
        }
        foreach ($scopeName in $scopes) {
            $scopeArgs = @{}
            if ($scopeName -ne $zoneName) { $scopeArgs.ZoneScope = $scopeName }
            try {
                foreach ($record in (Get-DnsServerResourceRecord @Target @scopeArgs -ZoneName $zoneName |
                    Where-Object RecordType -in @('A','AAAA','PTR','CNAME','DNAME','SRV','NS','MX'))) {
                    $field = $recordFields[[string]$record.RecordType]
                    $data = ([string]$record.RecordData.$field).TrimEnd('.')
                    $ownerName = ([string]$record.HostName).TrimEnd('.')
                    if ($ownerName -in @('', '@', $zoneName)) { $ownerName = $zoneName }
                    elseif (-not ([string]$record.HostName).EndsWith('.') -and -not $ownerName.EndsWith(".$zoneName", [StringComparison]::OrdinalIgnoreCase)) {
                        $ownerName = "$ownerName.$zoneName"
                    }
                    $identifiers = @($data, $ownerName, ([string]$record.HostName).TrimEnd('.'))
                    if ($controllerSearch) {
                        if ($record.RecordType -in @('SRV','NS','CNAME','PTR') -and $data -and [Uri]::CheckHostName($data) -eq 'Dns') {
                            $identifiers += ($data -split '\.', 2)[0]
                        }
                        if ($record.RecordType -eq 'CNAME' -and $ownerName -match '^([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\._msdcs\.') {
                            $identifiers += $Matches[1]
                        }
                    }
                    if (@($identifiers | Where-Object { $_ -in $needles }).Count) {
                        [pscustomobject]@{ Zone = $zoneName; Scope = $scopeName; Name = $ownerName
                            Type = [string]$record.RecordType; Details = Format-DnsValue $record.RecordData }
                    }
                }
            }
            catch { [pscustomobject]@{ Zone = $zoneName; Scope = $scopeName; Name = ''; Type = 'Not verified'; Details = $_.Exception.Message } }
        }
    }
}

function New-DnsOverviewFinding($ZoneName, $Server, $Severity, $Finding, $Details) {
    [pscustomobject]@{ Zone = $ZoneName; Server = $Server; Severity = $Severity; Finding = $Finding; Details = $Details; _Finding = $true }
}

# Zone transfer and NOTIFY settings of one zone copy. For AD-integrated zones they are kept by each server (registry),
# not replicated through AD, so copies on different domain controllers can differ.
$script:OverviewTransferModes = @{ NoTransfer = 'No transfer'; TransferAnyServer = 'Any server'; TransferToZoneNameServer = 'Name servers'; TransferToSecureServers = 'Listed servers' }
$script:OverviewNotifyModes = @{ NoNotify = 'No notification'; Notify = 'Name servers'; NotifyServers = 'Listed servers' }
function Get-DnsOverviewTransfer($Zone) {
    $mode = [string]$Zone.SecureSecondaries
    $notify = [string]$Zone.Notify
    $secondaries = @(if ($mode -eq 'TransferToSecureServers') { $Zone.SecondaryServers | ForEach-Object { [string]$_ } | Where-Object { $_ } | Sort-Object -Unique })
    $notifyServers = @(if ($notify -eq 'NotifyServers') { $Zone.NotifyServers | ForEach-Object { [string]$_ } | Where-Object { $_ } | Sort-Object -Unique })
    [pscustomobject]@{
        Mode = if ($script:OverviewTransferModes.ContainsKey($mode)) { $script:OverviewTransferModes[$mode] } else { $mode }
        Targets = $secondaries -join ', '
        Notify = if ($script:OverviewNotifyModes.ContainsKey($notify)) { $script:OverviewNotifyModes[$notify] } else { $notify }
        NotifyTargets = $notifyServers -join ', '
        Key = "$mode|$($secondaries -join ',')|$notify|$($notifyServers -join ',')"
        Open = $mode -eq 'TransferAnyServer'
    }
}

function Get-DnsOverviewFindings($ZoneName, $Copies, $CheckedControllers, $ServerAddresses) {
    $primary = @($Copies | Where-Object _Role -eq 'Primary')
    # AD-integrated copies of one zone: transfer settings are per server and should be the same on every DC
    $adCopies = @($primary | Where-Object { $_._AdIntegrated -and $_._Transfer })
    if ($adCopies.Count -gt 1 -and @($adCopies | ForEach-Object { $_._Transfer.Key } | Sort-Object -Unique).Count -gt 1) {
        # One "Label: value" per line so that labels and values are translated
        $lines = @(foreach ($copy in ($adCopies | Sort-Object Server)) {
            [string]$copy.Server
            "Zone transfer: $($copy._Transfer.Mode)"
            if ($copy._Transfer.Targets) { "Transfer to: $($copy._Transfer.Targets)" }
            "Notification: $($copy._Transfer.Notify)"
            if ($copy._Transfer.NotifyTargets) { "Notify servers: $($copy._Transfer.NotifyTargets)" }
        })
        $lines += 'Zone transfer settings of AD-integrated zones are stored on each server and are not replicated. Make them the same on all domain controllers.'
        $severity = if (@($adCopies | Where-Object { $_._Transfer.Open }).Count) { 'Warning' } else { 'Review' }
        New-DnsOverviewFinding $ZoneName (($adCopies.Server | Sort-Object) -join ', ') $severity 'Zone transfer settings differ between domain controllers' ($lines -join "`n")
    }
    $adPartitions = @($primary | Where-Object { $_._AdIntegrated -and $_._Partition } |
        ForEach-Object _Partition | Sort-Object -Unique)
    if ($primary.Count -gt 1 -and ($adPartitions.Count -gt 1 -or @($primary | Where-Object { -not $_._AdIntegrated }).Count)) {
        $names = $primary.Server -join ', '
        New-DnsOverviewFinding $ZoneName $names 'Critical' 'Multiple independent primary copies' ''
    }
    foreach ($copy in ($Copies | Where-Object _Role -eq 'Secondary')) {
        if ($copy.Status -in @('Stopped','Paused')) {
            New-DnsOverviewFinding $ZoneName $copy.Server 'Critical' 'Secondary zone is paused or stopped' $copy.Status
        }
        # no transfer since the service started is fine when the last SOA check succeeded: the copy was already in sync
        $soaChecked = $copy.PSObject.Properties['_SoaCheck'] -and $copy._SoaCheck -is [datetime] -and $copy._SoaCheck.Year -gt 1970
        if ($copy._LastTransfer -is [datetime] -and $copy._LastTransfer.Year -le 1970 -and -not $soaChecked) {
            New-DnsOverviewFinding $ZoneName $copy.Server 'Critical' 'No successful zone transfer recorded' ''
        }
        foreach ($master in $copy._Masters) {
            $ip = $null
            if ([ipaddress]::TryParse($master, [ref]$ip) -and $ip.IsIPv6LinkLocal) {
                New-DnsOverviewFinding $ZoneName $copy.Server 'Warning' 'Link-local IPv6 master' $master
            }
            if ($copy.Status -ne 'Running' -or [string]$copy.Serial -eq '') { continue }
            foreach ($masterCopy in ($Copies | Where-Object {
                $_.Server -ne $copy.Server -and $_.Status -eq 'Running' -and [string]$_.Serial -ne '' -and
                ($_.Server -eq $master -or $master -in $ServerAddresses[$_.Server])
            })) {
                $delta = ([long]$copy.Serial - [long]$masterCopy.Serial + 4294967296L) % 4294967296L
                if ($delta -eq 0) { continue }
                $finding = if ($delta -lt 2147483648L) { 'Secondary serial is ahead of master' } else { 'Secondary serial differs from master' }
                New-DnsOverviewFinding $ZoneName $copy.Server 'Warning' $finding "$($copy.Serial) / $($masterCopy.Serial) · $($masterCopy.Server) ($master)"
            }
        }
    }
    $hosted = @($Copies | Where-Object { $_._Role -in @('Primary','Secondary') -and $_.Server -in $CheckedControllers })
    $missing = @($CheckedControllers | Where-Object { $_ -notin $hosted.Server })
    if ($hosted.Count -and $missing.Count) {
        New-DnsOverviewFinding $ZoneName ($missing -join ', ') 'Review' 'Zone missing on some domain controllers' ''
    }
}

function Read-DnsServerOverview($Target) {
    $source = if ($Computer) { $Computer.TrimEnd('.') } else { $env:COMPUTERNAME }
    $servers = @($source)
    $servers += @($MaintenanceValue -split '[,;\s]+' | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('.') })
    $controllers = @()
    try {
        $controllers = @([SplitDns.AdReplication]::ReadForestControllers($source, $Credential) | ForEach-Object { $_.TrimEnd('.') })
        $servers = @($servers + $controllers | ForEach-Object {
            $name = $_
            if ($name.Contains('.')) { $name }
            else {
                $matches = @($controllers | Where-Object { $_.Split('.')[0] -eq $name })
                if ($matches.Count -eq 1) { $matches[0] } else { $name }
            }
        })
        $sourceMatches = @($controllers | Where-Object { $_.Split('.')[0] -eq $source })
        if ($sourceMatches.Count -eq 1) { $source = $sourceMatches[0] }
    }
    catch {
        New-DnsOverviewFinding '' $source 'Review' 'Domain controller discovery failed' $_.Exception.Message
        [pscustomobject]@{ Zone = ''; Server = $source; Type = ''; Status = 'Not verified'; Serial = ''; Expire = ''; 'Zone transfer' = ''; 'Transfer to' = ''
            Policies = ''; 'Client networks' = ''; 'Conditional forwarders' = ''; Details = $_.Exception.Message }
    }
    $allZones = @{}
    $snapshots = [ordered]@{}
    foreach ($serverName in ($servers | Sort-Object -Unique)) {
        $session = $null
        $settings = @{}
        if ($Target.CimSession) { $settings.CimSession = $Target.CimSession }
        try {
            if ($serverName -ne $source) {
                $session = Open-PeerSession $serverName
                $settings.CimSession = $session
            }
            $zones = @(Get-DnsServerZone @settings | Where-Object { -not $_.IsAutoCreated })
            $zoneRows = @{}
            $policyTotal = $(try { @(Get-DnsServerQueryResolutionPolicy @settings).Count } catch { $null })
            $networks = $(try { @(Get-DnsServerClientSubnet @settings).Count } catch { 'Not verified' })
            $forwarders = @($zones | Where-Object ZoneType -eq Forwarder).Count
            foreach ($entry in $zones) {
                $zoneName = $entry.ZoneName
                $allZones[$zoneName] = $true
                $state = if ($entry.IsPaused) { 'Paused' } elseif ($entry.IsShutdown) { 'Stopped' } else { 'Running' }
                $serial = $expiry = $policies = $details = ''
                if ($entry.ZoneType -in @('Primary','Secondary')) {
                    try {
                        $soa = Get-DnsServerResourceRecord @settings -ZoneName $zoneName -Name '@' -Node -RRType SOA | Select-Object -First 1
                        if ($soa) {
                            $serial = $soa.RecordData.SerialNumber
                            $expiry = [string]$soa.RecordData.ExpireLimit
                        }
                        elseif ($state -eq 'Running') { $state = 'No SOA in answer' }
                    }
                    catch {
                        if ($state -eq 'Running') { $state = 'Not verified' }
                        $details = $_.Exception.Message
                    }
                    if ($entry.ZoneType -eq 'Primary') {
                        try { $policies = @(Get-DnsServerQueryResolutionPolicy @settings -ZoneName $zoneName).Count }
                        catch { $policies = 'Not verified'; $policyTotal = $null }
                        if ($null -ne $policyTotal) { $policyTotal += $policies }
                    }
                }
                $transfer = if ($entry.ZoneType -in @('Primary','Secondary')) { Get-DnsOverviewTransfer $entry }
                $zoneRows[$zoneName] = [pscustomobject]@{ Zone = $zoneName; Server = $serverName; Type = Get-ZoneRole $entry; Status = $state
                    Serial = $serial; Expire = $expiry; 'Zone transfer' = [string]$transfer.Mode; 'Transfer to' = [string]$transfer.Targets
                    Policies = $policies; 'Client networks' = ''; 'Conditional forwarders' = ''; Details = $details; _Transfer = $transfer
                    _Role = [string]$entry.ZoneType; _AdIntegrated = [bool]$entry.IsDsIntegrated; _Partition = [string]$entry.DirectoryPartitionName
                    _LastTransfer = $entry.LastSuccessfulZoneTransfer; _SoaCheck = $entry.LastSuccessfulSOACheck; _Masters = @($entry.MasterServers | ForEach-Object { ([string]$_).TrimEnd('.') } | Sort-Object -Unique) }
            }
            $snapshots[$serverName] = $zoneRows
            [pscustomobject]@{ Zone = ''; Server = $serverName; Type = ''; Status = 'Server totals'; Serial = ''; Expire = ''; 'Zone transfer' = ''; 'Transfer to' = ''
                Policies = if ($null -ne $policyTotal) { $policyTotal } else { 'Not verified' }
                'Client networks' = $networks; 'Conditional forwarders' = $forwarders; Details = '' }
        }
        catch {
            New-DnsOverviewFinding '' $serverName 'Review' 'Server inventory could not be read' $_.Exception.Message
            [pscustomobject]@{ Zone = ''; Server = $serverName; Type = ''; Status = 'Not verified'; Serial = ''; Expire = ''; 'Zone transfer' = ''; 'Transfer to' = ''
                Policies = ''; 'Client networks' = ''; 'Conditional forwarders' = ''; Details = $_.Exception.Message }
        }
        finally { if ($session) { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue } }
    }
    $addresses = @{}
    foreach ($serverName in $snapshots.Keys) {
        $addresses[$serverName] = @(try { [Net.Dns]::GetHostAddresses($serverName) | ForEach-Object IPAddressToString } catch {})
    }
    $checkedControllers = @($snapshots.Keys | Where-Object { $_ -in $controllers })
    foreach ($zoneName in ($allZones.Keys | Sort-Object)) {
        $copies = @(foreach ($snapshot in $snapshots.Values) { if ($snapshot.ContainsKey($zoneName)) { $snapshot[$zoneName] } })
        $findings = @(Get-DnsOverviewFindings $zoneName $copies $checkedControllers $addresses)
        $findings
        foreach ($serverName in $snapshots.Keys) {
            $row = $snapshots[$serverName][$zoneName]
            if ($row) { $row }
            else {
                [pscustomobject]@{ Zone = $zoneName; Server = $serverName; Type = ''; Status = 'Zone not loaded'; Serial = ''; Expire = ''; 'Zone transfer' = ''; 'Transfer to' = ''
                    Policies = ''; 'Client networks' = ''; 'Conditional forwarders' = ''; Details = '' }
            }
        }
    }
}
