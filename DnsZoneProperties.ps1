function Read-ZonePropertyAddresses([string]$Text, [switch]$IPv4Only) {
    foreach ($value in ($Text -split '[,;\s]+' | Where-Object { $_ })) {
        $ip = $null
        if (-not [Net.IPAddress]::TryParse($value, [ref]$ip) -or ($IPv4Only -and $ip.AddressFamily -ne 'InterNetwork')) {
            throw "Invalid address '$value'."
        }
        $ip
    }
}

function Get-ZonePropertyTime([string]$Value) {
    $seconds = [uint32]0
    if (-not [uint32]::TryParse($Value, [ref]$seconds)) { throw 'Enter a non-negative interval in seconds.' }
    [timespan]::FromSeconds($seconds)
}

function Get-SelectedSoaRecord($Target, [string]$OwnerName) {
    $matches = @(Get-DnsServerResourceRecord @Target -Name $OwnerName -Node -RRType SOA)
    if ($matches.Count -ne 1) { throw 'The selected SOA is missing or ambiguous. Reopen its properties.' }
    return $matches[0]
}

function New-UpdatedSoaRecord($Soa, $Settings) {
    $updated = New-Object Microsoft.Management.Infrastructure.CimInstance -ArgumentList $Soa
    $data = New-Object Microsoft.Management.Infrastructure.CimInstance -ArgumentList $Soa.RecordData
    foreach ($property in @('RefreshInterval','RetryDelay','ExpireLimit','MinimumTimeToLive')) {
        if ($Settings.PSObject.Properties[$property]) { $data.$property = Get-ZonePropertyTime $Settings.$property }
    }
    foreach ($property in @('PrimaryServer','ResponsiblePerson')) {
        if ($Settings.PSObject.Properties[$property]) {
            $hostName = ([string]$Settings.$property).Trim().TrimEnd('.')
            if ([uri]::CheckHostName($hostName) -ne 'Dns') { throw "Invalid DNS name '$hostName'." }
            $data.$property = "$hostName."
        }
    }
    if ($Settings.PSObject.Properties['SerialNumber']) {
        $serial = [uint32]0
        if (-not [uint32]::TryParse($Settings.SerialNumber, [ref]$serial)) { throw 'Enter a serial number from 0 to 4294967295.' }
        if ($serial -lt [uint32]$Soa.RecordData.SerialNumber) {
            throw ('SOA_SERIAL_LOWER|{0}' -f $Soa.RecordData.SerialNumber)
        }
        $data.SerialNumber = $serial
    }
    if ($Settings.PSObject.Properties['RecordTtl']) { $updated.TimeToLive = Get-ZonePropertyTime $Settings.RecordTtl }
    $updated.RecordData = $data
    return $updated
}

function Set-SelectedSoaRecord($Target, [string]$OwnerName, $Settings) {
    $soa = Get-SelectedSoaRecord $Target $OwnerName
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        foreach ($original in $Settings.OriginalSoa.PSObject.Properties) {
            if ($original.Name -eq 'SerialNumber') { continue }
            $currentValue = switch ($original.Name) {
                'RecordTtl' { $soa.TimeToLive.TotalSeconds }
                { $_ -in @('RefreshInterval','RetryDelay','ExpireLimit','MinimumTimeToLive') } { $soa.RecordData.($_).TotalSeconds }
                default { ([string]$soa.RecordData.($_)).TrimEnd('.') }
            }
            if ([string]$currentValue -ne ([string]$original.Value).TrimEnd('.')) {
                throw 'An SOA field you edited changed on the server. Reopen its properties and try again.'
            }
        }
        $updated = New-UpdatedSoaRecord $soa $Settings
        try {
            Set-DnsServerResourceRecord @Target -OldInputObject $soa -NewInputObject $updated
            return
        }
        catch {
            $failure = $_
            if ($attempt -eq 3 -or $failure.CategoryInfo.Category -in @('PermissionDenied','SecurityError','AuthenticationError')) { throw }
            $fresh = Get-SelectedSoaRecord $Target $OwnerName
            if ((Format-DnsValue $fresh.RecordData) -ceq (Format-DnsValue $soa.RecordData) -and
                $fresh.TimeToLive -eq $soa.TimeToLive) { throw $failure }
            $soa = $fresh
        }
    }
}

function Invoke-ZoneProperties($Target) {
    if (-not $Zone) { throw 'Select a DNS zone.' }
    $zoneInfo = Get-HostedZone $Target
    $server = @{ Name = $Zone }
    if ($Target.CimSession) { $server.CimSession = $Target.CimSession }
    $primary = $zoneInfo.ZoneType -eq 'Primary' -and -not $zoneInfo.IsReadOnly
    $authoritative = $zoneInfo.ZoneType -in @('Primary','Secondary','Stub')
    $apex = if ($authoritative -and ($Operation -eq 'Read' -or $Name -in @('NS','WINS'))) {
        @(Get-DnsServerResourceRecord @Target -Name '@' -Node)
    }
    $soa = $apex | Where-Object RecordType -eq 'SOA' | Select-Object -First 1
    $winsType = if ($zoneInfo.IsReverseLookupZone) { 'WINSR' } else { 'WINS' }
    $wins = $apex | Where-Object RecordType -eq $winsType | Select-Object -First 1
    if ($Operation -eq 'Read') {
        $aging = if ($primary) { Get-DnsServerZoneAging @server }
        [pscustomobject]@{
            Type = [string]$zoneInfo.ZoneType; Writable = $primary; InAd = [bool]$zoneInfo.IsDsIntegrated
            Paused = [bool]$zoneInfo.IsPaused; Reverse = [bool]$zoneInfo.IsReverseLookupZone
            ZoneFile = [string]$zoneInfo.ZoneFile; Partition = [string]$zoneInfo.DirectoryPartitionName
            DynamicUpdate = [string]$zoneInfo.DynamicUpdate; MasterServers = $zoneInfo.MasterServers -join ', '
            SerialNumber = $soa.RecordData.SerialNumber; PrimaryServer = $soa.RecordData.PrimaryServer; ResponsiblePerson = $soa.RecordData.ResponsiblePerson
            RefreshInterval = $soa.RecordData.RefreshInterval.TotalSeconds; RetryDelay = $soa.RecordData.RetryDelay.TotalSeconds
            ExpireLimit = $soa.RecordData.ExpireLimit.TotalSeconds; MinimumTimeToLive = $soa.RecordData.MinimumTimeToLive.TotalSeconds
            RecordTtl = $soa.TimeToLive.TotalSeconds; HasSoa = [bool]$soa
            NameServers = ($apex | Where-Object RecordType -eq 'NS' | ForEach-Object { $_.RecordData.NameServer }) -join ', '
            SecureSecondaries = [string]$zoneInfo.SecureSecondaries; SecondaryServers = $zoneInfo.SecondaryServers -join ', '
            Notify = [string]$zoneInfo.Notify; NotifyServers = $zoneInfo.NotifyServers -join ', '
            Aging = [bool]$aging.AgingEnabled; NoRefreshInterval = $aging.NoRefreshInterval.TotalSeconds
            AgingRefreshInterval = $aging.RefreshInterval.TotalSeconds; ScavengeServers = $aging.ScavengeServers -join ', '
            WinsEnabled = [bool]$wins; WinsReplicate = [bool]$wins.RecordData.Replicate
            WinsServers = $wins.RecordData.WinsServers -join ', '; ResultDomain = $wins.RecordData.ResultDomain
            LookupTimeout = if ($wins) { $wins.RecordData.LookupTimeout.TotalSeconds } else { 2 }
            CacheTimeout = if ($wins) { $wins.RecordData.CacheTimeout.TotalSeconds } else { 600 }
        }
        return
    }
    if ($Operation -ne 'Apply') { throw 'Unsupported zone properties operation.' }
    $settings = ConvertFrom-Json -InputObject $ZoneSettings
    if ($Name -eq 'Pause') { Suspend-DnsServerZone @server; return }
    if ($Name -eq 'Resume') { Resume-DnsServerZone @server; return }
    if ($Name -eq 'TransferNow' -and $zoneInfo.ZoneType -eq 'Secondary') { Start-DnsServerZoneTransfer @server -FullTransfer; return }
    if ($Name -eq 'Masters' -and $zoneInfo.ZoneType -in @('Secondary','Stub','Forwarder')) {
        $masters = @(Read-ZonePropertyAddresses $settings.MasterServers)
        if (-not $masters.Count) { throw 'Enter at least one master server address.' }
        switch ($zoneInfo.ZoneType) {
            'Secondary' { Set-DnsServerSecondaryZone @server -MasterServers $masters }
            'Stub' { Set-DnsServerStubZone @server -MasterServers $masters }
            'Forwarder' { Set-DnsServerConditionalForwarderZone @server -MasterServers $masters }
        }
        return
    }
    if ($Name -eq 'Convert') {
        if ($zoneInfo.IsReadOnly -and $zoneInfo.ZoneType -eq 'Primary') { throw 'This zone is read-only.' }
        if ($settings.PSObject.Properties['OriginallyInAd'] -and
            ([bool]$settings.OriginallyInAd -ne [bool]$zoneInfo.IsDsIntegrated -or
                [string]$settings.OriginalPartition -ne [string]$zoneInfo.DirectoryPartitionName)) {
            throw 'The zone AD partition changed. Reopen the zone properties before moving the zone.'
        }
        $file = [string]$settings.ZoneFile
        if ($settings.Destination -in @('File','Secondary') -and $file -notmatch '\A[^\\/:*?"<>|\r\n]+\.dns\z') { throw 'Enter a DNS zone file name ending in .dns.' }
        switch ($settings.Destination) {
            'File' {
                if ($zoneInfo.ZoneType -in @('Secondary','Stub')) { ConvertTo-DnsServerPrimaryZone @server -ZoneFile $file -Force }
                elseif ($primary) { Set-DnsServerPrimaryZone @server -ZoneFile $file }
                else { throw 'This zone cannot be converted to a file-backed primary zone.' }
            }
            { $_ -in @('Domain','Forest','Legacy') } {
                if ($zoneInfo.ZoneType -in @('Secondary','Stub')) { ConvertTo-DnsServerPrimaryZone @server -ReplicationScope $_ -Force }
                elseif ($primary) { Set-DnsServerPrimaryZone @server -ReplicationScope $_ }
                else { throw 'This zone cannot be converted to an AD primary zone.' }
            }
            'Secondary' {
                if (-not $primary -and $zoneInfo.ZoneType -ne 'Stub') { throw 'Select a writable primary or stub zone.' }
                $masters = @(Read-ZonePropertyAddresses $settings.MasterServers)
                if (-not $masters.Count) { throw 'Enter master server IP addresses.' }
                ConvertTo-DnsServerSecondaryZone @server -ZoneFile $file -MasterServers $masters -Force
            }
            default { throw 'Unsupported zone conversion.' }
        }
        return
    }
    if (-not $primary) { throw 'Select a writable primary zone to change these properties.' }
    switch ($Name) {
        'General' {
            if ($settings.DynamicUpdate -notin @('None','Secure','NonsecureAndSecure')) { throw 'Select a valid dynamic-update mode.' }
            Set-DnsServerPrimaryZone @server -DynamicUpdate $settings.DynamicUpdate
        }
        'Transfers' {
            if ($settings.SecureSecondaries -notin @('NoTransfer','TransferAnyServer','TransferToZoneNameServer','TransferToSecureServers') -or
                $settings.Notify -notin @('NoNotify','Notify','NotifyServers')) { throw 'Select valid transfer and notify modes.' }
            $arguments = @{ SecureSecondaries = $settings.SecureSecondaries; Notify = $settings.Notify }
            if ($settings.SecureSecondaries -eq 'TransferToSecureServers') {
                $arguments.SecondaryServers = @(Read-ZonePropertyAddresses $settings.SecondaryServers)
                if (-not $arguments.SecondaryServers.Count) { throw 'Enter allowed secondary server IP addresses.' }
            }
            if ($settings.Notify -eq 'NotifyServers') {
                $arguments.NotifyServers = @(Read-ZonePropertyAddresses $settings.NotifyServers)
                if (-not $arguments.NotifyServers.Count) { throw 'Enter IP addresses for notification.' }
            }
            Set-DnsServerPrimaryZone @server @arguments
        }
        'Aging' {
            $agingArgs = @{
                Aging = [bool]$settings.Aging
                NoRefreshInterval = Get-ZonePropertyTime $settings.NoRefreshInterval
                RefreshInterval = Get-ZonePropertyTime $settings.AgingRefreshInterval
            }
            $scavengers = @(Read-ZonePropertyAddresses $settings.ScavengeServers)
            if ($scavengers.Count -or $settings.ClearScavengeServers) { $agingArgs.ScavengeServers = [Net.IPAddress[]]$scavengers }
            Set-DnsServerZoneAging @server @agingArgs
        }
        'SOA' { Set-SelectedSoaRecord $Target '@' $settings }
        'NS' {
            $desired = @($settings.NameServers -split '[,;\s]+' | Where-Object { $_ } | ForEach-Object {
                $hostName = $_.TrimEnd('.')
                if ([uri]::CheckHostName($hostName) -ne 'Dns') { throw "Invalid name server '$hostName'." }
                $hostName
            } | Sort-Object -Unique)
            if (-not $desired.Count) { throw 'Keep at least one authoritative name server.' }
            $existing = @($apex | Where-Object RecordType -eq 'NS')
            $existingNames = @($existing | ForEach-Object { $_.RecordData.NameServer.TrimEnd('.') })
            $originalNames = @($settings.OriginalNameServers | ForEach-Object { ([string]$_).TrimEnd('.') })
            if (@($existingNames | Where-Object { $_ -notin $originalNames }).Count -or
                @($originalNames | Where-Object { $_ -notin $existingNames }).Count) {
                throw 'The name server list changed. Reopen the zone properties and review it again.'
            }
            if (@($existingNames | Where-Object { $_ -notin $desired }).Count -and
                (($zoneInfo.SecureSecondaries -eq 'TransferToZoneNameServer' -and -not $settings.ConfirmedTransferImpact) -or
                 ($zoneInfo.IsDsIntegrated -and -not $settings.ConfirmedAdNsRemoval))) {
                throw 'The transfer or AD settings changed. Reopen the zone properties before deleting name servers.'
            }
            foreach ($serverName in ($desired | Where-Object { $_ -notin $existingNames })) {
                Add-DnsServerResourceRecord @Target -Name '@' -NS -NameServer "$serverName."
            }
            foreach ($record in ($existing | Where-Object { $_.RecordData.NameServer.TrimEnd('.') -notin $desired })) {
                Remove-DnsServerResourceRecord @Target -InputObject $record -Force
            }
        }
        'WINS' {
            if (-not $settings.WinsEnabled) {
                if ($wins) { Remove-DnsServerResourceRecord @Target -InputObject $wins -Force }
                return
            }
            $arguments = @{
                CacheTimeout = Get-ZonePropertyTime $settings.CacheTimeout
                LookupTimeout = Get-ZonePropertyTime $settings.LookupTimeout
                Replicate = [bool]$settings.WinsReplicate
            }
            if ($winsType -eq 'WINS') {
                $arguments.WinsServers = @(Read-ZonePropertyAddresses $settings.WinsServers -IPv4Only)
                if (-not $arguments.WinsServers.Count) { throw 'Enter at least one WINS IPv4 address.' }
            }
            else {
                $arguments.ResultDomain = ([string]$settings.ResultDomain).TrimEnd('.')
                if ([uri]::CheckHostName($arguments.ResultDomain) -ne 'Dns') { throw 'Enter the WINS reverse lookup result domain.' }
            }
            if ($wins) {
                $updated = New-Object Microsoft.Management.Infrastructure.CimInstance -ArgumentList $wins
                $data = New-Object Microsoft.Management.Infrastructure.CimInstance -ArgumentList $wins.RecordData
                foreach ($key in $arguments.Keys) { $data.$key = $arguments[$key] }
                $updated.RecordData = $data
                Set-DnsServerResourceRecord @Target -OldInputObject $wins -NewInputObject $updated
            }
            else {
                $arguments[$winsType] = $true
                Add-DnsServerResourceRecord @Target @arguments
            }
        }
        default { throw 'Unsupported zone settings tab.' }
    }
}

function Invoke-ConditionalForwarders($Target) {
    $serverArgs = @{}
    if ($Target.CimSession) { $serverArgs.CimSession = $Target.CimSession }
    if ($Operation -eq 'Read') {
        Get-DnsServerZone @serverArgs | Where-Object ZoneType -eq 'Forwarder' | Sort-Object ZoneName | ForEach-Object {
            [pscustomobject]@{ Name = $_.ZoneName; 'Master server IP addresses' = $_.MasterServers -join ', '
                'AD partition' = [string]$_.DirectoryPartitionName; 'AD integrated' = [bool]$_.IsDsIntegrated }
        }
        return
    }
    $Name = $Name.Trim().TrimEnd('.')
    if ([Uri]::CheckHostName($Name) -ne 'Dns') { throw 'Enter a valid DNS name.' }
    if ($Operation -in @('Add','Edit')) {
        $addresses = @(Read-ZonePropertyAddresses $ForwarderAddresses)
        if (-not $addresses.Count) { throw 'Enter at least one master server address.' }
    }
    if ($Operation -in @('Add','Apply')) {
        if ($ForwarderScope -notin @('File','Domain','Forest','Legacy') -or ($Operation -eq 'Apply' -and $ForwarderScope -eq 'File')) {
            throw 'Select a valid conditional forwarder storage scope.'
        }
    }
    if ($Operation -eq 'Add') {
        $arguments = @{ Name = $Name; MasterServers = $addresses }
        if ($ForwarderScope -ne 'File') { $arguments.ReplicationScope = $ForwarderScope }
        Add-DnsServerConditionalForwarderZone @serverArgs @arguments | Out-Null
        return
    }
    $forwarder = Get-DnsServerZone @serverArgs -Name $Name
    if (-not $forwarder -or $forwarder.ZoneType -ne 'Forwarder') { throw 'The selected conditional forwarder no longer exists.' }
    switch ($Operation) {
        'Edit' { Set-DnsServerConditionalForwarderZone @serverArgs -Name $Name -MasterServers $addresses }
        'Apply' { Set-DnsServerConditionalForwarderZone @serverArgs -Name $Name -ReplicationScope $ForwarderScope }
        'Remove' { Remove-DnsServerZone @serverArgs -Name $Name -Force }
        'Verify' {
            $source = if ($Computer) { $Computer } else { $env:COMPUTERNAME }
            $controllers = [SplitDns.AdReplication]::ReadForestControllers($source, $Credential)
            $errors = @()
            $connection = @{ ComputerName = $controllers; Authentication = 'Kerberos'; ThrottleLimit = 8
                SessionOption = New-PSSessionOption -OpenTimeout 8000 -OperationTimeout 20000
                ErrorAction = 'SilentlyContinue'; ErrorVariable = '+errors'
                ArgumentList = @($Name, @($forwarder.MasterServers | ForEach-Object { [string]$_ })) }
            if ($Credential) { $connection.Credential = $Credential }
            $rows = @(Invoke-Command @connection -ScriptBlock {
                param($ZoneName, [string[]]$Addresses)
                foreach ($address in $Addresses) {
                    foreach ($transport in @('UDP','TCP')) {
                        $details = ''
                        try {
                            $answer = @(Resolve-DnsName -Name "$ZoneName." -Server $address -Type SOA -DnsOnly -NoHostsFile -QuickTimeout -TcpOnly:($transport -eq 'TCP') -ErrorAction Stop)
                            $result = if (@($answer | Where-Object { $_.Type -eq 'SOA' -and $_.Section -eq 'Answer' }).Count) { 'SOA' } else { 'No SOA in answer' }
                        }
                        catch {
                            $result = (($_.FullyQualifiedErrorId -split ',')[0] -replace '^DNS_ERROR_(?=RCODE_)', '')
                            $details = $_.Exception.Message
                        }
                        [pscustomobject]@{ Address = $address; Transport = $transport; Status = $result; Details = $details }
                    }
                }
            })
            $rows | Select-Object @{ Name = 'Server'; Expression = { $_.PSComputerName } }, Address, Transport, Status, Details
            foreach ($controller in ($controllers | Where-Object { $_ -notin $rows.PSComputerName })) {
                $failure = $errors | Where-Object { $_.TargetObject -eq $controller } | Select-Object -First 1
                [pscustomobject]@{ Server = $controller; Address = ''; Transport = ''; Status = 'Not verified'; Details = $failure.Exception.Message }
            }
        }
        default { throw 'Unsupported conditional forwarder operation.' }
    }
}

