# ---- AD metadata of domain controllers: what a removed DC can leave behind, and a cleanup of the safe leftovers. ----
# Read: Sites (server, NTDS Settings, connections), DC computer accounts, SYSVOL replication (DFSR members, FRS objects,
# migration state), replica locations of the application partitions, FSMO owners, DC Locator aliases (guid._msdcs).
# Cleanup deletes only objects nothing live depends on, after a backup of their GUIDs, and only with the AD Recycle Bin on:
# a rollback restores them from the Recycle Bin. A DC that still has NTDS Settings is removed by metadata cleanup, not here.

$script:AdMetaInactiveDays = 45
$script:AdMetaEliminated = 48
# A zone move in progress writes ..InProgress objects: they are a leftover only after this many days without any change in the subtree.
$script:AdMetaQuietDays = 30

# Blocker of a zone leftover that may still belong to a running zone move or creation.
function Get-AdCleanupQuietBlocker([string]$Kind, $Newest, [datetime]$Now = (Get-Date)) {
    if ($Kind -ne 'Zone left in progress in AD' -and $Kind -ne 'Conflict copy of a service object (CNF)') { return '' }
    if ($Newest -isnot [datetime]) { return 'The time of the last change could not be read for every object of the subtree: a zone move may still be running.' }
    $age = [int][math]::Floor(($Now - $Newest).TotalDays)
    if ($age -lt $script:AdMetaQuietDays) { return "Changed $age day(s) ago: a zone move may still be running. It can be deleted $($script:AdMetaQuietDays) days after the last change." }
    ''
}

# Every value of every property (Find-AuditDirectoryObjects keeps only the first one). objectGUID becomes a GUID string.
function Find-AdMetaObjects([string]$Server, [string]$Base, [string]$Filter, [string[]]$Properties, [string]$Scope = 'Subtree') {
    $entry = New-AuditDirectoryEntry "LDAP://$Server/$Base"
    $searcher = New-Object DirectoryServices.DirectorySearcher($entry, $Filter, $Properties, [DirectoryServices.SearchScope]$Scope)
    $searcher.ReferralChasing = [DirectoryServices.ReferralChasingOption]::None
    $searcher.PageSize = 1000
    try {
        $found = $searcher.FindAll()
        try {
            foreach ($item in $found) {
                $values = @{}
                foreach ($name in $Properties) {
                    $raw = @($item.Properties[$name.ToLowerInvariant()])
                    $values[$name] = if ($name -eq 'objectGUID') { @($raw | ForEach-Object { ([guid][byte[]]$_).ToString() }) } else { $raw }
                }
                [pscustomobject]$values
            }
        }
        finally { $found.Dispose() }
    }
    finally { $searcher.Dispose(); try { $entry.PSBase.Dispose() } catch { } }
}

function Get-AdMetaFirst($Object, [string]$Name) { @($Object.$Name) | Select-Object -First 1 }

# Always a string: in PowerShell 5.1 [string] of an empty pipeline result is $null, and .ToLowerInvariant() on it throws.
function Get-AdMetaText($Object, [string]$Name) { $value = Get-AdMetaFirst $Object $Name; if ($null -eq $value) { '' } else { [string]$value } }

# A missing container (no FRS, no DFSR) is not an error: the search returns nothing.
function Find-AdMetaOptional([string]$Server, [string]$Base, [string]$Filter, [string[]]$Properties, [string]$Scope = 'Subtree') {
    try { @(Find-AdMetaObjects $Server $Base $Filter $Properties $Scope) }
    catch {
        $failure = $_.Exception
        while ($failure) { if ($failure.HResult -eq -2147016656 -or ($failure -is [Runtime.InteropServices.COMException] -and $failure.ErrorCode -eq -2147016656)) { return @() }; $failure = $failure.InnerException }
        throw
    }
}

function Get-AdMetaParent([string]$Dn) { $Dn -replace '^(?:[^,\\]|\\.)+,', '' }

function Test-AdMetaDeletedDn([string]$Dn) { $Dn -match '\\0ADEL:' -or $Dn -match "`nDEL:" -or $Dn -match 'CN=Deleted Objects,' }

# One read of everything the checks and the cleanup need.
function Get-AdMetadataState([string]$Server) {
    $rootDse = New-AuditDirectoryEntry "LDAP://$Server/RootDSE"
    try {
        $config = [string]$rootDse.Properties['configurationNamingContext'][0]
        $domainNc = [string]$rootDse.Properties['defaultNamingContext'][0]
        $schema = [string]$rootDse.Properties['schemaNamingContext'][0]
    }
    finally { try { $rootDse.PSBase.Dispose() } catch { } }
    $state = [ordered]@{ Server = $Server; Config = $config; DomainNc = $domainNc; Schema = $schema }
    $state.Servers = @(Find-AdMetaObjects $Server "CN=Sites,$config" '(objectClass=server)' @('distinguishedName', 'objectGUID', 'dNSHostName', 'serverReference', 'whenCreated', 'whenChanged'))
    $state.Dsas = @(Find-AdMetaObjects $Server "CN=Sites,$config" '(objectClass=nTDSDSA)' @('distinguishedName', 'objectGUID', 'msDS-isRODC', 'whenCreated'))
    $state.Connections = @(Find-AdMetaObjects $Server "CN=Sites,$config" '(objectClass=nTDSConnection)' @('distinguishedName', 'objectGUID', 'fromServer', 'whenChanged'))
    $state.Accounts = @(Find-AdMetaObjects $Server $domainNc '(&(objectCategory=computer)(|(userAccountControl:1.2.840.113556.1.4.803:=8192)(userAccountControl:1.2.840.113556.1.4.803:=67108864)))' @('distinguishedName', 'name', 'dNSHostName', 'lastLogonTimestamp', 'operatingSystem', 'serverReferenceBL'))
    $state.Crossrefs = @(Find-AdMetaObjects $Server "CN=Partitions,$config" '(objectClass=crossRef)' @('nCName', 'dnsRoot', 'systemFlags', 'msDS-NC-Replica-Locations', 'msDS-NC-RO-Replica-Locations') 'OneLevel')
    $global = @(Find-AdMetaOptional $Server "CN=DFSR-GlobalSettings,CN=System,$domainNc" '(objectClass=*)' @('msDFSR-Flags') 'Base')
    $state.MigrationFlags = if ($global.Count) { (Get-AdMetaText $global[0] 'msDFSR-Flags') } else { '' }
    $state.DfsrMembers = @(Find-AdMetaOptional $Server "CN=Topology,CN=Domain System Volume,CN=DFSR-GlobalSettings,CN=System,$domainNc" '(objectClass=msDFSR-Member)' @('distinguishedName', 'objectGUID', 'cn', 'msDFSR-ComputerReference', 'whenChanged') 'OneLevel')
    $state.DfsrLocal = @(Find-AdMetaObjects $Server $domainNc '(objectClass=msDFSR-LocalSettings)' @('distinguishedName', 'msDFSR-Flags'))
    $state.FrsSubscriptions = @(Find-AdMetaObjects $Server $domainNc '(objectClass=nTFRSSubscriptions)' @('distinguishedName'))
    # Only the SYSVOL replica set (fRSReplicaSetType 2): other FRS sets (DFS) are not a leftover of the SYSVOL migration.
    $state.FrsSets = @(Find-AdMetaOptional $Server "CN=File Replication Service,CN=System,$domainNc" '(&(objectClass=nTFRSReplicaSet)(fRSReplicaSetType=2))' @('distinguishedName', 'objectGUID', 'cn', 'whenCreated', 'whenChanged') 'OneLevel')
    $setDns = @($state.FrsSets | ForEach-Object { (Get-AdMetaText $_ 'distinguishedName').ToLowerInvariant() })
    $state.FrsMembers = @(Find-AdMetaOptional $Server "CN=File Replication Service,CN=System,$domainNc" '(objectClass=nTFRSMember)' @('distinguishedName', 'cn', 'frsComputerReference') |
        Where-Object { (Get-AdMetaParent (Get-AdMetaText $_ 'distinguishedName')).ToLowerInvariant() -in $setDns })
    $roles = [ordered]@{
        'PDC emulator' = $domainNc; 'RID master' = "CN=RID Manager$,CN=System,$domainNc"; 'Infrastructure master' = "CN=Infrastructure,$domainNc"
        'Schema master' = $schema; 'Domain naming master' = "CN=Partitions,$config"
    }
    # The DNS partitions of this domain and of the forest root only: a forest can have a DomainDnsZones per domain.
    $forestRoot = $config -replace '^CN=Configuration,', ''
    $partitionOf = @{}
    foreach ($pair in @(@('Infrastructure master of DomainDnsZones', "DC=DomainDnsZones,$domainNc"), @('Infrastructure master of ForestDnsZones', "DC=ForestDnsZones,$forestRoot"))) {
        if (@($state.Crossrefs | Where-Object { (Get-AdMetaText $_ 'nCName') -eq $pair[1] }).Count) { $roles[$pair[0]] = "CN=Infrastructure,$($pair[1])"; $partitionOf[$pair[0]] = $pair[1] }
    }
    $state.Fsmo = @(foreach ($role in $roles.Keys) {
        $owner = ''; $errorText = ''
        try {
            $item = @(Find-AdMetaObjects $Server $roles[$role] '(objectClass=*)' @('fSMORoleOwner') 'Base')
            if ($item.Count) { $owner = (Get-AdMetaText $item[0] 'fSMORoleOwner') }
        }
        catch { $errorText = $_.Exception.Message }
        [pscustomobject]@{ Role = $role; Owner = $owner; Error = $errorText; Base = $roles[$role]; Partition = [string]$partitionOf[$role] }
    })
    try {
        $bin = @(Find-AdMetaObjects $Server "CN=Partitions,$config" '(objectClass=*)' @('msDS-EnabledFeature') 'Base')
        $state.RecycleBin = @($bin | ForEach-Object { $_.'msDS-EnabledFeature' } | Where-Object { $_ -like 'CN=Recycle Bin Feature,*' }).Count -gt 0
    }
    catch { $state.RecycleBin = $false }
    [pscustomobject]$state
}

# Lookups shared by the findings and the cleanup.
function Get-AdMetaIndex($State) {
    $dsaByServer = @{}
    foreach ($dsa in $State.Dsas) { $dsaByServer[(Get-AdMetaParent ((Get-AdMetaText $dsa 'distinguishedName'))).ToLowerInvariant()] = $dsa }
    $dsaDns = @{}
    foreach ($dsa in $State.Dsas) { $dsaDns[((Get-AdMetaText $dsa 'distinguishedName')).ToLowerInvariant()] = $true }
    $accountByDn = @{}
    foreach ($account in $State.Accounts) { $accountByDn[((Get-AdMetaText $account 'distinguishedName')).ToLowerInvariant()] = $account }
    $serverName = @{}
    foreach ($item in $State.Servers) { $serverName[((Get-AdMetaText $item 'distinguishedName')).ToLowerInvariant()] = ((Get-AdMetaText $item 'dNSHostName')).ToLowerInvariant() }
    [pscustomobject]@{ DsaByServer = $dsaByServer; DsaDns = $dsaDns; AccountByDn = $accountByDn; ServerName = $serverName
        DsaGuids = @($State.Dsas | ForEach-Object { ((Get-AdMetaText $_ 'objectGUID')).ToLowerInvariant() }) }
}

function Format-AdMetaServer([string]$DsaDn, $Index) {
    $serverDn = (Get-AdMetaParent $DsaDn).ToLowerInvariant()
    $name = $Index.ServerName[$serverDn]
    if ($name) { return $name }
    if ($DsaDn -match '^CN=NTDS Settings,CN=([^,]+),') { return $Matches[1] }
    $DsaDn
}

# Host name of a DSA, also of a deleted one (CN=NTDS Settings\0ADEL:...,CN=NAME\0ADEL:...,CN=LostAndFoundConfig).
function Get-AdMetaDsaName([string]$DsaDn, $Index) {
    $name = $Index.ServerName[(Get-AdMetaParent $DsaDn).ToLowerInvariant()]
    if ($name) { return $name }
    if ($DsaDn -match '^CN=NTDS Settings(?:(?:\\0A|\n)DEL:[^,]*)?,CN=((?:[^,\\]|\\.)+?)(?:(?:\\0A|\n)DEL:[^,]*)?,') { return $Matches[1].ToLowerInvariant() }
    $DsaDn
}

function Test-AdMetaSameDc([string]$Name, [string]$Controller) {
    $Name = $Name.TrimEnd('.').ToLowerInvariant(); $Controller = $Controller.TrimEnd('.').ToLowerInvariant()
    $Name -eq $Controller -or ($Name -split '\.', 2)[0] -eq ($Controller -split '\.', 2)[0]
}

# FSMO roles of a DC being retired, and of DCs already removed, with a live writable DC to move each one to.
# Domain roles stay together with the PDC emulator and forest roles together, as Microsoft recommends;
# without a live holder to join: a writable DC of the same site, then any writable DC. Nothing is changed here.
function Get-AdFsmoTransferPlan($State, [string]$Controller, [datetime]$Now = (Get-Date)) {
    $index = Get-AdMetaIndex $State
    $siteOf = { param([string]$Dn) if ($Dn -match ',CN=Servers,CN=((?:[^,\\]|\\.)+),CN=Sites,') { $Matches[1] } else { '' } }
    $retiredSite = ''
    foreach ($item in $State.Servers) {
        if ($Controller -and (Test-AdMetaSameDc ((Get-AdMetaText $item 'dNSHostName')) $Controller)) { $retiredSite = & $siteOf ((Get-AdMetaText $item 'distinguishedName')) }
    }
    $candidates = @(foreach ($dsa in $State.Dsas) {
        if ((Get-AdMetaText $dsa 'msDS-isRODC') -eq 'True') { continue }
        $dsaDn = (Get-AdMetaText $dsa 'distinguishedName')
        $name = Get-AdMetaDsaName $dsaDn $index
        if ($Controller -and (Test-AdMetaSameDc $name $Controller)) { continue }
        $server = @($State.Servers | Where-Object { ((Get-AdMetaText $_ 'distinguishedName')).ToLowerInvariant() -eq (Get-AdMetaParent $dsaDn).ToLowerInvariant() }) | Select-Object -First 1
        $reference = if ($server) { ((Get-AdMetaText $server 'serverReference')).ToLowerInvariant() } else { '' }
        $account = if ($reference) { $index.AccountByDn[$reference] } else { $null }
        if (-not $account) { continue }
        $stamp = Get-AdMetaFirst $account 'lastLogonTimestamp'
        if ($stamp -and [datetime]::FromFileTime([int64]$stamp) -lt $Now.AddDays(-$script:AdMetaInactiveDays)) { continue }
        [pscustomobject]@{ Name = $name; Dsa = $dsaDn; Site = & $siteOf $dsaDn }
    }) | Sort-Object Name
    $moving = @{}
    foreach ($role in $State.Fsmo) {
        if (-not $role.Owner) { continue }
        $gone = (Test-AdMetaDeletedDn $role.Owner) -or -not $index.DsaDns.ContainsKey($role.Owner.ToLowerInvariant())
        $ownerName = Get-AdMetaDsaName $role.Owner $index
        if ($gone -or ($Controller -and (Test-AdMetaSameDc $ownerName $Controller))) { $moving[$role.Role] = [pscustomobject]@{ Role = $role; Name = $ownerName; Gone = $gone } }
    }
    $groups = [ordered]@{
        Domain = @('PDC emulator', 'RID master', 'Infrastructure master', 'Infrastructure master of DomainDnsZones')
        Forest = @('Schema master', 'Domain naming master', 'Infrastructure master of ForestDnsZones')
    }
    $cmdlet = @{ 'PDC emulator' = 'PDCEmulator'; 'RID master' = 'RIDMaster'; 'Infrastructure master' = 'InfrastructureMaster'; 'Schema master' = 'SchemaMaster'; 'Domain naming master' = 'DomainNamingMaster' }
    foreach ($group in $groups.Keys) {
        $roles = @($groups[$group] | Where-Object { $moving.ContainsKey($_) })
        if (-not $roles.Count) { continue }
        $target = $null; $reason = ''
        $anchors = if ($group -eq 'Domain') { @('PDC emulator', 'RID master', 'Infrastructure master') } else { @('Schema master', 'Domain naming master', 'PDC emulator') }
        foreach ($anchor in $anchors) {
            if ($target -or $moving.ContainsKey($anchor)) { continue }
            $owner = @($State.Fsmo | Where-Object { $_.Role -eq $anchor -and $_.Owner }) | Select-Object -First 1
            if ($owner) { $target = @($candidates | Where-Object { $_.Dsa -eq $owner.Owner }) | Select-Object -First 1 }
            if ($target) { $reason = "keeps the role together with the $anchor" }
        }
        if (-not $target -and $retiredSite) {
            $target = @($candidates | Where-Object { $_.Site -eq $retiredSite }) | Select-Object -First 1
            if ($target) { $reason = "writable DC in the same site $retiredSite" }
        }
        if (-not $target) { $target = $candidates | Select-Object -First 1; if ($target) { $reason = 'writable DC that signs in regularly' } }
        foreach ($name in $roles) {
            $move = $moving[$name]
            $force = if ($move.Gone) { ' -Force' } else { '' }
            $lines = @("Owner: $($move.Name) ($(if ($move.Gone) { 'removed from AD' } else { 'still a DC' }))")
            $roleTarget = $target; $roleReason = $reason
            if ($move.Role.Partition) {
                # A DNS partition role needs a DC that holds a writable replica of exactly this partition.
                $ref = @($State.Crossrefs | Where-Object { (Get-AdMetaText $_ 'nCName') -eq $move.Role.Partition }) | Select-Object -First 1
                $holders = @(if ($ref) { @($ref.'msDS-NC-Replica-Locations') | ForEach-Object { ([string]$_).ToLowerInvariant() } })
                $able = @($candidates | Where-Object { $_.Dsa.ToLowerInvariant() -in $holders })
                if (-not $roleTarget -or $roleTarget.Dsa.ToLowerInvariant() -notin $holders) {
                    $roleTarget = @(@($able | Where-Object { $retiredSite -and $_.Site -eq $retiredSite }) + $able) | Select-Object -First 1
                    $roleReason = "writable DC with a replica of $($move.Role.Partition)"
                }
            }
            if ($roleTarget) {
                $short = ($roleTarget.Name -split '\.', 2)[0]
                $lines += "Move to: $($roleTarget.Name) ($roleReason)"
                $lines += if ($cmdlet.ContainsKey($name)) { "Command: Move-ADDirectoryServerOperationMasterRole -Identity $short -OperationMasterRole $($cmdlet[$name])$force" }
                    else { "Command: Set-ADObject '$($move.Role.Base)' -Replace @{fSMORoleOwner='$($roleTarget.Dsa)'} -Server $($roleTarget.Name)" }
            }
            else { $lines += 'No live writable DC to move the role to was found.' }
            $lines += if ($move.Gone) { 'The owner is gone: the role can only be seized (-Force). Never bring the old DC back after a seizure.' }
                else { 'Transfer the role before the demotion: the demotion moves it to a DC it chooses itself.' }
            if ($name -eq 'PDC emulator') { $lines += 'The PDC emulator is the time source of the domain: set an external NTP source on the new holder (w32tm /config /manualpeerlist:<servers> /syncfromflags:manual /reliable:yes /update).' }
            [pscustomobject]@{ Role = $name; Owner = $move.Name; Gone = $move.Gone; Target = $(if ($roleTarget) { $roleTarget.Name } else { '' }); Details = $lines -join "`n" }
        }
    }
}

# Is the FRS SYSVOL set safe to delete: DFSR migration Eliminated globally and on every DC, no DC subscribed to FRS.
function Get-AdMetaFrsBlocker($State) {
    # Without the list of DCs the per-DC migration state cannot be confirmed.
    if (-not @($State.Accounts).Count) { return 'No DC computer account could be read: the migration state of the DCs is not confirmed.' }
    # Every DC of this domain in the replication topology needs its own account read: a partial list hides a DC still on FRS.
    $accounts = @{}
    foreach ($account in $State.Accounts) { $accounts[(Get-AdMetaText $account 'distinguishedName').ToLowerInvariant()] = $true }
    $domain = ([string]$State.DomainNc).ToLowerInvariant()
    $unconfirmed = @(foreach ($dsa in $State.Dsas) {
        $dsaDn = Get-AdMetaText $dsa 'distinguishedName'
        $server = @($State.Servers | Where-Object { (Get-AdMetaText $_ 'distinguishedName').ToLowerInvariant() -eq (Get-AdMetaParent $dsaDn).ToLowerInvariant() }) | Select-Object -First 1
        $name = if ($server) { Get-AdMetaText $server 'dNSHostName' } else { '' }
        if (-not $name) { $name = $dsaDn }
        $reference = if ($server) { (Get-AdMetaText $server 'serverReference').ToLowerInvariant() } else { '' }
        if (-not $reference) { "$name (domain of the DC unknown)" }
        # The domain of the account is everything from its first DC= part: a child domain ends with the same DC= parts.
        elseif ($reference.Substring([math]::Max(0, $reference.IndexOf(',dc=') + 1)) -eq $domain -and -not $accounts.ContainsKey($reference)) { "$name (account not read)" }
    })
    if ($unconfirmed.Count) { return "The migration state of these DCs is not confirmed: $($unconfirmed -join ', ')." }
    if ([string]$State.MigrationFlags -ne [string]$script:AdMetaEliminated) {
        return "SYSVOL migration to DFSR is not finished (global state $(if ($State.MigrationFlags) { $State.MigrationFlags } else { 'not set' }), expected 48 = Eliminated)."
    }
    $local = @{}
    foreach ($item in $State.DfsrLocal) { $local[(Get-AdMetaParent ((Get-AdMetaText $item 'distinguishedName'))).ToLowerInvariant()] = (Get-AdMetaText $item 'msDFSR-Flags') }
    $behind = @(foreach ($account in $State.Accounts) {
        $dn = ((Get-AdMetaText $account 'distinguishedName')).ToLowerInvariant()
        if ($local[$dn] -ne [string]$script:AdMetaEliminated) { "$(Get-AdMetaFirst $account 'name') ($(if ($local.ContainsKey($dn)) { $local[$dn] } else { 'no DFSR settings' }))" }
    })
    if ($behind.Count) { return "These DCs have not reached the Eliminated state: $($behind -join ', ')." }
    if ($State.FrsSubscriptions.Count) {
        return "FRS subscriptions still exist: $((@($State.FrsSubscriptions | ForEach-Object { Get-AdMetaParent ((Get-AdMetaText $_ 'distinguishedName')) }) | Select-Object -First 5) -join '; ')."
    }
    ''
}

# Audit rows. $Now is a parameter for the tests.
function Get-AdMetadataFindings($State, [datetime]$Now = (Get-Date), $MsdcsAliases = $null) {
    $Zone = ''
    $index = Get-AdMetaIndex $State
    $metadataCleanup = 'Remove the DC with metadata cleanup: Active Directory Sites and Services (delete the server object of a DC that is permanently offline) or ntdsutil "metadata cleanup".'
    $problems = 0
    foreach ($item in $State.Servers) {
        $dn = (Get-AdMetaText $item 'distinguishedName')
        if ($index.DsaByServer.ContainsKey($dn.ToLowerInvariant())) { continue }
        $problems++
        New-DnsAuditFinding 'Warning' 'Site server object without NTDS Settings' ((Get-AdMetaText $item 'dNSHostName')) ("Object: $dn`nCreated: $(Format-AuditEventTime (Get-AdMetaFirst $item 'whenCreated'))`n" +
            'A DC was demoted or removed and its server object stayed in the site. It is not a DC any more. Delete it: Split DNS server node, AD leftovers cleanup.')
    }
    foreach ($dsa in $State.Dsas) {
        $dsaDn = (Get-AdMetaText $dsa 'distinguishedName')
        $serverDn = (Get-AdMetaParent $dsaDn).ToLowerInvariant()
        $server = @($State.Servers | Where-Object { ((Get-AdMetaText $_ 'distinguishedName')).ToLowerInvariant() -eq $serverDn }) | Select-Object -First 1
        $reference = if ($server) { (Get-AdMetaText $server 'serverReference') } else { '' }
        if (-not $reference -or -not $index.AccountByDn.ContainsKey($reference.ToLowerInvariant())) {
            $problems++
            New-DnsAuditFinding 'Warning' 'NTDS Settings without a DC computer account' (Format-AdMetaServer $dsaDn $index) ("NTDS Settings: $dsaDn`nComputer account: $(if ($reference) { "$reference (not a DC account)" } else { 'not linked' })`n" +
                "AD still counts this DC in replication, but its computer account is gone or is not a DC any more.`n$metadataCleanup")
        }
    }
    foreach ($account in $State.Accounts) {
        $name = (Get-AdMetaText $account 'name')
        $links = @($account.serverReferenceBL | Where-Object { $_ })
        $hasDsa = @($links | Where-Object { $index.DsaByServer.ContainsKey(([string]$_).ToLowerInvariant()) }).Count -gt 0
        if (-not $hasDsa) {
            $problems++
            New-DnsAuditFinding 'Warning' 'DC computer account without NTDS Settings' $name ("Account: $(Get-AdMetaFirst $account 'distinguishedName')`nServer object: $(if ($links.Count) { $links -join '; ' } else { 'none' })`n" +
                "The account is marked as a domain controller, but no DC with this name replicates.`n$metadataCleanup")
        }
        $stamp = Get-AdMetaFirst $account 'lastLogonTimestamp'
        if ($stamp) {
            $last = [datetime]::FromFileTime([int64]$stamp)
            if ($last -lt $Now.AddDays(-$script:AdMetaInactiveDays)) {
                $problems++
                New-DnsAuditFinding 'Review' 'Domain controller has not signed in for a long time' $name ("Last sign-in (lastLogonTimestamp, accurate to about 14 days): $(Format-AuditEventTime $last)`n" +
                    "A live DC signs in every few days. Check whether the DC still works; if it is gone for good, remove it with metadata cleanup.")
            }
        }
    }
    foreach ($connection in $State.Connections) {
        $from = (Get-AdMetaText $connection 'fromServer')
        if ($from -and ((Test-AdMetaDeletedDn $from) -or -not $index.DsaDns.ContainsKey($from.ToLowerInvariant()))) {
            $problems++
            New-DnsAuditFinding 'Warning' 'Replication connection from a removed DC' (Format-AdMetaServer (Get-AdMetaParent ((Get-AdMetaText $connection 'distinguishedName'))) $index) ("Connection: $(Get-AdMetaFirst $connection 'distinguishedName')`nFrom: $from`n" +
                'The DC replicates from a DC that does not exist. The KCC usually removes such connections itself; a manual connection stays. Delete it: AD leftovers cleanup.')
        }
    }
    foreach ($member in $State.DfsrMembers) {
        $computer = (Get-AdMetaText $member 'msDFSR-ComputerReference')
        if (-not $computer -or (Test-AdMetaDeletedDn $computer) -or -not $index.AccountByDn.ContainsKey($computer.ToLowerInvariant())) {
            $problems++
            New-DnsAuditFinding 'Warning' 'SYSVOL replication member of a removed DC' ((Get-AdMetaText $member 'cn')) ("Member: $(Get-AdMetaFirst $member 'distinguishedName')`nComputer: $(if ($computer) { $computer } else { 'not linked' })`n" +
                'DFS Replication of SYSVOL keeps a member that is not a DC. Delete it: AD leftovers cleanup.')
        }
    }
    $flags = [string]$State.MigrationFlags
    if ($State.FrsSets.Count -or $State.FrsMembers.Count) {
        $blocker = Get-AdMetaFrsBlocker $State
        $members = @($State.FrsMembers | ForEach-Object { (Get-AdMetaText $_ 'cn') })
        if ($blocker -and $flags -ne [string]$script:AdMetaEliminated) {
            $problems++
            New-DnsAuditFinding 'Warning' 'SYSVOL still uses FRS' ($State.DomainNc) ("$blocker`nFRS members: $($members -join ', ')`n" +
                'FRS is not supported from Windows Server 2019 on. Finish the migration with dfsrmig /setglobalstate 3.')
        }
        else {
            $problems++
            $how = if ($blocker) { "Not deleted by the cleanup yet: $blocker" } else { 'Delete them: AD leftovers cleanup (checks the migration state on every DC first).' }
            New-DnsAuditFinding 'Review' 'FRS SYSVOL objects left after the move to DFSR' ($State.DomainNc) ("Replica sets: $((@($State.FrsSets | ForEach-Object { Get-AdMetaFirst $_ 'cn' })) -join ', ')`nFRS members: $($members -join ', ')`n" +
                "SYSVOL is replicated by DFSR (migration state 48 = Eliminated). FRS objects are not used any more; dfsrmig normally deletes them.`n$how")
        }
    }
    foreach ($ref in $State.Crossrefs) {
        $nc = (Get-AdMetaText $ref 'nCName')
        foreach ($kind in @('msDS-NC-Replica-Locations', 'msDS-NC-RO-Replica-Locations')) {
            foreach ($location in @($ref.$kind | Where-Object { $_ })) {
                if ((Test-AdMetaDeletedDn ([string]$location)) -or -not $index.DsaDns.ContainsKey(([string]$location).ToLowerInvariant())) {
                    $problems++
                    New-DnsAuditFinding 'Warning' 'AD partition lists a removed DC as a replica' $nc ("Partition: $nc`nReplica ($(if ($kind -like '*-RO-*') { 'read-only' } else { 'writable' })): $location`n" +
                        "Replication and the DNS server count this DC as a holder of the partition.`n$metadataCleanup")
                }
            }
        }
    }
    foreach ($role in $State.Fsmo) {
        if ($role.Error) { New-DnsAuditFinding 'Not verified' 'FSMO role owner could not be read' $role.Role $role.Error; continue }
        if (-not $role.Owner) { continue }
        if ((Test-AdMetaDeletedDn $role.Owner) -or -not $index.DsaDns.ContainsKey($role.Owner.ToLowerInvariant())) {
            $problems++
            New-DnsAuditFinding 'Critical' 'FSMO role is held by a removed DC' $role.Role ("Owner: $($role.Owner)`n" +
                'Operations of this role fail until a live DC seizes it: ntdsutil "roles", or Move-ADDirectoryServerOperationMasterRole -Force.')
        }
    }
    if ($null -ne $MsdcsAliases) {
        foreach ($alias in @($MsdcsAliases)) {
            if ($alias.Guid -notin $index.DsaGuids) {
                $problems++
                New-DnsAuditFinding 'Warning' 'DC Locator alias of a removed DC' $alias.Name ("Alias: $($alias.Name) -> $($alias.Target)`nNo NTDS Settings has the GUID $($alias.Guid).`n" +
                    'DCs find a replication partner by this alias. Delete it: Retired DC cleanup with this GUID.')
            }
        }
    }
    $rodc = @($State.Dsas | Where-Object { (Get-AdMetaText $_ 'msDS-isRODC') -eq 'True' }).Count
    $owners = @($State.Fsmo | Where-Object Owner | ForEach-Object { "$($_.Role): $(Format-AdMetaServer $_.Owner $index)" })
    $summary = @("Domain controllers (NTDS Settings): $($State.Dsas.Count), read-only $rodc", "DC computer accounts: $($State.Accounts.Count)",
        "Site server objects: $($State.Servers.Count)", "SYSVOL DFSR members: $($State.DfsrMembers.Count)",
        "SYSVOL migration state: $(if ($flags) { $flags } else { 'not set' }) (48 = Eliminated, DFSR only)",
        "AD Recycle Bin: $(if ($State.RecycleBin) { 'on' } else { 'off' })") + $owners
    New-DnsAuditFinding 'Information' $(if ($problems) { 'AD metadata of domain controllers' } else { 'AD metadata of domain controllers is consistent' }) $State.DomainNc ($summary -join "`n")
}

# guid._msdcs.<forest> aliases from the DNS server: Name, Target, Guid.
function Get-AdMetaMsdcsAliases([string]$Forest) {
    $serverArgs = Get-AuditServerArgs
    $zones = @(Get-DnsServerZone @serverArgs -ErrorAction Stop | Where-Object { $_.ZoneType -eq 'Primary' -and ($_.ZoneName -eq "_msdcs.$Forest" -or $_.ZoneName -eq $Forest) })
    $zone = @($zones | Sort-Object { $_.ZoneName.Length } -Descending | Select-Object -First 1)
    if (-not $zone.Count) { return $null }
    $prefix = if ($zone[0].ZoneName -eq $Forest) { '\._msdcs$' } else { '$' }
    @(Get-DnsServerResourceRecord @serverArgs -ZoneName $zone[0].ZoneName -RRType CNAME -ErrorAction Stop | Where-Object { $_.HostName -match "^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$prefix" } |
        ForEach-Object { [pscustomobject]@{ Name = "$($_.HostName).$($zone[0].ZoneName)"; Target = [string]$_.RecordData.HostNameAlias; Guid = ($_.HostName -split '\.')[0].ToLowerInvariant() } })
}

function Write-AuditDcMetadata([string]$Source) {
    $server = if ($AuditDirectoryServer) { $AuditDirectoryServer } else { $Source }
    try { $state = Get-AdMetadataState $server }
    catch { New-DnsAuditFinding 'Not verified' 'AD metadata of domain controllers could not be read' $server $_.Exception.Message; return }
    $forest = ''
    $root = @($state.Crossrefs | Where-Object { (Get-AdMetaText $_ 'nCName') -eq $state.DomainNc }) | Select-Object -First 1
    if ($root) { $forest = ((Get-AdMetaText $root 'dnsRoot')).ToLowerInvariant() }
    $aliases = $null
    if ($forest) {
        try { $aliases = Get-AdMetaMsdcsAliases $forest }
        catch { New-DnsAuditFinding 'Not verified' 'DC Locator aliases could not be read' $forest $_.Exception.Message }
    }
    Get-AdMetadataFindings $state (Get-Date) $aliases
}

# ---- Cleanup ----

function New-AdCleanupRow([string]$Area, [string]$Kind, [string]$Item, [string]$Current, [string]$Action, [string]$Id = '', [string]$Details = '') {
    [pscustomobject]@{ Area = $Area; Type = $Kind; Name = $Item; Current = $Current; Action = $Action; Details = $Details; Id = $Id }
}

function Get-AdCleanupArea([string]$Dn, $State) {
    if ($Dn -like "*,CN=Sites,$($State.Config)") { return 'Sites' }
    if ($Dn -match ',CN=MicrosoftDNS,DC=(DomainDnsZones|ForestDnsZones),') { return $Matches[1] }
    if ($Dn -like '*,CN=System,*') { return 'System' }
    'Domain'
}

# Candidates: Kind, Dn, Guid, Changed, Current, Blocker ('' = can be deleted), Details.
function Get-AdCleanupCandidates($State, $Copies) {
    $index = Get-AdMetaIndex $State
    foreach ($copy in @($Copies)) {
        $isProgress = $copy.Zone -like '..inprogress*'
        $isServiceConflict = $copy.Name -match "`nCNF:" -and $copy.Zone -like '..*'
        if ($copy.Name -match "`nCNF:" -and -not $isServiceConflict) {
            [pscustomobject]@{ Kind = 'Conflict copy of a zone in AD (CNF)'; Dn = $copy.Dn; Guid = $copy.Guid; Changed = $copy.Changed; Current = $copy.Label
                Blocker = 'A zone copy: compare it with the live copy first (audit row "Zone is stored in several AD partitions"), then delete the stale one by hand.'; Details = '' }
            continue
        }
        if (-not ($isProgress -or $isServiceConflict)) { continue }
        $kind = if ($isProgress) { 'Zone left in progress in AD' } else { 'Conflict copy of a service object (CNF)' }
        [pscustomobject]@{ Kind = $kind; Dn = $copy.Dn; Guid = $copy.Guid; Changed = $copy.Changed
            Current = "$($copy.Label), created $(Format-AuditEventTime $copy.Created)"; Blocker = ''
            Details = $(if ($isProgress) { 'A zone move or creation that did not finish. The DNS server does not load names that start with "..".' } else { 'Replication conflict copy; the live object without CNF stays.' }) }
    }
    foreach ($item in $State.Servers) {
        $dn = (Get-AdMetaText $item 'distinguishedName')
        if ($index.DsaByServer.ContainsKey($dn.ToLowerInvariant())) { continue }
        [pscustomobject]@{ Kind = 'Site server object without NTDS Settings'; Dn = $dn; Guid = (Get-AdMetaText $item 'objectGUID'); Changed = Get-AdMetaFirst $item 'whenChanged'
            Current = (Get-AdMetaText $item 'dNSHostName'); Blocker = ''; Details = 'No DC uses this server object.' }
    }
    foreach ($connection in $State.Connections) {
        $from = (Get-AdMetaText $connection 'fromServer')
        if (-not $from -or -not ((Test-AdMetaDeletedDn $from) -or -not $index.DsaDns.ContainsKey($from.ToLowerInvariant()))) { continue }
        [pscustomobject]@{ Kind = 'Replication connection from a removed DC'; Dn = (Get-AdMetaText $connection 'distinguishedName'); Guid = (Get-AdMetaText $connection 'objectGUID')
            Changed = Get-AdMetaFirst $connection 'whenChanged'; Current = "from $from"; Blocker = ''; Details = '' }
    }
    foreach ($member in $State.DfsrMembers) {
        $computer = (Get-AdMetaText $member 'msDFSR-ComputerReference')
        if ($computer -and -not (Test-AdMetaDeletedDn $computer) -and $index.AccountByDn.ContainsKey($computer.ToLowerInvariant())) { continue }
        [pscustomobject]@{ Kind = 'SYSVOL replication member of a removed DC'; Dn = (Get-AdMetaText $member 'distinguishedName'); Guid = (Get-AdMetaText $member 'objectGUID')
            Changed = Get-AdMetaFirst $member 'whenChanged'; Current = "computer: $(if ($computer) { $computer } else { 'not linked' })"; Blocker = ''; Details = '' }
    }
    $frsBlocker = Get-AdMetaFrsBlocker $State
    foreach ($set in $State.FrsSets) {
        $dn = (Get-AdMetaText $set 'distinguishedName')
        $members = @($State.FrsMembers | Where-Object { ((Get-AdMetaText $_ 'distinguishedName')) -like "*,$dn" } | ForEach-Object { (Get-AdMetaText $_ 'cn') })
        $os = @($State.Accounts | ForEach-Object { "$(Get-AdMetaFirst $_ 'name'): $(Get-AdMetaFirst $_ 'operatingSystem')" })
        [pscustomobject]@{ Kind = 'FRS SYSVOL replica set'; Dn = $dn; Guid = (Get-AdMetaText $set 'objectGUID'); Changed = Get-AdMetaFirst $set 'whenChanged'
            Current = "members: $(if ($members.Count) { $members -join ', ' } else { 'none' })"; Blocker = $frsBlocker
            Details = "Checked: global migration state $($State.MigrationFlags), every DC Eliminated, no FRS subscriptions.`n$($os -join "`n")" }
    }
    # Shown, never deleted here.
    foreach ($dsa in $State.Dsas) {
        $dsaDn = (Get-AdMetaText $dsa 'distinguishedName')
        $serverDn = (Get-AdMetaParent $dsaDn).ToLowerInvariant()
        $server = @($State.Servers | Where-Object { ((Get-AdMetaText $_ 'distinguishedName')).ToLowerInvariant() -eq $serverDn }) | Select-Object -First 1
        $reference = if ($server) { (Get-AdMetaText $server 'serverReference') } else { '' }
        if ($reference -and $index.AccountByDn.ContainsKey($reference.ToLowerInvariant())) { continue }
        [pscustomobject]@{ Kind = 'NTDS Settings without a DC computer account'; Dn = $dsaDn; Guid = (Get-AdMetaText $dsa 'objectGUID'); Changed = $null
            Current = Format-AdMetaServer $dsaDn $index; Blocker = 'A DC in the replication topology: remove it with metadata cleanup (Sites and Services or ntdsutil), not here.'; Details = '' }
    }
}

# Objects of the subtree, parents first: the order a restore needs.
function Get-AdCleanupSubtree([string]$Server, [string]$Dn) {
    @(Find-AdMetaObjects $Server $Dn '(objectClass=*)' @('distinguishedName', 'objectGUID', 'whenChanged') 'Subtree' |
        ForEach-Object { [pscustomobject]@{ Dn = (Get-AdMetaText $_ 'distinguishedName'); Guid = (Get-AdMetaText $_ 'objectGUID'); Changed = (Get-AdMetaFirst $_ 'whenChanged')
            Depth = ([regex]::Matches((Get-AdMetaText $_ 'distinguishedName'), '(?<!\\),')).Count } } | Sort-Object Depth)
}

function Get-AdCleanupPlan([string]$Server) {
    $state = Get-AdMetadataState $Server
    $partitions = @(Get-AuditDnsPartitions $Server)
    # Only the leftovers need a GUID: a read per zone of hundreds of zones would be slow.
    $copies = @(Get-AuditPartitionCopies $Server $partitions | Where-Object { $_.Zone -like '..inprogress*' -or $_.Name -match "`nCNF:" })
    foreach ($copy in $copies) {
        $found = @(Find-AdMetaOptional $Server ($copy.Dn -replace "`n", '\0A') '(objectClass=*)' @('objectGUID') 'Base')
        $copy | Add-Member -NotePropertyName Guid -NotePropertyValue $(if ($found.Count) { (Get-AdMetaText $found[0] 'objectGUID') } else { '' }) -Force
    }
    $plan = @()
    foreach ($partition in @($partitions | Where-Object Error)) {
        $plan += @{ Row = New-AdCleanupRow $partition.Label 'AD partition with DNS zones could not be read' $partition.Container '' 'Not verified' '' $partition.Error }
    }
    foreach ($candidate in @(Get-AdCleanupCandidates $state $copies)) {
        $dn = $candidate.Dn -replace "`n", '\0A'
        $blocker = $candidate.Blocker
        if (-not $blocker -and -not $state.RecycleBin) { $blocker = 'The AD Recycle Bin is off: a deletion could not be rolled back. Delete by hand after a backup.' }
        if (-not $blocker -and -not $candidate.Guid) { $blocker = 'The object GUID could not be read.' }
        if (-not $blocker -and ($candidate.Kind -eq 'Zone left in progress in AD' -or $candidate.Kind -eq 'Conflict copy of a service object (CNF)')) {
            $newest = try { Get-AdCleanupNewest @(Get-AdCleanupSubtree $Server $dn) } catch { $null }
            $blocker = Get-AdCleanupQuietBlocker $candidate.Kind $newest
        }
        $id = if ($blocker) { '' } else { Get-DeploymentToken @('AdCleanup', $dn, $candidate.Guid, (Format-AuditEventTime $candidate.Changed)) }
        $details = (@($candidate.Details, $blocker) | Where-Object { $_ }) -join "`n"
        $plan += @{ Row = New-AdCleanupRow (Get-AdCleanupArea $dn $state) $candidate.Kind $dn $candidate.Current $(if ($blocker) { 'Not available' } else { 'Delete' }) $id $details
            Dn = $dn; Guid = $candidate.Guid; Kind = $candidate.Kind }
    }
    if (-not $plan.Count) { $plan += @{ Row = New-AdCleanupRow '' 'AD leftovers' '' '' 'Nothing to clean up' } }
    $plan
}

# State of every object of a backup entry: live, still in the Recycle Bin, gone, unreadable.
function Get-AdRestoreState([string]$Server, $Item, [scriptblock]$Read = { param($s, $g) [SplitDns.AdReplication]::ReadObjectState($s, $g, $Credential) }) {
    $nodes = @($Item.Subtree)
    if (-not $nodes.Count) { $nodes = @([pscustomobject]@{ Dn = $Item.Dn; Guid = $Item.Guid; Depth = 0 }) }
    $live = 0; $deleted = 0; $missing = @(); $errors = @(); $moved = @()
    foreach ($node in $nodes) {
        $state = try { [string](& $Read $Server $node.Guid) } catch { "Error:$($_.Exception.Message)" }
        if ($state -like 'Live:*') {
            # The same GUID under another DN is not this backup restored: it was moved or renamed.
            $actual = $state.Substring(5)
            if ((Format-AdMetaDnKey $actual) -eq (Format-AdMetaDnKey $node.Dn)) { $live++ } else { $moved += "$($node.Dn) -> $actual" }
        }
        elseif ($state -eq 'Deleted') { $deleted++ } elseif ($state -eq 'Missing') { $missing += $node.Dn } else { $errors += "$($node.Dn): $($state -replace '^Error:', '')" }
    }
    $action = if ($errors.Count) { 'Not verified' } elseif ($deleted) { 'Restore' } elseif ($moved.Count) { 'Moved' } elseif ($live -eq $nodes.Count) { 'Already restored' } else { 'Not available' }
    $lines = @("Objects in the backup: $($nodes.Count)", "Live in AD: $live", "In the Recycle Bin: $deleted", "No longer in the Recycle Bin: $($missing.Count)", "Moved (another DN): $($moved.Count)")
    if ($moved.Count) { $lines += 'Expected and actual DN: ' + ((@($moved) | Select-Object -First 5) -join '; ') + $(if ($moved.Count -gt 5) { '; ...' }) }
    if ($missing.Count) { $lines += 'Cannot be restored (deleted-object lifetime passed): ' + ((@($missing) | Select-Object -First 5) -join '; ') + $(if ($missing.Count -gt 5) { '; ...' }) }
    $lines += @($errors | Select-Object -First 3)
    [pscustomobject]@{ Total = $nodes.Count; Live = $live; Deleted = $deleted; Missing = $missing.Count; Moved = $moved.Count; Errors = $errors.Count; Action = $action; Details = $lines -join "`n" }
}

# DN compare key: escaped and raw line feeds of CNF/DEL names, case.
function Format-AdMetaDnKey([string]$Dn) { ($Dn -replace '\\0A', "`n").ToLowerInvariant() }

# Newest change in a subtree read (whenChanged is local to the DC, but inbound replication updates it too).
# Unknown when any object is: an object without a readable date could be the fresh one. Empty read: unknown too.
function Get-AdCleanupNewest($Subtree) {
    $nodes = @(@($Subtree) | Where-Object { $_ })
    if (-not $nodes.Count) { return $null }
    foreach ($node in $nodes) { if ($node.Changed -isnot [datetime]) { return $null } }
    @($nodes | ForEach-Object { $_.Changed } | Sort-Object -Descending)[0]
}

# Differences between the subtree in the backup and the one read now, by GUID and DN: a new object could not be
# restored, a renamed or moved one would be restored under its old DN, a missing one is no longer the backed-up tree.
function Get-AdCleanupSubtreeChanges($Backup, $Current) {
    $known = @{}
    foreach ($node in @($Backup)) { $known[([string]$node.Guid).ToLowerInvariant()] = $node.Dn }
    $seen = @{}
    $changes = @()
    foreach ($node in @($Current)) {
        $guid = ([string]$node.Guid).ToLowerInvariant()
        $seen[$guid] = $true
        if (-not $guid -or -not $known.ContainsKey($guid)) { $changes += "new $($node.Dn)" }
        elseif ((Format-AdMetaDnKey $known[$guid]) -ne (Format-AdMetaDnKey $node.Dn)) { $changes += "renamed or moved $($known[$guid]) -> $($node.Dn)" }
    }
    foreach ($guid in $known.Keys) { if (-not $seen.ContainsKey($guid)) { $changes += "gone $($known[$guid])" } }
    @($changes)
}

# Only the objects of the backup, children first: a child that appeared after the last check makes its parent's
# delete fail instead of being deleted with it (no tree delete).
# Each object goes with its DN from the backup: right before its delete the DN read by GUID must still be that one.
function Get-AdCleanupDeleteOrder($Subtree) {
    @(@($Subtree) | Sort-Object @{ Expression = { [int]$_.Depth }; Descending = $true } |
        ForEach-Object { [pscustomobject]@{ Guid = [string]$_.Guid; Dn = [string]$_.Dn } })
}
function Remove-AdCleanupTree([string]$Server, $Item) {
    $order = @(Get-AdCleanupDeleteOrder $Item.Subtree)
    [SplitDns.AdReplication]::DeleteBackedUpObjects($Server, [string[]]@($order | ForEach-Object { $_.Guid }), [string[]]@($order | ForEach-Object { $_.Dn }), $Credential)
}

function Invoke-DnsAdCleanup($Target) {
    $request = ConvertFrom-Json -InputObject $MaintenanceValue
    if ($request.Backup) { $BackupPath = [string]$request.Backup }
    $selectedIds = @($request.Ids | Where-Object { $_ } | Sort-Object -Unique)
    $server = if ($request.Directory) { [string]$request.Directory } elseif ($Computer) { $Computer } else { $env:COMPUTERNAME }
    if ($request.Restore) {
        if (-not $BackupPath) { throw 'Choose a backup file.' }
        $fileHash = (Get-FileHash -LiteralPath $BackupPath -Algorithm SHA256).Hash
        if ($Operation -eq 'Apply' -and (-not $ExpectedPlan -or $fileHash -ne $ExpectedPlan)) { throw 'The backup file changed. Preview it again.' }
        $archive = Import-Clixml -LiteralPath $BackupPath
        if ($archive.Format -ne 'SplitDns.AdCleanup' -or $archive.Version -ne 1) { throw 'Choose an AD leftovers cleanup backup.' }
        $server = [string]$archive.Server
        if ($Operation -eq 'Preview') {
            [pscustomobject]@{ Token = $fileHash }
            foreach ($item in $archive.Items) {
                $check = Get-AdRestoreState $server $item
                New-AdCleanupRow $item.Area $item.Kind $item.Dn '' $check.Action $(if ($check.Action -eq 'Restore') { $item.Id } else { '' }) $check.Details
            }
            return
        }
        if ($Operation -ne 'Apply') { throw 'Unsupported AD cleanup operation.' }
        $items = @($archive.Items | Where-Object { $_.Id -cin $selectedIds })
        if (-not $selectedIds.Count -or $items.Count -ne $selectedIds.Count) { throw 'Select entries from the current preview.' }
        foreach ($item in $items) {
            $restored = 0
            try {
                # Parents first: a child can be restored only under a live parent.
                foreach ($node in @($item.Subtree | Sort-Object Depth)) {
                    if ([SplitDns.AdReplication]::ReadObjectState($server, $node.Guid, $Credential) -eq 'Deleted') {
                        [SplitDns.AdReplication]::RestoreDeleted($server, $node.Guid, $node.Dn, $Credential); $restored++
                    }
                }
                # Every object of the backup is checked, not only the root: a child may be gone from the Recycle Bin.
                $check = Get-AdRestoreState $server $item
                $result = if ($check.Live -eq $check.Total -and -not $check.Moved) { 'Restored' } else { 'Partly restored' }
                New-AdCleanupRow $item.Area $item.Kind $item.Dn '' $result '' "Objects restored: $restored`n$($check.Details)"
            }
            catch { New-AdCleanupRow $item.Area $item.Kind $item.Dn '' 'Failed' '' "$($_.Exception.Message) (restored before the error: $restored)" }
        }
        return
    }

    $plan = @(Get-AdCleanupPlan $server)
    if ($Operation -eq 'Preview') { $plan | ForEach-Object { $_.Row }; return }
    if ($Operation -ne 'Apply' -or -not $BackupPath) { throw 'Choose a backup file before applying cleanup.' }
    $chosen = @($plan | Where-Object { $_.Row.Id -and $_.Row.Id -cin $selectedIds })
    if (-not $selectedIds.Count -or $chosen.Count -ne $selectedIds.Count) { throw 'Selected changes no longer match. Preview again.' }
    $archive = @{ Format = 'SplitDns.AdCleanup'; Version = 1; Server = $server; Created = (Get-Date).ToString('o'); Items = @() }
    foreach ($entry in $chosen) {
        $subtree = @(Get-AdCleanupSubtree $server $entry.Dn)
        # The 30-day rule again on the read that goes into the backup: a child may have appeared since the preview.
        $quiet = Get-AdCleanupQuietBlocker $entry.Kind (Get-AdCleanupNewest $subtree)
        if ($quiet) { New-AdCleanupRow $entry.Row.Area $entry.Kind $entry.Dn '' 'Not available' '' $quiet; continue }
        $archive.Items += @{ Id = $entry.Row.Id; Kind = $entry.Kind; Area = $entry.Row.Area; Dn = $entry.Dn; Guid = $entry.Guid
            Subtree = $subtree; Started = $false }
    }
    if (-not $archive.Items.Count) { return }
    # The GUIDs are on disk before anything is deleted.
    Write-BackupArchive $archive -NewOnly
    $deleting = $false
    foreach ($item in $archive.Items) {
        try {
            # The mark goes to disk first; nothing but one read stands between the last check and the delete.
            $item.Started = $true
            Write-BackupArchive $archive
            # Right before the delete: the subtree must be exactly the one in the backup (GUID and DN), and still quiet.
            $now = @(Get-AdCleanupSubtree $server $item.Dn)
            $changes = @(Get-AdCleanupSubtreeChanges $item.Subtree $now)
            if ($changes.Count) { throw "The subtree changed after the backup: $($changes.Count) change(s), e.g. $($changes[0]). Preview again." }
            $quiet = Get-AdCleanupQuietBlocker $item.Kind (Get-AdCleanupNewest $now)
            if ($quiet) { throw $quiet }
            $deleting = $true
            $count = Remove-AdCleanupTree $server $item
            if ([SplitDns.AdReplication]::ReadObjectState($server, $item.Guid, $Credential) -like 'Live:*') { throw 'The object is still in AD after the delete.' }
            New-AdCleanupRow $item.Area $item.Kind $item.Dn '' 'Applied' '' "Objects deleted: $count"
        }
        catch {
            $error0 = $_.Exception
            if ($error0 -is [Management.Automation.MethodInvocationException] -and $error0.InnerException) { $error0 = $error0.InnerException }
            $message = $error0.Message
            # Stopped before the delete: the backup must not claim it was started.
            if (-not $deleting -and $item.Started) { $item.Started = $false; try { Write-BackupArchive $archive } catch { } }
            # Stopped during the delete: only objects of the backup can be gone, and they are in the Recycle Bin.
            if ($deleting) { $message += "`nOnly objects of the backup were deleted; restore them from it if needed." }
            New-AdCleanupRow $item.Area $item.Kind $item.Dn '' 'Failed' '' $message
        }
        finally { $deleting = $false }
    }
}
