# DNSSEC: zone signing state, keys, parent DS, checks, registrar handover and key operations.
# Parameters follow the tested public DNS pilot: ECDSA P-256, NSEC3 without iterations and salt (RFC 9276),
# ZSK rolled automatically every 90 days, KSK rolled by hand (the parent DS has to change with it), DS SHA-256.

# DNSSEC algorithm numbers (RFC 8624) by Windows CryptoAlgorithm name
$script:DnsSecAlgorithms = @{
    RsaSha1 = 5; RsaSha1NSec3 = 7; RsaSha256 = 8; RsaSha512 = 10; ECDsaP256Sha256 = 13; ECDsaP384Sha384 = 14
}
$script:DnsSecAlgorithmNames = @{}
foreach ($entry in $script:DnsSecAlgorithms.GetEnumerator()) { $script:DnsSecAlgorithmNames[$entry.Value] = $entry.Key }
$script:DnsSecDigestTypes = @{ 1 = 'Sha1'; 2 = 'Sha256'; 4 = 'Sha384' }
# Resolvers that report validation failures as SERVFAIL. Yandex 77.88.8.8 is not used: it answered for a broken test domain.
$script:DnsSecValidators = @('8.8.8.8', '1.1.1.1')
# Root KSKs: KSK-2024 signs the root since 2026-10-11, KSK-2017 is being retired
$script:DnsSecRootKeyTags = @{ 20326 = 'KSK-2017'; 38696 = 'KSK-2024' }

function Get-DnsSecAlgorithmNumber($Algorithm) {
    $text = [string]$Algorithm
    $number = 0
    if ([int]::TryParse($text, [ref]$number)) { return $number }
    if ($script:DnsSecAlgorithms.ContainsKey($text)) { return $script:DnsSecAlgorithms[$text] }
    throw "Unknown DNSSEC algorithm: $text"
}

# Owner name in canonical wire form (RFC 4034 6.2): lower case, length-prefixed labels, root label at the end
function ConvertTo-DnsSecWireName([string]$Name) {
    $bytes = New-Object Collections.Generic.List[byte]
    foreach ($label in ($Name.Trim().TrimEnd('.').ToLowerInvariant() -split '\.' | Where-Object { $_ })) {
        $data = [Text.Encoding]::ASCII.GetBytes((New-Object Globalization.IdnMapping).GetAscii($label))
        if ($data.Length -gt 63) { throw "DNS label is too long: $label" }
        $bytes.Add([byte]$data.Length)
        $bytes.AddRange([byte[]]$data)
    }
    $bytes.Add([byte]0)
    return ,$bytes.ToArray()
}

function Get-DnsSecKeyRdata([int]$Flags, [int]$Algorithm, [byte[]]$PublicKey) {
    $rdata = New-Object byte[] (4 + $PublicKey.Length)
    $rdata[0] = [byte](($Flags -shr 8) -band 0xFF)
    $rdata[1] = [byte]($Flags -band 0xFF)
    $rdata[2] = 3
    $rdata[3] = [byte]$Algorithm
    [Array]::Copy($PublicKey, 0, $rdata, 4, $PublicKey.Length)
    return ,$rdata
}

# Key tag (RFC 4034 appendix B)
function Get-DnsSecKeyTag([int]$Flags, [int]$Algorithm, [byte[]]$PublicKey) {
    $rdata = Get-DnsSecKeyRdata $Flags $Algorithm $PublicKey
    [long]$sum = 0
    for ($i = 0; $i -lt $rdata.Length; $i++) {
        if ($i -band 1) { $sum += $rdata[$i] } else { $sum += ([long]$rdata[$i]) -shl 8 }
    }
    $sum += ($sum -shr 16) -band 0xFFFF
    return [int]($sum -band 0xFFFF)
}

# DS digest computed here from the DNSKEY, independently of the server (RFC 4034 5.1.4)
function Get-DnsSecDsDigest([string]$Zone, [int]$Flags, [int]$Algorithm, [byte[]]$PublicKey, [int]$DigestType = 2) {
    $owner = ConvertTo-DnsSecWireName $Zone
    $rdata = Get-DnsSecKeyRdata $Flags $Algorithm $PublicKey
    $buffer = New-Object byte[] ($owner.Length + $rdata.Length)
    [Array]::Copy($owner, 0, $buffer, 0, $owner.Length)
    [Array]::Copy($rdata, 0, $buffer, $owner.Length, $rdata.Length)
    $hash = switch ($DigestType) {
        1 { [Security.Cryptography.SHA1]::Create() }
        2 { [Security.Cryptography.SHA256]::Create() }
        4 { [Security.Cryptography.SHA384]::Create() }
        default { throw "Unsupported DS digest type: $DigestType" }
    }
    try { return (([BitConverter]::ToString($hash.ComputeHash($buffer))) -replace '-', '') }
    finally { $hash.Dispose() }
}

# Validation state of a name at a validating resolver: Secure (AD set), Insecure, Bogus (SERVFAIL) or NoAnswer.
# A raw query is used because Resolve-DnsName does not show the AD flag.
function Get-DnsSecValidationState([string]$Name, [string]$Server, [int]$TimeoutMs = 3000) {
    $owner = ConvertTo-DnsSecWireName $Name
    $id = Get-Random -Minimum 1 -Maximum 65535
    $query = New-Object Collections.Generic.List[byte]
    # header: id, flags RD + AD, 1 question, 1 additional (EDNS0 OPT with DO)
    $query.AddRange([byte[]]@(($id -shr 8), ($id -band 0xFF), 0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 1))
    $query.AddRange([byte[]]$owner)
    $query.AddRange([byte[]]@(0, 6, 0, 1))
    $query.AddRange([byte[]]@(0, 0, 41, 0x10, 0x00, 0, 0, 0x80, 0, 0, 0))
    $client = New-Object Net.Sockets.UdpClient
    try {
        $client.Client.ReceiveTimeout = $TimeoutMs
        $client.Connect($Server, 53)
        [void]$client.Send($query.ToArray(), $query.Count)
        $remote = New-Object Net.IPEndPoint ([Net.IPAddress]::Any), 0
        $answer = $client.Receive([ref]$remote)
        if ($answer.Length -lt 12 -or $answer[0] -ne ($id -shr 8) -or $answer[1] -ne ($id -band 0xFF)) { return 'NoAnswer' }
        $rcode = $answer[3] -band 0x0F
        if ($rcode -eq 2) { return 'Bogus' }
        if ($rcode -ne 0 -and $rcode -ne 3) { return 'NoAnswer' }
        if ($answer[3] -band 0x20) { return 'Secure' }
        return 'Insecure'
    }
    catch { return 'NoAnswer' }
    finally { $client.Close() }
}

function Get-DnsSecAddresses([string]$HostName, [string]$Resolver) {
    @(foreach ($type in @('A', 'AAAA')) {
        try {
            Resolve-DnsName -Name "$($HostName.TrimEnd('.'))." -Type $type -Server $Resolver -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop |
                Where-Object { $_.Type -eq $type -and $_.IPAddress } | ForEach-Object { [string]$_.IPAddress }
        }
        catch { }
    }) | Sort-Object -Unique
}

# Parent zone as the public DNS sees it: its apex, its name servers and the DS of the child read directly from them.
function Get-DnsSecPublicParent([string]$Zone, [string]$Resolver) {
    $labels = @($Zone.TrimEnd('.') -split '\.')
    if ($labels.Count -lt 2) { return $null }
    $candidate = ($labels[1..($labels.Count - 1)] -join '.')
    try {
        $soa = @(Resolve-DnsName -Name "$candidate." -Type SOA -Server $Resolver -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop |
            Where-Object { $_.Type -eq 'SOA' }) | Select-Object -First 1
    }
    catch {
        # NXDOMAIN / no data: there is no public parent. Anything else (timeout, refused, SERVFAIL): the parent and its DS
        # are unknown, which must never read as "no DS".
        if ((Get-DnsQueryErrorId $_) -in @('RCODE_NAME_ERROR', 'DNS_INFO_NO_RECORDS')) { return $null }
        return [pscustomobject]@{ Apex = $candidate; Servers = @(); Source = ''; Verified = $false; Ds = @(); DsTtl = $null }
    }
    if (-not $soa) { return $null }
    $apex = ([string]$soa.Name).TrimEnd('.')
    $servers = @(try {
        Resolve-DnsName -Name "$apex." -Type NS -Server $Resolver -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop |
            Where-Object { $_.Type -eq 'NS' -and $_.Section -eq 'Answer' } | ForEach-Object { ([string]$_.NameHost).TrimEnd('.') }
    } catch { })
    $ds = @()
    $dsTtl = $null
    $source = ''
    foreach ($server in ($servers | Sort-Object)) {
        foreach ($address in (Get-DnsSecAddresses $server $Resolver | Where-Object { $_ -notmatch ':' })) {
            try {
                $answer = @(Resolve-DnsName -Name "$Zone." -Type DS -Server $address -DnsOnly -NoHostsFile -NoRecursion -QuickTimeout -ErrorAction Stop)
                $ds = @($answer | Where-Object { $_.Type -eq 'DS' })
                if ($ds.Count) { $dsTtl = ($ds | Select-Object -First 1).TTL }
                $source = "$server ($address)"
                break
            }
            catch {
                $code = Get-DnsQueryErrorId $_
                if ($code -in @('RCODE_NAME_ERROR', 'DNS_INFO_NO_RECORDS')) { $source = "$server ($address)"; break }
            }
        }
        if ($source) { break }
    }
    return [pscustomobject]@{
        Apex = $apex; Servers = $servers; Source = $source; Verified = [bool]$source
        Ds = @($ds | ForEach-Object {
            [pscustomobject]@{
                KeyTag = [int]$_.KeyTag; Algorithm = [int]$_.Algorithm; DigestType = [int]$_.DigestType
                Digest = (([BitConverter]::ToString([byte[]]$_.Digest)) -replace '-', '')
            }
        })
        DsTtl = $dsTtl
    }
}

function Get-DnsSecLocalParent([string]$Zone, $ServerArgs) {
    $labels = @($Zone.TrimEnd('.') -split '\.')
    $hosted = @{}
    foreach ($item in @(Get-DnsServerZone @ServerArgs)) {
        if ($item.ZoneType -eq 'Primary' -and -not $item.IsAutoCreated) { $hosted[([string]$item.ZoneName).ToLowerInvariant()] = $item }
    }
    for ($i = 1; $i -lt $labels.Count; $i++) {
        $candidate = ($labels[$i..($labels.Count - 1)] -join '.').ToLowerInvariant()
        if ($hosted.ContainsKey($candidate)) {
            $relative = ($labels[0..($i - 1)] -join '.')
            $verified = $true
            $ds = @(try {
                Get-DnsServerResourceRecord @ServerArgs -ZoneName $candidate -Name $relative -RRType DS -ErrorAction Stop | ForEach-Object {
                    $data = $_.RecordData
                    $digestType = switch ([string]$data.DigestType) { 'Sha1' { 1 } 'Sha384' { 4 } default { 2 } }
                    [pscustomobject]@{
                        KeyTag = [int]$data.KeyTag; Algorithm = Get-DnsSecAlgorithmNumber $data.CryptoAlgorithm
                        DigestType = $digestType; Digest = ([string]$data.Digest).ToUpperInvariant()
                    }
                }
            } catch {
                # WIN32 9714 (name does not exist) means no DS; access denied or anything else means the DS is unknown
                if ([string]$_.FullyQualifiedErrorId -notmatch '^WIN32 9714\b' -and [string]$_.Exception.Message -notmatch '9714') { $verified = $false }
            })
            return [pscustomobject]@{ Apex = $candidate; Relative = $relative; Ds = $ds; DsVerified = $verified }
        }
    }
}

function New-DnsSecCheck([string]$Severity, [string]$Check, [string]$Details = '') {
    [pscustomobject]@{ Severity = $Severity; Check = $Check; Details = $Details }
}

# Full state of one zone. -Light skips the public queries that are slow (used for the zone list).
function Get-DnsSecZoneState($Target, [string]$ZoneName, [switch]$Light, [string]$Resolver) {
    $serverArgs = Get-AuditServerArgs
    $zone = Get-DnsServerZone @serverArgs -Name $ZoneName -ErrorAction Stop
    if (-not $zone) { throw "Zone '$ZoneName' could not be read on this server." }
    $checks = New-Object Collections.Generic.List[object]
    $settings = $null
    $keys = @()
    if ($zone.ZoneType -eq 'Primary') {
        try { $settings = Get-DnsServerDnsSecZoneSetting @serverArgs -ZoneName $ZoneName -ErrorAction Stop } catch { }
        try { $keys = @(Get-DnsServerSigningKey @serverArgs -ZoneName $ZoneName -ErrorAction Stop) } catch { }
    }
    $dnsKeys = @()
    if ($zone.IsSigned) {
        try {
            $dnsKeys = @(Get-DnsServerResourceRecord @serverArgs -ZoneName $ZoneName -Name '@' -RRType DnsKey -ErrorAction Stop | ForEach-Object {
                $data = $_.RecordData
                $algorithm = Get-DnsSecAlgorithmNumber $data.CryptoAlgorithm
                $flags = [int]$data.KeyFlags
                $public = [Convert]::FromBase64String([string]$data.Base64Data)
                $tag = Get-DnsSecKeyTag $flags $algorithm $public
                [pscustomobject]@{
                    KeyTag = $tag; ServerKeyTag = [int]$data.KeyTag; Flags = $flags
                    Role = if ($flags -band 1) { 'KSK' } else { 'ZSK' }
                    Revoked = [bool]$data.Revoked; Algorithm = $algorithm; AlgorithmName = [string]$data.CryptoAlgorithm
                    PublicKey = [string]$data.Base64Data; Ttl = [long]$_.TimeToLive.TotalSeconds
                    Sha256 = Get-DnsSecDsDigest $ZoneName $flags $algorithm $public 2
                    Sha384 = Get-DnsSecDsDigest $ZoneName $flags $algorithm $public 4
                    InParent = $false
                }
            })
        }
        catch { $checks.Add((New-DnsSecCheck 'Not verified' 'DNSKEY records could not be read' $_.Exception.Message)) }
    }
    $ksks = @($dnsKeys | Where-Object { $_.Role -eq 'KSK' -and -not $_.Revoked })
    foreach ($key in $dnsKeys) {
        if ($key.KeyTag -ne $key.ServerKeyTag) {
            $checks.Add((New-DnsSecCheck 'Warning' 'Key tag computed here differs from the server' "$($key.ServerKeyTag) / $($key.KeyTag)"))
        }
    }

    # Parent: a zone on this server (DS can be added here) or the public parent (DS is sent to the registrar)
    $resolver = if ($Resolver) { $Resolver } else { $script:DnsSecValidators[0] }
    $local = Get-DnsSecLocalParent $ZoneName $serverArgs
    $public = $null
    $parentKind = 'None'
    $parentDs = @()
    $dsTtl = $null
    if ($local) { $parentKind = 'Local'; $parentDs = $local.Ds }
    elseif (-not $Light) {
        $public = Get-DnsSecPublicParent $ZoneName $resolver
        if ($public) {
            $parentKind = 'Registrar'
            $parentDs = $public.Ds
            $dsTtl = $public.DsTtl
        }
    }
    foreach ($ds in $parentDs) {
        $match = $dnsKeys | Where-Object { $_.KeyTag -eq $ds.KeyTag -and $_.Algorithm -eq $ds.Algorithm } | Select-Object -First 1
        $matches = $false
        if ($match) {
            $public64 = [Convert]::FromBase64String($match.PublicKey)
            $expected = try { Get-DnsSecDsDigest $ZoneName $match.Flags $match.Algorithm $public64 $ds.DigestType } catch { '' }
            $matches = $expected -and $expected -eq $ds.Digest
            if ($matches) { $match.InParent = $true }
        }
        $ds | Add-Member -NotePropertyName MatchesKey -NotePropertyValue ([bool]$matches) -Force
    }

    $kskKeys = @($keys | Where-Object { [string]$_.KeyType -eq 'KeySigningKey' })
    $zskKeys = @($keys | Where-Object { [string]$_.KeyType -eq 'ZoneSigningKey' })
    $kskRolling = @($kskKeys | Where-Object { [string]$_.CurrentRolloverStatus -and [string]$_.CurrentRolloverStatus -ne 'NotRolling' }).Count -gt 0
    $kskWaitingDs = @($kskKeys | Where-Object { [string]$_.CurrentRolloverStatus -eq 'KskWaitingForDSUpdate' }).Count -gt 0
    $zskRolling = @($zskKeys | Where-Object { [string]$_.CurrentRolloverStatus -and [string]$_.CurrentRolloverStatus -ne 'NotRolling' }).Count -gt 0
    $validation = ''
    $signaturesExpire = ''
    $publicView = @()
    $soa = $null
    try { $soa = (Get-DnsServerResourceRecord @serverArgs -ZoneName $ZoneName -Name '@' -RRType SOA -ErrorAction Stop | Select-Object -First 1).RecordData } catch { }

    if (-not $Light -and $parentKind -eq 'Registrar') {
        $validation = Get-DnsSecValidationState $ZoneName $resolver
        if ($validation -eq 'NoAnswer' -and -not $Resolver) { $validation = Get-DnsSecValidationState $ZoneName $script:DnsSecValidators[1] }
        # every public NS of the zone must serve the same keys and serial
        $nsNames = @(try {
            Resolve-DnsName -Name "$ZoneName." -Type NS -Server $resolver -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop |
                Where-Object { $_.Type -eq 'NS' -and $_.Section -eq 'Answer' } | ForEach-Object { ([string]$_.NameHost).TrimEnd('.') }
        } catch { })
        $localTags = @($dnsKeys | ForEach-Object KeyTag | Sort-Object) -join ','
        $publicView = @(foreach ($ns in ($nsNames | Sort-Object)) {
            foreach ($address in (Get-DnsSecAddresses $ns $resolver | Where-Object { $_ -notmatch ':' })) {
                $serial = ''
                $tags = ''
                $expires = $null
                $state = 'OK'
                try {
                    $serial = [string](@(Resolve-DnsName -Name "$ZoneName." -Type SOA -Server $address -DnsOnly -NoHostsFile -NoRecursion -QuickTimeout -ErrorAction Stop |
                        Where-Object Type -eq 'SOA') | Select-Object -First 1).SerialNumber
                    $answer = @(Resolve-DnsName -Name "$ZoneName." -Type DNSKEY -Server $address -DnsOnly -NoHostsFile -NoRecursion -DnssecOk -QuickTimeout -ErrorAction Stop)
                    $tags = @($answer | Where-Object Type -eq 'DNSKEY' | ForEach-Object {
                        Get-DnsSecKeyTag ([int]$_.Flags) ([int]$_.Algorithm) ([byte[]]$_.Key)
                    } | Sort-Object) -join ','
                    $expires = @($answer | Where-Object Type -eq 'RRSIG' | ForEach-Object Expiration | Sort-Object | Select-Object -First 1)[0]
                }
                catch { $state = 'No answer' }
                [pscustomobject]@{ Server = $ns; Address = $address; Serial = $serial; KeyTags = $tags; SignatureExpires = $(if ($expires) { [datetime]::SpecifyKind([datetime]$expires, 'Utc').ToLocalTime().ToString('yyyy-MM-dd HH:mm') } else { '' }); State = $state }
            }
        })
        foreach ($view in $publicView) {
            if ($view.State -ne 'OK') { $checks.Add((New-DnsSecCheck 'Warning' 'Name server did not answer' "$($view.Server) ($($view.Address))")); continue }
            if ($zone.IsSigned -and $view.KeyTags -ne $localTags) {
                $checks.Add((New-DnsSecCheck 'Critical' 'Name server serves other DNSKEY records than this server' "$($view.Server) ($($view.Address)): $($view.KeyTags) / $localTags"))
            }
            if ($soa -and $view.Serial -and [string]$soa.SerialNumber -ne $view.Serial) {
                $checks.Add((New-DnsSecCheck 'Review' 'Name server has another zone serial' "$($view.Server) ($($view.Address)): $($view.Serial) / $($soa.SerialNumber)"))
            }
        }
    }

    # Checks
    $ksk = @($kskKeys | Select-Object -First 1)
    if ($zone.IsSigned) {
        if ($settings -and [string]$settings.KeyMasterStatus -and [string]$settings.KeyMasterStatus -ne 'Online') {
            $checks.Add((New-DnsSecCheck 'Critical' 'Key Master is not online' "$($settings.KeyMasterServer): $($settings.KeyMasterStatus)"))
        }
        if ($parentKind -eq 'Registrar' -and $public -and -not $public.Verified) {
            $checks.Add((New-DnsSecCheck 'Not verified' 'Parent zone name servers did not answer: the DS state is unknown' $public.Apex))
        }
        if ($parentKind -ne 'None' -and -not $Light -and ($parentKind -eq 'Local' -or ($public -and $public.Verified))) {
            $good = @($parentDs | Where-Object MatchesKey)
            $stale = @($parentDs | Where-Object { -not $_.MatchesKey })
            if (-not $parentDs.Count) {
                $checks.Add((New-DnsSecCheck 'Review' 'Zone is signed but the parent zone has no DS: the chain of trust is not built' $(if ($parentKind -eq 'Local') { $local.Apex } else { $public.Apex })))
            }
            elseif (-not $good.Count) {
                $checks.Add((New-DnsSecCheck 'Critical' 'Parent DS does not match any key of the zone: validating resolvers return SERVFAIL' (($parentDs | ForEach-Object { "$($_.KeyTag) $($_.Algorithm) $($_.DigestType)" }) -join ', ')))
            }
            elseif ($stale.Count -and -not $kskRolling) {
                $checks.Add((New-DnsSecCheck 'Warning' 'Parent zone has a DS for a key that is not in the zone: remove it' (($stale | ForEach-Object { "$($_.KeyTag) $($_.Algorithm) $($_.DigestType)" }) -join ', ')))
            }
            foreach ($key in ($ksks | Where-Object { -not $_.InParent })) {
                if ($parentDs.Count -and $good.Count) {
                    $checks.Add((New-DnsSecCheck $(if ($kskRolling) { 'Information' } else { 'Review' }) 'KSK has no DS in the parent zone' "$($key.KeyTag)"))
                }
            }
        }
        if ($validation -eq 'Bogus') { $checks.Add((New-DnsSecCheck 'Critical' 'Validating resolvers return SERVFAIL for the zone' $resolver)) }
        elseif ($validation -eq 'Secure') { $checks.Add((New-DnsSecCheck 'Information' 'Chain of trust is validated' $resolver)) }
        if ($kskKeys | Where-Object { $_.IsRolloverEnabled -and $_.RolloverPeriod -lt [timespan]::FromDays(36500) }) {
            if ($parentKind -eq 'Registrar') {
                $checks.Add((New-DnsSecCheck 'Warning' 'KSK rolls over automatically, but the parent DS is changed by hand at the registrar' (($kskKeys | ForEach-Object { [string]$_.RolloverPeriod }) -join ', ')))
            }
        }
        if ($kskRolling) {
            $waiting = @($ksks | Where-Object { -not $_.InParent })
            $dsTtlWait = @($kskKeys | Where-Object { [string]$_.CurrentRolloverStatus -eq 'KskWaitingForDSTtl' } | Select-Object -First 1)
            $details = if ($dsTtlWait.Count) { 'DS update confirmed, the old KSK is removed after the DS TTL, at: ' + $(if ($dsTtlWait[0].NextRolloverTime) { ([datetime]$dsTtlWait[0].NextRolloverTime).ToString('yyyy-MM-dd HH:mm') } else { '?' }) }
                elseif (-not $kskWaitingDs) { 'Server status: ' + (($kskKeys | ForEach-Object { [string]$_.CurrentRolloverStatus }) -join ', ') }
                elseif ($parentKind -eq 'None') { 'No parent zone, the rollover can be completed' }
                elseif ($waiting.Count) { 'Add DS for: ' + (($waiting | ForEach-Object KeyTag) -join ', ') }
                else { 'Both DS are published, the rollover can be completed' }
            $checks.Add((New-DnsSecCheck 'Information' 'KSK rollover is in progress' $details))
        }
        if ($settings) {
            if ([string]$settings.DenialOfExistence -eq 'NSec3' -and ([int]$settings.NSec3Iterations -gt 0 -or $settings.IsNSec3SaltConfigured -or [int]$settings.NSec3RandomSaltLength -gt 0)) {
                $checks.Add((New-DnsSecCheck 'Review' 'NSEC3 uses iterations or salt (RFC 9276 recommends 0 and no salt)' "$($settings.NSec3Iterations) / $($settings.NSec3RandomSaltLength)"))
            }
        }
        foreach ($key in $keys) {
            $number = try { Get-DnsSecAlgorithmNumber $key.CryptoAlgorithm } catch { 0 }
            if ($number -in @(5, 7)) { $checks.Add((New-DnsSecCheck 'Warning' 'Key uses a deprecated SHA-1 algorithm' "$($key.KeyType) $($key.CryptoAlgorithm)")) }
            elseif ($number -in @(8, 10) -and [int]$key.KeyLength -lt 2048 -and [string]$key.KeyType -eq 'KeySigningKey') {
                $checks.Add((New-DnsSecCheck 'Review' 'RSA KSK is shorter than 2048 bits' "$($key.KeyLength)"))
            }
            if ($soa -and $key.ZoneSignatureValidityPeriod -and $soa.ExpireLimit -and $key.ZoneSignatureValidityPeriod -le $soa.ExpireLimit) {
                $checks.Add((New-DnsSecCheck 'Warning' 'Signature validity is not longer than SOA Expire: secondaries may serve expired signatures' "$([int]$key.ZoneSignatureValidityPeriod.TotalDays) / $([int]$soa.ExpireLimit.TotalDays) d"))
            }
        }
        try {
            $earliest = @(Get-DnsServerResourceRecord @serverArgs -ZoneName $ZoneName -Name '@' -RRType RRSig -ErrorAction Stop |
                ForEach-Object { $_.RecordData.SignatureExpiration } | Where-Object { $_ -is [datetime] } | Sort-Object | Select-Object -First 1)
            if ($earliest.Count) {
                $signaturesExpire = $earliest[0].ToString('yyyy-MM-dd HH:mm')
                $left = $earliest[0] - (Get-Date)
                if ($left.TotalSeconds -le 0) { $checks.Add((New-DnsSecCheck 'Critical' 'Zone signatures have expired' $earliest[0].ToString('u'))) }
                elseif ($left.TotalDays -lt 3) { $checks.Add((New-DnsSecCheck 'Warning' 'Zone signatures expire in less than 3 days' $earliest[0].ToString('u'))) }
            }
        }
        catch { }
        $scopes = @(try { Get-DnsServerZoneScope @serverArgs -ZoneName $ZoneName -ErrorAction Stop | Where-Object { $_.ZoneScope -ne $ZoneName } } catch { })
        if ($scopes.Count) {
            $checks.Add((New-DnsSecCheck 'Review' 'Signed zone has zone scopes: check signed answers in every scope' (($scopes | ForEach-Object ZoneScope) -join ', ')))
        }
    }
    else {
        if (@($parentDs).Count -and $validation -eq 'Secure') {
            # the public name servers serve a signed zone: this server holds an unsigned internal copy
            $checks.Add((New-DnsSecCheck 'Information' 'Unsigned internal copy of a zone that is signed on its public name servers' (($parentDs | ForEach-Object { "$($_.KeyTag) $($_.Algorithm) $($_.DigestType)" }) -join ', ')))
        }
        elseif (@($parentDs).Count) {
            $checks.Add((New-DnsSecCheck 'Critical' 'Zone is not signed, but the parent zone has a DS: validating resolvers return SERVFAIL' (($parentDs | ForEach-Object { "$($_.KeyTag) $($_.Algorithm) $($_.DigestType)" }) -join ', ')))
        }
        if ($keys.Count) { $checks.Add((New-DnsSecCheck 'Review' 'Zone is not signed but has signing keys' "$($keys.Count)")) }
    }

    $blockers = @(Get-DnsSecSignBlockers $zone $keys $parentDs $parentKind $public $publicView $Light)
    $state = [pscustomobject]@{
        Zone = $ZoneName; ZoneType = [string]$zone.ZoneType; Storage = $(if ($zone.IsDsIntegrated) { 'AD' } else { 'File' })
        Signed = [bool]$zone.IsSigned; KeyMaster = $(if ($settings) { [string]$settings.KeyMasterServer } else { '' })
        ParentKind = $parentKind
        Parent = $(if ($local) { $local.Apex } elseif ($public) { $public.Apex } else { '' })
        ParentRelative = $(if ($local) { $local.Relative } else { '' })
        ParentSource = $(if ($public) { $public.Source } else { '' })
        DsTtl = $dsTtl; Validation = $validation; SignaturesExpire = $signaturesExpire
        Ksk = (($ksks | ForEach-Object KeyTag) -join ', ')
        Zsk = (($dnsKeys | Where-Object { $_.Role -eq 'ZSK' } | ForEach-Object KeyTag) -join ', ')
        KskRolling = $kskRolling; ZskRolling = $zskRolling
        Keys = @($keys | ForEach-Object {
            [pscustomobject]@{
                Type = $(if ([string]$_.KeyType -eq 'KeySigningKey') { 'KSK' } else { 'ZSK' })
                Algorithm = [string]$_.CryptoAlgorithm; Length = [int]$_.KeyLength; State = [string]$_.CurrentState
                Rollover = $(if (-not $_.IsRolloverEnabled -or $_.RolloverPeriod -ge [timespan]::FromDays(36500)) { 'Manual' } else { "$([int]$_.RolloverPeriod.TotalDays) d" })
                RolloverStatus = [string]$_.CurrentRolloverStatus
                NextRollover = $(if ($_.NextRolloverTime) { ([datetime]$_.NextRolloverTime).ToString('yyyy-MM-dd HH:mm') } else { '' })
                LastRollover = $(if ($_.LastRolloverTime) { ([datetime]$_.LastRolloverTime).ToString('yyyy-MM-dd HH:mm') } else { '' })
                Validity = "$([int]$_.ZoneSignatureValidityPeriod.TotalDays) d"
                KeyId = [string]$_.KeyId
            }
        })
        DnsKeys = $dnsKeys
        ParentDs = @($parentDs)
        PublicServers = $publicView
        Settings = $settings
        Checks = $checks.ToArray()
        SignBlockers = $blockers
        CanSign = -not $zone.IsSigned -and $zone.ZoneType -eq 'Primary' -and -not $blockers.Count
        # Unsign only when the parent DS is known to be absent: an unreadable local DS or an unanswered public parent blocks it.
        CanUnsign = [bool]$zone.IsSigned -and -not @($parentDs).Count -and -not $Light -and
            ($parentKind -ne 'Local' -or $local.DsVerified) -and ($parentKind -ne 'Registrar' -or ($public -and $public.Verified))
        CanResign = [bool]$zone.IsSigned -and $zone.ZoneType -eq 'Primary'
        CanRollZsk = [bool]$zone.IsSigned -and $zskKeys.Count -gt 0 -and -not $zskRolling
        CanStartKsk = [bool]$zone.IsSigned -and $kskKeys.Count -gt 0 -and -not $kskRolling -and
            ($parentKind -eq 'None' -or @($ksks | Where-Object InParent).Count -gt 0)
        CanCompleteKsk = $kskWaitingDs -and $ksks.Count -gt 0 -and
            ($parentKind -eq 'None' -or @($ksks | Where-Object { -not $_.InParent }).Count -eq 0)
        CanAddDs = [bool]$zone.IsSigned -and $parentKind -eq 'Local' -and @($ksks | Where-Object { -not $_.InParent }).Count -gt 0
        CanExportKeys = [bool]$zone.IsSigned
        CanRestoreKeys = [bool]$zone.IsSigned -and $zone.ZoneType -eq 'Primary'
    }
    return $state
}

function Get-DnsSecSignBlockers($HostedZone, $Keys, $ParentDs, [string]$ParentKind, $Public, $PublicView, [switch]$Light) {
    if ($HostedZone.IsSigned) { return }
    if ($HostedZone.ZoneType -ne 'Primary') { 'Only a primary zone can be signed: secondaries receive the signed zone by transfer'; return }
    if ($HostedZone.IsAutoCreated -or $HostedZone.ZoneName -eq 'TrustAnchors') { 'System zones are not signed'; return }
    if (@($Keys).Count) { 'The zone already has signing keys: remove them or sign with them in the DNS console' }
    if (@($ParentDs).Count) { 'The parent zone already has a DS for this zone: remove it first, otherwise the zone stays broken' }
    if ($HostedZone.SecondaryServers -and $HostedZone.Notify -eq 'NoNotify') { 'NOTIFY to secondaries is off: they would serve old signatures' }
    if (-not $Light) {
        $serials = @($PublicView | Where-Object { $_.State -eq 'OK' -and $_.Serial } | ForEach-Object Serial | Sort-Object -Unique)
        if ($serials.Count -gt 1) { 'Public name servers have different zone serials: fix zone transfer first' }
        if ($ParentKind -eq 'Registrar' -and $Public -and -not $Public.Verified) { 'Parent zone name servers did not answer: the DS state is unknown' }
    }
}

# Server-wide view: validation of answers on this server and the root trust anchors.
function Get-DnsSecServerState($Target) {
    $serverArgs = Get-AuditServerArgs
    $validation = $null
    try { $validation = [bool](Get-DnsServerSetting @serverArgs -All -WarningAction SilentlyContinue -ErrorAction Stop).EnableDnsSec } catch { }
    $rootTags = @()
    try {
        $rootTags = @(Get-DnsServerTrustAnchor @serverArgs -Name '.' -ErrorAction Stop | ForEach-Object {
            $data = $_.TrustAnchorData
            if ($data -and $data.KeyTag) { [int]$data.KeyTag }
        })
    }
    catch { }
    $checks = @()
    if ($rootTags.Count -and $validation) {
        if (38696 -notin $rootTags) {
            $checks += New-DnsSecCheck 'Critical' 'Root trust anchors do not contain KSK-2024 (38696): validation of all names fails since 2026-10-11' (($rootTags | Sort-Object) -join ', ')
        }
        elseif (20326 -in $rootTags) {
            $checks += New-DnsSecCheck 'Information' 'Root trust anchor KSK-2017 (20326) can be removed after its revocation in 2027' ''
        }
    }
    [pscustomobject]@{
        Kind = 'Server'; ValidationEnabled = $validation
        RootTrustAnchors = (($rootTags | Sort-Object | ForEach-Object { if ($script:DnsSecRootKeyTags.ContainsKey($_)) { "$_ ($($script:DnsSecRootKeyTags[$_]))" } else { "$_" } }) -join ', ')
        Checks = $checks
    }
}

function Read-DnsSecSettings([string]$Json) {
    $values = @{
        Algorithm = 'ECDsaP256Sha256'; KskLength = 0; ZskLength = 0; Denial = 'NSec3'
        SignatureDays = 21; ZskRolloverDays = 90; KskRolloverDays = 0; TtlSeconds = 3600; DistributeTrustAnchor = 'None'
        BackupZone = $true; Password = ''; Confirmed = $false
    }
    if ($Json) {
        $parsed = $Json | ConvertFrom-Json
        foreach ($property in $parsed.PSObject.Properties) { $values[$property.Name] = $property.Value }
    }
    if ($values.Algorithm -notin @('ECDsaP256Sha256', 'ECDsaP384Sha384', 'RsaSha256')) { throw 'Choose ECDSA P-256, ECDSA P-384 or RSA/SHA-256.' }
    if ($values.Denial -notin @('NSec3', 'NSec')) { throw 'Choose NSEC3 or NSEC.' }
    if ($values.DistributeTrustAnchor -notin @('None', 'DnsKey')) { throw 'Unknown trust anchor distribution.' }
    foreach ($name in @('SignatureDays', 'ZskRolloverDays', 'KskRolloverDays', 'TtlSeconds', 'KskLength', 'ZskLength')) { $values[$name] = [int]$values[$name] }
    if ($values.SignatureDays -lt 1 -or $values.SignatureDays -gt 30) { throw 'Signature validity must be 1 to 30 days.' }
    if ($values.ZskRolloverDays -lt 0 -or $values.KskRolloverDays -lt 0) { throw 'Rollover period cannot be negative.' }
    if ($values.TtlSeconds -lt 60 -or $values.TtlSeconds -gt 86400) { throw 'DNSKEY and DS TTL must be 60 to 86400 seconds.' }
    return $values
}

function Invoke-DnsSecSign($Target, $Settings) {
    $serverArgs = Get-AuditServerArgs
    $state = Get-DnsSecZoneState $Target $Zone
    if (-not $state.CanSign) { throw ('The zone cannot be signed: ' + (@($state.SignBlockers) -join ' ')) }
    $hosted = Get-DnsServerZone @serverArgs -Name $Zone
    $soa = (Get-DnsServerResourceRecord @serverArgs -ZoneName $Zone -Name '@' -RRType SOA | Select-Object -First 1).RecordData
    $validity = [timespan]::FromDays($Settings.SignatureDays)
    if ($soa.ExpireLimit -and $validity -le $soa.ExpireLimit -and $hosted.SecondaryServers) {
        throw "Signature validity ($($Settings.SignatureDays) d) must be longer than the SOA Expire ($([int]$soa.ExpireLimit.TotalDays) d) of a zone with secondaries."
    }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $done = @()
    try {
        if ($Settings.BackupZone) {
            Export-DnsServerZone @serverArgs -Name $Zone -FileName "backup\$Zone.before-dnssec-$stamp.dns" -ErrorAction Stop
            $done += "backup\$Zone.before-dnssec-$stamp.dns"
        }
        $ttl = [timespan]::FromSeconds($Settings.TtlSeconds)
        $dnsSec = @{
            ZoneName = $Zone; DSRecordGenerationAlgorithm = 'Sha256'; DSRecordSetTtl = $ttl; DnsKeyRecordSetTtl = $ttl
            SignatureInceptionOffset = [timespan]::FromHours(1); EnableRfc5011KeyRollover = $false
            DistributeTrustAnchor = $Settings.DistributeTrustAnchor; Confirm = $false; ErrorAction = 'Stop'
        }
        if ($Settings.Denial -eq 'NSec3') {
            # NSEC3 hash "RsaSha1" is how Windows names SHA-1, the only NSEC3 hash; 0 iterations and no salt (RFC 9276)
            $dnsSec += @{ DenialOfExistence = 'NSec3'; NSec3HashAlgorithm = 'RsaSha1'; NSec3Iterations = 0; NSec3OptOut = $false; NSec3UserSalt = '-'; NSec3RandomSaltLength = 0 }
        }
        else { $dnsSec.DenialOfExistence = 'NSec' }
        Set-DnsServerDnsSecZoneSetting @serverArgs @dnsSec
        $done += 'DNSSEC settings'
        $kskLength = if ($Settings.Algorithm -eq 'RsaSha256') { [math]::Max(2048, $Settings.KskLength) } elseif ($Settings.Algorithm -eq 'ECDsaP384Sha384') { 384 } else { 256 }
        $zskLength = if ($Settings.Algorithm -eq 'RsaSha256') { [math]::Max(1024, $Settings.ZskLength) } elseif ($Settings.Algorithm -eq 'ECDsaP384Sha384') { 384 } else { 256 }
        $common = @{
            ZoneName = $Zone; CryptoAlgorithm = $Settings.Algorithm; DnsKeySignatureValidityPeriod = $validity
            DSSignatureValidityPeriod = $validity; ZoneSignatureValidityPeriod = $validity; Confirm = $false; ErrorAction = 'Stop'
        }
        # KSK: manual rollover unless a period is given, because the parent DS changes with it
        $kskRollover = if ($Settings.KskRolloverDays -gt 0) { [timespan]::FromDays($Settings.KskRolloverDays) } else { [timespan]::MaxValue }
        $zskRollover = if ($Settings.ZskRolloverDays -gt 0) { [timespan]::FromDays($Settings.ZskRolloverDays) } else { [timespan]::MaxValue }
        Add-DnsServerSigningKey @serverArgs @common -Type KeySigningKey -KeyLength $kskLength -RolloverPeriod $kskRollover | Out-Null
        $done += 'KSK'
        Add-DnsServerSigningKey @serverArgs @common -Type ZoneSigningKey -KeyLength $zskLength -RolloverPeriod $zskRollover | Out-Null
        $done += 'ZSK'
        Invoke-DnsServerZoneSign @serverArgs -ZoneName $Zone -Force -ErrorAction Stop
        $done += 'signed'
    }
    catch { throw "DNSSEC signing stopped. Completed: $($done -join ', '). $($_.Exception.Message)" }
    $after = $null
    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Seconds 1
        $after = Get-DnsServerZone @serverArgs -Name $Zone
        if ($after.IsSigned) { break }
    }
    [pscustomobject]@{ Zone = $Zone; Result = $(if ($after.IsSigned) { 'Signed' } else { 'Signing started' }); Completed = ($done -join ', ') }
}

function Invoke-DnsSecKeyExport($Settings) {
    if (-not $Settings.Password -or ([string]$Settings.Password).Length -lt 12) { throw 'Enter a password of at least 12 characters for the key files.' }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $script = {
        param($ZoneName, $Stamp, $Secret)
        $ErrorActionPreference = 'Stop'
        $directory = Join-Path $env:windir "System32\dns\backup\dnssec-keys-$ZoneName-$Stamp"
        $certificates = @(Get-ChildItem Cert:\LocalMachine\MS-DNSSEC | Where-Object { $_.Subject -match ('^CN=' + [regex]::Escape($ZoneName) + '( |,|$)') })
        if (-not $certificates.Count) { throw 'No keys of this zone were found in LocalMachine\MS-DNSSEC on the server (keys stored in AD are kept by AD).' }
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
        $password = ConvertTo-SecureString $Secret -AsPlainText -Force
        $files = foreach ($certificate in $certificates) {
            $file = Join-Path $directory "$($certificate.Thumbprint).pfx"
            Export-PfxCertificate -Cert $certificate -FilePath $file -Password $password -CryptoAlgorithmOption AES256_SHA256 | Out-Null
            $file
        }
        & icacls.exe $directory /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
        [pscustomobject]@{ Directory = $directory; Files = @($files).Count }
    }
    $result = Invoke-DnsSecOnServer $script @($Zone, $stamp, [string]$Settings.Password)
    [pscustomobject]@{ Zone = $Zone; Result = 'Keys exported'; Directory = $result.Directory; Files = $result.Files }
}

# DNSKEY public key (RFC 3110 / RFC 6605) from the public key of a certificate: RSA SubjectPublicKey is DER
# SEQUENCE { INTEGER modulus, INTEGER exponent }, an EC one is 04 | X | Y.
function ConvertTo-DnsSecPublicKey([string]$Oid, [byte[]]$Raw) {
    if ($Oid -eq '1.2.840.10045.2.1') {
        if ($Raw.Length -lt 3 -or $Raw[0] -ne 4) { throw 'Only uncompressed EC public keys are supported.' }
        return ,([byte[]]$Raw[1..($Raw.Length - 1)])
    }
    if ($Oid -ne '1.2.840.113549.1.1.1') { throw "Unsupported key algorithm: $Oid" }
    $position = [ref]0
    if ($Raw[0] -ne 0x30) { throw 'Not an RSA public key.' }
    $position.Value = 1
    [void](Read-DnsSecDerLength $Raw $position)
    $integers = @(for ($k = 0; $k -lt 2; $k++) {
        if ($Raw[$position.Value] -ne 0x02) { throw 'Not an RSA public key.' }
        $position.Value++
        $length = Read-DnsSecDerLength $Raw $position
        $first = $position.Value
        $position.Value += $length
        # DER integers carry a leading zero when the high bit is set: DNSKEY stores them without it
        while ($length -gt 1 -and $Raw[$first] -eq 0) { $first++; $length-- }
        ,([byte[]]$Raw[$first..($first + $length - 1)])
    })
    $modulus = $integers[0]; $exponent = $integers[1]
    $prefix = if ($exponent.Length -lt 256) { [byte[]]@($exponent.Length) } else { [byte[]]@(0, ($exponent.Length -shr 8), ($exponent.Length -band 0xFF)) }
    ,([byte[]](@($prefix) + @($exponent) + @($modulus)))
}

function Read-DnsSecDerLength([byte[]]$Raw, [ref]$Position) {
    $first = $Raw[$Position.Value]; $Position.Value++
    if ($first -lt 0x80) { return [int]$first }
    $length = 0
    for ($i = 0; $i -lt ($first -band 0x7F); $i++) { $length = ($length -shl 8) + $Raw[$Position.Value]; $Position.Value++ }
    $length
}
# Matches the certificates read from PFX files with the DNSKEY records of the zone and the parent DS.
# $Files: File, Subject, Thumbprint, Oid, Raw (base64), InStore, Imported, Error. Returns the report and the counts.
function Get-DnsSecRestoreReport([string]$ZoneName, $Files, $DnsKeys, [string]$ParentKind) {
    $lines = @()
    $matched = @{}
    $usable = 0
    $toImport = @()
    foreach ($file in @($Files)) {
        # "Label: value" lines, so that the dialog translates them.
        $lines += "File: $(Split-Path -Leaf ([string]$file.File))"
        if ($file.Error) { $lines += "  Error: $($file.Error)"; continue }
        if ($file.Subject -notmatch ('^CN=' + [regex]::Escape($ZoneName) + '( |,|$)')) { $lines += "  Key of another zone: $($file.Subject)"; continue }
        $public = try { [Convert]::ToBase64String((ConvertTo-DnsSecPublicKey $file.Oid ([Convert]::FromBase64String([string]$file.Raw)))) } catch { '' }
        $key = @($DnsKeys | Where-Object { $public -and $_.PublicKey -eq $public }) | Select-Object -First 1
        if (-not $key) { $lines += '  Not a key of the zone: no DNSKEY record has this public key'; continue }
        $matched[[int]$key.KeyTag] = $true
        $usable++
        $lines += "  Key: $($key.Role) $($key.KeyTag)"
        if ($key.Role -eq 'KSK' -and $ParentKind -ne 'None') { $lines += "  DS in the parent zone: $(if ($key.InParent) { 'Yes' } else { 'No' })" }
        $lines += "  In the store of the server: $(if ($file.Imported) { 'Imported' } elseif ($file.InStore) { 'Yes' } else { 'No' })"
        if ($file.ImportError) { $lines += "  Import failed: $($file.ImportError)" }
        elseif (-not $file.InStore -and -not $file.Imported) { $toImport += [pscustomobject]@{ File = [string]$file.File; Thumbprint = [string]$file.Thumbprint } }
    }
    $missing = @($DnsKeys | Where-Object { -not $_.Revoked -and -not $matched.ContainsKey([int]$_.KeyTag) } | ForEach-Object { "$($_.Role) $($_.KeyTag)" })
    if ($missing.Count) { $lines += "Zone keys without a PFX file: $($missing -join ', ')" }
    # Only files whose public key is a DNSKEY of the zone are imported: the name in the certificate is not enough.
    [pscustomobject]@{ Lines = $lines; Usable = $usable; Missing = $missing.Count; ToImport = $toImport.Count; ImportList = $toImport
        Imported = @($Files | Where-Object { $_.Imported }).Count; Failed = @($Files | Where-Object { $_.ImportError }).Count }
}

# Reads (and with $Import, imports) the PFX files of a key backup on the DNS server. $Settings.Directory is a folder on
# the server; a relative one is taken in the backup folder of the DNS service.
function Invoke-DnsSecKeyRestore($Settings, [bool]$Import) {
    if (-not $Settings.Password) { throw 'Enter the password of the key files.' }
    if (-not $Settings.Directory) { throw 'Enter the folder with the PFX files on the server.' }
    # $ImportList: "path|thumbprint" of the files the check matched with a DNSKEY. A file is imported only when it still
    # has that thumbprint, and counts as imported only when the store has the key afterwards.
    $script = {
        param($ZoneName, $Directory, $Secret, [string[]]$ImportList)
        $ErrorActionPreference = 'Stop'
        if (-not [IO.Path]::IsPathRooted($Directory)) { $Directory = Join-Path $env:windir "System32\dns\backup\$Directory" }
        if (-not (Test-Path -LiteralPath $Directory)) { throw "Folder not found on the server: $Directory" }
        $password = ConvertTo-SecureString $Secret -AsPlainText -Force
        foreach ($file in @(Get-ChildItem -LiteralPath $Directory -Filter *.pfx -File)) {
            $item = [ordered]@{ File = $file.FullName; Subject = ''; Thumbprint = ''; Oid = ''; Raw = ''; InStore = $false; Imported = $false; Error = ''; ImportError = '' }
            try {
                # Only the public part is read here: the key is not kept (EphemeralKeySet where .NET has it).
                $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet
                if ([Enum]::GetNames([Security.Cryptography.X509Certificates.X509KeyStorageFlags]) -contains 'EphemeralKeySet') { $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]'EphemeralKeySet' }
                $certificate = New-Object Security.Cryptography.X509Certificates.X509Certificate2($file.FullName, $password, $flags)
                $item.Subject = $certificate.Subject; $item.Thumbprint = $certificate.Thumbprint
                $item.Oid = $certificate.PublicKey.Oid.Value; $item.Raw = [Convert]::ToBase64String($certificate.PublicKey.EncodedKeyValue.RawData)
                if (-not $certificate.HasPrivateKey) { throw 'The file has no private key.' }
                $certificate.Reset()
                $item.InStore = Test-Path -LiteralPath "Cert:\LocalMachine\MS-DNSSEC\$($item.Thumbprint)"
            }
            catch { $item.Error = ([string]$(if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message })).Trim() }
            if (-not $item.Error -and -not $item.InStore -and @($ImportList) -contains ($file.FullName + '|' + $item.Thumbprint)) {
                try {
                    Import-PfxCertificate -FilePath $file.FullName -CertStoreLocation Cert:\LocalMachine\MS-DNSSEC -Password $password -Exportable | Out-Null
                    if (-not (Test-Path -LiteralPath "Cert:\LocalMachine\MS-DNSSEC\$($item.Thumbprint)")) { throw 'The key is not in the store after the import.' }
                    $item.Imported = $true
                }
                catch { $item.ImportError = ([string]$(if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message })).Trim() }
            }
            [pscustomobject]$item
        }
    }
    $arguments = @($Zone, [string]$Settings.Directory, [string]$Settings.Password, [string[]]@())
    # The check always comes first: nothing is written before the files are matched with the DNSKEY records and the DS.
    $files = @(Invoke-DnsSecOnServer $script $arguments)
    if (-not $files.Count) { throw 'The folder has no PFX files.' }
    $state = Get-DnsSecZoneState $Target $Zone
    $report = Get-DnsSecRestoreReport $Zone $files $state.DnsKeys $state.ParentKind
    if ($Import) {
        if (-not $report.ToImport) { throw 'There is nothing to import: no file holds a key of the zone that the store does not have.' }
        $arguments[3] = [string[]]@($report.ImportList | ForEach-Object { $_.File + '|' + $_.Thumbprint })
        $files = @(Invoke-DnsSecOnServer $script $arguments)
        $report = Get-DnsSecRestoreReport $Zone $files $state.DnsKeys $state.ParentKind
    }
    $result = if (-not $Import) { 'Keys checked' }
        elseif (-not $report.Failed -and $report.Imported) { 'Keys restored' }
        elseif ($report.Imported) { 'Keys partly restored: some imports failed' }
        else { 'Keys not restored: the import failed' }
    $text = @($report.Lines)
    if (-not $Import -and $report.ToImport) { $text += "Keys to import: $($report.ToImport)" }
    if ($Import -and $report.ToImport) { $text += "Keys still not imported: $($report.ToImport)" }
    if ($Import -and $report.Imported) { $text += 'Re-sign the zone to check the restored keys: signing fails if a key is still missing.' }
    [pscustomobject]@{ Zone = $Zone; Result = $result; Report = ($text -join "`n"); Usable = $report.Usable; Missing = $report.Missing; ToImport = $report.ToImport
        Imported = $report.Imported; Failed = $report.Failed }
}

# Runs a script block on the DNS server itself (WinRM), or here when the snap-in runs on the server
function Invoke-DnsSecOnServer([scriptblock]$Script, [object[]]$Arguments) {
    if ($Computer) {
        $remote = @{ ComputerName = $Computer; ScriptBlock = $Script; ArgumentList = $Arguments; Authentication = 'Kerberos'; ErrorAction = 'Stop' }
        if ($Credential) { $remote.Credential = $Credential }
        return Invoke-Command @remote
    }
    & $Script @Arguments
}

function Invoke-DnsSec($Target) {
    if ($Operation -eq 'Read') {
        if ($Zone) { return Get-DnsSecZoneState $Target $Zone }
        $serverArgs = Get-AuditServerArgs
        Get-DnsSecServerState $Target
        Get-DnsServerZone @serverArgs | Where-Object {
            -not $_.IsAutoCreated -and $_.ZoneType -in @('Primary', 'Secondary') -and $_.ZoneName -ne 'TrustAnchors' -and -not $_.IsReverseLookupZone
        } | Sort-Object @{ Expression = { -not $_.IsSigned } }, ZoneName | ForEach-Object {
            [pscustomobject]@{
                Kind = 'Zone'; Zone = $_.ZoneName; ZoneType = [string]$_.ZoneType
                Storage = $(if ($_.IsDsIntegrated) { 'AD' } else { 'File' }); Signed = [bool]$_.IsSigned
            }
        }
        return
    }
    if ($Operation -ne 'Apply' -or -not $Zone) { throw 'Unsupported DNSSEC operation.' }
    $serverArgs = Get-AuditServerArgs
    $settings = Read-DnsSecSettings $ZoneSettings
    switch ($Name) {
        'Sign' { return Invoke-DnsSecSign $Target $settings }
        'Resign' {
            # Re-sign with the current keys. Never -SignWithDefault: it creates new keys and breaks the parent DS.
            Invoke-DnsServerZoneSign @serverArgs -ZoneName $Zone -DoResign -Force -ErrorAction Stop
            return [pscustomobject]@{ Zone = $Zone; Result = 'Re-signed' }
        }
        'RollZsk' {
            $state = Get-DnsSecZoneState $Target $Zone -Light
            if (-not $state.CanRollZsk) { throw 'A ZSK rollover is not possible now.' }
            foreach ($key in ($state.Keys | Where-Object Type -eq 'ZSK')) {
                Invoke-DnsServerSigningKeyRollover @serverArgs -ZoneName $Zone -KeyId $key.KeyId -Force -ErrorAction Stop
            }
            return [pscustomobject]@{ Zone = $Zone; Result = 'ZSK rollover started' }
        }
        'StartKsk' {
            $state = Get-DnsSecZoneState $Target $Zone
            if (-not $state.CanStartKsk) { throw 'A KSK rollover can start only when the parent DS matches the current KSK and no rollover is in progress.' }
            foreach ($key in ($state.Keys | Where-Object Type -eq 'KSK')) {
                Invoke-DnsServerSigningKeyRollover @serverArgs -ZoneName $Zone -KeyId $key.KeyId -Force -ErrorAction Stop
            }
            return [pscustomobject]@{ Zone = $Zone; Result = 'KSK rollover started' }
        }
        'CompleteKsk' {
            $state = Get-DnsSecZoneState $Target $Zone
            if (-not $state.CanCompleteKsk) { throw 'The parent zone must publish a DS for every KSK before the rollover is completed.' }
            if (-not $settings.Confirmed) { throw 'Confirm that the new DS is published in the parent zone.' }
            foreach ($key in ($state.Keys | Where-Object { $_.Type -eq 'KSK' -and [string]$_.RolloverStatus -eq 'KskWaitingForDSUpdate' })) {
                Step-DnsServerSigningKeyRollover @serverArgs -ZoneName $Zone -KeyId $key.KeyId -Force -ErrorAction Stop
            }
            return [pscustomobject]@{ Zone = $Zone; Result = 'KSK rollover completed' }
        }
        'AddDs' {
            $state = Get-DnsSecZoneState $Target $Zone -Light
            if (-not $state.CanAddDs) { throw 'The parent zone is not on this server or already has the DS.' }
            # Add-DnsServerResourceRecord has no DS parameter set: import a DS set file built from the computed
            # records. Over a CIM session the cmdlet opens the file on the DNS server, so it is written there.
            # The digest must be in parentheses, otherwise the file is rejected as corrupt.
            $owner = $Zone.TrimEnd('.') + '.'
            $lines = @($state.DnsKeys | Where-Object { $_.Role -eq 'KSK' -and -not $_.Revoked -and -not $_.InParent } | ForEach-Object {
                '{0} 3600 IN DS {1} {2} 2 ( {3} )' -f $owner, $_.KeyTag, $_.Algorithm, $_.Sha256
            })
            if (-not $lines.Count) { throw 'The parent zone is not on this server or already has the DS.' }
            $import = {
                param($ParentZone, $Records)
                $file = Join-Path $env:TEMP ('dsset-' + [guid]::NewGuid().ToString('N'))
                try {
                    [IO.File]::WriteAllText($file, (($Records -join "`r`n") + "`r`n"), (New-Object Text.ASCIIEncoding))
                    Import-DnsServerResourceRecordDS -ZoneName $ParentZone -DSSetFile $file -ErrorAction Stop
                }
                finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
            }
            Invoke-DnsSecOnServer $import @($state.Parent, $lines) | Out-Null
            return [pscustomobject]@{ Zone = $Zone; Result = 'DS added'; Parent = $state.Parent; Records = $lines -join "`n" }
        }
        'ExportKeys' { return Invoke-DnsSecKeyExport $settings }
        'CheckKeys' { return Invoke-DnsSecKeyRestore $settings $false }
        'ImportKeys' {
            if (-not $settings.Confirmed) { throw 'Confirm importing the keys into the server.' }
            return Invoke-DnsSecKeyRestore $settings $true
        }
        'Unsign' {
            $state = Get-DnsSecZoneState $Target $Zone
            if (-not $state.CanUnsign) {
                throw 'The parent zone still has a DS for this zone (or its name servers did not answer). Remove the DS, wait for its TTL, then remove signing.'
            }
            if (-not $settings.Confirmed) { throw 'Confirm removing the zone signing.' }
            Invoke-DnsServerZoneUnsign @serverArgs -ZoneName $Zone -Force -ErrorAction Stop
            return [pscustomobject]@{ Zone = $Zone; Result = 'Signing removed' }
        }
        default { throw 'Unsupported DNSSEC operation.' }
    }
}
