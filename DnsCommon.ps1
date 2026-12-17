function Format-DnsValue($Value) {
    $parts = foreach ($item in $Value) {
        if ($item -is [Microsoft.Management.Infrastructure.CimInstance]) {
            $fields = foreach ($property in $item.CimInstanceProperties) {
                if ($null -ne $property.Value) {
                    '{0}={1}' -f $property.Name, (Format-DnsValue $property.Value)
                }
            }
            $fields -join ', '
        }
        elseif ($null -ne $item) {
            [string]$item
        }
    }
    $parts -join [Environment]::NewLine
}

function Get-ComparableRecordData($Record) {
    $data = $Record.RecordData
    if ($data -isnot [Microsoft.Management.Infrastructure.CimInstance]) { return $data }
    $fields = [ordered]@{}
    foreach ($property in ($data.CimInstanceProperties | Sort-Object Name)) {
        if ($Record.RecordType -eq 'SOA' -and $property.Name -eq 'SerialNumber') { continue }
        $value = $property.Value
        if ($value -is [string] -and $property.Name -in @(
            'NameServer', 'HostNameAlias', 'DomainNameAlias', 'MailExchange',
            'DomainName', 'PtrDomainName', 'PrimaryServer', 'ResponsiblePerson')) {
            $value = $value.TrimEnd('.').ToLowerInvariant()
        }
        $fields[$property.Name] = $value
    }
    return $fields
}

function Get-ScopeCopyKey($Record) {
    $owner = if ($Record.HostName -in @('@', '.', $Zone)) { '@' } else { ([string]$Record.HostName).ToLowerInvariant() }
    $type = ([string]$Record.RecordType).ToUpperInvariant()
    $data = if ($type -ne 'SOA') { Get-ComparableRecordData $Record }
    ConvertTo-Json -InputObject @($owner, $type, $data) -Compress -Depth 6
}

function Read-ClientNetworkPrefixes([string]$IPv4, [string]$IPv6) {
    $prefixes = @{}
    foreach ($family in @('IPv4Subnet','IPv6Subnet')) {
        $text = if ($family -eq 'IPv4Subnet') { $IPv4 } else { $IPv6 }
        foreach ($cidr in ($text -split '[,;\s]+' | Where-Object { $_ })) {
            $parts = $cidr -split '/', 2
            $address = $null
            $length = 0
            $expectedFamily = if ($family -eq 'IPv4Subnet') { 'InterNetwork' } else { 'InterNetworkV6' }
            $maxLength = if ($family -eq 'IPv4Subnet') { 32 } else { 128 }
            if ($parts.Count -ne 2 -or -not [Net.IPAddress]::TryParse($parts[0], [ref]$address) -or
                $address.AddressFamily -ne $expectedFamily -or -not [int]::TryParse($parts[1], [ref]$length) -or
                $length -lt 0 -or $length -gt $maxLength) { throw "Invalid CIDR prefix '$cidr'." }
            $prefixes[$family] += @("$address/$length")
        }
    }
    if (-not $prefixes.Count) { throw 'Enter at least one IPv4 or IPv6 CIDR prefix.' }
    return $prefixes
}

# NAPTR (RFC 3403). The DnsServer module has no parameter set for it: the server returns it as an Unknown record whose Data is
# the server's own layout (order and preference little-endian, three counted strings, the replacement as a counted dotted name),
# and dnscmd adds it. Text form: 100 10 "S" "SIP+D2U" "" _sip._udp.example.com.
function ConvertFrom-DnsNaptrData([string]$Hex) {
    $bytes = [byte[]]@(for ($i = 0; $i + 1 -lt $Hex.Length; $i += 2) { [Convert]::ToByte($Hex.Substring($i, 2), 16) })
    if ($bytes.Length -lt 8) { throw 'NAPTR data is too short.' }
    $position = 4
    $strings = @(for ($k = 0; $k -lt 4; $k++) {
        $length = $bytes[$position]; $position++
        if ($position + $length -gt $bytes.Length) { throw 'NAPTR data is damaged.' }
        [Text.Encoding]::ASCII.GetString($bytes, $position, $length)
        $position += $length
    })
    $replacement = if ($strings[3]) { $strings[3] } else { '.' }
    [pscustomobject]@{ Order = [int]$bytes[0] + 256 * $bytes[1]; Preference = [int]$bytes[2] + 256 * $bytes[3]
        Flags = $strings[0]; Service = $strings[1]; Regexp = $strings[2]; Replacement = $replacement
        Text = ('{0} {1} "{2}" "{3}" "{4}" {5}' -f ([int]$bytes[0] + 256 * $bytes[1]), ([int]$bytes[2] + 256 * $bytes[3]), $strings[0], $strings[1], $strings[2], $replacement) }
}

# Fields of a NAPTR typed as text (quotes optional). The regexp and the replacement are alternatives: one of them stays empty / root.
function ConvertTo-DnsNaptrFields([string]$Text) {
    $tokens = @([regex]::Matches($Text.Trim(), '"([^"]*)"|(\S+)') | ForEach-Object { if ($_.Groups[1].Success) { $_.Groups[1].Value } else { $_.Groups[2].Value } })
    if ($tokens.Count -ne 6) { throw 'Enter NAPTR as: order preference flags service regexp replacement, for example 100 10 "S" "SIP+D2U" "" _sip._udp.example.com.' }
    $order = [uint16]0; $preference = [uint16]0
    if (-not [uint16]::TryParse($tokens[0], [ref]$order) -or -not [uint16]::TryParse($tokens[1], [ref]$preference)) { throw 'NAPTR order and preference must be integers from 0 to 65535.' }
    if ($tokens[2] -notmatch '^[A-Za-z0-9]*$') { throw 'NAPTR flags are letters and digits, for example S, A, U or P.' }
    foreach ($value in $tokens[3], $tokens[4]) {
        if ($value -match '[\s"]' -or $value -match '[^\x21-\x7E]') { throw 'NAPTR service and regexp cannot contain spaces, quotes or non-ASCII characters here.' }
    }
    $replacement = if ($tokens[5] -in @('', '.')) { '.' } else { $tokens[5].TrimEnd('.') + '.' }
    if ($replacement -ne '.' -and $replacement -notmatch '^([A-Za-z0-9_]([A-Za-z0-9_\-]{0,61}[A-Za-z0-9_])?\.)+$') { throw "NAPTR replacement is not a domain name: $($tokens[5])" }
    if ($tokens[4] -and $replacement -ne '.') { throw 'A NAPTR has either a regexp or a replacement: leave the regexp empty ("") or set the replacement to a dot.' }
    [pscustomobject]@{ Order = [int]$order; Preference = [int]$preference; Flags = $tokens[2].ToUpperInvariant(); Service = $tokens[3]; Regexp = $tokens[4]; Replacement = $replacement
        Text = ('{0} {1} "{2}" "{3}" "{4}" {5}' -f $order, $preference, $tokens[2].ToUpperInvariant(), $tokens[3], $tokens[4], $replacement) }
}

# Arguments of dnscmd /recordadd (or /recorddelete) for one NAPTR. Empty strings are passed as "" (Windows PowerShell
# drops an empty argument). The module cannot remove an Unknown record either, so both go through dnscmd.
function Get-DnsNaptrCommand([string]$ZoneName, [string]$Node, [int]$TtlSeconds, $Fields, [switch]$Delete) {
    $quote = { param($value) if ($value) { '"' + $value + '"' } else { '""' } }
    $data = @('NAPTR', [string]$Fields.Order, [string]$Fields.Preference, (& $quote $Fields.Flags), (& $quote $Fields.Service), (& $quote $Fields.Regexp), $Fields.Replacement)
    if ($Delete) { return @('/recorddelete', $ZoneName, $Node) + $data + '/f' }
    @('/recordadd', $ZoneName, $Node, [string]$TtlSeconds) + $data
}

function Invoke-DnsNaptrCommand($Arguments, [string]$What) {
    $script = { param($Arguments) $output = & dnscmd.exe @Arguments 2>&1 | Out-String; [pscustomobject]@{ Code = $LASTEXITCODE; Output = $output } }
    $result = Invoke-DnsSecOnServer $script @(, $Arguments)
    if ($result.Code -ne 0 -or $result.Output -notmatch 'completed successfully') { throw "dnscmd could not $What the NAPTR record: $(($result.Output -split "`n" | Where-Object { $_.Trim() }) -join ' ')" }
}

function Invoke-DnsNaptrAdd([string]$ZoneName, [string]$Node, [int]$TtlSeconds, $Fields) { Invoke-DnsNaptrCommand (Get-DnsNaptrCommand $ZoneName $Node $TtlSeconds $Fields) 'add' }

function Invoke-DnsNaptrRemove([string]$ZoneName, [string]$Node, $Fields) { Invoke-DnsNaptrCommand (Get-DnsNaptrCommand $ZoneName $Node 0 $Fields -Delete) 'remove' }