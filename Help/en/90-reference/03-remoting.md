<!-- topic-id: remoting -->
# Remote operations: WinRM and Kerberos

## Purpose

This topic describes how the snap-in reaches DNS servers and domain controllers and which ports and rights it needs. Use it to set up access and to understand connection errors.

## When to use

- Before you work with servers in another network, in branches or behind a firewall.
- When a connection or a multi-server check fails with a WinRM or Kerberos error, or with "Not verified".

## How the snap-in reaches servers

| Method | What it is used for | Network |
|---|---|---|
| CIM over WinRM, Kerberos authentication | All `DnsServer` module commands to the connected server: zones, records, scopes, networks, policies, settings. Reading the NS and other servers in the NS check, copy and synchronization. DNS service restart, reading and writing DNS server registry values. | TCP 5985 to every server |
| PowerShell Remoting (`Invoke-Command`), Kerberos | Commands that run on the server itself: DNS event logs for 7 days, finding and removing a cache name (`dnscmd`), part of the DNSSEC operations (keys and DS import), adding and removing NAPTR records (`dnscmd`), forwarding check from domain controllers (up to 8 controllers at once). | TCP 5985 to every server |
| LDAP, Kerberos | Reading AD: list of controllers, partitions with zones, objects for the retired DC cleanup and AD leftovers cleanup, moving a zone between partitions. | TCP 389 to domain controllers |
| AD replication API (RPC) | "Replicate AD partition..." and "Replicate AD to selected NS...". | RPC (TCP 135 and dynamic ports) to domain controllers |
| DNS queries from the MMC computer | "DNS response table...", the answer check after a policy copy, SOA and active audit checks. | UDP and TCP 53 to the servers being checked |

Local mode ("Local DNS server") does not use the network for `DnsServer` commands: they run inside the MMC process on this computer.

## Credentials

- "Use current Windows user" — every session is opened with Kerberos single sign-on as the user who started MMC.
- A separate account — the UPN and password are passed to every session. The password is kept in memory in a secure string until you disconnect, connect to another server or close MMC. It is never written to disk.
- The same credentials are used for every server a function reaches: zone NS servers, domain controllers, copy targets.
- The snap-in reaches every server directly from the MMC computer. CredSSP is not used.
- NTLM is not used: with an IP address, or when Kerberos is not available, the connection fails.

## Steps

### Check access to a server

Run in Windows PowerShell on the MMC computer (the name is an example):

```powershell
Test-WSMan dc01.example.com -Authentication Kerberos
$s = New-CimSession -ComputerName dc01.example.com -Authentication Kerberos
Get-DnsServerSetting -CimSession $s | Select-Object ComputerName, MajorVersion, BuildNumber
Remove-CimSession $s
Invoke-Command -ComputerName dc01.example.com -Authentication Kerberos { $env:COMPUTERNAME }
```

If the first three commands work and the last one does not, the account has no PowerShell Remoting right: event logs, cache, DNSSEC key operations, NAPTR and the forwarding check will not work; everything else will.

### Enable WinRM on a server

On the server, as administrator: `Enable-PSRemoting -Force`. On domain controllers WinRM is usually enabled already.

## Fields and options

| Setting | Value |
|---|---|
| CIM operation timeout in the NS check | 15 seconds |
| Server availability timeout in the copy dialogs | 5 seconds |
| Forwarding check from domain controllers | 8 seconds to open a session, 20 seconds per operation, up to 8 controllers in parallel |
| Wait for the DNS service after a restart | up to 90 seconds; the service counts as running when it answers an SOA query for the zone |

## Result and how to verify it

If a server is reachable, its row in a check gets a normal status. If not, it gets "Not verified" and the error text in the row details.

## Limitations and warnings

- Between sites WinRM, RPC and DNS can be slow or closed. Branch servers and RODCs then get "Not verified", and the check takes longer.
- A CIM session to a domain controller from an account that is not an administrator is usually refused with "Access is denied", even if the account can read DNS settings by other means.
- DNS queries go only from the MMC computer. The snap-in does not see the answer a client in another network gets.

## See also

- [Requirements and permissions](../00-start/02-requirements.md)
- [Connecting to a DNS server](../00-start/04-connect.md)
- [Troubleshooting](02-troubleshooting.md)
- [AD zone replication across controllers](../30-replication/03-ad-replication.md)
