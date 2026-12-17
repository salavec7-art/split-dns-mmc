<!-- topic-id: requirements -->
# Requirements and permissions

## Purpose

This topic lists what the computer that runs MMC needs and which rights you need on the DNS servers.

## When to use

- Before you install the snap-in.
- When the snap-in does not open, does not connect, or reports "Access denied for this DNS command."

## The MMC computer

| Requirement | Details |
|---|---|
| Windows | Windows 10/11 or Windows Server 2016 or later, 64-bit. The snap-in runs only in 64-bit MMC (the normal `mmc.exe`). |
| .NET Framework | 4.8. Windows 10 1903+, Windows 11 and Server 2022 already have it; on Server 2016/2019 install it. |
| Windows PowerShell | 5.1 (part of Windows). |
| `DnsServer` module | On a workstation: RSAT "DNS Server Tools": `Add-WindowsCapability -Online -Name Rsat.Dns.Tools~~~~0.0.1.0`. On a server: `Install-WindowsFeature RSAT-DNS-Server` or the DNS role itself. Without the module the snap-in cannot read any page. |
| Rights to install | Local administrator: registering the DLL writes to `HKLM`. |

## DNS servers

- Supported DNS servers are Windows Server with the DNS role. Zone scopes, client subnets and query resolution policies exist in Windows Server 2016 and later. The snap-in was developed and tested on Windows Server 2019.
- The snap-in connects to a remote server by its DNS name through WinRM with Kerberos authentication. The WinRM service (PowerShell Remoting) must be enabled on the server, and the MMC computer and the server must be in trusted AD domains.
- You cannot connect by IP address: Kerberos works only with a name.

## Account permissions

| What you do | What you need |
|---|---|
| View zones, records, policies; checks and audit | WinRM access to the server and the right to read DNS settings. Without WinRM access the connection fails with "Access is denied". On domain controllers a CIM session from an account that is not an administrator is usually refused. |
| Any DNS change | Membership in DnsAdmins or Domain Admins (or delegated rights on the zones). An ordinary user sees almost everything, but every change fails with an access error. |
| Working with the local DNS server | MMC started as administrator. Without elevation Windows returns "Access is denied" (WIN32 5) even to an administrator. |
| AD partition replication ("Replicate AD partition...") | The connection account must have the right to replicate the AD partition. |
| Multi-server functions: server overview, copy to NS, DNS event logs, forwarding check from DCs, retired DC cleanup, DNS service restart | The same rights on every server involved, and WinRM access to each of them with Kerberos. |

The account that runs the commands is chosen when you connect: the current Windows user or another account given by its UPN. See [Connecting to a DNS server](04-connect.md).

## Network

- WinRM (TCP 5985) from the MMC computer to every DNS server that a function works with.
- DNS (UDP and TCP 53) from the MMC computer to the servers being checked: "DNS response table...", the answer checks after a policy copy and part of the audit send DNS queries directly from this computer.

## Result and how to verify it

You can check WinRM and DNS access in Windows PowerShell on the MMC computer (the server name is an example):

```powershell
$session = New-CimSession -ComputerName dc01.example.com -Authentication Kerberos
try { Get-DnsServerZone -CimSession $session | Select-Object -First 5 }
finally { Remove-CimSession -CimSession $session }
```

For another account, add `-Credential (Get-Credential -UserName 'dnsadmin@example.com' -Message 'DNS Kerberos')` to `New-CimSession`.

## Limitations and warnings

- Rights are checked by the DNS server, not by the snap-in. The snap-in remembers the commands that the server refused and disables their buttons until the end of the connection.
- Policies and client networks on RODCs and branch servers are configured separately too, and you need rights on them separately.

## See also

- [Install, update and remove](03-install.md)
- [Connecting to a DNS server](04-connect.md)
- [Remote operations: WinRM and Kerberos](../90-reference/03-remoting.md)
- [Troubleshooting](../90-reference/02-troubleshooting.md)
