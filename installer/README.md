# Split DNS snap-in for MMC

**English** | [Русский](README.ru.md)

An MMC snap-in for Windows Server DNS that puts **Split DNS** (DNS policies) into a GUI.

Windows Server 2016+ DNS can give different clients different answers for the same name, using zone scopes, client subnets and query resolution policies. The standard `dnsmgmt.msc` console does not show any of these objects; they exist only in PowerShell. This snap-in shows them in the MMC tree, lets you edit them in dialogs, and checks that every DNS server of a zone answers the same way.

The interface and the built-in help (F1) are available in English and Russian; the language follows the Windows display language.

## Package contents

| File | Purpose |
|---|---|
| `SplitDnsSnapIn.dll` | The snap-in. The PowerShell scripts, translations and help are embedded in it. |
| `Install.ps1` | Checks the checksum, copies the DLL to `%ProgramFiles%\SplitDns` and registers it for 64-bit MMC. |
| `Uninstall.ps1` | Unregisters the snap-in and removes `%ProgramFiles%\SplitDns`. |
| `DcLocatorCheck.ps1` | Optional read-only check for a computer in a branch office: AD site, the DC the locator picks, site and domain SRV records, reachability of DC ports. Needs no administrator rights. |
| `SHA256SUMS.txt` | Checksums of the package files. |

## Features

**Split DNS**
- Zone scopes, client subnets and query resolution policies: view, create, edit, delete.
- Setup wizard: one name, different answers for different networks.
- Policy simulator: which policy and scope will answer a given client.
- DNS response table: what each server really answers for a name.
- Copy scopes, subnets and policies to the other NS servers of a zone, then check their answers.
- Zone transfer policies.

**Zones and records**
- Forward and reverse zones, zone properties (type, storage, SOA, name servers, transfers, aging).
- A, AAAA, CNAME, DNAME, PTR, TXT, MX, SRV and NAPTR records; delegation; AD permissions on zones.
- Zone backup, CSV export and import, search across all zones, address or name replacement wizard.
- DNSSEC: sign, re-sign and unsign zones, key import, DS records for the parent zone, validation check.

**Replication and consistency**
- Compare a zone on all its NS servers: records, scopes, policies, client subnets, SOA serial.
- Start AD partition replication to a selected domain controller.
- Server overview across all domain controllers.

**Audit**
- Hundreds of configuration, security and answer checks for a DNS server: recursion, transfers, dynamic updates, forwarders, DNSSEC, mail records (SPF, DKIM, DMARC), split-brain mistakes and more.
- Results with severity and CSV export.

**Maintenance**
- Server settings, forwarders, root hints, recursion, response rate limiting, global query block list.
- Cache lookup, DNS event logs, scavenging preview.
- Cleanup of DNS records left by a retired domain controller, with rollback.
- Change journal on the MMC computer.

## Requirements

**MMC computer**
- Windows 10/11 or Windows Server 2016+, 64-bit. The snap-in runs only in 64-bit MMC (the normal `mmc.exe`).
- .NET Framework 4.8 (built into Windows 10 1903+, Windows 11 and Server 2022; install it on Server 2016/2019) and Windows PowerShell 5.1.
- The `DnsServer` PowerShell module:
  - workstation: `Add-WindowsCapability -Online -Name Rsat.Dns.Tools~~~~0.0.1.0`;
  - server: `Install-WindowsFeature RSAT-DNS-Server`.
- Local administrator rights to register the snap-in.

**DNS servers**
- Windows Server 2016 or later with the DNS role. Developed and tested on Windows Server 2019.
- WinRM (TCP 5985) reachable from the MMC computer. The snap-in connects by DNS name with Kerberos, so the computers must be in trusted AD domains. Connecting by IP address does not work.
- Reading needs WinRM access and read rights on DNS. Any change needs DnsAdmins or Domain Admins membership, or delegated rights on the zones.
- Functions that work with several servers at once (server overview, copy to NS, DNS event logs, forwarding check from DCs, retired DC cleanup) need the same access to every server involved.

## Install

1. Close all MMC windows.
2. In a 64-bit Windows PowerShell **as administrator**, from this folder:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1
   ```

   If a previous version is installed in the same place, the script unregisters it first.
3. Open `mmc.exe`, press **Ctrl+M**, add **Split DNS**, select the **Split DNS** node and click **Connect**. Save the console to an `.msc` file if you like.

Without the script, one command from the folder with the DLL is enough; the DLL must then stay where it is, because MMC loads it from the registered path:

```powershell
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe" .\SplitDnsSnapIn.dll
```

## Update

Close all MMC windows and run `Install.ps1` from the new package. Saved connections and `.msc` files are kept.

## Uninstall

Close all MMC windows and run as administrator:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Uninstall.ps1
```

Backups and rollback files that the snap-in created at your request are not touched.

## Notes

- Changes are applied to the DNS server immediately when you confirm them; Cancel does not undo an applied change.
- Policies, client subnets and server settings are stored on each DNS server separately and are not replicated through AD. Use the copy and compare functions to keep the servers in line.
- Limitations and troubleshooting are described in the built-in help (F1).

Project page: https://github.com/salavec7-art/split-dns-mmc
