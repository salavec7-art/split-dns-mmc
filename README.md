# Split DNS snap-in for MMC

**English** | [Русский](README.ru.md)

An MMC snap-in for Windows Server DNS that puts **Split DNS** (DNS policies) into a GUI.

Windows Server 2016+ DNS can give different clients different answers for the same name, using zone scopes, client subnets and query resolution policies. The standard `dnsmgmt.msc` console does not show any of these objects; they exist only in PowerShell. This snap-in shows them in the MMC tree, lets you edit them in dialogs, and checks that every DNS server of a zone answers the same way.

## Screenshots

Zones with their Split DNS state:

![Forward lookup zones](docs/screenshots/zones.png)

Query resolution policies of a zone, and the policy editor:

![Zone query policies](docs/screenshots/policies.png)

![Policy editor](docs/screenshots/policy-editor.png)

DNS server audit:

![DNS server audit](docs/screenshots/audit.png)

The names and addresses in the screenshots are examples.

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

The interface and the built-in help (F1) are available in English and Russian; the language follows the Windows display language.

## Requirements

**MMC computer**
- Windows 10/11 or Windows Server 2016+, 64-bit (64-bit `mmc.exe`).
- .NET Framework 4.8 and Windows PowerShell 5.1.
- The `DnsServer` PowerShell module:
  - workstation: `Add-WindowsCapability -Online -Name Rsat.Dns.Tools~~~~0.0.1.0`;
  - server: `Install-WindowsFeature RSAT-DNS-Server`.
- Local administrator rights to register the snap-in.

**DNS servers**
- Windows Server 2016 or later with the DNS role. Developed and tested on Windows Server 2019.
- WinRM (TCP 5985) reachable from the MMC computer. The snap-in connects by DNS name with Kerberos, so the computers must be in trusted AD domains. Connecting by IP address does not work.
- Reading needs WinRM access and read rights on DNS. Any change needs DnsAdmins or Domain Admins membership, or delegated rights on the zones.

## Install

1. Download the zip from [Releases](https://github.com/salavec7-art/split-dns-mmc/releases/latest) and extract it.
2. Close all MMC windows.
3. In a 64-bit Windows PowerShell **as administrator**, from the extracted folder:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1
   ```

   The script checks the DLL against `SHA256SUMS.txt`, copies it to `%ProgramFiles%\SplitDns` and registers it for 64-bit MMC.
4. Open `mmc.exe`, press **Ctrl+M**, add **Split DNS**, select the **Split DNS** node and click **Connect**.

**Update:** close all MMC windows and run `Install.ps1` from the new package; it replaces the previous version. Saved connections are kept.

**Uninstall:** close all MMC windows and run `Uninstall.ps1` as administrator.

`DcLocatorCheck.ps1` in the package is an optional read-only script for a computer in a branch office: it shows the AD site of the computer, which DC the locator picks, the site and domain SRV records, and whether the DC ports are reachable. It needs no administrator rights.

## Build from source

No Visual Studio is needed: the build uses `csc.exe` from .NET Framework 4.x and the MMC 3.0 assembly from the GAC.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Build.ps1
```

The result is `build\SplitDnsSnapIn.dll`; the PowerShell scripts and the help are embedded in it. To install your build, copy `installer\Install.ps1` next to the DLL and run it as described above.

## Tests

The PowerShell logic has Pester 3 tests:

```powershell
Import-Module Pester -MaximumVersion 3.99
Invoke-Pester .\DnsCore.Tests.ps1
```

## Notes

- Changes are applied to the DNS server immediately when you confirm them; Cancel does not undo an applied change.
- Policies, client subnets and server settings are stored on each DNS server separately and are not replicated through AD. Use the copy and compare functions to keep the servers in line.
- More details, limitations and troubleshooting are in the built-in help (`Help/en`).
