# Split DNS snap-in for MMC

**English** | [Русский](README.ru.md)

An MMC snap-in for managing Windows Server DNS, built around **Split DNS**: giving different clients different answers for the same name. Windows DNS does this with zone scopes, client subnets and query resolution policies, but the standard `dnsmgmt.msc` console does not show them — they exist only in PowerShell. This snap-in puts them into a GUI.

![Forward lookup zones](docs/screenshots/zones.png)

## What it can do

- Zone scopes, client subnets and query resolution policies: view, create, edit, delete.
- Split DNS setup wizard, policy simulator and a table of what each server really answers.
- Copy policies to the other DNS servers of a zone and check that all of them answer the same way.
- Zones and records: zone properties, records of all common types, delegation, backup, CSV, search.
- DNSSEC: sign, re-sign and unsign zones, DS records for the parent zone.
- DNS server audit: hundreds of configuration, security and answer checks.
- Maintenance: forwarders, recursion, cache, event logs, cleanup after a retired domain controller.
- English and Russian interface with built-in help (F1).

More screenshots: [policies](docs/screenshots/policies.png), [policy editor](docs/screenshots/policy-editor.png), [audit](docs/screenshots/audit.png). Names and addresses in them are examples.

## Install

Requires 64-bit Windows 10/11 or Server 2016+, .NET Framework 4.8 and the RSAT DNS Server Tools. DNS servers: Windows Server 2016+ reachable over WinRM with Kerberos.

1. Download the zip from [Releases](https://github.com/salavec7-art/split-dns-mmc/releases/latest) and extract it.
2. Close all MMC windows and run in a 64-bit Windows PowerShell **as administrator**:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1
   ```

3. Open `mmc.exe`, press **Ctrl+M** and add **Split DNS**.

The package contains a detailed README: requirements, update, uninstall.

## Build from source

`powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Build.ps1` builds `build\SplitDnsSnapIn.dll` from `src` (no Visual Studio needed). Tests: `Invoke-Pester .\src\DnsCore.Tests.ps1` (Pester 3).
