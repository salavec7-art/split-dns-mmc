<!-- topic-id: install -->
# Install, update and remove

## Purpose

The snap-in is a single file, `SplitDnsSnapIn.dll`. The PowerShell script and the Russian strings are embedded in it. For MMC to see the snap-in, the DLL must be registered with the .NET `InstallUtil.exe` tool. The installation package contains scripts that do this for you.

## When to use

- First installation on an administrator workstation or a server.
- Moving to a new build.
- Removing the snap-in.

## Package contents

| File | Purpose |
|---|---|
| `SplitDnsSnapIn.dll` | The snap-in. The only working file. |
| `Install.ps1` | Checks the checksum, copies the DLL to `C:\Program Files\SplitDns` and registers it. |
| `Uninstall.ps1` | Unregisters the DLL and deletes the `C:\Program Files\SplitDns` folder. |
| `DcLocatorCheck.ps1` | DC Locator check on a branch computer. Changes nothing, runs without administrator rights. |
| `SHA256SUMS.txt` | Checksums of the DLL and `DcLocatorCheck.ps1`. |

## Steps

### Installation

1. Check the [requirements](02-requirements.md): 64-bit Windows, .NET Framework 4.8, the `DnsServer` module.
2. Close all MMC windows.
3. Copy the package folder to the computer, for example to `C:\Temp\split-dns`.
4. Start 64-bit Windows PowerShell as administrator and run:

   ```powershell
   cd C:\Temp\split-dns
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1
   ```

5. Open `mmc.exe`, press **Ctrl+M**, select **Split DNS**, click Add, then OK.
6. If you like, save the console to an `.msc` file (File → Save As) to open it directly next time.

### Installation without the script

From the folder where the DLL will stay permanently, run in 64-bit PowerShell as administrator:

```powershell
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe" .\SplitDnsSnapIn.dll
```

The DLL must stay where it is: MMC loads it from the path it was registered from.

### Update

1. Close all MMC windows.
2. Run `Install.ps1` from the folder with the new build. The script unregisters the previous version in the same folder and registers the new one.

Saved connections, `.msc` files, the change journal and backups are kept.

### Removal

1. Close all MMC windows.
2. In 64-bit PowerShell as administrator, run from the package folder:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Uninstall.ps1
   ```

If the DLL was registered by hand, unregister it with the same tool and the `/u` switch:

```powershell
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe" /u .\SplitDnsSnapIn.dll
```

## Fields and options

| Script parameter | Default | Purpose |
|---|---|---|
| `-Target` (`Install.ps1`, `Uninstall.ps1`) | `C:\Program Files\SplitDns` | Folder the DLL is copied to and removed from. |

`Install.ps1` stops with an error if:

- PowerShell is 32-bit or not running as administrator;
- at least one MMC window is open (the DLL may be in use);
- the DLL checksum does not match `SHA256SUMS.txt`.

If the `DnsServer` module is missing, the script only warns: the snap-in installs, but it will not work until you install RSAT.

## Result and how to verify it

- The script prints "Installed: C:\Program Files\SplitDns\SplitDnsSnapIn.dll".
- In `mmc.exe` → **Ctrl+M**, the list of snap-ins contains **Split DNS**.
- After you add it, the tree shows the **Split DNS** node with the "Saved connections" branch.

## Limitations and warnings

- The build targets 64-bit MMC. 32-bit MMC (`mmc.exe /32`) does not have the snap-in.
- `Uninstall.ps1` does not delete user data. It stays until you delete it by hand:
  - saved connections and window sizes — `HKEY_CURRENT_USER\Software\SplitDns`;
  - the change journal and helper files — `%LOCALAPPDATA%\SplitDns`;
  - audit option profiles — `%APPDATA%\SplitDns\audit-profiles.json`;
  - `*.sdns.xml` backups and `*.sdns-cleanup.xml` rollback files — wherever you saved them.
- `.msc` files that contain the Split DNS snap-in open with an error until the snap-in is installed again.

## See also

- [Requirements and permissions](02-requirements.md)
- [Connecting to a DNS server](04-connect.md)
- [Troubleshooting](../90-reference/02-troubleshooting.md)
