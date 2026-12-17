<!-- topic-id: connect -->
# Connecting to a DNS server

**Where to open:** MMC tree → **Split DNS** node → Connect (Actions pane or the node's shortcut menu)  
**Window:** `ConnectionDialog`

## Purpose

The "Connect to DNS" dialog selects the DNS server the snap-in works with and the account that runs the commands.

## When to use

- The first connection to a server.
- A one-time connection to a server that you do not want to keep in the list.
- A connection under another account, for example an administrative one.

For servers you connect to often, [saved connections](05-saved-connections.md) are more convenient.

## Steps

### Local DNS server

Use this mode when MMC runs on the DNS server itself.

1. Start MMC as administrator.
2. Select the **Split DNS** node and click Connect.
3. Keep "Local DNS server" and click Connect.

### Remote server as the current user

1. Select the **Split DNS** node and click Connect.
2. Select "Remote DNS server (Kerberos)".
3. In "Server DNS name", type the full DNS name, for example `dc01.example.com`.
4. Keep "Use current Windows user" checked.
5. If you will need the server next time, check "Save in connection list".
6. Click Connect.

### Remote server under another account

1. Do steps 1–3 of the previous list.
2. Clear "Use current Windows user".
3. In "User name (UPN)", type the account UPN, for example `dnsadmin@example.com`.
4. Type the password in "Password".
5. Check "Save in connection list" if needed. The password is not saved.
6. Click Connect.

### Disconnecting

Click Disconnect in the Actions pane. The snap-in forgets the password and returns to the "Saved connections" page.

## Fields and options

| Field | Description |
|---|---|
| Local DNS server | Commands run on this computer under the account that started MMC. The fields below are disabled. |
| Remote DNS server (Kerberos) | Connection over CIM through WinRM with Kerberos authentication. If Kerberos is not available, the connection fails. |
| Server DNS name | Full DNS name of the server. An IP address is not accepted: Kerberos works only with a name. |
| Use current Windows user | Kerberos single sign-on as the user who opened MMC. |
| User name (UPN) | Account in `name@suffix` form. `dnsadmin@EXAMPLE` works if `EXAMPLE` is the UPN suffix of this account in AD; otherwise use the actual suffix, for example `dnsadmin@example.com`. The `DOMAIN\name` form is not accepted. |
| Password | Account password. Kept only in memory until you disconnect, connect to another server or close MMC. |
| Save in connection list | Saves the server name, UPN and sign-in mode in the current Windows user's profile. Remote servers only. |

## Result and how to verify it

- A server node appears under **Split DNS**. For a local connection it is named `<COMPUTERNAME> (local)`.
- Under it are "Client networks", "Zone Scopes", "Zone policies", "Forward Lookup Zones", "Reverse Lookup Zones", "Conditional forwarders", "DNS server settings" and "Server query policies". "Forward Lookup Zones" opens right away.
- The right side of the page header shows the server name and sign-in mode, for example `dc01.example.com | Kerberos`. Until the server has answered at least one request it also shows "Unverified". The mark disappears after the first page is read successfully.

## Limitations and warnings

- The dialog does not test the connection in advance: WinRM, Kerberos or permission errors appear when the first page is read.
- If the password is wrong, the snap-in shows "Incorrect user name or password." and disconnects.
- The snap-in is connected to one server. A new connection closes the current one.
- Every page is read in its own CIM session. Over slow links (branches, RODCs) pages open noticeably slower.
- Without elevation a local connection gets "Access is denied". See [Troubleshooting](../90-reference/02-troubleshooting.md).

## See also

- [Saved connections](05-saved-connections.md)
- [Requirements and permissions](02-requirements.md)
- [Remote operations: WinRM and Kerberos](../90-reference/03-remoting.md)
- [Snap-in window and navigation](06-ui-overview.md)
