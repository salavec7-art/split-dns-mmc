<!-- topic-id: saved-connections -->
# Saved connections

**Where to open:** MMC tree → **Split DNS** → "Saved connections"  
**Window:** `DnsBrowser`

## Purpose

A saved connection (profile) is a DNS server name, a sign-in mode and, for a separate account, its UPN. A profile lets you open a server with one click. You can keep several profiles with different accounts for the same server.

## When to use

- You work with several DNS servers regularly.
- You connect to the same server sometimes with your own account and sometimes with an administrative one.

## Steps

### Add a profile

1. Select the "Saved connections" node (or the **Split DNS** node).
2. Click "Add..." in the Actions pane.
3. In the "Add DNS connection" dialog, type the "Server DNS name".
4. Keep "Use current Windows user", or clear it and type the "User name (UPN)".
5. Click Save.

A profile is also created by the "Save in connection list" check box in the [connection](04-connect.md) dialog.

### Open a server from a profile

1. Expand "Saved connections" and select the profile.
2. Click Open in the Actions pane. You can also double-click the profile row in the table on the "Saved connections" page.
3. For a profile with a separate account, the "Connect to DNS" dialog opens: the server name and UPN are filled in and read-only. Type the Password and click Connect.

A profile that uses the current Windows user connects immediately, without a dialog.

### Edit a profile

1. Select the profile in the tree.
2. Click "Edit...".
3. In the "Edit DNS connection" dialog, change the server name, sign-in mode or UPN and click Save.

### Delete a profile

1. Select the profile in the tree.
2. Click "Delete...".
3. Confirm "Remove the saved connection to <server>?".

## Fields and options

The "Saved connections" page shows a table of profiles:

| Column | Description |
|---|---|
| Server | DNS name of the server. |
| Authentication | "Current Windows user" or `Kerberos (UPN)` — sign-in with a separate account. |
| User name | UPN of the separate account. Empty for the current user. |

In the tree a profile is named after the server. For a separate account the UPN is appended: `dc01.example.com · dnsadmin@example.com`.

Profile commands in the Actions pane and in the node's shortcut menu:

| Command | Action |
|---|---|
| Open | Connect to the server of the profile. The current connection is closed. |
| Edit... | Change the server, sign-in mode or UPN. The current session is not changed. |
| Delete... | Delete the profile after confirmation. The current session is not changed. |

## Result and how to verify it

- A new profile appears under the "Saved connections" node and in the table. The list is sorted by server name, then by user name.
- Profiles are stored in the current user's registry: `HKEY_CURRENT_USER\Software\SplitDns\Connection\Profiles`. Close and reopen MMC — the profiles should still be there.

## Limitations and warnings

- Passwords are never saved. For a profile with a separate account the password is asked for every time you open it.
- Only remote servers can be saved. The local DNS server is not added to the list.
- A profile accepts only a DNS name of the server, not an IP address.
- Two profiles with the same server and account are not created: "Add..." and "Edit..." report that such a profile already exists. The "Save in connection list" check box in this case just updates the existing profile.
- Profiles belong to the Windows user. Another administrator on the same computer does not see them.
- A profile saved by older builds of the snap-in is shown in the list too. After you edit or delete it, it moves to the new format.

## See also

- [Connecting to a DNS server](04-connect.md)
- [Snap-in window and navigation](06-ui-overview.md)
- [Requirements and permissions](02-requirements.md)
