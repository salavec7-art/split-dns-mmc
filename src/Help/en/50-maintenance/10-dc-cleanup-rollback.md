<!-- topic-id: dc-cleanup-rollback -->
# Rolling back a cleanup from its backup

**Where to open:** tree → server node or DNS server settings → Actions ▾ → Retired DC cleanup... → Open cleanup backup...  
**Window:** `DcCleanupDialog`

## Purpose

Before every retired DC cleanup the wizard saves a `*.sdns-cleanup.xml` file on the MMC computer. The file holds the DNS records being removed, the previous zone transfer, NOTIFY and conditional forwarder address lists, and marks of which changes were already started. From this file the wizard puts back what was removed on the same DNS server.

## When to use

- The cleanup removed too much: for example, a record that turned out to be needed by a live service.
- The cleanup stopped halfway with an error, and what was already done must be undone.
- Name resolution problems started after the cleanup, and the previous state must be restored quickly.

## Steps

1. Connect to the **same** DNS server, using the same server name as during the cleanup.
2. Open **Retired DC cleanup...** and click **Open cleanup backup...**.
3. Choose the "DC cleanup backup (*.sdns-cleanup.xml)" file. The input fields are hidden, the apply button becomes **Restore selected changes...**, and the preview runs at once.
4. The bottom of the window shows "Restore from <file> · items: N". Tick the groups with the action Restore records or Restore settings.
5. Click **Restore selected changes...** and confirm "Restore N selected groups from the backup on …?".
6. Wait for the results: Restored or Failed with the reason for each group. The bottom shows "Restore results: N".

To return to a normal cleanup, close the window and open the wizard again.

## Fields and options

One table row is one group of changes: all removed records of one name in one zone and scope, or all changed address lists of one zone.

| Column | Shows |
|---|---|
| Zone, Scope, Name | Where the change was. The name is empty for zone settings. |
| Type | Records, or Settings (zone settings). |
| Current | What was removed: lines "type name · value". |
| Action | The current state of the group on the server (see below). |
| Details | The error text if the state could not be checked. |

**Group states**

| State | Meaning | Selectable |
|---|---|---|
| Restore records | The records are removed; the rest of the node has not changed. | Yes |
| Restore settings | The zone address lists match the state right after the cleanup. | Yes |
| Already restored | The state already matches the original. | No |
| Never applied | The cleanup did not reach this group; nothing changed on the server. | No |
| Changed since cleanup | After the cleanup, new records appeared in the node, remaining ones disappeared, or the address lists changed otherwise. Automatic rollback is skipped. | No |
| Not verified | The zone could not be read, or its type, storage or AD partition changed. | No |

## Result and how to verify it

- Each selected group shows Restored or Failed. After the rollback the wizard reads the server again and checks that the state matches the original; otherwise "The rollback could not be verified on the DNS server."
- Open the backup again: restored groups are in the Already restored state.
- Check the records with Search all zones... by the controller name and addresses.
- The rollback is written to the change journal on the MMC computer.

## Limitations and warnings

- A backup fits only the server where the cleanup was done. The server is compared by the connection name: if you connected by the full name then and by the short name now, "Choose a DC cleanup backup from this DNS server." appears.
- If the file changed after the preview, the rollback is not done: "The backup file changed. Preview it again."
- Restore groups that changed after the cleanup by hand, using the Current column.
- Records come back with their previous data and TTL, but the backup has no record permissions (ACL) in AD: restored records get default permissions. The controller or service that owned a record may be unable to update it.
- The backup does not contain FSMO roles or objects deleted in AD.
- The backup does not replace a zone or AD backup.
- Settings kept by each server separately (transfer and NOTIFY lists, file-stored forwarders) are rolled back only on the server of the backup. If the cleanup ran on several servers, roll back each server's backup on that server.

## See also

- [Cleanup after a retired domain controller](09-dc-cleanup.md)
- [Zone backup](../10-zones/10-backup.md)
- [AD record permissions](../10-zones/08-ad-permissions.md)
- [Search all zones](../10-zones/12-search.md)
