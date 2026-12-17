<!-- topic-id: backup -->
# Zone backup

**Where to open:** zone list or zone page → **Back up zone...**; zone **Policies** page → **Back up zone policies...**; **Client networks** → **Back up networks...**; any page of a connected server → **Load backup...**  

## Purpose

The snap-in saves a zone, its policies or the server client networks to a `*.sdns.xml` file and can restore **missing** objects from it. Restore only adds: existing records, policies and networks are not deleted or overwritten (except networks you explicitly choose).

## When to use

- Before bulk changes: the Split DNS wizard, CSV import, zone move, policy edits.
- To copy zone scopes, records and policies to another server that has the same primary zone.
- To bring back records or policies deleted by mistake.

## Steps

**Create a backup**

1. Select a primary zone and click **Back up zone...** (or **Back up zone policies...** on the policies page, **Back up networks...** on the client networks page).
2. If a non-primary zone is selected in the zone list, the snap-in asks you to pick a primary zone in the **Choose a zone to back up** window.
3. Enter the file name. Defaults: `<zone>.sdns.xml`, `<zone>-policies.sdns.xml` or `client-networks.sdns.xml`.
4. Wait for the message "Backup saved." with the file path.

**Restore from a backup**

1. Connect to a server that hosts a primary zone with the same name as in the backup.
2. Click **Load backup...** and choose a `*.sdns.xml` file. The zone is taken from the file, not from the tree selection.
3. In the **Preview DNS restore** window, check the numbers of additions and conflicts and their list (`+` — will be added, `!` — conflict, will be skipped).
4. Click **Restore additions**. The button is disabled if there is nothing to add.
5. For a network backup, the **Preview client network restore** window opens. For networks with different CIDRs, choose **Keep current** or **Replace from backup** in **Action on restore** and click **Apply changes**.
6. In the final message, check the number of added objects and skipped conflicts.

## Fields and options

**What goes into a backup**

| Backup | Contents |
|---|---|
| Zone backup | Records of all zone scopes (SOA is skipped on restore), zone policies, client networks referenced by the policies. Primary zones only. |
| Zone policies backup | Zone policies and the client networks they reference. Records are not saved. |
| Networks backup | All client networks of the server. |

**What counts as a conflict on restore**

| Object | Added when | Conflict (skipped) |
|---|---|---|
| Client network | No network with this name exists. | — |
| Zone scope | The scope does not exist. | — |
| Record | No such record (data and TTL) exists. | The name already has other records of the same type, or a CNAME clash. |
| Policy | The policy does not exist. | A policy with the same name but different settings; missing networks or scopes; the processing order is taken. |

## Result and how to verify it

- The backup file is created on the computer running MMC. It is written through a temporary file, so an interrupted save does not damage the previous backup.
- After a restore the page reloads. Added objects appear in the zone scopes, policies and networks. The restore is written to the change journal (**Change journal...**).
- To verify, run **Load backup...** again: the preview should show 0 additions.

## Limitations and warnings

- Restore does not delete extra objects and does not return changed records to their old values: such records become conflicts. To restore a value, delete or fix the record manually and restore again.
- The target zone must already exist and be primary. A zone cannot be created from a backup.
- SOA is not restored.
- If the zone or the file changed after the preview, restore refuses: "The backup or target changed. Preview again before restoring." — open the backup again.
- On an error, restore stops at the first failed object; objects already added remain.
- A backup is an XML file with zone records and policies. Store it as internal data.
- Zone settings (zone transfers, NOTIFY, aging, etc.) are not included in the backup.

## See also

- [Zone Scopes](../20-split/03-zone-scopes.md)
- [Client networks](../20-split/04-client-networks.md)
- [Server and zone query policies](../20-split/05-policies.md)
- [Exporting and importing records as CSV](11-csv.md)
- [Moving a zone between AD partitions](09-zone-move.md)
