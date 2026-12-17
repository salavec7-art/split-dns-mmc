<!-- topic-id: dc-cleanup -->
# Cleanup after a retired domain controller

**Where to open:** tree → server node or DNS server settings → Actions ▾ → Retired DC cleanup...  
**Window:** `DcCleanupDialog`

## Purpose

A retired domain controller leaves traces in DNS: SRV, NS, A/AAAA, CNAME `<GUID>._msdcs` and PTR records, and its addresses in zone transfer lists, NOTIFY lists and conditional forwarders. Clients keep contacting a server that no longer exists, and secondaries and forwarders keep waiting for its answers.

The wizard finds these traces on the connected DNS server, shows them in a preview and removes only the selected rows. Before removing anything it saves a rollback file `*.sdns-cleanup.xml`. It also shows the FSMO roles still held by this controller and the command to move them.

## When to use

- The domain controller has been demoted or removed, and the AD metadata is already cleaned up (its NTDS Settings object is no longer in Sites).
- An audit or a search across zones found records that point to a controller that no longer exists.
- Before retiring a controller: run the preview to see which FSMO roles and references must be moved (removal is not available at that time).

## Steps

1. Select the server node or **DNS server settings** in the tree and click **Retired DC cleanup...**.
2. Fill in the fields (see the table below). Only **DC name** is required.
3. Click **Preview**. DNS is not changed. The bottom of the window shows "Items: N".
4. Review the rows. Tick the rows with the action Remove record or Remove address. Clicking the header of the check box column selects or clears all available rows.
5. Click **Apply selected changes...**.
6. Choose a **new** backup file name. The default is `dc-cleanup-yyyyMMdd-HHmmss.sdns-cleanup.xml`. An existing file is not overwritten: "Choose a new file. Existing cleanup backups are preserved." appears.
7. Confirm "Apply N selected cleanup changes on …? The backup will be saved to …."
8. Wait for the results: each group shows Applied or Failed with the reason. The bottom shows "Cleanup results: N · backup: <path>".
9. Repeat the cleanup on the other DNS servers if they have settings that each server keeps separately (see Limitations).
10. Move the FSMO roles yourself with the command from the Details column.

## Fields and options

**Input fields**

| Field | What to enter |
|---|---|
| DC name | DNS name of the retired controller, preferably full (`dc05.example.com`). A short name also works: then the first label of a name is compared. |
| Controller IP addresses (optional) | Addresses of the retired controller, separated by comma, space or new line. They are used to find A/AAAA, PTR, NS-by-address records and addresses in zone settings. |
| Controller GUID (optional) | GUID of the controller's NTDS Settings object: finds the CNAME `<GUID>._msdcs.<forest>`. |
| AD inventory server (optional) | The controller the wizard reads the list of active forest controllers and FSMO roles from. Empty — the connected server. |

**Table columns**

| Column | Shows |
|---|---|
| (check box) | Available only for rows that can be removed automatically. |
| Zone, Scope | Where the record or setting was found. |
| Type | Record type (`SRV`, `NS`, `A`…), zone setting field (`SecondaryServers` — zone transfer, `NotifyServers` — notification, `MasterServers` — conditional forwarder), FSMO role, or `AD`. |
| Name | Record name or role name. |
| Current | Record data, the whole address list, or the current role owner. |
| Action | Remove record, Remove address, Review manually, Transfer the role, Seize the role, Not verified. |
| Details | Why the row cannot be removed automatically, or the command to move the role. |

**What the wizard looks for**

- NS, SRV, CNAME, DNAME, MX and PTR records whose data points to the controller name.
- A and AAAA records with the controller name or one of its addresses.
- PTR records in reverse zones for the controller addresses, NS records with an address instead of a name.
- CNAME `<GUID>._msdcs` if the GUID is entered.
- Controller addresses in the zone transfer list (if transfers go only to listed servers), in the notify list (if listed servers are notified) and in conditional forwarder addresses.
- All zones of the server are checked, including TrustAnchors, and all zone scopes.

**When a row stays Review manually** (the reason is in Details)

| Reason | What to do |
|---|---|
| This record references a controller still listed in AD. | It is an active controller; do not remove. |
| The same address is registered to an active domain controller. | The address now belongs to another DC; leave the record. |
| The zone is read-only on this server. | Secondary zone or RODC zone: clean it on the primary server. |
| The last configured address must be replaced in zone properties. | The list cannot become empty: enter a new address in the zone or conditional forwarder properties. |
| The address list is inactive or read-only. | For example, a transfer list exists but another transfer mode is selected. Removal is optional. |
| The record identity is ambiguous. | The node has several identical records; remove manually. |

**FSMO roles.** For each role still held by this controller (or by already removed ones) the wizard proposes a working controller and a command: Transfer the role while the controller is still in AD, or Seize the role (with `-Force`) if it is already removed. The wizard does not move roles itself.

## Result and how to verify it

- Each group (a DNS node or the settings of one zone) shows Applied or Failed. After each group the wizard reads the server again and checks that the removal really happened.
- Click **Preview** again: the removed rows disappear.
- Check the records with Search all zones... by the controller name and addresses.
- Removals in AD zones reach the other DNS servers through AD replication.
- The change is written to the change journal on the MMC computer; the rollback file is on the MMC computer at the chosen path.

## Limitations and warnings

- While the controller is listed in AD (it has an NTDS Settings object) or the controller list could not be read, the preview shows an `AD` row Not verified and nothing can be removed. Demote the controller or clean up the AD metadata first.
- The wizard removes records through the DNS server API, not directly in AD. This matters: nodes deleted through ADSI are not noticed by the DNS service, which keeps serving them from memory until the service restarts or the zone is reloaded (`dnscmd /ZoneReload`). If traces were deleted earlier through ADSI and the server still returns them, reload the zone.
- Zone transfer and notify lists of AD zones are kept by each DNS server separately and are not replicated. File-stored conditional forwarders too. Connect to each DNS server and repeat the cleanup for these rows.
- The last NS at the zone root cannot be removed: "Keep at least one apex NS…" appears. Add the correct NS first.
- An address list in zone settings cannot become empty.
- The wizard does not change master server addresses of secondary zones: fix them in the zone properties.
- If something changed between the preview and the apply, "Selected changes no longer match. Preview again." or "The DNS node changed. Preview again." appears.
- The rollback file keeps records and transfer, NOTIFY and forwarder settings. It does not replace a zone or AD backup and does not contain record permissions (ACL).
- For traces of the controller in AD itself (server objects, replication connections, DFSR members) use the separate command AD leftovers cleanup....
- Try the wizard on a test zone with artificial records first.

## See also

- [Rolling back a cleanup from its backup](10-dc-cleanup-rollback.md)
- [Search all zones](../10-zones/12-search.md)
- [Zone properties: Zone Transfers](../10-zones/03-05-zone-transfers.md)
- [Zone properties: Name Servers](../10-zones/03-04-name-servers.md)
- [Forwarders and conditional forwarders](02-forwarders.md)
- [AD zone replication across controllers](../30-replication/03-ad-replication.md)
- [Zone backup](../10-zones/10-backup.md)
