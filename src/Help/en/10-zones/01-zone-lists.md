<!-- topic-id: zone-lists -->
# Forward and reverse lookup zones

**Where to open:** MMC tree → connected DNS server → **Forward Lookup Zones** / **Reverse Lookup Zones**  
**Window:** `DnsBrowser`

## Purpose

The lists show all zones of the connected DNS server: one list for forward lookup zones, the other for reverse lookup zones (`*.in-addr.arpa`, `*.ip6.arpa`). From a list you open a zone, its properties and the zone commands.

## When to use

- Find a zone and check its type and storage.
- See which zones have Split DNS configured.
- Open a zone or its properties, add or delete a zone, back it up.

## Steps

1. In the MMC tree, expand the connected server.
2. Select **Forward Lookup Zones** or **Reverse Lookup Zones**. The zone list appears in the centre table.
3. Filter the list if needed (see below).
4. Double-click a zone row to open its node. Non-authoritative zones (conditional forwarders) have no node; double-clicking them does nothing.
5. Commands for the selected zone are in the **Actions** pane and in the row context menu.

## Fields and options

**Table columns**

| Column | Shows |
|---|---|
| Zone | Zone name. |
| Type | Primary, Secondary, Stub, Forwarder (conditional forwarder). |
| AD integrated | Whether the zone is stored in Active Directory. |
| Split DNS | **Configured** — an enabled ALLOW policy points to a custom scope; **Scopes only** — scopes exist but no enabled policy uses them; **Default only**; **Scopes not supported** (usually reverse zones); **Not verified** — scopes could not be read. Empty for non-authoritative zones. |
| Authoritative | True for primary and secondary zones. Only these zones get a tree node. |

Zones with **Configured** are listed first; in the tree they are highlighted and marked `[Split DNS]`.

**Filters above the table**

| Control | Effect |
|---|---|
| **Search current list** box | Case-insensitive substring match on the zone name. |
| **All types** | Keeps one zone type. The list is built from the current zones. |
| **All storage** | **AD integrated** or **File-backed**. |
| **Clear** | Clears the search and filters. |

The status bar shows "Items: N", or "Items: N of M" while a filter is active.

**Zone node in the tree**

Under an authoritative zone: **Zone Scopes** (not for reverse zones), **Client networks** and **Names in custom scopes** (when the zone has scopes), **Zone query policies**, **Check zone on NS servers**. Child zones hosted on the same server are nested under the parent and get a **Records and policies** node. Dotted names inside a zone (for example `_tcp`, `_msdcs`) appear as folders.

**Zone commands**

**Add DNS zone...** (on the server node and Forward Lookup Zones), **Delete DNS zone...**, **Zone properties...**, **Add DNS delegation...**, **Back up zone...**, **Load backup...**, and also **DNS server audit...**, **DNSSEC...**, **Zone transfer policies...**, **Change journal...**, **Replace address or name...**.

## Result and how to verify it

The number of zones and their types should match the DNS console (`dnsmgmt.msc`) or `Get-DnsServerZone -ComputerName <server>`. **Refresh** in the node context menu reads the list from the server again.

## Limitations and warnings

- The list comes from the connected server. AD zones that this server has not loaded yet are not shown.
- Auto-created reverse zones (`0.in-addr.arpa`, `127.in-addr.arpa`, `255.in-addr.arpa`) are listed too.
- The `TrustAnchors` zone (DNSSEC trust anchors) is listed, but delete, properties, delegation and backup are not available for it.
- **Add DNS zone...** creates forward lookup zones only. The snap-in cannot create a reverse lookup zone.

## See also

- [Adding and deleting a zone](02-zone-add-delete.md)
- [Zone properties](03-zone-properties.md)
- [Records: create, edit, delete](04-records.md)
- [Search all zones](12-search.md)
- [Statuses and colours](../00-start/07-status-guide.md)
- [Snap-in window and navigation](../00-start/06-ui-overview.md)
