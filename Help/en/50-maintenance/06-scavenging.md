<!-- topic-id: scavenging -->
# Aging, scavenging and scavenging preview

**Where to open:** tree → server node or DNS server settings → Actions ▾ → Preview scavenging...; settings — rows Automatic scavenging and Scavenging interval (hours) in DNS server settings  

## Purpose

Scavenging deletes dynamic records that have not been refreshed for a long time. It works only in zones with aging enabled, and only for records that have a timestamp. Static records (no timestamp) are not deleted.

The snap-in adds a **preview** to the standard tools: the list of records scavenging would delete now. Enabling automatic scavenging, changing its interval or starting scavenging manually is possible only from this preview, after you have seen the list.

## When to use

- Before enabling automatic scavenging on a server for the first time.
- Before starting scavenging manually.
- Regularly, to see which hosts stopped refreshing their records.

Typical sequence:

1. Enable aging on the zones (zone properties, Aging tab), for example 7 days no-refresh + 7 days refresh. Do not enable scavenging yet.
2. Wait at least the sum of both intervals (14 days in the example). Before that the timestamps have not been refreshed yet: the preview shows almost all records, and that means nothing.
3. Open Preview scavenging... and go through the list.
4. Enable automatic scavenging on **one** DNS server for each AD zone.

## Steps

### View the candidates

1. Select the server node or **DNS server settings** in the tree.
2. Click **Preview scavenging...**.
3. Wait for the list. The bottom of the window shows "Items: N". Records are sorted by zone, subnet and name.

### Start scavenging manually

1. In the preview window click **Start scavenging...**. The button is available only if all zones were checked (no Not verified rows).
2. Confirm "Start a server-wide scavenging pass? Windows DNS re-evaluates eligibility when it runs."
3. The snap-in builds the list again and compares it with the one shown. If it changed, "Scavenging candidates changed or the scan was incomplete. Preview again." appears: close the window and open the preview again.
4. If the list matches, scavenging starts on the server (`Start-DnsServerScavenging`). The bottom of the window shows "Completed".

### Enable automatic scavenging or change the interval

1. Open **DNS server settings**, select the **Automatic scavenging** row (or **Scavenging interval (hours)**) and click **Edit**.
2. Choose True (or enter the interval in hours) and click OK.
3. The preview window opens. Check the list and click **Apply scavenging setting...**.
4. Confirm "Apply the scavenging setting? The DNS server can remove eligible records during a scheduled pass." As with a manual start, the list is built again before applying and must match the one shown.

Turning automatic scavenging off (False) is applied right after the usual confirmation, without a preview.

## Fields and options

**Preview columns**

| Column | Shows |
|---|---|
| Zone | The zone of the candidate. |
| Scope | The zone scope (the zone name for the default scope). Zone scopes are checked too. |
| Subnet | Subnet for grouping: /24 for A and for PTR in in-addr.arpa zones, /64 for AAAA; empty for other types. |
| Name, Type | Record name and type. |
| Status | Scavenging candidate, or Not verified (the zone could not be read; the reason is in Details). |
| Details | Record data or the error text. |
| Timestamp | The record timestamp. |

**Which records are listed**

- The zone is primary, not auto-created, not read-only, not paused and not shut down.
- Aging is enabled in the zone, and the time when the zone becomes available for scavenging (AvailForScavengeTime) has passed.
- If the zone has a list of servers allowed to scavenge, the address of the connected server is in it. Otherwise the zone is skipped.
- The record timestamp is older than "now" minus (no-refresh + refresh).
- SOA, NS, WINS, WINSR and static records are not included.

**Rows in DNS server settings**

| Row | Meaning | Recommendation |
|---|---|---|
| Automatic scavenging | Periodic deletion of stale records in zones with aging. | Enable on one DNS server per AD zone, after aging is enabled and the preview has been checked. |
| Scavenging interval (hours) | How often automatic scavenging runs. | 168 hours (7 days, Windows default). Allowed 1–8760. |

## Result and how to verify it

- After a manual start, open the preview again: deleted records disappear from the list. Windows DNS checks each record again during scavenging, so fewer records may be deleted than shown.
- After enabling automatic scavenging, the Automatic scavenging row shows True.
- Deletions in an AD zone replicate to the other controllers.
- Starting scavenging and changing its settings are written to the change journal on the MMC computer. The journal does not contain the records scavenging deleted and cannot roll them back: back up the zone before the first run.

## Limitations and warnings

- A manual start affects **all** zones of the server with aging, not only the preview rows.
- The no-refresh interval means the timestamp does not change for up to 7 days (in the example), even if the host refreshes daily. A fresh timestamp in the first days proves nothing.
- Check that records that must stay are really being refreshed:
  - Linux clients with SSSD (for example, point-of-sale computers) — check that their dynamic update succeeds and the timestamp moves;
  - DHCP records are refreshed only when the lease is renewed (about halfway through the lease). With a 90-day lease and 7 + 7 aging, scavenging deletes records of live clients;
  - the domain controller address records at the zone root are refreshed by Netlogon — they are not garbage.
- Enable automatic scavenging on only one DNS server per AD zone: then the preview on that server shows everything that will be deleted.
- The preview uses the clock of the MMC computer (UTC). A badly wrong clock gives an inaccurate list.
- Aging cannot be enabled on a zone here: do it in the zone properties.

## See also

- [Zone properties: Aging](../10-zones/03-07-aging.md)
- [DNS server settings](01-server-settings.md)
- [Zone backup](../10-zones/10-backup.md)
- [Audit check reference](../40-audit/03-checks.md)
