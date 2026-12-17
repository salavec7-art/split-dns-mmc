<!-- topic-id: zone-properties-storage -->
# Zone properties: Type and storage

**Where to open:** Zone properties... → Type and storage (**Storage** tab)  
**Window:** `ZonePropertiesDialog`

## Purpose

The tab changes the zone type or where the zone is stored: a file, the domain AD partition, the forest AD partition, the legacy AD store in the domain partition, or a secondary zone.

## When to use

- Move a file-backed zone into AD so that it replicates with AD.
- Move an AD zone between DomainDnsZones and ForestDnsZones.
- Turn a secondary or stub zone into a primary zone (for example when the master is retired).
- Turn a primary or stub zone into a secondary zone.

## Steps

1. Open **Zone properties...** → **Storage** tab.
2. In **New zone type or AD scope**, choose the destination.
3. For **File** and **Secondary**, check **Zone file**.
4. For **Secondary**, enter **Master server IP addresses**.
5. Click **Change zone type or storage...**.
6. Read the warning and confirm. The change runs immediately and the properties window closes.

When an AD zone moves between the domain and forest partitions, the **Verify AD zone move** window opens instead of a simple question (see [Moving a zone between AD partitions](09-zone-move.md)).

## Fields and options

| Field | Description |
|---|---|
| New zone type or AD scope | **File** (primary, file-backed); **Domain** (DomainDnsZones); **Forest** (ForestDnsZones); **Legacy** (`CN=MicrosoftDNS,CN=System` container of the domain partition); **Secondary** (primary and stub zones only). |
| Zone file | File name; defaults to the current file or `<zone>.dns`. Must end in `.dns`, no path. |
| Master server IP addresses | Required to convert to a secondary zone. IP addresses only. |

**What the command does**

| Source zone | Destination | Action on the server |
|---|---|---|
| Secondary or stub | File or AD scope | The zone becomes primary (`ConvertTo-DnsServerPrimaryZone`). |
| Primary | AD scope | The replication scope changes (`Set-DnsServerPrimaryZone -ReplicationScope`). |
| Primary | File | The zone file is set (`Set-DnsServerPrimaryZone -ZoneFile`). |
| Primary or stub | Secondary | The zone becomes secondary with the given masters (`ConvertTo-DnsServerSecondaryZone`). |

## Result and how to verify it

- Reopen the properties and check **Type**, **Zone file** and **AD partition** on the **General** tab.
- After moving to AD or changing the partition, check the zone on the other DNS servers: [Check zone on NS servers](../30-replication/01-zone-on-ns.md), [AD zone replication across controllers](../30-replication/03-ad-replication.md).

## Limitations and warnings

- Changing type and storage changes which servers get the zone and from where. [Back up the zone](10-backup.md) first.
- **File zone → AD.** If another domain controller has a file-backed secondary (or primary) zone with the same name, it keeps serving that copy instead of the AD zone. On each such server delete the file copy, restart the DNS service, and confirm that the AD zone is loaded and the records match.
- **File zone → AD.** Zone transfer and NOTIFY settings stay only on the connected server. For an AD zone they are stored on each DNS server separately.
- **Moving between AD partitions** can leave `..InProgress-*` objects in AD. Check AD replication and the zone partition on all DNS servers. Moves between Domain and Forest are verified in a separate window; moves to or from Legacy are not.
- **AD primary → File.** The snap-in only sets the file name (`Set-DnsServerPrimaryZone -ZoneFile`). Afterwards check on **General** that **AD partition** is empty. If the zone is still in AD, convert it with the standard DNS console.
- **AD primary → Secondary.** Check beforehand how this affects the other domain controllers that load the zone from AD.
- A secondary zone is not offered conversion to secondary. Conditional forwarders have no such tab; their storage is changed on the conditional forwarders page.
- If the AD partition of the zone changed after the window was opened, the command refuses: "The zone AD partition changed. Reopen the zone properties before moving the zone.".

## See also

- [Moving a zone between AD partitions](09-zone-move.md)
- [Zone properties: General](03-01-general.md)
- [Zone properties: Zone Transfers](03-05-zone-transfers.md)
- [AD zone replication across controllers](../30-replication/03-ad-replication.md)
- [Split-brain zones and stale copies: finding and fixing](../30-replication/05-split-brain.md)
