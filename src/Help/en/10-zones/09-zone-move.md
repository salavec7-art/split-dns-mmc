<!-- topic-id: zone-move -->
# Moving a zone between AD partitions

**Where to open:** **Zone properties...** → **Storage** → **Change zone type or storage...** → choose between **Domain** and **Forest** storage → the **Move zone...** button in the **Verify AD zone move** window  
**Window:** `ZoneMoveDialog`

## Purpose

The **Verify AD zone move** window accompanies a zone move between the `DomainDnsZones` and `ForestDnsZones` partitions. Before the move it shows the zone state on all DNS servers; after the move it shows whether the zone reached each server and whether the records match. From the window you can start AD replication and fix remaining record differences.

## When to use

- The zone must become available to the DNS servers of the whole forest (Domain → Forest) or, conversely, be limited to the domain (Forest → Domain).
- After a move the zone disappeared or differs on some servers and you need to find the cause.

## Steps

1. Open **Zone properties...** → **Storage** → **Change zone type or storage...** and choose the new storage: **Domain** (DNS servers of the domain) or **Forest** (DNS servers of the forest).
2. The window "Verify AD zone move · <zone>" opens. The source and target partitions are shown at the top. On the **Before move** tab the snap-in queries the connected controller and all servers from the zone NS records (4 at a time).
3. Review the table. Rows with **Move conflicts found**, **Zone not loaded** or non-empty **In-progress objects** must be resolved before the move.
4. When all servers are read, **Move zone...** becomes available. Click it and confirm the warning. The move is performed once per opening of the window.
5. After the move, the **After move** tab opens. For each server it shows the move state and a record comparison with the source server (**Reference**).
6. If a server shows **Awaiting AD or DNS**, wait and click **Check again**, or select the server in the **Select** column and click **Replicate AD to selected NS...**.
7. Select a server in the table to see record differences in the lower panel. If there are records with **Missing on NS**, **TTL differs** or **Data differs**, click **Fix remaining differences...**, select the records in the "Repair DNS records · <zone>" window and click **Apply selected records**.
8. Click **Check again** and make sure all servers show **Zone copy verified** and **Match**.

## Fields and options

**Server table**

| Column | Contents |
|---|---|
| Server | DNS server: the connected controller and the servers from the zone NS records. |
| DNS partition | The partition the DNS service loaded the zone from, or **Zone not loaded**. |
| Zone objects in AD | Partitions where a zone object was found. Two or more entries indicate a duplicate. |
| Move replication | Per-server result, see below. |
| In-progress objects | Temporary move objects left in AD. |
| Details | Explanations and errors. |
| Select | (After move) check box for AD replication to this server. Disabled if replication to the server is not possible. |
| Records | (After move) **Reference**, **Match**, **Different**, **Zone not loaded**, **Source records not verified**. |
| AD replication result | (After move) **Completed** or **Failed · …**. |

**Move states**

| State | Meaning |
|---|---|
| Zone copy verified | The zone is loaded from the target partition; there is one zone object with the same GUID. |
| Awaiting AD or DNS | The target partition has not received the zone yet, or the DNS service has not reloaded it. |
| Target partition not hosted | The server does not host the target partition (for example, a server of another domain when moving to Domain). |
| Move conflicts found | There are `..InProgress-*` objects or the zone object exists in several partitions. |
| Zone object GUID differs | The server has another zone object with the same name. |
| Source zone copy not verified | The zone could not be confirmed on the connected server. |
| Outside AD replication | The server is not a controller hosting this partition (for example, an external secondary server). |
| Not verified | The server could not be queried; see **Details**. |

**Lower difference panel** (after move): **Scope**, **Name**, **Type**, **Status** (**Missing on NS**, **Only on NS**, **TTL differs**, **Data differs**), **Source TTL**, **NS TTL**, **Source data**, **NS data**.

## Result and how to verify it

- The zone is stored in the new partition, all servers show **Zone copy verified**, records show **Match**.
- Check outside the snap-in: `Get-DnsServerZone <zone> -ComputerName <DC> | Select ZoneName, ReplicationScope, DirectoryPartitionName` on several controllers.

## Limitations and warnings

- The window opens only for an AD zone moved between **Domain** and **Forest** storage. Moves to and from **Legacy** (domain controllers) storage and changes to file storage are not verified by this window.
- **Replicate AD to selected NS...** replicates the **entire** shared AD partition (`DomainDnsZones` or `ForestDnsZones`), not just one zone. The snap-in asks: "Replicate the entire shared AD partition from … to …?".
- A replication target must be in the zone NS records, host the target partition and answer DNS queries.
- **Fix remaining differences...** is available only if the server shows **Zone copy verified** and the zone there is a writable primary. **Only on NS** records are not deleted; review them manually.
- SOA is ignored when comparing AD zones. For reverse zones only the default scope is compared.
- If the move fails, the status line shows "Move reported an error: … The table shows the current state." The move cannot be retried in the same window: close it and check the zone properties.
- The move affects all DNS servers that used to receive the zone from the old partition. Servers that do not host the new partition lose the zone.

## See also

- [Zone properties: Type and storage](03-02-type-storage.md)
- [AD zone replication across controllers](../30-replication/03-ad-replication.md)
- [Check zone on NS servers](../30-replication/01-zone-on-ns.md)
- [Comparing records between servers](../30-replication/02-compare-records.md)
- [Statuses and colours](../00-start/07-status-guide.md)
