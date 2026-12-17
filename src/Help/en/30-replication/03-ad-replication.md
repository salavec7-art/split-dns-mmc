<!-- topic-id: ad-replication -->
# AD zone replication across controllers

**Where to open:** zone → "Check zone on NS servers" → "Replicate AD to selected NS...". For one NS: select the row → "Replicate AD partition...".  
**Window:** `AdBatchDialog`

## Purpose

The command requests immediate replication of the AD partition that holds the zone, from the connected server to the selected domain controllers from the NS records. Before and after replication the snap-in compares the records and shows which differences disappeared and which remain.

Replication is requested the same way as "Replicate now" in AD Sites and Services (DsReplicaSync), with Kerberos. The whole partition is replicated (for example DomainDnsZones or ForestDnsZones), not one zone.

## When to use

- You changed records on one domain controller and do not want to wait for the normal inter-site replication interval.
- In "Check zone on NS servers" domain controllers with the same AD zone show "Different" in the "Records" column.
- After repairing or restoring a domain controller you need to align the DNS data quickly.

## Steps

1. Open "Check zone on NS servers" for the AD zone on the domain controller that has the correct data.
2. Click "Replicate AD to selected NS...". The command is available if at least one NS stores the zone in the same AD partition.
3. In the window check the domain controllers. The row you selected before is already checked.
4. Click "Replicate selected" and confirm the question "Replicate the entire shared AD partition from … to …?".
5. Watch the table. For each server the snap-in:
   1. compares the records before replication;
   2. requests replication ("Replicating...", then "Completed" or "Error");
   3. compares the records after, up to three times with a 2-second pause, until the differences are gone.
6. If differences remain, click "Fix remaining differences...". The record change review opens for these servers; after applying, the snap-in compares again.
7. Click "Close". The window cannot be closed while an operation is running.

For a single NS you do not need the window: select the row and click "Replicate AD partition...". The snap-in asks for confirmation and reloads the page after the request.

## Fields and options

| Element | Meaning |
|---|---|
| Header | Source server and zone. |
| Server list | Domain controllers from the NS records that store the zone in the same AD partition. |
| Server | Target domain controller. |
| Replication | Request state: "Replicating...", "Completed", "Error". |
| Resolved differences | How many differences existed before replication and disappeared after it. |
| Remaining differences | How many differences remain. "Not verified" — the comparison failed. |
| Box below the table | Details for the selected server: error text and the list of remaining differences. |

## Result and how to verify it

- "Remaining differences" = 0 means the records on the target match the source.
- Close the window and click "Refresh" on the "Check zone on NS servers" page. These NS should show "Match" in the "Records" column.
- If differences remain after "Completed", the DNS service on the target may not have re-read the zone from AD yet. Wait a minute and refresh the page.

## Limitations and warnings

- The whole AD partition is replicated, not one zone. On large partitions and slow links this loads the network.
- It works only if both copies are primary, AD-integrated and in the same partition. Before starting, the snap-in checks the partition again. If it changed, the message "The AD partition changed or does not match. Refresh before starting replication." appears — refresh the page.
- Source and target must be different domain controllers.
- You need rights to replicate the partition (usually domain administrators) and network access to the target domain controller (RPC). If the network between sites is closed, the result is "Error".
- Query resolution policies, client networks and recursion scopes are not replicated through AD. Zone scopes of an AD zone are replicated with the zone. Align policies with "Repair Split DNS on NS...".
- The request copies changes from the source to the target. If the same record was later changed on the target, AD keeps the later change. Fix such differences with "Fix remaining differences...".
- An RODC receives data in one direction only; records cannot be changed on it.

## See also

- [Check zone on NS servers](01-zone-on-ns.md)
- [Comparing records between servers](02-compare-records.md)
- [Split-brain zones and stale copies](05-split-brain.md)
- [Moving a zone between AD partitions](../10-zones/09-zone-move.md)
- [Remote operations: WinRM and Kerberos](../90-reference/03-remoting.md)
