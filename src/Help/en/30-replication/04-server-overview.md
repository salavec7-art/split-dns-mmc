<!-- topic-id: server-overview -->
# DNS server overview

**Where to open:** DNS server node or "DNS server settings" node → "DNS server overview..." (MMC Actions pane, "Actions ▾" menu or context menu).  

## Purpose

The overview collects into one table all zones of the connected server, of all domain controllers of the forest, and of any additional servers you list. For each zone copy you see: type, status, SOA serial, expiry (Expire), zone transfer settings and number of policies. For each server there is a totals row: total policies, client networks and conditional forwarders.

From this data the snap-in looks for typical differences between copies (for example two independent primary copies of one zone, or a secondary zone that lags behind its master) and lists them on a separate tab.

The overview only reads data. It changes nothing.

## When to use

- You want to see at a glance which zones are loaded where and whether they are set up the same on all domain controllers.
- You suspect a "split-brain" zone or a stale secondary copy.
- Before retiring a domain controller or moving a zone: check where other copies exist.
- Check that the transfer settings of an AD zone are the same on all domain controllers. These settings are stored on each server and are not replicated through AD.

## Steps

1. Select the DNS server node or "DNS server settings" and click "DNS server overview...".
2. In the "Additional DNS servers (optional)" field list servers that are not domain controllers: secondary servers, DMZ servers, servers of another forest. One per line, or separated by commas or spaces. The field can stay empty.
3. Click "OK". The snap-in queries one server after another. In a large forest this can take several minutes.
4. Open the "Audit findings" tab. Findings are sorted: "Critical" first, then "Warning", then "Review".
5. On the "Server inventory" tab find the zone you need and compare the rows of the different servers.
6. Click "Close".

The status line shows: "N findings · M inventory rows".

## Fields and options

**"Server inventory" tab**

| Column | Meaning |
|---|---|
| Zone | Zone name. Empty in the server totals row. |
| Server | DNS server. |
| Type | "AD primary", "File primary", "Secondary", "Stub", "Forwarder". |
| Status | "Running", "Paused", "Stopped", "No SOA in answer", "Zone not loaded" (other servers have the zone, this one does not), "Not verified". For the totals row — "Server totals". |
| Serial | SOA serial of this copy. |
| Expire | Expiry from the SOA, seconds. |
| Zone transfer | "No transfer", "Any server", "Name servers", "Listed servers". |
| Transfer to | Server list for the "Listed servers" mode. |
| Policies | Number of zone policies; in the totals row — all policies of the server. |
| Client networks, Conditional forwarders | Only in the server totals row. |
| Details | Error text if the copy could not be read. |

**"Audit findings" tab**

| Finding | Severity | Meaning and what to do |
|---|---|---|
| Multiple independent primary copies | Critical | The zone has more than one primary copy, and they are not tied together by one AD partition (different partitions or a file copy among them). The copies change independently and drift apart. Keep one primary copy; delete the others or make them secondary. See [Split-brain zones](05-split-brain.md). |
| Secondary zone is paused or stopped | Critical | The secondary copy does not answer and is not updated. Resume the zone and find out why it was stopped. |
| No successful zone transfer recorded | Critical | Since the service started the secondary zone has never received data, and the SOA check has not succeeded either. Check the masters, transfer permission on the master, and TCP 53. |
| Link-local IPv6 master | Warning | The master of the secondary zone is an fe80:: address. Such an address changes and works only in one segment. Use a stable address. |
| Secondary serial is ahead of master | Warning | The secondary copy is "newer" than the master. Usually the master was restored from an old copy or its serial was lowered. Raise the master serial above the secondary and start a full transfer. |
| Secondary serial differs from master | Warning | The secondary copy lags behind. Check zone transfer; if needed, "Start full transfer...". |
| Zone transfer settings differ between domain controllers | Warning if one copy allows transfer to any server; otherwise Check | Make transfer and notification settings the same on all domain controllers. |
| Zone missing on some domain controllers | Check | The zone exists on some domain controllers and is missing on others. This is normal for zones in a domain partition or a custom partition. Otherwise check the zone partition and replication. |
| Domain controller discovery failed | Check | The snap-in could not read the list of forest domain controllers. The overview contains only the connected and additional servers. |
| Server inventory could not be read | Check | The server is not reachable over WinRM, Kerberos is not available, or rights are missing. The other servers were checked. |

## Result and how to verify it

- No findings — the copies are consistent by the checked attributes.
- After a fix run "DNS server overview..." again. The finding should disappear.
- Matching serials do not prove matching records. For a record-by-record comparison use [Check zone on NS servers](01-zone-on-ns.md).

## Limitations and warnings

- Servers are queried over WinRM (CIM) with Kerberos authentication. A server with WinRM closed or without rights is "Not verified". It is not an error of that server: the network between sites is often closed on purpose.
- Serials of a secondary zone and its master are compared only if the master is in the overview too (a domain controller or an additional server).
- "Zone missing on some domain controllers" compares with all domain controllers of the forest. For zones in a domain partition in a multi-domain forest this finding is expected.
- The overview does not compare the contents of records, policies and client networks — only their counts.

## See also

- [Split-brain zones and stale copies](05-split-brain.md)
- [Check zone on NS servers](01-zone-on-ns.md)
- [Zone properties: Zone Transfers](../10-zones/03-05-zone-transfers.md)
- [DNS server audit: running and options](../40-audit/01-run.md)
- [Cleanup after a retired domain controller](../50-maintenance/09-dc-cleanup.md)
