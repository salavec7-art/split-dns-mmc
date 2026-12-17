<!-- topic-id: search -->
# Search all zones

**Where to open:** server node or **DNS server settings** → **Search all zones...**  

## Purpose

Finds every place on the connected DNS server where a given DNS name or IP address appears: records in all zones and scopes, and the zone transfer, NOTIFY and master server lists. The window only shows results and changes nothing.

## When to use

- Before retiring a server or changing its address: where is it still referenced.
- To find which zones and Split DNS scopes contain a record for a name.
- To find what points to an address (A/AAAA) or a name (CNAME, MX, SRV, NS, PTR).

## Steps

1. Select the server node or **DNS server settings** and click **Search all zones...**.
2. In **DNS name or IP address**, enter one or more values separated by spaces, commas or semicolons, for example `dc01.example.com 192.0.2.101`.
3. Click **Apply** and wait for the result table. The bottom line shows "Items: N".

## Fields and options

| Column | Contents |
|---|---|
| Zone | The zone where the match was found. |
| Scope | The zone scope. Empty for zone settings. |
| Name | Full owner name of the record, or the zone name for settings. |
| Type | Record type (A, AAAA, PTR, CNAME, DNAME, SRV, NS, MX) or zone setting list: `SecondaryServers` (zone transfers), `NotifyServers` (notifications), `MasterServers` (masters); **Not verified** on a read error. |
| Details | Record value, server list or error text. |

**How matching works**

- The match is exact and case-insensitive; a trailing dot in names does not matter.
- The record value, the full owner name and the owner name as stored in the zone are compared. So the short name `dc01` finds records with this owner, but not records that point to `dc01.example.com`.
- Primary and secondary zones and `TrustAnchors` are searched. Custom scopes are searched only in primary forward zones. Auto-created zones are skipped.

## Result and how to verify it

A result table. You can check each row by opening the zone and scope in the tree. **Not verified** rows mean the zone or scope could not be read: the result for it is incomplete.

## Limitations and warnings

- Only the connected server is searched. Connect to other servers separately.
- TXT, NAPTR and other record types are not searched. Substrings or masks (`dc*`) are not supported.
- Forwarders and conditional forwarders are not searched. They, together with masters of secondary zones and transfer lists, are covered by the **Replace address or name...** wizard.
- In the Russian UI the `NotifyServers` type may be shown as «Только указанные серверы», while `SecondaryServers` and `MasterServers` are not translated.
- On servers with large AD zones the search takes noticeable time.

**Replacing what was found.** To replace an address or name everywhere, use **Replace address or name...** (on the server node, zone list or zone page). It has **IP address** and **Host name (FQDN)** modes, **Old** and **New** fields; **Find** lists the places, **Replace selected...** changes the selected ones. The wizard changes A/AAAA records in all zones and scopes of primary zones, forwarders, conditional forwarders, masters of secondary and stub zones, transfer and NOTIFY lists, and in name mode the targets of CNAME, MX, SRV, NS, PTR and DNAME records. PTR records of the old address are only listed for review: create the PTR of the new address manually. Each change is written to the change journal.

## See also

- [Records: create, edit, delete](04-records.md)
- [A and PTR records: creation and consistency](06-a-ptr.md)
- [Cleanup after a retired domain controller](../50-maintenance/09-dc-cleanup.md)
- [DNS server overview](../30-replication/04-server-overview.md)
