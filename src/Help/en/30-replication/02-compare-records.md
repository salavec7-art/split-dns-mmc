<!-- topic-id: compare-records -->
# Comparing records between servers

**Where to open:** zone → "Check zone on NS servers" → NS row → "Compare records..." (or double-click the "Different" cell in the "Records" column). For client networks: the same page → "Check client networks...".  
**Window:** `ReplicationDetailsDialog`

## Purpose

The "Compare DNS records" window shows, row by row, how the zone copy on the connected server (the source) differs from the copy on the selected NS. All zone scopes are compared: the default scope and custom scopes. From the same window you can review the record changes and apply them to the NS.

The "Compare client networks" window shows whether the client subnets referenced by the zone policies match, and lets you copy them to the NS.

## When to use

- In "Check zone on NS servers" an NS shows "Different" in the "Records" or "Client networks" column.
- You need to know exactly which records have not yet reached the NS after a change or replication.
- Two file primary copies have drifted apart and one must be aligned with the other.

## Steps

**Records**

1. On the "Check zone on NS servers" page select the NS row and click "Compare records...".
2. The window header shows the zone and source server → NS. Below it is the summary: "Records: … · Split DNS: … · zone policies: …".
3. "Only differences" is checked by default. Clear it to also see matching records.
4. Type part of a name, type or data into "Search" to narrow the list.
5. To apply changes to the NS, click "Review record changes...". The change review window opens. Check the list and confirm only the rows you need.
6. After applying, the window reads both copies again. The differences should disappear.

**Client networks**

1. On the "Check zone on NS servers" page select the NS row and click "Check client networks...".
2. Select rows with the status "Missing on NS" or "Different". You can select several.
3. Click "Copy / resolve selected...".
4. For each network the snap-in shows a preview and asks:
   - for a missing network — "Create on NS";
   - for a different network — "Replace with source" or "Keep current".
5. The status column shows the result for each network: copied, kept or failed.

## Fields and options

**"Compare DNS records" window**

| Column | Meaning |
|---|---|
| Scope | Zone scope. "Default" is the default scope. |
| Name, Type | Record name relative to the zone, and its type. |
| Status | "Match"; "TTL differs" — same data, different TTL; "Data differs"; "Missing on NS" — the record exists only on the source; "Only on NS" — the record exists only on the NS; "Missing scope on NS" — the NS has no such zone scope; "Scope only on NS". |
| Source TTL, NS TTL | Record TTL on each server. |
| Source data, NS data | Record data on each server. |

Bottom line: "Shown: N · Matching: M".

**"Compare client networks" window**

| Column | Meaning |
|---|---|
| Network | Client subnet name. |
| Status | "Match"; "Missing on NS"; "Different" — the CIDRs differ; `Missing on source` — the network exists only on the NS (this value is not translated yet). |
| Source CIDRs, NS CIDRs | Subnet ranges on the source and on the NS. |
| Source policies, NS policies | Policies that refer to this network on each server. |

## Result and how to verify it

- After "Review record changes..." or copying networks the window reads the data again. With "Only differences" checked, an empty list means: no differences.
- Return to the "Check zone on NS servers" page and click "Refresh". The "Records" or "Client networks" column should show "Match".

## Limitations and warnings

- If both copies are AD-integrated, the SOA record is not compared: each domain controller has its own serial. The window says so in the summary line.
- Records are compared by name, type, data and TTL. The timestamp (aging) is not compared.
- For copies in the same AD partition it is better to replicate the partition than to edit records by hand: a manual edit on the second domain controller creates one more change in AD. See [AD zone replication across controllers](03-ad-replication.md).
- Records of a secondary zone on the NS are not edited directly: run "Start full transfer...".
- In the client network window some column headers (Source CIDRs, NS CIDRs, Source policies, NS policies) are shown in English in the Russian interface.
- Only networks that exist on the source are copied. The snap-in does not delete a network with the status `Missing on source` from the NS.
- If the NS is unreachable, the window shows the error `Could not compare records.` with the reason.

## See also

- [Check zone on NS servers](01-zone-on-ns.md)
- [Split-brain zones and stale copies](05-split-brain.md)
- [Client networks](../20-split/04-client-networks.md)
- [Zone Scopes](../20-split/03-zone-scopes.md)
- [Copying Split DNS to other NS](../20-split/09-ns-sync.md)
