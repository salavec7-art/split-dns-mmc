<!-- topic-id: zone-on-ns -->
# Check zone on NS servers

**Where to open:** MMC tree → "Forward Lookup Zones" or "Reverse Lookup Zones" → zone → node "Check zone on NS servers". For a zone with Split DNS configured, the command "Check Split DNS on NS..." (zone node or zone row in the list) opens the same page.  

## Purpose

The page compares the copy of the zone on the connected server with the copies on the other NS servers of the zone. The server list comes from the NS records at the zone apex (in all its scopes). For each server the snap-in shows the zone type, the Split DNS state, whether records, zone policies and client networks match, and the SOA serial.

The connected server is the first row and the reference for the comparison. The snap-in connects to the other NS servers over CIM through WinRM with Kerberos authentication: as the current Windows user or as the account of the current connection. The line above the table shows who runs the queries: "Queries to NS via Kerberos: …".

## When to use

- After changing records, zone scopes or policies: make sure the change reached all NS.
- Clients in different places get different answers for the same name.
- Before repairing Split DNS on NS: see which servers lack scopes, policies or networks.
- You need to start AD partition replication or a full zone transfer to a specific NS.

## Steps

1. In the MMC tree expand the zone and select the node "Check zone on NS servers". The snap-in queries all NS; an unreachable server can take up to 15 seconds.
2. Read the status line at the bottom: "NS: N · matched: … · different: … · not verified: …".
3. For a row with "Different" or "NS replicating" in the "Records" column, double-click that cell or click "Compare records...". The [record comparison](02-compare-records.md) opens.
4. If the "Policies" column shows "Different", double-click that cell: the comparison and repair of the zone policies on this NS opens.
5. If the "Client networks" column shows "Missing on NS" or "Different", click "Check client networks...". In the window select the networks and click "Copy / resolve selected...".
6. To update a copy, select the NS row and click the update command. Its name depends on the row:
   - "Replicate AD partition..." — both copies are stored in the same AD partition;
   - "Start full transfer..." — the zone on the selected server is secondary (or the zone on the connected server itself is secondary, first row);
   - "Update replica..." — the command is disabled: the snap-in knows no safe update method for this pair of copies.
7. Confirm. After the request the page reloads. The DNS service needs time to load the changes; click "Refresh" if needed.
8. To replicate AD to several NS at once, click "Replicate AD to selected NS...". See [AD zone replication across controllers](03-ad-replication.md).

The commands are available in the MMC Actions pane, in the "Actions ▾" menu and in the row context menu. The same places offer "Repair Split DNS on NS...", "Copy all missing networks to NS...", "Rename scope on servers..." and "Status guide...".

## Fields and options

| Column | Values and meaning |
|---|---|
| Server | NS name from the NS record. The first row is the connected server. |
| Zone type | "AD primary", "File primary", "Secondary", "Stub", "Forwarder". Empty if the server did not answer. |
| Split DNS | "Configured" — an enabled ALLOW policy points to an existing custom scope. "Scopes only" — scopes exist, no enabled policy. "Default only". "Missing policy scope" — a policy refers to a scope that does not exist on this server. "Not verified". |
| Records | First row: "Source". For NS: "Match", "Different", "NS replicating", "Not verified". "NS replicating" means that both copies are stored in AD and only the NS records at the zone apex differ: every DC adds its own NS record when it loads an AD-integrated zone, and AD replication brings them in line. All other records match. For stub zones and forwarders: `Not applicable` (no full copy of the records). |
| Policies | First row: "Reference". All query resolution policies of the zone are compared: name, action, enabled state, order, AND/OR condition, processing level, criteria and scopes with weights. "Match", "Different", "Not verified". |
| Client networks | First row: "Reference". Networks referenced by the zone policies: "Match", "Missing on NS", "Different" (different CIDRs or the network is missing on the source), "NS policy only" (an enabled rule on the NS refers to a network that the source rules do not use), "None referenced", "Not verified". |
| SOA serial | SOA serial of the default scope on each server. In an AD-integrated zone every DC keeps its own serial, so it may differ between DCs; the SOA of two AD copies is not compared and does not affect replication. For secondary copies the serial shows whether the copy has the latest version of the zone. |
| Details | Number of record differences ("Changed · missing on NS · only on NS · scope differences"), enabled Split DNS policies, missing scopes, connection error text. |

"Status guide..." gives a short description of the statuses. More about colours: [Statuses and colours](../00-start/07-status-guide.md).

## Result and how to verify it

- "Match" in the "Records" column means that in every zone scope the name, type, data and TTL of every record matched.
- A matching SOA serial alone does not prove that the records match. Look at the "Records" column.
- If both copies are AD-integrated, the SOA record is excluded from the record comparison: each domain controller has its own serial. It stays in its own column.
- The columns describe configuration. The answer a given client gets also depends on its network. Check answers with the [DNS response table](../20-split/08-response-table.md) or the audit control queries.

## Limitations and warnings

- Only the servers from the zone's NS records are compared. A domain controller or secondary server that is not in NS is not shown here. Use the [DNS server overview](04-server-overview.md) or the audit for those.
- The NS must be a DNS host name. If the NS record holds an IP address or the name is not usable for Kerberos, the row is "Not verified".
- "Not verified" most often means that WinRM (TCP 5985) from the MMC computer to this NS is closed, Kerberos is not available, or the account lacks rights to read DNS. It is not an error of the zone. The network between sites is often closed on purpose.
- "Replicate AD partition..." is available only if both copies are primary, AD-integrated and in the same partition. If the partition could not be identified, Details shows `Matching AD partition could not be identified.`
- There is no update command for a pair of file primary copies. Use "Review record changes..." in the record comparison window, or make the copy on the NS secondary.
- "Start full transfer..." uses the masters configured on the secondary server. The master must allow transfers to this server.
- Query resolution policies and client networks are replicated neither through AD nor by zone transfer. Zone scopes are replicated through AD only for AD zones. Align policies and networks with "Repair Split DNS on NS...".

## See also

- [Comparing records between servers](02-compare-records.md)
- [AD zone replication across controllers](03-ad-replication.md)
- [Split-brain zones and stale copies](05-split-brain.md)
- [Copying Split DNS to other NS](../20-split/09-ns-sync.md)
- [Zone properties: Zone Transfers](../10-zones/03-05-zone-transfers.md)
- [Remote operations: WinRM and Kerberos](../90-reference/03-remoting.md)
