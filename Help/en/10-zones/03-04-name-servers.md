<!-- topic-id: zone-properties-ns -->
# Zone properties: Name Servers

**Where to open:** Zone properties... → Name Servers  
**Window:** `ZonePropertiesDialog`

## Purpose

The tab shows and changes the NS records at the zone apex (`@`) — the authoritative name servers of the zone.

## When to use

- Add a new DNS server that serves the zone.
- Remove a retired server from the zone.

## Steps

1. Open **Zone properties...** → **Name servers**.
2. Edit the list: one fully qualified server name per line, for example `dc01.example.com`.
3. To check a name, put the cursor on its line and click **Resolve selected line...**. The snap-in shows the addresses the MMC computer received.
4. Click **Apply** or **OK**.
5. Confirm the change. If servers are removed, the question lists their names and the consequences.

## Fields and options

| Field | Description |
|---|---|
| Name servers | Server names from the apex NS records. Separators: new line, space, comma or semicolon. The trailing dot is optional. |

The snap-in adds NS records for new names and removes NS records for names no longer in the list. Both go through the DNS server API.

**Warnings when servers are removed**

- If **Allow zone transfers** is set to **TransferToZoneNameServer**, the removed servers lose the right to transfer the zone.
- If the zone is AD-integrated, a domain controller that hosts it may register its NS record again when the DNS service restarts.

## Result and how to verify it

- `Resolve-DnsName <zone> -Type NS -Server <server>` returns the new list.
- Check the zone on every listed server: [Check zone on NS servers](../30-replication/01-zone-on-ns.md).

## Limitations and warnings

- Editing is available only for a writable primary zone. For secondary and stub zones the list is read-only.
- At least one server must remain.
- Address records (A, AAAA) of the name servers are not created on this tab; they are edited in their own zones. For a server inside the zone itself, create its A record separately.
- Only NS records of the default scope change. NS records of custom scopes are not touched.
- If the NS list changed on the server after the window was opened, the write is refused: "The name server list changed. Reopen the zone properties and review it again.".
- Other snap-in features use the NS list: zone check on NS, policy copying, moving a zone between AD partitions.

## See also

- [Zone properties: Zone Transfers](03-05-zone-transfers.md)
- [DNS delegation](07-delegation.md)
- [Check zone on NS servers](../30-replication/01-zone-on-ns.md)
- [Cleanup after a retired domain controller](../50-maintenance/09-dc-cleanup.md)
