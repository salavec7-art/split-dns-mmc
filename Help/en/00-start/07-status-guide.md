<!-- topic-id: status-guide -->
# Statuses and colours

**Where to open:** zone → "Check zone on NS servers" → "Status guide..." (Actions pane)  

## Purpose

The snap-in tables show a status as a word and a cell colour. This topic lists all highlighted statuses and the meaning of the colours. The "Status guide..." command shows a short summary of the statuses inside the snap-in.

## When to use

- You need to understand a status in the "Split DNS", "Records", "Policies" or "Client networks" column.
- You need to spot the rows that need attention in a long table.

## Colours

| Cell colour | Meaning | Statuses |
|---|---|---|
| Green | Everything is fine, no action needed | "Match", "Configured", "Applied", "Identical", "Policy works" |
| Orange | There is a difference; the administrator has to decide | "Different", "Update", "Blocked", "Review CIDRs", "Missing on NS", "Missing scope on NS", "Missing policy scope", "Policy not applied", "Answer differs", "Partly verified", "Missing on source" |
| Blue | An extra or new object: nothing is broken, but the copies are not the same | "Only on NS", "NS replicating", "NS policy only", "Create", "Scope only on NS", "Scopes only" |
| Red | A check was not done or an operation failed | "Not verified", "Failed", "Restart failed", "Server returned an error" |

Colours are used in the "Records", "Policies", "Split DNS" and "Client networks" columns of the main table, and in the record comparison and policy copy dialogs.

## Statuses

### Split DNS ("Split DNS" column in zone lists and in the NS check)

| Status | Meaning |
|---|---|
| Configured | An enabled ALLOW policy uses a custom zone scope. |
| Scopes only | Custom scopes exist, but no enabled ALLOW policy uses them. |
| Default only | The zone has only the default scope. |
| Missing policy scope | An enabled policy references a scope that does not exist. |
| Scopes not supported | The zone cannot have scopes (for example, a reverse lookup zone). |
| Not verified | The scopes or policies of the zone could not be read. |

These statuses describe the configuration. They do not show which answer a particular client gets: use the [policy simulator](../20-split/07-policy-simulator.md) and the [response table](../20-split/08-response-table.md) for that.

### Copy comparison (NS check and record comparison)

| Status | Meaning |
|---|---|
| Source | The server the others are compared with (the connected server). |
| Match | The checked data agrees with the source. |
| Different | The checked data differs. |
| Not verified | The server or the data could not be checked. The reason is in the row details. |
| Missing on NS | The record or object exists on the source but not on the NS. |
| Only on NS | The record exists only on the NS being compared. |
| NS replicating | Both copies of the zone are stored in AD and only the NS records at the zone apex differ: a DC added its own NS record and it has not reached the other DCs yet. All other records match. |

### Client networks ("Client networks" column)

| Status | Meaning |
|---|---|
| Missing on NS | An enabled zone policy references a network that is not defined on the NS. |
| NS policy only | A rule on the NS references a network that the source rules do not reference. |
| None referenced | Enabled zone policies do not reference any named client network. |

### Policy copy and answer check

| Status | Meaning |
|---|---|
| Create, Update | What will be done on the NS when you apply. |
| Review CIDRs | A network with the same name has different prefixes: choose "Keep current" or "Replace with source". |
| Blocked | Cannot be applied, for example a zone scope is missing on the NS. |
| Applied | The change was written and verified. |
| Policy works | All control answers matched the expected ones. |
| Partly verified | Only some control answers matched. |
| Policy not applied | The server does not answer as the policy requires. Restarting the DNS service often helps. |
| Answer differs | The server's answer differs from the expected one for another reason. |
| Server returned an error | The server returned an error to the control query. |
| Restart failed | The DNS service did not answer after the restart. |

## Other marks

- "Unverified" in the page header next to the server name — the server has not answered any request in this connection yet.
- `[Split DNS]` and the Split DNS icon on a zone in the tree — the zone status is "Configured".
- An orange value on the "DNS server settings" page — the setting differs from the recommended one: for example, a root hint does not match the IANA list, or the forwarders use different filtering levels. The tooltip of the row explains why.
- Audit severity levels ("Critical", "Warning", "Review" and others) are described separately: [Severity levels](../40-audit/04-severity.md).

## Limitations and warnings

- A matching SOA serial number does not mean that the records match. For AD-integrated copies the SOA is not used in the record comparison.
- In Windows high-contrast mode no colours are used; only the status text remains.

## See also

- [Check zone on NS servers](../30-replication/01-zone-on-ns.md)
- [Comparing records between servers](../30-replication/02-compare-records.md)
- [Copying Split DNS to other NS: check, copy, synchronize](../20-split/09-ns-sync.md)
- [Severity levels](../40-audit/04-severity.md)
