<!-- topic-id: audit-results -->
# Audit results, filters and CSV export

**Where to open:** DNS server node, zone list or zone → "DNS server audit..." → after "Run audit" — the results table; export — "Export CSV...". A closed report: "Back to the audit report".  
**Window:** `DnsAuditDialog`

## Purpose

The results table shows all audit rows: findings and information. Below the table the "Evidence" pane shows the conclusion and the source data for the selected row. Filters help keep only what needs attention. Results can be exported to CSV, and for some rows you can delete stale records or start a full zone transfer.

## When to use

- Right after the audit: work through the problems by severity.
- To hand the results to colleagues or keep them for comparison: "Export CSV...".
- To remove records that point to retired domain controllers.
- A secondary zone has not received data and the master is already fixed: start a full transfer.

## Steps

**Reviewing results**

1. Look at the summary line above the table: "Problems: … · to review: … · partly checked: … · not run: … · fine: …".
2. In the "Show" list choose "Problems". These are "Critical" and "Warning" rows.
3. Select a row. In the "Evidence" pane read the conclusion, the list of likely causes and the source data.
4. Double-click the row to open the zone, policy or comparison in the snap-in. The audit window closes and the report is kept. To return: "Back to the audit report".
5. Then choose "Review", "Partly checked" and "Not run".

**Export to CSV**

1. Click "Export CSV..." and choose "Entire report" or "Filtered rows only".
2. Choose the file. Default name: `dns-audit-yyyyMMdd-HHmmss.csv`.
3. The status line shows "Exported findings: N".

**Deleting records of retired domain controllers**

1. Select "DC target absent from AD inventory" rows (Ctrl+click for several rows).
2. Click "Review deletion...".
3. In the "Confirm DNS record deletion" window clear the rows you want to keep and click "Delete selected records".
4. Before deleting, the server checks again that the record data, TTL and timestamp have not changed and that the target is still absent from AD.

**Full transfer of a secondary zone**

1. Select one secondary DNS check row where the SOA was not confirmed or the query is still pending.
2. The "Start full transfer..." button appears above the table. Click it and confirm.
3. The snap-in starts the transfer and re-checks the SOA after 0, 2 and 4 seconds.

## Fields and options

**Table columns**

| Column | Meaning |
|---|---|
| Zone | Zone; empty for server checks. |
| Severity | "Critical", "Warning", "Review", "Not verified", "Information". See [Severity levels](04-severity.md). |
| Check | Check name. See [Audit check reference](03-checks.md). |
| Object | Record, server, policy or network the row refers to. |
| NS visibility | Whether the name server is visible from the internet: public, internal only, could not verify. |
| Conclusion | Short conclusion: what was found and what to do. |

The full details are in the "Evidence" pane.

**Filters**

| Filter | Values |
|---|---|
| "Show" | "All results", "Problems" (Critical and Warning), "Review", "Partly checked" (the check ran only partly, for example simulation only), "Not run" (Not verified), "Fine" (everything else). |
| "NS visibility" | "All results", "Public NS", "Internal only", "Could not verify". |
| "Findings only" | Hides "Information" rows, except "Public NS scope is ambiguous". |

Counter: "Showing N of M rows".

**CSV file**

- UTF-8 with BOM; the delimiter is the Windows list separator (";" for the Russian locale). Excel opens the file with a double-click.
- Columns: Server, the table columns, Details, Scope, Name, Type, Data of the record.
- Values starting with `=`, `+`, `-`, `@` are saved with a leading apostrophe so that Excel does not treat them as formulas.

## Result and how to verify it

- After a fix run the audit again at the same level. The row should disappear or change to "Information".
- After deleting records run the audit again or open the zone: the records should be gone.
- After a full transfer the secondary DNS row should become "Secondary DNS returned zone SOA".

## Limitations and warnings

- From the audit window you can delete only CNAME and SRV records in `_msdcs` (and `dc`, `gc`, `pdc._msdcs`) whose target is not found among the AD domain controllers. Everything else is done in the zone windows or in the [cleanup after a retired domain controller](../50-maintenance/09-dc-cleanup.md).
- "Start full transfer..." is available only for a single secondary zone row with configured masters, not paused and not on a read-only server. If the server returned error 9506 (zone not found), the transfer is not offered.
- The report is kept only while the connection to this server is open. On disconnect or when switching to another server it is dropped. Save a CSV if you need the report later.
- "Not verified" is not "fine". Such rows mean the check could not run (no network, RPC or rights) and need separate attention.

## See also

- [DNS server audit: running and options](01-run.md)
- [Audit check reference](03-checks.md)
- [Severity levels](04-severity.md)
- [Zone properties: Zone Transfers](../10-zones/03-05-zone-transfers.md)
- [Cleanup after a retired domain controller](../50-maintenance/09-dc-cleanup.md)
