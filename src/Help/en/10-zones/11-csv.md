<!-- topic-id: csv -->
# Exporting and importing records as CSV

**Where to open:** zone → **Zone Scopes** → a scope → **Records** table → **Export records CSV...** / **Import records CSV...**  

## Purpose

- Export saves the records of the open zone scope to a CSV file (UTF-8) for viewing in Excel, comparison or transfer.
- Import adds **new** records from a CSV to the open scope. Existing records are not changed or deleted.

## When to use

- You need to add many records at once (for example, a list of servers from a spreadsheet).
- You need to move records from one scope or zone to another.
- You need a list of records for a report or manual review.

## Steps

**Export**

1. Open the **Records** table of the scope (the default one is `<zone> (default)`).
2. Click **Export records CSV...** and choose the file (default `<zone>.csv`).

**Import**

1. Prepare a CSV with a header (see the table below). The easiest way is to take a file exported by the snap-in and edit it.
2. Open the **Records** table of the scope to add records to.
3. Click **Import records CSV...** and choose the file.
4. Review the preview: each CSV row has a status. Only rows with **Add** will be added.
5. Click **Import new records...** and confirm "Add the new records shown in the preview to <zone>?".

## Fields and options

**CSV columns**

| Column | Required | Contents |
|---|---|---|
| Name | yes | Name relative to the zone: `@` (or the zone name) — zone root; `www`; `*` — wildcard. Letters, digits, `-` and `_` are allowed. |
| Type | yes | A, AAAA, CNAME, DNAME, PTR, TXT, MX, SRV, NS. |
| Value | yes | Address for A/AAAA; target name for CNAME, DNAME, PTR, MX, SRV, NS; text for TXT. |
| TTL | yes | TTL in seconds (integer, 0 or more). |
| Preference | for MX | MX preference (0–65535). |
| Priority, Weight, Port | for SRV | SRV parameters (0–65535). |
| Data | no | Exported for reference, ignored on import. |
| Escaped | no | `1` — strip the leading apostrophe `'` from Name and Value (added by export, see below). |

On export all values are quoted. If a value starts with `=`, `+`, `-`, `@`, `'` or a control character, a `'` is put in front of it (protection against formula execution in Excel), and the Escaped column is `1`.

**Preview statuses**

| Status | Meaning |
|---|---|
| Add | The record will be added. |
| Unsupported record type or name | Unknown type (for example, SOA, NAPTR) or invalid name. |
| Invalid record data or TTL | Wrong address, empty value, TTL or MX/SRV number fields. |
| Existing record set skipped | The name already has records of this type in the zone, or the row clashes with a CNAME. |
| Conflicting CSV record set | The CSV has a CNAME/DNAME and other records for the same name. |
| Duplicate CSV record skipped | The same record repeats in the CSV (repeats are not removed for MX and SRV). |

## Result and how to verify it

- After import the **Records** table reloads and the new records appear in it. The import is written to the change journal (**Change journal...**).
- Importing the same file again should show **Existing record set skipped** for those rows.

## Limitations and warnings

- Import works only for a writable primary zone and an existing scope. For reverse zones, only the default scope.
- If a name already has records of a type, no new records of that type are added. For example, you cannot add a second A address to an existing name through CSV.
- Import does not change or delete records. To change values, use the record properties or **Replace address or name...**.
- PTR creation is not applied on import: import PTR records into the reverse zone separately.
- If the zone changed after the preview: "The destination records changed. Preview the CSV again." — run the import again.
- On an error, import stops at the first failed record ("Imported N records before stopping at …"); records already added remain.
- Only records of the open scope are exported. Export other scopes separately.
- Name labels outside Latin letters, digits, `-` and `_` (for example, Unicode IDN) are not accepted.

## See also

- [Records: create, edit, delete](04-records.md)
- [Supported record types](05-record-types.md)
- [Zone backup](10-backup.md)
- [Zone Scopes](../20-split/03-zone-scopes.md)
