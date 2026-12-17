<!-- topic-id: records -->
# Records: create, edit, delete

**Where to open:** zone → **Zone Scopes** → a scope (the default one is `<zone> (default)`) → **Records** table; or the zone node and its folders in the tree  
**Window:** `DnsBrowser`

## Purpose

The snap-in shows zone records and lets you create, edit and delete A, AAAA, CNAME, DNAME, PTR, TXT, MX, SRV and NAPTR records, and edit NS and SOA records.

## When to use

- Add or fix a record in a zone or in a zone scope.
- Delete an obsolete record.
- See all records of one name in all scopes, and the policies that mention the name.

## Steps

**Where to see records**

- **Scope table.** Expand the zone → **Zone Scopes** and select a scope. The default scope is labelled `(default)`. Columns: **Name**, **Type**, **TTL**, **Data**. Reverse zones have no **Zone Scopes** node: use the zone node.
- **Zone node and folders.** Select the zone itself or a folder inside it (for example `_tcp`). The table shows records of the zone apex and of names one level below, in all scopes (**Item** = Record), and the policies that refer to those names (**Item** = Policy). The **Scope / policy** column shows the record scope.

**Create a record**

1. Open a scope table, the zone node or a folder.
2. Click **Add**. On the zone node or a folder, first choose the scope in **Select record scope** and click **Next**.
3. In **Choose record type**, choose the type and click **Next**.
4. Fill in the fields (see the table below). For a record at the zone apex, enter `@`.
5. Click **Apply**.

**Edit a record**

1. Select the record and click **Edit** (or double-click the row, or use **Record properties...**).
2. Change the value and TTL. The record name cannot be changed.
3. Click **Apply**.

An SOA record opens the SOA window (see [Zone properties: Start of Authority (SOA)](03-03-soa.md)). Types the snap-in does not edit open a read-only **Record properties** window.

**Delete a record**

1. Select the record and click **Remove**.
2. Check the name, type and data in the question and confirm.

## Fields and options

| Field | Shown for | Description |
|---|---|---|
| Name (@ for apex) | always | Name relative to the zone: `www`, `_sip._tcp`, `@`. Read-only when editing. In a folder the name must be the folder name or lie directly inside it. |
| IPv4 address / IPv6 address | A / AAAA | Address of the matching family. |
| Canonical name | CNAME | Target name of the alias. |
| Target domain | DNAME | Domain the subtree is mapped to. |
| Target host | PTR, SRV | Host name. |
| Text | TXT | Multi-line box. Each line becomes a separate TXT string. Can be empty. |
| Mail exchanger, Preference | MX | Mail server name and preference 0–65535 (default 10). |
| Priority, Weight, Port | SRV | Numbers 0–65535. |
| Name server | NS (edit only) | Server name. |
| NAPTR: order pref. flags service regexp replacement | NAPTR | One line, for example `100 10 "S" "SIP+D2U" "" _sip._udp.example.com.` |
| Record TTL | always | Number and unit. Default 1 hour. |
| Create associated PTR record | A, on creation only | See [A and PTR records](06-a-ptr.md). |

**Scope table filters**

| Control | Effect |
|---|---|
| Search box | Case-insensitive substring. |
| **Name or value** / **Name only** / **Value only** | Where to search. |
| **All types** | Keeps one record type. The list is built from the records of the current scope. |
| **Clear** | Clears the filters. |

## Result and how to verify it

- After a change the table is read again from the server.
- Check through DNS: `Resolve-DnsName <name> -Type <type> -Server <server>`. For a record in a custom scope the answer depends on the policies and the client address.
- Every record change goes to **Change journal...** with the records of the name before and after. There you can also check the answer of the zone NS servers and roll the change back.

## Limitations and warnings

- Records can be changed only in a writable primary zone. In a secondary zone and on an RODC the change buttons are disabled.
- NS cannot be chosen when creating a record. Apex NS records are changed in [Zone properties: Name Servers](03-04-name-servers.md). An SOA record cannot be deleted.
- A record is identified by name, type and data. If it changed on the server after the table was read, or several identical records exist, the snap-in refuses: refresh the page and select the record again.
- Deletes and edits go through the DNS server API, so the DNS service sees them at once. Do not delete AD zone records with ADSI Edit: the DNS service does not notice the deleted object until it restarts or reloads the zone, and keeps answering with the record.
- Error 9005 means the name is shadowed by a child zone on this server (for example record `13.10` in `18.172.in-addr.arpa` while zone `10.18.172.in-addr.arpa` exists). The server neither changes nor serves such a record. It is removed through ADSI only after a backup, followed by a zone reload.
- In zones with secure dynamic updates, the record node may be writable only by its owner. If a change fails with access denied, check [AD record permissions](08-ad-permissions.md).
- NAPTR is changed with `dnscmd` on the server (over WinRM) and only in the default scope. An edit is a delete plus an add; if the server rejects the new record, the old one is put back.
- Records of other types (HINFO, CAA, DS and so on) are shown but not editable.

## See also

- [Supported record types](05-record-types.md)
- [A and PTR records: creation and consistency](06-a-ptr.md)
- [Zone Scopes](../20-split/03-zone-scopes.md)
- [AD record permissions](08-ad-permissions.md)
- [Exporting and importing records as CSV](11-csv.md)
- [Search all zones](12-search.md)
