<!-- topic-id: record-types -->
# Supported record types

## Purpose

A reference of which record types the snap-in shows, creates, edits, deletes and moves through CSV.

## When to use

- Before creating a record of an uncommon type.
- To understand why **Edit** or **Remove** is disabled for a record.

## Fields and options

| Type | Create | Edit | Delete | CSV import | Note |
|---|---|---|---|---|---|
| A | yes | yes | yes | yes | A PTR can be created together with it. |
| AAAA | yes | yes | yes | yes | |
| CNAME | yes | yes | yes | yes | A name with a CNAME cannot have other records. |
| DNAME | yes | yes | yes | yes | |
| PTR | yes | yes | yes | yes | Usually in reverse lookup zones. |
| TXT | yes | yes | yes | yes | Several strings in one record — one per line in the box. |
| MX | yes | yes | yes | yes | **Preference** field. |
| SRV | yes | yes | yes | yes | **Priority**, **Weight**, **Port** fields. Name like `_service._protocol`. |
| NAPTR | yes | yes | yes | no | Default scope only; through `dnscmd` on the server. |
| NS | no | yes | yes (in the scope table) | yes | Apex NS — **Name servers** tab; delegation — **Add DNS delegation...**. |
| SOA | no | yes | no | no | SOA window. Each zone scope has its own SOA. |
| WINS, WINSR | no | no | no | no | Set on the **WINS** tab of the zone properties. |
| Others (HINFO, CAA, DS, DNSKEY, RRSIG, NSEC and so on) | no | no | no | no | Shown in the table and in a read-only **Record properties** window. |

**Value formats**

| Type | Example value |
|---|---|
| A | `192.0.2.81` |
| AAAA | `fd00::81` |
| CNAME, PTR, NS, DNAME, MX and SRV target | `dc01.example.com` (the snap-in adds the trailing dot) |
| TXT | `v=spf1 mx -all` |
| NAPTR | `100 10 "S" "SIP+D2U" "" _sip._udp.example.com.` — order, preference, flags, service, regexp, replacement. Use either a regexp or a replacement (the other is `""` or `.`). |

## Limitations and warnings

- Records can be changed only in a writable primary zone.
- All types except NAPTR are available in custom zone scopes.
- A zone backup keeps records of all types. The SOA is not touched on restore.
- **Search all zones** looks only at A, AAAA, PTR, CNAME, DNAME, SRV, NS and MX.

## See also

- [Records: create, edit, delete](04-records.md)
- [A and PTR records: creation and consistency](06-a-ptr.md)
- [DNS delegation](07-delegation.md)
- [Exporting and importing records as CSV](11-csv.md)
- [Zone properties: WINS](03-06-wins.md)
