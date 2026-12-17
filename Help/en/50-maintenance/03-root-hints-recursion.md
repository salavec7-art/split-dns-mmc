<!-- topic-id: root-hints-recursion -->
# Root hints, recursion and cache

**Where to open:** tree → server node → DNS server settings, rows Recursion, Root hint: …, Add root hint..., Cache locking (%), Socket pool size  

## Purpose

- **Recursion** — whether the server resolves names of other domains for clients.
- **Root hints** — addresses of the root DNS servers. The server uses them when there are no forwarders or they did not answer.
- **Cache locking** and the **socket pool** protect the cache against forged answers (the Kaminsky attack).

The snap-in compares each root hint with a built-in IANA list (named.root) and highlights outdated, duplicate and missing addresses.

## When to use

- After an audit reported outdated root hints. A common case: old addresses of b, d and h left over from older Windows versions.
- Turn recursion on or off: off on a public authoritative-only server, on for an internal server that clients use.
- Check that the cache is protected: locking 100 % and a pool of at least 2500 ports.

## Steps

### Fix a root hint

1. Open **DNS server settings**. **Root hint: x.root-servers.net.** rows with outdated addresses are highlighted.
2. Point at the row: the tooltip shows "IANA addresses: …" and, if they differ, "The addresses differ from the IANA list: update this root hint."
3. Select the row and click **Edit**.
4. Enter the correct addresses one per line (IPv4 and IPv6) and confirm. The snap-in adds missing addresses and removes extra ones.

### Add a root hint

1. Select the **Add root hint...** row and click **Edit**.
2. Enter the full server name in the first field (for example, `m.root-servers.net`) and the addresses in the second, one per line.
3. Confirm. If a hint with this name already exists, the message "The root hint already exists. Edit it in the list." appears.

### Recursion and cache locking

1. Select the **Recursion** or **Cache locking (%)** row and click **Edit**.
2. For recursion choose True or False; for locking enter the percentage.
3. Confirm "Apply … on …?".

## Fields and options

| Row | Meaning | Recommendation |
|---|---|---|
| Recursion | Whether the server resolves names of other domains for clients. | True on internal servers that clients use; False on public servers that only answer for their own zones. |
| Root hint: … | Addresses of one root server. | The current IANA list. An outdated address works while the old address answers, but should be updated. |
| Add root hint... | Service row for adding a new root server. | Normally not needed: the list should match the IANA list. |
| Cache locking (%) | Part of the record TTL during which a cached record cannot be replaced by a new answer. | 100 (Windows default). 0 turns the protection off. Below 100 is highlighted. Matters only when recursion is on. |
| Socket pool size | Number of random source ports for outgoing queries. Display only. | 2500 (default) or more, up to 10000 on busy servers. A set SendPort turns the pool off. |

**Built-in IANA list used for the comparison**

| Server | IPv4 | IPv6 |
|---|---|---|
| a.root-servers.net | 198.41.0.4 | 2001:503:ba3e::2:30 |
| b.root-servers.net | 170.247.170.2 | 2801:1b8:10::b |
| c.root-servers.net | 192.33.4.12 | 2001:500:2::c |
| d.root-servers.net | 199.7.91.13 | 2001:500:2d::d |
| e.root-servers.net | 192.203.230.10 | 2001:500:a8::e |
| f.root-servers.net | 192.5.5.241 | 2001:500:2f::f |
| g.root-servers.net | 192.112.36.4 | 2001:500:12::d0d |
| h.root-servers.net | 198.97.190.53 | 2001:500:1::53 |
| i.root-servers.net | 192.36.148.17 | 2001:7fe::53 |
| j.root-servers.net | 192.58.128.30 | 2001:503:c27::2:30 |
| k.root-servers.net | 193.0.14.129 | 2001:7fd::1 |
| l.root-servers.net | 199.7.83.42 | 2001:500:9f::42 |
| m.root-servers.net | 202.12.27.33 | 2001:dc3::35 |

A hint is highlighted if it has an address not in the list, a repeated address, or lacks the IPv4 address from the list. A missing IPv6 address alone is not highlighted.

## Result and how to verify it

- After applying, the page is read again. The fixed hint is no longer highlighted.
- On domain controllers root hints are usually stored in AD and replicate to other DNS servers. Check the page on the other controllers after replication.
- The DNS service may show hints from memory until it reloads them: for example, a repeated address a 198.41.0.4 sometimes comes back by itself and is harmless.
- Changes are written to the change journal on the MMC computer.

## Limitations and warnings

- A root hint cannot be removed completely: it needs at least one address. Remove it in the standard DNS console.
- The IANA list is built into the snap-in. If IANA changes the addresses, the comparison is outdated until the snap-in is updated.
- Turning recursion off on a server that clients use stops resolution of external names for them.
- If the forwarders filter dangerous domains and the server can fall back to the root servers, filtering is bypassed. Keep this in mind when fixing the hints.
- View and remove cache contents with Find DNS cache name.... The snap-in cannot clear the whole cache.

## See also

- [DNS server settings](01-server-settings.md)
- [Forwarders and conditional forwarders](02-forwarders.md)
- [Finding a name in the DNS cache](08-cache-lookup.md)
- [Audit check reference](../40-audit/03-checks.md)
