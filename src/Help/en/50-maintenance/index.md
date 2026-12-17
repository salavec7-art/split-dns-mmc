<!-- topic-id: maintenance -->
# DNS server maintenance

The commands in this section work on the whole connected DNS server, not on one zone: DNS service settings, forwarding, root hints, cache, scavenging of stale records, event logs and removal of what a retired domain controller left behind.

Almost all commands are on the server node or on the **DNS server settings** node of the tree: the **Actions ▾** button or the MMC Actions pane. The snap-in asks for confirmation before every change. Changes are written to the change journal on the MMC computer (**Change journal...** on the server node).

## Sections

- [DNS server settings](01-server-settings.md) — the table of DNS service settings, tooltips and changing values.
- [Forwarders and conditional forwarders](02-forwarders.md) — server forwarders and the Conditional forwarders page.
- [Root hints, recursion and cache](03-root-hints-recursion.md) — root hints compared with the IANA list, recursion, cache protection.
- [Response rate limiting and global query block list](04-rrl-gqbl.md) — RRL and blocking of wpad and isatap.
- [Checking forwarding from domain controllers](05-dc-forwarding.md) — whether the addresses of a conditional forwarder answer every domain controller.
- [Aging, scavenging and scavenging preview](06-scavenging.md) — what scavenging would delete, starting and enabling scavenging.
- [DNS event logs](07-event-logs.md) — the DNS audit log and key service events of the last 7 days.
- [Finding a name in the DNS cache](08-cache-lookup.md) — viewing a name in the server cache and removing it.
- [Cleanup after a retired domain controller](09-dc-cleanup.md) — records, addresses in zone settings and FSMO roles of a retired DC.
- [Rolling back a cleanup from its backup](10-dc-cleanup-rollback.md) — putting back what was removed, from the `*.sdns-cleanup.xml` file.
