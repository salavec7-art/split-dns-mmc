<!-- topic-id: replication -->
# Replication and copy consistency

A zone is usually stored on several DNS servers: on domain controllers (through AD), on secondary servers (through zone transfer), or as separate file copies. A client gets the right answer only if these copies match. Query resolution policies and client subnets are stored on each server separately and are not replicated; zone scopes are replicated through AD only for AD-integrated zones.

This section describes how the snap-in compares zone copies, how to start replication of an AD partition or a full zone transfer, and how to find a "split-brain" zone that has different data in different places.

## Sections

- [Check zone on NS servers](01-zone-on-ns.md) — compare the zone on every NS from its NS records.
- [Comparing records between servers](02-compare-records.md) — record-by-record comparison of two copies.
- [AD zone replication across controllers](03-ad-replication.md) — replicate the AD partition to selected NS with a check before and after.
- [DNS server overview](04-server-overview.md) — zones of all domain controllers and added servers in one table.
- [Split-brain zones and stale copies: finding and fixing](05-split-brain.md) — how to find and fix them.
