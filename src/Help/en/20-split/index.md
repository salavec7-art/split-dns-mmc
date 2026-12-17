<!-- topic-id: split -->
# Split DNS

Split DNS means different answers to the same name for different clients. In Windows Server 2016 and later it has three parts:

- a **zone scope** — a separate set of records in the zone;
- a **client network** — a named list of CIDR prefixes;
- a **query resolution policy** — a rule that sends queries from a network to the right scope.

The snap-in shows these parts in the MMC tree, creates them with a wizard, checks the answer for a given client and copies the configuration to every DNS server that clients query.

The main rule: in an AD-integrated zone, zone scopes replicate with the zone, while client networks and policies are stored on each DNS server separately. Deploy policies with the "Copy DNS policy to NS servers" window and check the answers after copying. See [How Split DNS works](01-concepts.md) and [Copying Split DNS to other NS](09-ns-sync.md).

## Sections

- [How Split DNS works: scopes, networks, policies](01-concepts.md) — concepts, how a query is processed, an example configuration.
- [Split DNS setup wizard](02-wizard.md) — zone, scope, network and policy in one pass.
- [Zone Scopes](03-zone-scopes.md) — creating, editing, deleting and renaming scopes.
- [Client networks](04-client-networks.md) — networks and their CIDRs, policy references, copying to other servers.
- [Server and zone query policies](05-policies.md) — creating, editing, enabling and ordering policies.
- [Policy criteria, time of day, values](06-policy-criteria.md) — the EQ and NE columns, value and weight pickers.
- [DNS policy simulator](07-policy-simulator.md) — which policy applies to a given client.
- [DNS response table](08-response-table.md) — actual answers of the servers to this computer.
- [Copying Split DNS to other NS: check, copy, synchronize](09-ns-sync.md) — copying policies, networks and scopes, checking answers, restarting the DNS service.
