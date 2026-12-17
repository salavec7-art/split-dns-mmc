<!-- topic-id: split-concepts -->
# How Split DNS works: scopes, networks, policies

## Purpose

This topic explains which parts Windows DNS uses for Split DNS, where each part is stored and why the configuration must be checked on every DNS server. At the end it walks through an example configuration: the zone `app.example.com`.

## When to use

- Before you configure Split DNS for the first time.
- When a client gets the "wrong" address and you need to find which part of the configuration is responsible.
- Before you add a new DNS server, domain controller or RODC to Split DNS.

## Steps

How a DNS server chooses the answer:

1. The server takes the address the query came from. This is the source address of the packet as the DNS server sees it, not the address of the end user.
2. The server checks the enabled server-level policies in processing order. A matching DENY or IGNORE policy ends processing.
3. The server checks the enabled policies of the zone that contains the name, in processing order. The first matching policy decides: ALLOW sends the query to the listed zone scopes, DENY refuses it, IGNORE does not answer.
4. If no policy matches, the answer comes from the default scope, that is, from the ordinary records of the zone.
5. If an ALLOW policy lists several scopes with weights, the server picks a scope in proportion to the weights.

## Fields and options

| Concept | What it is | Where it is stored |
|---|---|---|
| Default scope | The ordinary records of the zone. Its name is the zone name. It answers everyone no policy matched. | With the zone: in a file or in AD. |
| Zone Scope | A separate set of records in the same zone. It answers only clients a policy sends to it. | With the zone. In an AD-integrated zone the scope replicates to all DNS servers of the partition. |
| Client network (client subnet) | A named list of IPv4 and IPv6 CIDR prefixes. | On each DNS server separately. Not replicated. |
| Query resolution policy | Criteria, how they combine (AND/OR), the action and, for ALLOW, scopes with weights. | On each DNS server separately, even for an AD zone. Not replicated. |
| Processing order | The policy number. A policy with a lower number is checked first. | In the policy. |

The **Split DNS** column of the zone list:

| State | Meaning |
|---|---|
| **Configured** | An enabled ALLOW zone policy points to an existing custom scope. The zone node in the tree is marked `[Split DNS]`. |
| **Scopes only** | Custom scopes exist, but no enabled ALLOW policy uses them. |
| **Default only** | The zone has no custom scopes. |
| **Missing policy scope** | A policy refers to a scope that does not exist on this server. |

These states describe the configuration of the connected server, not the actual answer to a client.

## Result and how to verify it

**Example configuration: `app.example.com`**

Names and addresses are illustrative. This is how a configuration might look where internal clients get the internal address of a service and everyone else gets the external one.

| Part | Value |
|---|---|
| Zone | `app.example.com`, AD-integrated, forest DNS partition. |
| Default scope | A `@` → `203.0.113.10`, TTL 5 minutes. Everyone not matched by the policy gets this answer. |
| Zone scope | `app.example.com-HQ`, A `@` → `172.20.0.10`. |
| Client network | `HQ-Networks` = `172.16.0.0/12`. |
| Zone policy | `APP-HQ`: ClientSubnet `EQ,HQ-Networks` → scope `app.example.com-HQ,1`, action ALLOW, enabled. |

Client `172.20.5.11` queries `app.example.com`. The address is inside `172.16.0.0/12`, so `APP-HQ` matches and the answer is `172.20.0.10`. A client from a `10.x` network does not match and gets `203.0.113.10`.

What may happen when you deploy such a configuration:

1. The scope `app.example.com-HQ` is created on one domain controller, for example `dc01.example.com`. It reaches the other DCs and RODCs by AD replication.
2. So far the policy and the network exist only on `dc01`. The other servers answer from the default scope: `203.0.113.10`.
3. The policy and the network are copied to the other servers. Some of them still answer `203.0.113.10`, although the policy is enabled and identical to the source. Disabling and re-enabling the policy does not help.
4. Only a restart of the DNS service on those servers helps: the service does not apply a zone scope that arrived by AD replication until it is restarted.
5. After the restart all DCs and RODCs answer clients of `HQ-Networks` with `172.20.0.10`.

How to check your configuration:

- [DNS policy simulator](07-policy-simulator.md) — which policy applies to a given client IP.
- [DNS response table](08-response-table.md) — what the servers actually answer to this computer.
- The **Check answers** button in the policy copy window — whether each server answers by its policies ([Copying Split DNS to other NS](09-ns-sync.md)).
- `nslookup <name> <server>` from a computer in the network concerned.

## Limitations and warnings

- **Client networks and policies are not replicated**, even if the zone is stored in AD. They must exist on every DC, RODC and other DNS server that clients may query. A server without the policy answers from the default scope.
- **A zone scope that arrived by AD replication is not applied until the DNS service on that server is restarted.** Changing or re-enabling the policy does not help.
- **Deployment rule.** Deploy policies and networks only with the "Copy DNS policy to NS servers" window (the **Copy to NS...** command). After applying, the window checks the answers itself. Where it shows "Policy not applied", click **Restart DNS service...**.
- **The check sees only answers to this computer.** For policies of branch networks it shows "Not verified". Check with `nslookup` from a branch client.
- **A policy matches the source address of the query.** If a branch router forwards queries itself or through NAT, the DNS server sees the router's address. Then the policy network must contain the router's address. Example (addresses are illustrative): clients of branch `Branch-1` are in `10.50.1.0/24` and ask their router for DNS. The router forwards the queries to a DC through a tunnel, and the DC sees the tunnel address `10.200.0.7` as the source. The policy network `Branch-1` must contain `10.200.0.7/32`. If it contains `10.50.1.0/24` instead, the policy does not match and the branch clients get the answer from the default scope.
- **Do not put overlapping subnets into a policy network**, for example branch Wi-Fi networks that collide with subnets of other sites. Clients of other sites would match the policy.
- Zone scopes are not supported in reverse lookup zones and in TrustAnchors. This is a Windows DNS limitation.

## See also

- [Split DNS setup wizard](02-wizard.md)
- [Zone Scopes](03-zone-scopes.md)
- [Client networks](04-client-networks.md)
- [Server and zone query policies](05-policies.md)
- [Copying Split DNS to other NS](09-ns-sync.md)
- [Check zone on NS servers](../30-replication/01-zone-on-ns.md)
- [Glossary](../90-reference/04-glossary.md)
