<!-- topic-id: audit-checks -->
# Audit check reference

**Window:** `DnsAuditDialog`

## Purpose

This page lists the DNS server audit checks as they are named in the "Check" column. The checks are grouped by area. For each one you see the usual severity, what is checked, the typical cause and what to do.

Severity codes: **C** — Critical, **W** — Warning, **R** — Review, **NV** — Not verified, **I** — Information. If several values are given (for example "W/R"), the severity depends on the situation: server type, visibility from the internet, scale of the problem. See [Severity levels](04-severity.md).

"Information" rows with a positive result (for example "Delegation matches the zone", "Forwarders answer the server") are listed for completeness: they confirm that a check passed.

## When to use

- The audit results contain an unfamiliar check.
- You need to understand how serious a finding is and where to start.
- You need to explain to colleagues what exactly the audit checks.

## Checks

### 1. SOA, TTL and zone records

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| SOA TTL outside recommended range (s) | R | SOA record TTL within 3600–86400 s. | The default was changed by hand. | Set the TTL within the range in the [SOA properties](../10-zones/03-03-soa.md). |
| SOA Minimum outside recommended range (s) | R | Minimum (negative caching time) within 300–3600 s. | A large value: a deleted or not yet created name "does not exist" in caches for a long time. | Set 300–3600 s. |
| SOA Expire outside recommended range (s) | R | Expire within 604800–3600000 s (1–41 days). Not checked for AD zones without transfers. | Expire too short: secondary zones expire during a short master outage. | Increase Expire. |
| SOA expiry is not longer than refresh | W/R | Expire is greater than Refresh. | Typo in the SOA. | Make Expire much larger than Refresh. |
| SOA Expire below twice Refresh + Retry (s) | W/R | Expire is at least 2×(Refresh+Retry). | The secondary zone expires before it can try to refresh twice. | Increase Expire or decrease Refresh/Retry. |
| Record TTL is zero | R | TTL = 0 on A, AAAA, CNAME, TXT. | Record created by a script or for "instant" failover. | A zero TTL is not cached and loads the server. Set at least 60–300 s. |
| TTL outside configured limits | W | Record TTLs within "Additional minimum/maximum TTL". | Records created with a non-standard TTL. | Fix the TTL or the limits in "Parameters ▾". |
| Timestamp past the aging window | R | Dynamic records with a timestamp older than the aging window. | The host is off or no longer updates the record; scavenging is off. | Check the host; enable [scavenging](../50-maintenance/06-scavenging.md). |
| Record target is an IP address instead of a host name | W | NS, MX, SRV, CNAME contain an address instead of a name. | Input error. | Use a host name with an A/AAAA record. |
| Zone hides records of its parent zone on this server | R | The server has both the zone and its parent zone with records under the same name. | A separate local zone was created for a subdomain (often on a branch server). | Decide which copy is the main one. Delete the extra zone. See [Split-brain zones](../30-replication/05-split-brain.md). |
| AD zone allows unauthenticated dynamic updates | W | Update mode of the AD zone. | "Nonsecure and secure" selected. | Switch to "Secure only". |
| Public DNS zone has dynamic updates enabled | C | A public zone accepts dynamic updates. Only with public DNS checks. | The file zone default was changed. | Disable dynamic updates. |
| Unauthenticated updates may change many records | R | How many records can be changed without authentication. | Nonsecure updates in a large zone. | Enable secure updates. |

### 2. SRV records

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| SRV name is not in _service._protocol form | W | SRV name like `_ldap._tcp`. | Record created by hand with an error. | Fix the name. |
| Invalid SRV target hostname | W | SRV target is a valid host name. | Typo, spaces, underscores. | Fix the target. |
| SRV target is a CNAME | W | An SRV target must not be a CNAME (RFC 2782). | The target points to an alias. | Use the canonical host name. |
| SRV target has no A or AAAA in DNS response | R | The SRV target has an address. | Host deleted or its A record is in another zone. | Create A/AAAA or delete the SRV. |
| SRV target lookup failed | NV | — | Target outside the zone did not resolve. | Check name resolution by hand. |
| SRV target has an address | I | The target resolves. | — | — |
| SRV service explicitly unavailable | I | Target "." — the service is intentionally off. | — | Nothing, if intended. |

### 3. A and PTR consistency (level "Full", except on a public server)

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| Address has no PTR | R/W | An address from an A record has a PTR in a reverse zone on the server. | No reverse zone, or the host does not register PTR. | Create the PTR. See [A and PTR records](../10-zones/06-a-ptr.md). |
| PTR points to a different name | R/W | The PTR of the address points to the name from the A record. | The address moved to another host, the old PTR stayed. | Fix or delete the old PTR. |
| PTR names another host of this address | I | The address has several names, the PTR points to one of them. | — | Usually nothing. |
| PTR target has no A record | R/W | The name from the PTR exists. | Host deleted, PTR stayed. | Delete the PTR. |
| PTR target resolves to a different address | R/W | The name from the PTR points to the same address. | The host address changed. | Fix the PTR or the A record. |
| A and PTR consistency could not be checked | NV | — | No access to reverse zones. | Check rights and that reverse zones exist. |

### 4. NS records, delegation and NS visibility

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| No apex NS records | W | NS at the zone apex. | Records deleted. | Add NS in the [zone properties](../10-zones/03-04-name-servers.md). |
| Zone apex has no usable NS records | NV | — | All NS are IP addresses or invalid names. | Fix the NS. |
| NS target must be a fully qualified hostname | W | NS is an FQDN. | Short name used. | Use an FQDN. |
| NS could not be reached from this computer | NV | NS answer to an SOA query. | Network, firewall, hairpin NAT for a public address. | Check from a computer that can reach the NS. |
| Apex NS did not confirm zone SOA / Delegated NS did not confirm child zone SOA | W | An NS from the zone or the delegation answers for the zone. | A server from the NS list does not hold the zone. | Add the zone to the server or remove it from NS. |
| Zone NS address could not be verified | NV | — | The NS name did not resolve. | Check A/AAAA for the NS. |
| Server name resolves to an address where DNS does not listen | W | The NS address is among the listening addresses. | Listening addresses or the server address changed. | Fix the NS A record or the server "Interfaces". |
| Name server answers the same on all its addresses | I | — | — | — |
| Name server answers differently on its addresses | W | Answers on the different addresses of one NS. | Policies by server address (ServerInterfaceIP), different copies. | Check policies and copies. |
| Addresses of a name server return different zone copies / different zone versions | W / R | Serial and data on all NS addresses. | Different servers or a load balancer behind the addresses. | Find which server answers on each address. |
| Name server returns another copy of the zone | W | NS data match the audited server. | Independent copy of the zone. | See [Split-brain zones](../30-replication/05-split-brain.md). |
| Name server has an older version of the zone | R | The NS serial is not lower than here. | Transfer lags behind. | Check zone transfer. |
| Zone is not delegated from its parent zone | R | Delegation in the parent zone. | Delegation not created or deleted. | Create the [delegation](../10-zones/07-delegation.md). |
| Parent zone has no delegation for this zone | R | The same, for a parent zone on this server. | — | Create the delegation. |
| Zone is not delegated in the public parent | I | Only with public DNS checks. | Internal zone. | Nothing, if the zone is internal. |
| Delegation from the parent zone | NV | — | Parent zone unreachable. | — |
| Delegation matches the zone | I | — | — | — |
| Delegation NS differ from the zone NS | W | NS lists in the delegation and in the zone. | NS changed in only one place. | Align both lists. |
| Parent has an old address of a name server | W | Glue address in the parent zone. | The name server changed its address. | Update the glue at the registrar or in the parent zone. |
| In-zone name server has no glue in the parent | W | Glue for an NS inside the delegated zone. | Glue not created. | Add the glue. |
| Delegated name server does not answer for the zone | W | A server from the delegation is authoritative. | The zone was removed from the server. | Fix the delegation. |
| Delegated name server could not be checked from this computer | NV | — | Network. | Check from another network. |
| Child zone failed to resolve through audited DNS server | R | Resolution of a delegated child zone through this server. | The delegation points to an unreachable server. | Fix the delegation or the network. |
| Public NS TTL outside recommended range (s) | R | NS TTL of a zone visible on the internet. | — | Set the NS TTL to 3600–86400 s. |
| Public NS visibility | I/NV | Whether the NS is visible through a public resolver. | — | Used by the "NS visibility" filter. |
| Public NS scope is ambiguous | I | Whether the NS is public could not be determined. | NS with internal and external addresses. | Check by hand. The row is shown even with "Findings only". |
| Zones served on the internet contain internal addresses | R | A public zone contains private addresses. | Internal records in the public copy. | Remove internal records or use Split DNS. |
| Internet answer differs from the internal one | R | Compares answers of the public resolver and the server. | Independent internal and public copies. | See [Split-brain zones](../30-replication/05-split-brain.md). |

### 5. Zone transfers and secondary zones

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| Zone transfer allowed to any server | W | "Any server" mode. | Set for convenience. | Allow only NS servers or a list. See [Zone Transfers](../10-zones/03-05-zone-transfers.md). |
| AD zone can be transferred by any host | C | The same for an AD zone. | — | Restrict transfers. |
| AD zone is transferred to every NS / to listed servers | R / I | Transfer mode of an AD zone. | — | Make sure the transfer is needed. |
| AD zone transfers are disabled | I | — | — | — |
| Transfer list of an AD zone contains domain controllers | R | Domain controllers get the zone through AD and do not need transfers. | Leftover of an old setting. | Remove the domain controllers from the list. |
| Zone transfer works from this computer / Zone transfer is refused for this computer | I | Test transfer from this computer. | — | — |
| Secondary zone status | I | Summary: masters, last transfer, last SOA check. | — | — |
| Last zone transfer attempt failed | W/C | Code of the last attempt. | The master refused (transfer not allowed), TCP 53 closed, timeout. | The row text names the cause. Fix it on the master or in the network. |
| Secondary zone has no configured masters | W/C | — | Master removed from the settings. | Configure masters. |
| No successful zone transfer recorded | C | No transfer since the service started, and the SOA check did not succeed. | Master unreachable. | Check the master and TCP 53. |
| Zone transfer history could not be verified | NV | — | — | — |
| Zone transfer is pending | I | — | — | Repeat later. |
| Secondary zone has expired / Secondary zone expired | C | Expire has passed since the last successful check; or event 6527. | Master unreachable for a long time. | Restore transfers; "Start full transfer...". |
| Secondary zone is not refreshing from the master | W | Margin before expiry. | Transfer fails. | Fix the transfer before the zone expires. |
| Secondary zone expired earlier | I | Event 6527 in the log for the period. | — | Check whether it recurs. |
| Secondary zone expiry margin | NV | — | — | — |
| Secondary zone master is a link-local IPv6 address | W | An fe80:: address in the master list. | Added automatically. | Use a stable address. |
| Secondary zone from an external primary | R | The master is outside AD / outside your network. | — | Make sure it is intended. |
| Secondary DNS SOA check / Secondary DNS returned zone SOA | I | SOA query to the secondary server. | — | — |
| Secondary DNS did not respond over TCP | R | — | Network or server off. | Check the server. |
| Secondary DNS responded without confirming zone SOA | R | — | The zone is not loaded on the secondary. | "Start full transfer..." in the audit window. |
| Secondary DNS query is pending | I | — | — | — |
| NOTIFY recipient is outside the allowed secondary list | R | NOTIFY list and transfer list. | The lists were set separately. | Align the lists. |
| NOTIFY recipient did not confirm zone | R | The NOTIFY recipient answers for the zone. | The server no longer holds the zone. | Remove it from the list. |
| NOTIFY recipient comparison incomplete | NV | — | Some servers are unreachable. | — |
| Zone is not secondary | I | — | — | — |
| Large zone in transfers / Zone size in transfers | R / I | Transfer size. | — | Consider it when choosing timeouts. |
| Zone transfer timeouts | depends | Transfer timeouts on the server. | Values too short or too long. | The row text gives a recommendation. |
| BIND secondaries | I | BIND compatibility mode. | — | — |
| Zone transfer policies | I/NV | Policies that restrict transfers. | — | — |

### 6. Policies and Split DNS

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| Policy refers to a missing zone scope / recursion scope / client subnet | W | Policy references. | The scope or subnet was deleted, the policy stayed. | Create the object or fix the policy. See [Policies](../20-split/05-policies.md). |
| Policy never applies: an earlier policy takes all its queries | W | Policy order. | A more general policy is higher. | Change the order. |
| An earlier policy takes part of the queries of a later one | R | — | Overlapping criteria. | Check the order. |
| Policy evaluates the address of the resolver | W | Client subnet criterion for queries that come through a resolver. | Clients go through a resolver; the server sees its address. | Account for the resolver address or use ECS. |
| Client subnets overlap | R | The same ranges in different subnets. | — | Remove the overlap. |
| Split DNS answer matches the policy / differs from the policy | I / W | A control query to the server is compared with the answer expected from the policies. | Wrong scope, order or subnet. | Check in the [policy simulator](../20-split/07-policy-simulator.md). |
| Server returned an error to a Split DNS query | W | — | Error in a scope or policy. | Check the policy. |
| Split DNS answer: only simulation | I (partial) | A query from the needed subnet cannot be sent, so the answer is predicted. | — | Check from a client in that network or with the branch script. |
| Split DNS control queries limited | I (partial) | Not everything was checked. | Many policies and networks. | — |
| Split DNS answer could not be predicted | NV (partial) | — | Complex criteria. | Check by hand. |
| Split DNS control query failed / Split DNS control queries | NV | — | Network. | — |
| Policy is missing on a server / Policy exists only on another server | W | Zone policies compared with the NS, the selected servers and domain controllers (up to 25). | Policies set on one server only. | "Repair Split DNS on NS...". See [Copying Split DNS to other NS](../20-split/09-ns-sync.md). |
| Policy differs between servers / Policy processing order differs between servers | W | — | Edited on one server. | Align the policies. |
| Zone scope is missing on a server / Zone scope exists only on another server | W / R | Zone scopes on the servers. | — | Create or delete the scope. |
| Client subnet is missing on a server / Client subnet CIDRs differ between servers / Client subnet exists only on another server | W / W / R | Client networks on the servers. | — | "Copy all missing networks to NS...". |
| Split DNS configuration matches on server | I | — | — | — |
| Zone is missing on a server that should serve it | W | A server from NS does not hold the zone. | — | Add the zone or remove the server from NS. |
| Selected server does not hold the zone | I | — | — | — |
| Server could not be compared | NV | — | WinRM, Kerberos, rights. | — |
| Split DNS comparison limited / Domain controllers for the Split DNS comparison | I / NV | Limit on the number of servers. | — | — |
| Query resolution policies / Policy order and references / Split DNS policies could not be read | NV | — | — | — |
| Wildcard answer differs from the expected scope | W | Wildcard record (*) in different scopes. | The wildcard is not in every scope. | Add the record to the needed scope. |

### 7. CNAME

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| CNAME chains | I | Summary of chains. | — | — |
| CNAME target does not exist | W | The CNAME target resolves. | Target deleted. | Delete the CNAME or create the target. |
| CNAME target has no address | R | — | The target exists but has no A/AAAA. | — |
| CNAME target could not be resolved | NV | Targets outside the zone are checked through the local resolver. | — | — |
| CNAME chain loops | W | — | Aliases point to each other. | Break the loop. |
| CNAME chain is too long | R | More than a few links. | — | Shorten the chain. |
| CNAME chain breaks only in one scope | W | The chain in all Split DNS scopes. | The target exists only in one scope. | Add the target to the scope. |

### 8. Active tests (queries from this computer)

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| Active test: large answer over UDP and TCP | I/depends | A large answer arrives over UDP and TCP. | — | — |
| Active test: large UDP answer does not arrive | W | — | A firewall drops fragments or large UDP. | Allow large UDP or reduce the EDNS size. |
| Active test: answer shortened without the TC flag | W | — | A device on the path cuts the answer. | Check the firewall. |
| Active test: TCP retry fails after a truncated answer | W | — | TCP 53 closed. | Open TCP 53. |
| Active test: UDP and TCP answers differ | R | — | Transport-based policies, different servers behind the address. | — |
| Active test: server does not answer over UDP / over TCP | W | — | Network or service. | — |
| Active test: server does not answer from this computer / server refuses recursion for this computer / no server address to query | NV | — | Network, restricted recursion. | Not a server error. |
| Active test: NXDOMAIN answer / NODATA answer | I | Negative answers for a missing name and type. | — | — |
| Active test: negative answer without SOA | depends | The negative answer contains the SOA (RFC 2308). | — | Without the SOA resolvers do not cache the answer. |
| Active test: negative answer is not authoritative / wrong negative answer | W | — | Answer from a foreign copy or a cache. | — |
| Active test: negative TTL differs from the zone SOA | R | — | — | — |
| Active test: resolver keeps negative answers longer than the zone | R | — | The resolver's MaxNegativeCacheTtl setting. | — |
| Active test: negative answer could not be checked | NV | — | — | — |
| Active test: unexpected response code / unexpected answer for a forwarded zone | R | — | — | — |
| Active test: server answers from another copy of the zone | W | — | Independent copy. | See [Split-brain zones](../30-replication/05-split-brain.md). |
| Active test: zone resolves / does not resolve through the site server; site server does not know the zone; site DNS server could not be queried | I / W / W / NV | Resolution of the zone through the DNS servers of AD sites. | No conditional forwarder or replication. | — |
| Query series; latency varies; some answers are lost; answers are lost; the server sometimes fails; no answers | I / R / R / W / W / NV | A series of identical queries: loss and latency. | Overload, RRL, network. | — |
| Wildcard answers missing names / Wildcard and an empty node / Wildcard answers a name that exists only through its children | NV,R / I,NV / W | Wildcard records. | — | Check whether the wildcard is needed. |
| Answer of the server / Resolver answer compared with the authoritative one | I | — | — | — |
| Answer through the resolver differs from the authoritative one / Resolver answers from its own copy of the zone differently / Resolver cache holds an old answer | W | The answer through the client's resolver. | Cache, the resolver's own copy of the zone. | Clear the cache; find the copy. |
| Domain controllers for the active tests | NV | — | — | — |

### 9. Mail DNS

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| Mail DNS: MX / MX target / no MX records / domain does not accept mail (null MX) | NV / I / I / I | MX records. | — | — |
| Mail DNS: MX target has no address | depends | — | Target deleted. | Fix the MX. |
| Mail DNS: MX target is a CNAME | W | — | — | Use a name with an A record. |
| Mail DNS: MX target has a private address | R | — | Internal address in a public zone. | — |
| Mail DNS: null MX together with other MX records | W | — | — | Keep one. |
| Mail DNS: SPF / no SPF record | I,NV / depends | TXT v=spf1. | — | Add SPF; for a domain without mail `v=spf1 -all`. |
| Mail DNS: SPF record has errors | W | Syntax. | — | Fix it. |
| Mail DNS: SPF allows any sender | C | `+all`. | — | Replace with `-all` or `~all`. |
| Mail DNS: SPF needs more than 10 DNS lookups / SPF has more than 2 void lookups | W | RFC 7208 limits. | Many includes. | Reduce them. |
| Mail DNS: SPF does not end with -all or ~all / SPF uses the ptr mechanism / SPF of a domain without mail should be v=spf1 -all | R | — | — | — |
| Mail DNS: DMARC / no DMARC record / DMARC inherited from the organizational domain | I,NV / depends / I | `_dmarc`. | — | Add DMARC. |
| Mail DNS: DMARC record has errors / more than one DMARC record | W | — | — | Fix them. |
| Mail DNS: DMARC policy is none (monitoring only) / applies to part of the mail / external DMARC report address is not authorized | R | — | — | Tighten the policy step by step. |
| Mail DNS: domain without mail protection | R | Neither SPF nor DMARC. | — | — |
| Mail DNS: DKIM / DKIM key / DKIM selector not found | NV / I / depends | Selectors from the parameters and common ones (level "Full"). | — | — |
| Mail DNS: DKIM key is too short / shorter than 2048 bits / revoked (empty p=) / damaged or cut off / DKIM record has errors | C / R / R / W / W | — | 512–1024-bit key; a long TXT split incorrectly. | Issue a new 2048-bit key. |
| Mail DNS | NV | General failure of the check. | — | — |

### 10. DNSSEC

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| Zone signatures have expired / Signatures on a name server have expired | C | — | Re-signing does not work, Key Master unavailable. | Re-sign the zone. |
| Zone signatures expire in less than 3 days / the same on a name server | W | — | — | — |
| Key Master is not online | C | — | Server retired. | Transfer the role. |
| Parent DS does not match any key of the zone: validating resolvers return SERVFAIL | C | — | KSK changed without updating the DS. | Update the DS at the registrar. |
| Zone is not signed, but the parent zone has a DS: validating resolvers return SERVFAIL | C | — | Signing removed, DS stayed. | Remove the DS. |
| Validating resolvers return SERVFAIL for the zone | C | — | — | — |
| Name server serves other DNSKEY records than this server | C | — | Different copies. | — |
| Root trust anchors do not contain KSK-2024 (38696) | C | Trust anchors of the server. | Old anchors. | Update the anchors. |
| Parent zone has a DS for a key that is not in the zone | W | — | — | Remove the extra DS. |
| KSK rolls over automatically, but the parent DS is changed by hand at the registrar | W | — | — | Plan the DS change. |
| Key uses a deprecated SHA-1 algorithm / Key tag computed here differs from the server | W | — | — | — |
| Signature validity is not longer than SOA Expire | W | — | — | Increase the signature validity. |
| New DNSKEY is not yet on every name server / Name server returns no DNSSEC signatures / Name server did not answer | W | — | Transfer lags; secondary without DNSSEC. | — |
| Name server still serves a removed DNSKEY / Name server has another zone serial | R | — | — | — |
| Zone is signed but the parent zone has no DS / Zone is not signed but has signing keys / RSA KSK is shorter than 2048 bits / NSEC3 uses iterations or salt / Signed zone has zone scopes | R | — | — | — |
| Chain of trust is validated / KSK rollover is in progress / Root trust anchor KSK-2017 can be removed / Unsigned internal copy of a zone that is signed on its public name servers / DNSSEC on a name server | I | — | — | — |
| DNSKEY records could not be read / Parent zone name servers did not answer / Public DNSKEY of a zone with a parent DS could not be read / DNSSEC on the name servers / DNSSEC state / DNSSEC trust anchors | NV | — | — | — |

### 11. Recursion, forwarding, cache and filtering

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| Open resolver: recursion for any client on a public address | C | Recursion on a public address. | — | Disable recursion or restrict it with a policy. |
| Recursion for any client on a server whose zones are served on the internet | W | — | — | Separate the roles or restrict recursion. |
| Recursion is disabled / enabled for all clients / limited by policies | I | — | — | — |
| Conditional forwarders on a server without recursion | R | — | Forwarders do not work without recursion. | — |
| Server forwards queries to itself / Forwarding loop between DNS servers | W | — | Servers forward to each other. | Break the loop. See [Forwarders](../50-maintenance/02-forwarders.md). |
| Forwarder does not answer the server | depends | — | — | Remove or replace the forwarder. |
| Conditional forwarder target does not answer for the zone | depends | — | — | — |
| Only one forwarder / Forwarder timeout is long | R | — | — | — |
| Forwarders use different filtering profiles / Forwarder filtering can be bypassed through root hints | W / R | — | — | — |
| Forwarding chains / Conditional forwarders tested / Forwarders answer the server | I | — | — | — |
| Forwarding chain could not be read further | NV | — | — | — |
| Root servers do not answer the server / Root hints have no addresses | depends / W | Checked only when recursion is on. | — | — |
| Root hint differs from the IANA list | R | — | Outdated hints. | Update them. |
| Resolution through root hints | I | — | — | — |
| Cache pollution protection is off | W | — | — | Turn it on. |
| Cache locking (%) / Socket pool size / Resolver cache limits | depends | — | — | — |
| No DNS rebinding protection / DNS rebinding protection | R / I | — | — | — |
| No domain filtering / Domain filtering is not known / Domains are filtered by the forwarders only / Domains blocked by policies | R / I | — | — | — |
| Global query block list / Records hidden by the global query block list | I | wpad, isatap. | — | See [RRL and GQBL](../50-maintenance/04-rrl-gqbl.md). |
| Recursion timeouts | depends | — | — | — |

### 12. Server security and settings

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| DNS server plug-in DLL is configured | C | ServerLevelPluginDll. | Sign of an attack through DnsAdmins. | Check and remove the setting. |
| Non-standard principals can manage the DNS server | W | Rights on the server object. | Granted by hand. | Remove the extra ones. |
| DnsAdmins group has members | R | — | — | Keep the minimum. |
| DNS management over RPC / on a server with a public address | I,R / R | RpcProtocol. | Named pipes. | RpcProtocol 5. |
| DNS server is managed by local administrators / DnsAdmins group / DNS server management rights / DNS server plug-in DLL | I | — | — | — |
| DNS server listens on every address of a multi-homed server / on service network interfaces | R | — | — | Restrict the interfaces. |
| Listening address is not configured on the server | W | — | Address removed. | Fix the list. |
| DNS server listening addresses | I | — | — | — |
| Large UDP answers on an internet-facing server / Records in one answer / UDP answer size / TCP receive packet size | R / depends / I | — | — | — |
| DNS response rate limiting / Name checking / Round robin / Netmask ordering / EDNS0 / Record types in dynamic updates / Recursion / Root hints / Server forwarders / Records / Zone Scopes / Aging window | NV / depends | Generic rows: the setting was read or could not be read. | — | If NV — check rights and WinRM. |
| Aging and scavenging summary | W/I | Scavenging off while some zones have aging on. | — | Enable scavenging. |
| Aging window shorter than DHCP lease | W | — | — | Increase the window. |

### 13. Event logs

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| Errors in event logs / No errors in event logs for the period | depends / I | DNS Server log for the period. | — | See [DNS event logs](../50-maintenance/07-event-logs.md). |
| DNS server waited for AD at startup / repeatedly waits for AD / gets errors from AD | I / depends | Events 4013, 4015. | — | Check AD replication. |
| DNS server updated its own host records | I | — | — | — |
| Zone found in several AD partitions (event 4515) | depends | — | A copy of the zone in two partitions. | Delete the stale copy. |
| Event log is disabled / Event log could not be read | R / NV | — | — | — |

### 14. Active Directory

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| AD checks skipped | I | The server does not use AD. | — | — |
| Zone is stored in several AD partitions / Conflict copy of a zone in AD (CNF) | depends | — | Zone move, replication conflict. | Compare and delete the stale copy by hand. |
| No zone is stored in several AD partitions | I | — | — | — |
| Zone left in progress in AD | R | — | Interrupted zone move. | — |
| AD partition with DNS zones could not be read / Zone duplicates in AD partitions: check incomplete | NV | — | — | — |
| FSMO role is held by a removed DC | C | — | — | Seize the role. |
| AD partition lists a removed DC as a replica / DC Locator alias of a removed DC / DC computer account without NTDS Settings / NTDS Settings without a DC computer account / Replication connection from a removed DC / SYSVOL replication member of a removed DC / Site server object without NTDS Settings | W | Domain controller metadata. | DC removed without cleanup. | See [Cleanup after a retired DC](../50-maintenance/09-dc-cleanup.md). |
| SYSVOL still uses FRS | W | — | — | Migrate to DFSR. |
| Domain controller has not signed in for a long time / FRS SYSVOL objects left after the move to DFSR | R | 45 days. | — | — |
| AD metadata of domain controllers (is consistent) | I | — | — | — |
| AD metadata of domain controllers could not be read / DC Locator aliases could not be read / FSMO role owner could not be read | NV | — | — | — |
| DC Locator: records point to a server that is not a DC / DC missing from the records / site without DC and without covering DC / site DNS server returns other records | W | Site SRV records in `_msdcs`. | DC removed; Netlogon did not register the records. | Delete stale records; restart Netlogon. |
| DC Locator: DC not reachable from this computer / records list DCs of other sites | R | — | Firewall; manual site coverage. | Check from the branch with DcLocatorCheck.ps1. |
| DC Locator: site is covered by DCs of other sites / RODC site is also covered by writable DCs / records match the sites | I | — | — | — |
| DC Locator: records could not be read / AD sites could not be read; site DNS server did not answer | NV | — | — | — |
| Subnet is not linked to a site / Site has no subnets | W / R | — | — | Fix it in AD Sites and Services. |
| DC target absent from AD inventory | R | A CNAME/SRV in `_msdcs` points to a DC that does not exist. | DC retired. | "Review deletion...". |
| Address record linked to absent AD controller | R | — | — | — |
| NS target absent from AD inventory | R | — | — | — |
| NS name is another name of an AD controller / NS is a secondary copy outside AD | I | — | — | — |
| NS outside AD could not be checked from this computer | NV | — | — | — |
| AD controller inventory | I/NV | — | — | — |

### 15. DHCP (level "Full", except on a public server)

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| DNS record does not match the DHCP lease | W | — | The record was not updated. | — |
| DHCP lease has no DNS record | R | — | — | — |
| DHCP on a domain controller updates DNS as the DC itself | W | — | No credentials for updates. | Set an account in DHCP. |
| DHCP server is in DnsUpdateProxy | R | — | — | — |
| DHCP leases and DNS records / How DHCP updates DNS | I | — | — | — |
| DHCP servers could not be found / DHCP server could not be read | NV | — | — | — |

### 16. Service checks

| Check | Sev. | What is checked | Typical cause | What to do |
|---|---|---|---|---|
| Service check: service is reachable | I | Names from "Services to check". | — | — |
| Service check: connection error / TLS error / TLS certificate error / only some addresses work / certificate expires soon | W | — | — | — |
| Service check: DNS error / wrong entry / address could not be tested | NV | — | — | — |

### 17. Baseline, branches, scenarios

| Check | Sev. | What is checked | What to do |
|---|---|---|---|
| Baseline saved / Baseline: query answers now / only TTL changed | I | — | — |
| Baseline: answer changed / Baseline was saved on another computer or address | R | — | Make sure the change is expected. |
| Baseline: query fails now | W | — | — |
| Baseline recheck | NV | — | — |
| Branch script created / Branch script / Branch answers | I / NV | — | — |
| Branch: query fails / answer does not match the Split DNS policies | W | — | — |
| Branch: answer differs from the center | R | — | — |

The rows "Policy matches", "Policy does not match", "Policy cannot be checked here" appear in the result window of the "Why did the client get this address?" scenario.

The findings "Multiple independent primary copies", "Secondary zone is paused or stopped", "Secondary serial is ahead of master", "Secondary serial differs from master", "Link-local IPv6 master", "Zone transfer settings differ between domain controllers", "Zone missing on some domain controllers" come not from the audit but from the [DNS server overview](../30-replication/04-server-overview.md).

## Limitations and warnings

- The set of checks depends on the server type and the check level. A missing row does not mean the check passed: it may not have run.
- Check names and conclusion texts may be refined in new versions of the snap-in.

## See also

- [Severity levels](04-severity.md)
- [Audit results, filters and CSV export](02-results.md)
- [DNS server audit: running and options](01-run.md)
- [Troubleshooting](../90-reference/02-troubleshooting.md)
