<!-- topic-id: glossary -->
# Glossary

## Purpose

DNS and snap-in terms used in the interface and in this help.

## Terms

| Term | Meaning |
|---|---|
| Split DNS | A setup in which a DNS server gives different clients different answers for the same name. In Windows DNS it is built from zone scopes, client subnets and query resolution policies. |
| Zone scope | A separate set of records inside a zone. Every zone has a default scope named after the zone itself; custom scopes are added to it. In an AD-integrated zone they are replicated through AD. |
| Default scope | The ordinary records of the zone. They are returned to clients no policy matched. The snap-in marks it "(default)". |
| Custom scope | Any zone scope other than the default one. |
| Client subnet (client network) | A named set of IPv4 and IPv6 prefixes. Used in the "Client networks" policy criterion. Stored on each DNS server separately. |
| Query resolution policy | A rule: on which criteria (client network, name, query type, interface, time of day and others) what to do with a query. Stored on each DNS server separately. |
| Zone policy / server policy | A zone-level policy applies to that zone only. A server-level policy applies to all queries to the server, recursion included. |
| ALLOW, DENY, IGNORE | Policy actions: answer from the given scopes, answer with a refusal, do not answer. |
| Processing order | The policy number. Policies are checked in order; the first matching one wins. |
| AND/OR condition | How the policy criteria are combined: all of them or any of them. |
| Scope weight | The share of answers from a scope when an ALLOW policy lists several scopes. |
| Recursion scope | A set of recursion settings (on or off, forwarders) chosen by server recursion policies. |
| ECS (EDNS Client Subnet) | The client network address that an intermediate resolver passes in the query. Can be a policy criterion. |
| AD-integrated zone | A zone stored in an AD partition and replicated between domain controllers by AD. |
| AD partition | Where an AD zone is stored: the domain (DomainDnsZones), the forest (ForestDnsZones), or the domain partition in the legacy format. |
| Primary and secondary zone | Primary is the copy where changes are made. Secondary is a copy that gets its data by zone transfer from its masters. |
| Stub, conditional forwarder | Zones without a full set of records: a stub keeps only NS and SOA; a conditional forwarder sends queries to the given servers. |
| Zone transfer (AXFR, IXFR) | Copying a zone to a secondary server: in full or only the changes. |
| NOTIFY | A message from the master to the secondaries that the zone has changed. |
| SOA, serial number | The start-of-authority record. The serial number grows with every change; secondaries use it to learn about new data. Matching serial numbers do not guarantee matching records. |
| Zone NS server | A server listed in the NS records at the zone root. The snap-in checks the zone copies on exactly these servers. |
| Split-brain zone | Several independent primary copies of one zone that diverge. |
| RODC | Read-only domain controller. It runs DNS too, and policies and client networks are configured on it separately. |
| DnsAdmins | The AD group with rights to manage DNS servers. |
| WinRM | Windows Remote Management service. CIM sessions and PowerShell Remoting work through it. |
| CIM session | A connection to a server through WinRM in which the `DnsServer` module commands run. |
| Kerberos | The domain authentication protocol. Needs the server's DNS name; does not work with an IP address. |
| UPN | Account name in `name@suffix` form, for example `dnsadmin@example.com`. |
| WIN32 5 | Windows error code "Access is denied". |
| Aging and scavenging | Automatic removal of dynamic records that have not been refreshed for a long time. |
| RRL | Response Rate Limiting: protection against the server being used in DDoS attacks. |
| Global query block list (GQBL) | Names the server does not answer (by default `wpad` and `isatap`). |
| DNSSEC, KSK, ZSK, DS | Zone signing. KSK is the key-signing key, ZSK the zone-signing key, DS the record in the parent zone that links it to the child's key. |
| Root hints | Addresses of the root DNS servers where recursive resolution starts. |
| Change journal | Files on the MMC computer where the snap-in records who changed what and when. Record changes can be rolled back from it. |
| Connection profile | A saved server name, sign-in mode and UPN. The password is not saved. |
| Source | In comparisons, the connected server that the others are compared with. |

## See also

- [How Split DNS works: scopes, networks, policies](../20-split/01-concepts.md)
- [Statuses and colours](../00-start/07-status-guide.md)
- [Remote operations: WinRM and Kerberos](03-remoting.md)
