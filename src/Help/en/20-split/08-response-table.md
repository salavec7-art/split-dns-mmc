<!-- topic-id: response-table -->
# DNS response table

**Where to open:** tree → server node or **DNS server settings** → **DNS response table...** (MMC Actions pane or context menu).  

## Purpose

The table sends the same DNS query to many servers at once and shows their actual answers. The queries are sent from the computer running MMC. This shows which answer each server gives to this computer, Split DNS policies included.

## When to use

- Check that all DCs and NS answer the same after a record or policy change.
- Find a server that answers from the default scope when it should answer from a custom scope.
- Find a server that does not answer, refuses (REFUSED) or returns SERVFAIL.
- Compare answers with and without recursion, over UDP and TCP.

## Steps

1. Connect to a DNS server and click **DNS response table...**.
2. Enter the **DNS name**. In **Additional DNS servers (optional)** add other servers if needed: names or IP addresses, one per line or separated by commas.
3. Click OK, choose the **Record type** and click OK.
4. Wait for the table. Compare the rows of different servers for the same transport and recursion mode.

## Fields and options

Which servers are queried:

- the connected server;
- the servers from the Additional DNS servers field;
- all domain controllers of the forest (from AD);
- the NS records at the apex of the zone that contains the name (if the zone is on the connected server).

Each server gets four queries: UDP and TCP, without and with recursion. The answer timeout is 2.5 seconds.

| Column | Description |
|---|---|
| Server | Server name or address. |
| Transport | UDP or TCP. |
| Recursion | Whether the query had the recursion desired (RD) flag. |
| Code | Response code: NOERROR, NXDOMAIN, REFUSED, SERVFAIL and others. The suffix `· TC` means a truncated answer. Network errors appear as, for example, TimedOut. "Not verified" means the query could not be sent; the reason is in Data. |
| Section | Answer section: Answer, Authority, Additional. |
| Name, Type, TTL | Name, type and TTL of the answer record. |
| Serial | Serial number for an SOA record. |
| Data | Record data or the error text. |

Record type: A, AAAA, CNAME, DNAME, PTR, TXT, MX, SRV, NAPTR, NS, SOA, CAA.

## Result and how to verify it

Example: name `app.example.com`, type A, MMC running on `172.20.5.11` (network `HQ-Networks`). A server with a working `APP-HQ` policy answers `172.20.0.10`. A server without the policy, or with a policy not applied, answers `203.0.113.10` from the default scope. Such a server must be fixed: copy the policy and restart the DNS service if needed (see [Copying Split DNS to other NS](09-ns-sync.md)).

An answer that differs only in TTL usually comes from the cache of a recursive query. Compare the rows without recursion: that is the server's own answer.

## Limitations and warnings

- **The table sees only answers to this computer.** Policies evaluate the address of the MMC computer. The table does not show the answer for a client in another network: use the [policy simulator](07-policy-simulator.md) and `nslookup <name> <server>` from a client of that network.
- If there is NAT between the MMC computer and the server, the server sees the NAT address, not the computer.
- A server not reachable on port 53 (UDP or TCP) is shown with a network error, not as a server without the record.
- The table does not evaluate the answers or compare them with policies: it only shows what each server answered. To evaluate answers against policies, use Check answers in the policy copy window.

## See also

- [DNS policy simulator](07-policy-simulator.md)
- [Copying Split DNS to other NS](09-ns-sync.md)
- [Check zone on NS servers](../30-replication/01-zone-on-ns.md)
- [DNS server overview](../30-replication/04-server-overview.md)
- [Troubleshooting](../90-reference/02-troubleshooting.md)
