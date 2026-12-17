<!-- topic-id: policy-simulator -->
# DNS policy simulator

**Where to open:** tree → server node, **DNS server settings**, **Server query policies** or **Zone query policies** → **Simulate DNS policy...** (MMC Actions pane or context menu).  

## Purpose

The simulator shows which policy the connected server applies to a query from a client with a given IP address, and which scope the answer comes from. It sends nothing over DNS and changes nothing: the calculation uses the policies and client networks read from the server.

## When to use

- Check a new policy before enabling it for clients.
- Find out why a client from a certain network gets the wrong answer.
- Check the answer for a branch network that you cannot query from the MMC computer.
- Compare the decisions of different servers: connect to each one and repeat the simulation.

## Steps

1. Connect to the DNS server you want to check.
2. Click **Simulate DNS policy...**.
3. Enter the **Client IP address**, the **DNS name** and the **Server-local time (HH:mm)** (default `12:00`). Click OK.
4. Choose the **Record type** and click OK.
5. Read the table from top to bottom: this is the order in which the server checks the policies.

## Fields and options

Input:

| Field | Description |
|---|---|
| Client IP address | IPv4 or IPv6 address the server will see the query from. For clients behind a router that forwards queries or uses NAT, this is the router's address. |
| DNS name | Full query name, for example `app.example.com`. |
| Server-local time (HH:mm) | Time for the time-of-day criterion. |
| Record type | A, AAAA, CNAME, DNAME, PTR, TXT, MX, SRV, NAPTR, NS, SOA. |

Result:

| Column | Description |
|---|---|
| Zone | The server's zone that contains the name. Empty if the server has no zone for the name or the name is in a delegated child zone. |
| Policy, Level, Order | The policy checked: name, level (server or zone) and processing order. |
| Status | Result of checking the policy (see below). |
| Action | ALLOW, DENY or IGNORE. |
| Zone Scopes | For a zone ALLOW policy — scopes with weights, for example `app.example.com-HQ (1)`. |
| Criteria | Criteria of the policy. |

Statuses:

| Status | Meaning |
|---|---|
| **Does not match** | The policy does not apply. Checking continues. |
| **Match** | The policy applies. Its action and scopes give the answer. Checking stops. |
| **Not verified** | The decision depends on a criterion the simulator cannot evaluate. Checking stops at this policy. |
| **Default scope** | No policy matched: the answer comes from the ordinary records of the zone. |
| **Not authoritative for query** | No policy matched, and the server has no zone for the name. |

Order of checking: first the enabled server-level policies (except recursion policies), then the enabled zone policies, each group in processing order.

## Result and how to verify it

Example for `app.example.com` on a server with the `APP-HQ` policy:

- client `172.20.5.11`, type A: row `APP-HQ` with "Match", scopes `app.example.com-HQ (1)`; the answer will be `172.20.0.10`;
- client `10.50.1.10`: `APP-HQ` — "Does not match", last row "Default scope"; the answer will be `203.0.113.10`.

The simulator shows the decision by configuration. Check the actual answer with:

- the [DNS response table](08-response-table.md) — for the address of the MMC computer;
- `nslookup <name> <server>` from a client of the network concerned;
- **Check answers** in the policy copy window ([Copying Split DNS to other NS](09-ns-sync.md)).

## Limitations and warnings

- The simulator evaluates these criteria: client network, query name (FQDN, including `*`), query type, IP version (from the client address), time of day. It does not evaluate the server interface IP, transport and ECS criteria and stops on them with "Not verified".
- A time exactly on an interval boundary (for example `18:00` for `09:00-18:00`) also gives "Not verified".
- The simulator does not check whether the name exists in the chosen scope. If the scope has no record, the server may return an empty answer or NXDOMAIN.
- The simulator covers only the connected server. Other servers may lack the policy or the network: policies and networks are not replicated.
- A server that received the zone scope by AD replication may not apply the policy until the DNS service is restarted. The simulator shows "Match", but the actual answer comes from the default scope. Only real answers reveal this.
- Recursion policies are not simulated.

## See also

- [Server and zone query policies](05-policies.md)
- [Policy criteria, time of day, values](06-policy-criteria.md)
- [DNS response table](08-response-table.md)
- [Copying Split DNS to other NS](09-ns-sync.md)
- [Troubleshooting](../90-reference/02-troubleshooting.md)
