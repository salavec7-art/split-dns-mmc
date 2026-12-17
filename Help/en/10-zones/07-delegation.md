<!-- topic-id: delegation -->
# DNS delegation

**Where to open:** zone list or zone page → select the parent zone → **Add DNS delegation...**  

## Purpose

The wizard creates a delegation of a subdomain in the parent zone (NS records and, when needed, glue A/AAAA records). Before creating it, the wizard checks that the specified server really answers for the child zone.

## When to use

- A subdomain (for example, `lab.example.com`) is served by separate DNS servers.
- You need to hand over a child zone to another team or another server.

## Steps

1. Select the parent zone (primary, writable) and click **Add DNS delegation...**.
2. In **Child zone**, enter the subdomain name. You can enter only the first label (`lab`): the parent zone name is appended automatically.
3. In **Name server**, enter the fully qualified name of the child zone's DNS server, for example `dc01.example.com`.
4. If the server is inside the delegated zone (for example, `ns1.lab.example.com`), enter its addresses in **Glue IP addresses**, one per line.
5. Click **Apply**. A check table opens: each server address is queried over TCP and UDP for the SOA of the child zone, without recursion.
6. If every row shows **Authoritative SOA confirmed**, click **Create delegation...** and confirm "Create the delegation for … in …?".

## Fields and options

| Field | What to enter |
|---|---|
| Child zone | Subdomain name of the parent zone. A short name is completed with the parent zone name. |
| Name server | Fully qualified name (FQDN) of one DNS server of the child zone. |
| Glue IP addresses | Addresses of the name server. Required if the server is inside the child zone. Allowed only if the server name belongs to the parent zone. |

**Check table**

| Column | Contents |
|---|---|
| Zone | The child zone. |
| Server | The name server name. |
| Address | Glue IP address, or the server name if no addresses were entered. |
| Transport | TCP or UDP. |
| Status | **Authoritative SOA confirmed** or **Authoritative SOA not confirmed**. |
| Details | Response codes from the server. |

## Result and how to verify it

- A child zone node with an NS record (and glue A/AAAA records, if entered) appears in the parent zone. The zone page reloads.
- The operation is written to the change journal (**Change journal...**).
- Check: `Resolve-DnsName lab.example.com -Type NS -Server <parent zone server>`; **DNS server audit...** also checks delegations.

## Limitations and warnings

- One run adds one name server. To add a second NS, run the wizard again for the same child zone.
- The parent zone must be primary and writable. Otherwise: "Select a writable primary zone for delegation."
- **Create delegation...** is enabled only when the SOA answer is confirmed for every address and both transports. The check cannot be bypassed.
- Check queries are sent from the computer running MMC. If that computer cannot reach the child zone server (firewall, another segment), the delegation cannot be created, even if the DNS server itself can reach it.
- The wizard does not create the child zone on its server: the zone must already exist and answer.
- The wizard does not edit or delete delegations. Delegation NS records are changed as ordinary records in the subdomain folder.

## See also

- [Records: create, edit, delete](04-records.md)
- [Zone properties: Name Servers](03-04-name-servers.md)
- [DNS server audit: running and options](../40-audit/01-run.md)
- [Requirements and permissions](../00-start/02-requirements.md)
