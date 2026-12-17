<!-- topic-id: a-ptr -->
# A and PTR records: creation and consistency

**Where to open:** **Add** → type A → **Create associated PTR record** check box; **DNS server audit...** → **Check A and PTR consistency** check box  

## Purpose

Two features help keep forward and reverse records consistent:

- **Create associated PTR record**, when you add an A record, creates the PTR for its address at the same time;
- the audit check **Check A and PTR consistency** finds A records without a PTR and PTR records that point to another name or address.

## When to use

- When you add a server or device with a static address.
- After moving servers to new addresses or bulk changes, to find stale PTR records.

## Steps

**Create an A record with its PTR**

1. Open a zone scope or the zone node and click **Add**.
2. Choose type A and click **Next**.
3. Fill in the name, address and TTL.
4. Select **Create associated PTR record** and click **Apply**.

**Check A and PTR consistency**

1. On the server or zone node, click **DNS server audit...**.
2. In **Zones to audit**, select the forward and reverse zones.
3. Select **Check A and PTR consistency**. At the **Full** level it is turned on automatically for internal servers.
4. Click **Run audit** and filter the results by the check names below.

## Fields and options

**Check results**

| Result | Severity | Meaning |
|---|---|---|
| Address has no PTR | Review | The PTR query for the A record address returned no names. |
| PTR points to a different name | Review | The PTR of the address points to a name that no longer resolves to this address (stale PTR). |
| PTR names another host of this address | Information | The address has several names; the PTR points to one of them and it resolves back to the address. This is acceptable. |
| PTR target has no A record | Review | The name in the PTR does not resolve to an address. |
| PTR target resolves to a different address | Review | The name in the PTR resolves, but to another address. |
| A and PTR consistency could not be checked | Not verified | The query failed (time-out, refusal). |

## Result and how to verify it

- The created PTR appears in the reverse zone of the address. Check: `Resolve-DnsName <address> -Type PTR -Server <server>`.
- In the audit report the rows of this check contain the record name, scope and server answer. Double-clicking a row closes the audit window and goes to that zone in the snap-in.

## Limitations and warnings

- **Create associated PTR record** exists only for A records and only on creation. AAAA records do not have it.
- The DNS server itself creates the PTR, in a reverse zone on the same server. If no matching reverse zone is hosted there, no PTR appears: check the result.
- Editing or deleting an A record does not change or delete its PTR.
- The audit check looks only at default-scope records and only at IPv4 (A, and PTR in `in-addr.arpa`).
- Queries go from the MMC computer to the connected DNS server. The result depends on what the server answers to this computer.
- In large AD zones the check produces many rows and makes the audit longer.

## See also

- [Records: create, edit, delete](04-records.md)
- [DNS server audit: running and options](../40-audit/01-run.md)
- [Audit check reference](../40-audit/03-checks.md)
- [Search all zones](12-search.md)
