<!-- topic-id: policy-criteria -->
# Policy criteria, time of day, values

**Where to open:** policy editor (**Add** or **Edit** on the Zone query policies or Server query policies page) → **Select…** buttons in the criteria rows and next to the Zone Scopes field.  
**Window:** `PolicyValuePicker`

## Purpose

This topic describes the criteria table of the policy editor and the value pickers: scopes with weights, query types, interface addresses, transport, IP version and time-of-day intervals.

## When to use

- You need to limit a policy to a client network, a name, a query type or a time.
- You need to spread answers between several scopes by weight.
- You need to exclude some clients or names from a policy (NE column).

## Steps

1. Open the policy editor.
2. In the row of the criterion enter values in the **Equals (EQ)** and/or **Excludes (NE)** column. Separate several values with commas.
3. Or click **Select…** to the right of the field, check the values and click **Use selected**.
4. For ALLOW in a zone click **Select…** next to **Zone Scopes**, check the scopes in the **Use** column and enter the **Weight** of each. Click **Use selected**.
5. For time of day click **Select…**, set the start and end, click **Add interval**. Repeat for other intervals and click **Use intervals**.
6. Check the **Criteria and scopes preview** line and click **Apply** in the editor.

## Fields and options

Criteria:

| Criterion | What is compared | How to set values |
|---|---|---|
| Client networks | The source address of the query against the network prefixes. | Client network names. **Select…** opens the [network picker](04-client-networks.md). |
| DNS server interface IP | The server address the query arrived on. | **Select…** lists the listening addresses of the server (or all its addresses). |
| Query name (FQDN) | The queried name. | Typed by hand, for example `host.example.com` or `*.example.com`. No picker. |
| DNS query type | The record type in the query. | **Select…** lists ANY, A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT and other types of the server. |
| Transport (UDP or TCP) | The query protocol. | UDP, TCP. |
| IP version (IPv4 or IPv6) | The protocol the query arrived over. | IPv4, IPv6. |
| Time of day | Local time of the DNS server. | `HH:MM-HH:MM` intervals separated by commas, for example `09:00-18:00`, or two intervals with a lunch break: `09:00-13:00,14:00-18:00`. |

How values combine:

| Where | Rule |
|---|---|
| Within EQ | One matching value is enough. |
| Within NE | No value may match. |
| EQ and NE of one criterion | Both must hold. |
| Different criteria | By **Combine criteria**: AND — all, OR — any. |

The server stores a criterion as `EQ,value1,value2;NE,value3`. The preview and the policy list show it the same way.

Value picker (`PolicyValuePicker`):

| Item | Description |
|---|---|
| Use | Check box: the value goes into the field. |
| Second column | The value: scope, type, address, protocol. |
| Weight | Zone scopes only. An integer greater than zero. Default 1. |
| Use selected | Put the checked values into the field. For scopes the result looks like `scope,weight;scope,weight`. |

For a recursion scope the picker allows only one row.

Time-of-day picker (`PolicyTimePicker`):

| Item | Description |
|---|---|
| Starts and Ends | Hours and minutes. Default 09:00 and 18:00. |
| Add interval | Add the interval to the list. The end must be later than the start. |
| Update selected | Replace the selected interval. |
| Remove | Remove the selected interval. |
| Use intervals | Put the intervals into the field, separated by commas. If the list is empty and was not changed, the current interval is used. |

## Result and how to verify it

- The **Criteria and scopes preview** line shows the resulting expression, for example `ClientSubnet=EQ,HQ-Networks` and `ZoneScope=app.example.com-HQ,1`.
- After Apply the values appear in the Criteria and Scopes and weights columns of the policy list.
- Check the match with the [policy simulator](07-policy-simulator.md): enter the client address, the name and the time.

## Limitations and warnings

- Time of day is the local time of the DNS server, not of the client and not of the MMC computer.
- An interval across midnight cannot be set in the picker: the end must be later than the start. Use two intervals, for example `22:00-23:59` and `00:00-06:00`.
- If a saved value is missing from the picker list, the picker warns about it. Click Cancel to keep the field unchanged.
- When editing a policy, clearing both fields of a criterion does not remove the criterion.
- The ECS (EDNS Client Subnet) criterion cannot be set in the editor.
- The simulator does not evaluate the interface IP and transport criteria: it stops on them with "Not verified".
- A client network policy matches the source address of the query. If queries come through a router that forwards them or uses NAT, use the router's address.

## See also

- [Server and zone query policies](05-policies.md)
- [Client networks](04-client-networks.md)
- [Zone Scopes](03-zone-scopes.md)
- [DNS policy simulator](07-policy-simulator.md)
