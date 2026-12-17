<!-- topic-id: policies -->
# Server and zone query policies

**Where to open:** tree → server node → **Server query policies**; tree → zone → **Zone query policies**; tree → server node → **Zone policies** (policies of all zones on the server).  
**Window:** `PolicyEditor`

## Purpose

A query resolution policy decides how the DNS server answers a query. A zone policy sends matching queries to selected zone scopes (ALLOW), refuses them (DENY) or does not answer (IGNORE). A server policy refuses or ignores any queries, and recursion policies choose a recursion scope. Here you create, change, enable, disable, delete and order policies.

## When to use

- Send the clients of a network to a custom zone scope (the main Split DNS scenario).
- Deny or ignore queries by network, name, type, transport or time of day.
- Change the processing order when one policy overrides another.
- Turn a policy off temporarily without deleting it.

## Steps

**Create a zone policy**

1. Select the zone → **Zone query policies** and click **Add**.
2. In the "New DNS policy (disabled)" window enter the **Name**.
3. In **Action** choose ALLOW, DENY or IGNORE.
4. If needed, set **Processing order** and **Combine criteria**.
5. For ALLOW click **Select…** next to **Zone Scopes**, check the scopes and set the weights (see [Policy criteria](06-policy-criteria.md)).
6. Fill in at least one criterion in the **Equals (EQ)** and **Excludes (NE)** columns.
7. Check the **Criteria and scopes preview** line and click **Apply**.
8. The policy is created **disabled**. Check the scopes and networks, then select the policy and click **Enable / Disable**.

**Change a policy**

1. Select the policy and click **Edit**, or double-click the row.
2. Change the order, the criteria combination, the scopes or the criteria. The name and the action cannot be changed.
3. Click **Apply**. Empty fields keep their current values.

**Enable, disable, delete**

1. Select the policy.
2. Click **Enable / Disable** or **Remove** and confirm.

A **server policy** is created the same way on the **Server query policies** page. Available actions: DENY, IGNORE, Recursion ALLOW, Recursion DENY, Recursion IGNORE. For Recursion ALLOW specify the **Recursion scope**.

## Fields and options

Policy editor:

| Field | Description |
|---|---|
| Name | Policy name. Set only when creating. |
| Action | Zone policy: ALLOW, DENY, IGNORE. Server policy: DENY, IGNORE and the same actions for recursion (Recursion …). Set only when creating. |
| Processing order | Positive integer. A lower number is checked first. |
| Combine criteria | **AND (all criteria)** — all criteria must match. **OR (any criterion)** — one is enough. |
| Zone Scopes | ALLOW in a zone only. `scope,weight` pairs separated by semicolons, for example `edge,1;internal,2`. The weight is an integer greater than zero. |
| Recursion scope | Recursion ALLOW at server level only. One recursion scope. |
| Criteria | Client networks, DNS server interface IP, query name (FQDN), DNS query type, transport, IP version, time of day. See [Policy criteria](06-policy-criteria.md). |
| Criteria and scopes preview | The resulting expression and scopes as the server will get them. The text can be copied. |

Policy list:

| Column | Description |
|---|---|
| Name, Order, Enabled, Action | Name, processing order, state and action. |
| Applies on | What the policy applies to (query or recursion). |
| Condition | AND or OR. |
| Criteria | All criteria of the policy. |
| Scopes and weights | Zone or recursion scopes with weights. |

Commands on the zone policy page:

| Command | Description |
|---|---|
| Add, Edit, Remove | Create, change, delete a policy. |
| Enable / Disable | Switch the state after confirmation. |
| Copy to NS... | Copy the selected policy to the NS of the zone (see [Copying Split DNS to other NS](09-ns-sync.md)). |
| Copy all zone policies to NS... | Copy all policies of the zone. |
| Simulate DNS policy... | Check which policy applies to a client. |
| Back up zone policies... | Save the zone policies and their networks to a file. |

The **Zone policies** page shows the policies of all zones: zone, policy, state, action. **Show zones without policies** adds zones that have none. **Add policy...**, **Edit policy...** and **Delete policy...** are in the row context menu.

## Result and how to verify it

- The policy appears in the list with its order number and state.
- For a zone with an enabled ALLOW policy pointing to an existing scope, the Split DNS column of the zone list shows "Configured".
- Check the decision with the [simulator](07-policy-simulator.md) for an address inside the policy network and one outside it.
- Check the actual answer with the [DNS response table](08-response-table.md) or `nslookup <name> <server>` from a client of the network concerned.

## Limitations and warnings

- **A policy exists only on the connected server.** It is not replicated through AD. Copy it to all DCs, RODCs and other servers that clients query with **Copy to NS...** and check the answers (see [Copying Split DNS to other NS](09-ns-sync.md)).
- **A new policy is created disabled.** Enable it after checking the scopes and networks.
- The action and the name cannot be changed after creation. To change them, create a new policy and delete the old one.
- Clearing both fields of a criterion while editing does not remove the criterion: it is kept. To remove a criterion, recreate the policy.
- If two policies have the same order, Windows DNS may shift the order of other policies.
- The ECS (EDNS Client Subnet) criterion cannot be set in the editor. If a policy has it, the snap-in shows and copies it.
- If the server sees the query from the address of a branch router (forwarding or NAT), a policy for the client network does not match. Put the router's address into the network.

## See also

- [How Split DNS works](01-concepts.md)
- [Policy criteria, time of day, values](06-policy-criteria.md)
- [Client networks](04-client-networks.md)
- [DNS policy simulator](07-policy-simulator.md)
- [Copying Split DNS to other NS](09-ns-sync.md)
- [Zone backup](../10-zones/10-backup.md)
