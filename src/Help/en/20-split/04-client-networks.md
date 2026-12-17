<!-- topic-id: client-networks -->
# Client networks

**Where to open:** tree → server node → **Client networks** (all networks of the server); tree → zone with Split DNS → **Client networks** (networks referenced by the zone policies); policy editor → **Client networks** row → **Select…** (network picker).  
**Window:** `ClientNetworkPicker`

## Purpose

A client network is a named list of IPv4 and IPv6 CIDR prefixes on a DNS server. A policy compares the source address of a query with it. Here you create, change, delete, search, rename and copy networks to other servers.

## When to use

- Before creating a policy that should apply to a group of clients.
- When the subnets of a branch or office change.
- When you need to know which policies use a network.
- When a network must be copied to another DNS server.

## Steps

**Create or change a network in the server list**

1. Select the server node → **Client networks**.
2. Click **Add network...**, or select a network and click **Edit network...**.
3. Fill in the name, the IPv4 and the IPv6 prefixes. Separate several prefixes with commas.
4. Click OK. The network is written to the connected server immediately.

If you enter another name while editing, the snap-in offers to rename the network. It creates a network with the new name, updates the references in all server and zone policies of this server and deletes the old network after checking the references.

**Select networks for a policy**

1. In the policy editor, in the **Client networks** row click **Select…** in the **Equals (EQ)** or **Excludes (NE)** column.
2. Select the networks with check boxes.
3. If needed, create or change a network with **Add...**, **Edit...**, **Delete...** or the list's context menu.
4. Click **Use selected**. The names of the checked networks are put into the field, separated by commas.

**See where a network is used**

1. Select the network and click **View policies**.
2. The table "Policy references · EQ includes the network, NE excludes it" opens. Double-click a row to open the policy.

**Copy a network to other servers**

1. Select the network and click **Copy to NS...**, or click **Copy all missing networks to NS...** for all networks.
2. Select the servers and click **Preview**, then **Apply ready changes**. See [Copying Split DNS to other NS](09-ns-sync.md).

## Fields and options

Server Client networks list:

| Column or button | Description |
|---|---|
| Name | Network name. No commas or semicolons. |
| IPv4, IPv6 | CIDR prefixes separated by commas. |
| Add network..., Edit network..., Delete network... | Create, change or delete a network on the connected server. |
| View policies | Server and zone policies where the network is included (EQ) or excluded (NE). |
| Copy to NS... | Copy the selected network to other servers, replacing differing CIDRs. |
| Copy all missing networks to NS... | Create on other servers the networks they do not have. Existing networks are not changed. |
| Back up networks... | Save all networks of the server to a file (see [Zone backup](../10-zones/10-backup.md)). |
| Search | By name, by prefix and by IP address: an address finds the networks that contain it. |

View policies table:

| Column | Description |
|---|---|
| Zone | Zone of the policy. `(Server-wide)` — a server-level policy. |
| Policy | Policy name. |
| Network criterion | EQ — network included, NE — excluded. |
| Enabled, Order, Action | State, processing order and action of the policy. |
| Zone / recursion scopes | Scopes and weights the policy sends to. |
| Criteria (AND / OR) | All criteria of the policy and how they combine. |

Network picker (`ClientNetworkPicker`):

| Item | Description |
|---|---|
| List | Networks of the server with prefixes. A check box puts the network into the criterion. A network that is not on the server is marked `(not found on server)`. |
| Add... | "Create client network" window: Name, IPv4 CIDR prefixes, IPv6 CIDR prefixes, Create button. |
| Edit... | "Edit client network" window: the name cannot be changed, the prefixes can. Save button. |
| Delete... | Delete the network after confirmation. The name is also removed from the fields of the current policy. |
| Use selected | Put the checked networks into the criterion field. |

## Result and how to verify it

- The network appears in the Client networks list with the prefixes you entered.
- View policies shows which policies use it and whether they are enabled.
- Check whether a client belongs to the network by searching its IP address in the network list, or with the [policy simulator](07-policy-simulator.md).

## Limitations and warnings

- **Networks are stored on each DNS server separately and are not replicated**, even if the zone is in AD. The network must exist on every DC, RODC and other server whose policy refers to it.
- Network changes in the picker are written to the server immediately, before you click Apply in the policy editor. Cancelling the editor does not undo them.
- Changing the prefixes affects all policies on this server that refer to the network.
- An empty IPv4 or IPv6 field while editing removes the prefixes of that family. At least one prefix is required.
- The DNS server does not allow deleting a network that a policy uses.
- A policy matches the source address of the query as the DNS server sees it. For clients behind a router that forwards queries itself or uses NAT, put the router's address into the network, not the client subnet. Example (addresses are illustrative): branch clients are in `10.50.1.0/24`, the router forwards their queries through a tunnel from `10.200.0.7`, so the network contains `10.200.0.7/32`.
- Do not include subnets that overlap with other sites, such as shared Wi-Fi ranges. Clients of other sites would match the policy.
- A rename changes references only on the connected server. On other servers the network keeps the old name.

## See also

- [How Split DNS works](01-concepts.md)
- [Server and zone query policies](05-policies.md)
- [Policy criteria, time of day, values](06-policy-criteria.md)
- [Copying Split DNS to other NS](09-ns-sync.md)
- [Check zone on NS servers](../30-replication/01-zone-on-ns.md)
- [Zone backup](../10-zones/10-backup.md)
