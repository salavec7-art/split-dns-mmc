<!-- topic-id: split-wizard -->
# Split DNS setup wizard

**Where to open:** tree → server node, Forward Lookup Zones or a zone node → **Split DNS setup wizard** (MMC Actions pane or context menu). The **Add DNS zone...** command opens the same wizard in standard zone mode.  
**Window:** `SplitSetupWizard`

## Purpose

In one pass the wizard creates on the connected server everything Split DNS needs: a zone (or uses an existing one), a custom zone scope, a client network and a zone policy. After applying it shows the expected answers and opens copying of the configuration to other NS.

The window title is "DNS zone setup wizard". The same wizard also creates a standard primary zone without Split DNS.

## When to use

- First Split DNS configuration for a zone that has no enabled ALLOW policy with a custom scope yet.
- A trial on one test name that does not affect the other names of the zone.
- Creating a new primary zone (file-backed or in AD).

For a zone where Split DNS is already configured the wizard is not offered. The **Check Split DNS on NS...** command is shown instead.

## Steps

1. Select the server node, Forward Lookup Zones or a zone and click **Split DNS setup wizard**.
2. **Step 1 · DNS zone.** In **DNS configuration** keep **Split DNS zone**. In **Zone type** choose **Use an existing zone** and pick the zone, or create a new file-backed or AD-integrated zone. Click **Next**.
3. **Step 2 · Zone Scope.** Enter the custom scope name (default `internal`). For an existing zone select **Copy default records** if both client groups should start with the same records. Click **Next**.
4. **Step 3 · Client networks.** Choose an existing network, or select **Create a client network** and enter the name and CIDR prefixes. Click **Next**.
5. **Step 4 · Query policy.** Enter the policy name (default `Split-DNS`). For a safe trial fill in **Test record** and two different IP addresses. Leave **Enable the policy now** cleared if the scope records are not ready. Click **Next**: the wizard validates the input on the server.
6. **Step 5 · Review the configuration.** Read the summary: server, zone, scope, network with its CIDRs, policy name and state, number of existing zone policies. Click **Finish**.
7. **Step 6 · Verify and synchronize.** The wizard shows the expected answers for the selected network and for other networks. To check another name, enter it and click **Check configured answers**.
8. Click **Synchronize to NS...** to copy the policy, network and scope to other DNS servers (see [Copying Split DNS to other NS](09-ns-sync.md)). Then click **Close**.

**Back** returns to the previous step until you click Finish. After Finish you cannot go back.

## Fields and options

| Step | Field | Description |
|---|---|---|
| 1 | DNS configuration | **Split DNS zone** — six steps. **Standard DNS zone** — only a primary zone is created, two steps. |
| 1 | Zone type | **Use an existing zone** (Split DNS only), **Create a file-backed zone**, **Create an AD-integrated zone**. |
| 1 | Existing primary zone | Primary forward lookup zones where Split DNS is not configured yet. |
| 1 | New DNS zone | Name of the new forward lookup zone, for example `example.com`. The zone is created without dynamic updates. An AD zone is created with replication to the DNS servers of the domain. |
| 2 | Zone Scope | Custom scope name: Latin letters, digits, `_`, `.`, `-`, up to 63 characters; not equal to the zone name or an existing scope. |
| 2 | Copy default records | Existing zone only. Copies all records of the default scope into the new scope. |
| 3 | Create a client network | Selected — create a new network. Cleared — choose an existing one. |
| 3 | Existing client network | Networks of the connected server. |
| 3 | New client network | Name without commas or semicolons. A network with this name must not exist. |
| 3 | IPv4 CIDR prefixes / IPv6 CIDR prefixes | For example `192.0.2.0/24`. Separate several prefixes with commas. At least one prefix is required. |
| 4 | Policy name | Name of the new zone policy. A policy with this name must not exist. |
| 4 | Test record (optional) | A single label without dots that is not in the zone yet, for example `splittest`. If set, the policy applies only to this name. |
| 4 | Default IP address | Address of the test record in the default scope (A for IPv4, AAAA for IPv6), TTL 5 minutes. |
| 4 | Custom scope IP address | Address of the test record in the new scope. Must differ from the default address. |
| 4 | Enable the policy now | Enable the policy after it is created. Without a test record this is allowed only if records other than SOA and NS were copied into the scope. |
| 6 | Name field | Name to check: a full name in the zone or a single label. After applying it holds the test name or the zone name. |

What the wizard creates:

- the zone scope (with copied records if selected);
- the client network, if **Create a client network** is selected;
- two test records, if a test record is entered;
- an ALLOW zone policy: ClientSubnet `EQ,<network>`, scope `<scope>,1`, and with a test record also FQDN `EQ,<name>.<zone>`. The policy is created disabled and enabled only if **Enable the policy now** is selected.

## Result and how to verify it

Step 6 shows:

- **Selected network (…) · scope …** — records the clients of the selected network will get;
- **Other networks · default scope …** — records for everyone else;
- **The policy is disabled…** if the policy is not enabled: both groups then use the default scope;
- **This name is outside the new policy's test-name criterion** if you check a name other than the test name;
- **Earlier enabled zone policies: N** — policies checked before the new one that may override it.

This is a calculation from the records and the policy on the server, not a DNS query. Check the actual answer with:

- `nslookup <name> <server>` from a computer inside the selected network and from one outside it;
- the [DNS response table](08-response-table.md) from the computer running MMC;
- the [DNS policy simulator](07-policy-simulator.md) for an address from each network.

Example: for `app.example.com` this setup would give the scope `app.example.com-HQ` with `172.20.0.10`, the network `HQ-Networks` (`172.16.0.0/12`) and an ALLOW policy for that network (see [How Split DNS works](01-concepts.md)).

## Limitations and warnings

- The wizard works only on the connected server. The network and policy do not appear on other DNS servers by themselves: copy them with **Synchronize to NS...** and check the answers.
- If the zone is in AD and other DCs receive the new scope by replication, their DNS service may not apply the policy until it is restarted. Use **Check answers** and **Restart DNS service...** in the copy window (see [Copying Split DNS to other NS](09-ns-sync.md)).
- An AD zone is created with the "DNS servers in the domain" replication scope. To store it in the forest partition, like `app.example.com`, change the storage in [zone properties](../10-zones/03-02-type-storage.md).
- The new policy is added without an explicit processing order. Enabled policies already in the zone may be checked first. You can change the order in the [policy editor](05-policies.md).
- The wizard refuses a zone that already has an enabled ALLOW policy with a custom scope: "Split DNS is already configured for this zone".
- If applying stops, the error message lists the objects already created. They are not removed automatically: check them and remove or complete them manually.
- Before applying, the wizard compares the configuration again. If something changed between the preview and Finish, it asks you to preview again.

## See also

- [How Split DNS works](01-concepts.md)
- [Zone Scopes](03-zone-scopes.md)
- [Client networks](04-client-networks.md)
- [Server and zone query policies](05-policies.md)
- [Copying Split DNS to other NS](09-ns-sync.md)
- [Adding and deleting a zone](../10-zones/02-zone-add-delete.md)
