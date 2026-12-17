<!-- topic-id: ns-sync -->
# Copying Split DNS to other NS: check, copy, synchronize

**Where to open:**  
- zone with Split DNS → **Check Split DNS on NS...** (opens the Check zone on NS servers page);  
- zone → Zone query policies → select a policy → **Copy to NS...** or **Copy all zone policies to NS...**;  
- zone → Check zone on NS servers → **Repair Split DNS on NS...**, **Copy all missing networks to NS...**;  
- server node → Client networks → **Copy to NS...**, **Copy all missing networks to NS...**;  
- Split DNS setup wizard, last step → **Synchronize to NS...**.  
**Window:** `PolicyDeploymentDialog`

## Purpose

Client networks and policies are stored on each DNS server separately and are not replicated, even if the zone is in AD. The windows in this topic copy policies, networks and, if needed, zone scopes from the connected server to other NS, show a per-server preview, then check whether each server answers by the policy and restart the DNS service where needed.

## When to use

- After creating or changing a policy on one server: it must be deployed to all DCs, RODCs and other servers that clients query.
- When Check zone on NS servers shows differences in policies or networks.
- When a client gets a default-scope answer from one of the servers.
- When a new DNS server is added to Split DNS.

**Rule:** deploy policies and networks only with the "Copy DNS policy to NS servers" window. After applying, check the answers and restart the DNS service where the window shows "Policy not applied".

## Steps

**Deploy a policy to all NS of the zone and every DC/RODC**

1. Connect to the server where the policy is configured and works.
2. Open the zone → **Zone query policies**, select the policy and click **Copy to NS...**.
3. In the "Copy DNS policy to NS servers" window, the left pane lists the NS from the zone apex and every domain controller, RODCs included (names are read from AD). Add a non-domain server that holds a copy of the zone with **Add server...**. Wait until each server shows **Available**. Check the targets.
4. Select **Create missing client networks**. If a server lacks the policy scope, select **Copy missing Zone Scopes**.
5. Click **Preview**. Select a server row: the bottom pane shows the differences, missing networks and scopes, and CIDR differences.
6. If a server shows **Review CIDRs**, choose **Keep current** or **Replace with source** in the **CIDR choice** column.
7. Click **Apply ready changes** and confirm.
8. The window checks the answers of the servers it changed. The result is in the **Answer check** column.
9. If a server shows **Policy not applied**, click **Restart DNS service...** and confirm. The services are restarted one server at a time, then the answers are checked again.
10. If a server shows **Not verified** because this computer is outside the policy networks, check from a client in that network: `nslookup <name> <server>`.

**Check answers without copying**

1. Open the copy window for the policy.
2. Check the servers and click **Check answers**.

**Repair Split DNS from the zone check**

1. Click **Check Split DNS on NS...** or open the zone → **Check zone on NS servers**.
2. Select an NS with differences and click **Repair Split DNS on NS...**. The "Repair Split DNS on selected NS" window opens with all zone policies; the network and scope options are already selected and the selected NS is checked.
3. Follow steps 5–10 above. For record differences in shared scopes click **Review record changes...** (see [Comparing records](../30-replication/02-compare-records.md)).

**Synchronize from the wizard**

1. On the last wizard step click **Synchronize to NS...**.
2. The list holds the NS of the zone and the servers from saved connections. **Add zone NS and DCs...** and **Add server...** add other servers.
3. If a server lacks the zone, select **Create missing zones** and preview again.
4. Continue with steps 5–10.

**Copy client networks**

1. In Client networks select a network and click **Copy to NS...**, or click **Copy all missing networks to NS...**.
2. The list holds the servers from saved connections. **Add zone NS and DCs...** asks for a zone and adds its NS and every DC/RODC of the domain. **Add server...** adds a server by DNS name.
3. Click **Preview**, then **Apply ready changes**.

## Fields and options

Windows:

| Window | What it copies |
|---|---|
| Copy DNS policy to NS servers | One zone policy with its networks and scopes. The wizard's Synchronize to NS... window has the same title. |
| Copy zone policies to NS servers | All policies of the zone. |
| Repair Split DNS on selected NS | All zone policies with networks and scopes, started from the zone check page. |
| Copy client network to NS servers | One network, replacing differing CIDRs. |
| Copy missing client networks to NS servers | Only networks the server does not have. Existing networks are not changed. |

Window items:

| Item | Description |
|---|---|
| Target NS servers | The targets. Next to the name: "Checking...", "Available", "Unavailable". The tooltip shows why a server is unavailable. |
| Copy missing Zone Scopes | Create the scopes the server lacks and copy their records. Only for a primary zone on the target. |
| Create missing client networks | Create the missing networks with the source CIDRs. |
| Create missing zones | Wizard only. Create a file-backed primary zone on the server and copy its configuration. |
| Hide unavailable | Hide unavailable servers and exclude them from the preview. |
| Add zone NS and DCs..., Add server... | Re-read the zone NS and the domain controllers; add any DNS server by name. |
| Proposed changes | Table: Server, Status, Dependencies, CIDR choice, Answer check. |
| Selected server details | Differences (field: value on NS → source value), Missing networks, Different networks, Missing scopes, Details, answer check result. |
| Preview | Read each checked server and build the plan. |
| Apply ready changes | Apply the plan to servers in Create, Update, or Review CIDRs with a chosen decision. |
| Check answers | Query the checked servers and compare the answers with their policies. |
| Restart DNS service... | Restart the DNS service on servers with "Policy not applied". |
| Review record changes... | Compare the records of shared scopes and choose fixes (repair and wizard synchronization windows). |

Preview statuses:

| Status | Meaning |
|---|---|
| Create | The server has no such policy; it can be created. |
| Update | The policy exists but differs, or networks or scopes must be created. |
| Identical | The policy is already the same. No changes. |
| Review CIDRs | A network with the same name has other CIDRs. Choose Keep current or Replace with source. The choice applies to all such networks on this server. |
| Blocked | A network or scope is missing and cannot be created: the option is cleared, the network is missing on the source, or the target zone is secondary. The reason is in Details. |
| Not verified | The server could not be read. The reason is in Details. |
| Applied / Failed | Result of applying. |

Answer check statuses:

| Status | Meaning | What to do |
|---|---|---|
| Policy works | Every query sent got the answer the policy gives. | Nothing. |
| Partly verified | Some answers matched; the others got no answer or could not be predicted. | Read the details, check again. |
| Policy not applied | The server has the same policy and the same scope but answers otherwise. The service has not loaded the scope that arrived by AD replication. | Click Restart DNS service... |
| Answer differs | Another answer for another reason: no policy, policy disabled, it points to another scope, the scope has other records. The hint names the reason. | Fix the policy, scope or records. A restart does not help. |
| Server returned an error | SERVFAIL. A server problem, not a policy problem. | Check the zone and the DNS Server event log. |
| Not verified | Nothing to compare from this computer: it is outside the policy networks, there are no records, or the server is unreachable. | Check with `nslookup` from a client in the network. |
| Restart failed | The service did not answer after the restart. | Check the server by hand. |

The column also shows coverage, for example "Policy works · 3 of 3 answers matched".

How the check works: the window reads the server's own policies, networks and scopes, takes up to three names from the policy scopes (A, AAAA, CNAME, MX, SRV, TXT), computes the expected answer for this computer's address and sends the server one query over UDP.

How the restart works: the DNS service is stopped and started through CIM. The window waits up to 90 seconds until the service answers management calls and an SOA query for the zone again. The next server is restarted only after the previous one answers. If a server does not answer, the others are not restarted. The restart is recorded in the change journal.

## Result and how to verify it

- After applying, the server row shows "Applied" and the Answer check column shows "Policy works".
- The bottom of the window shows a summary: "Answers checked: works N, not applied N, …".
- On the Check zone on NS servers page the server's policies match the source.
- For branch networks: `nslookup <name> <server>` from a branch client.

Example `app.example.com`: the `APP-HQ` policy was copied to 5 DCs and 6 RODCs together with the `HQ-Networks` network. Right after copying the servers answered `203.0.113.10`: the scope `app.example.com-HQ` had reached them by AD replication and the service did not apply it. After the DNS service was restarted, the answer check showed "Policy works" on all 12 servers.

## Limitations and warnings

- **The check sees only answers to this computer.** It uses the address this computer uses toward the server. For policies of branch networks the result is "Not verified". If there is NAT between the computer and the server, the server sees another address.
- **Restarting the DNS service stops the server's answers**, usually for less than a minute. Its clients use their other DNS servers meanwhile. Administrator rights on the server are required.
- **Changing or re-enabling a policy does not make the service apply a scope that arrived by AD replication.** Only a restart helps.
- Targets: the zone NS and every DC/RODC of the connected server's domain (other domains of the forest are not listed — add their DCs with Add server...). If AD cannot be read, only the NS are listed. Any server other than the source can be a target; if it does not host the zone, the preview reports an error. Scope rename and record repair work only with the zone NS.
- In an AD-integrated zone the scope usually reaches other DCs by replication. If the preview shows a missing scope on a DC of the same partition, it is better to wait for replication or run Replicate AD partition... than to create the same scope on a second DC.
- A missing scope can be created only in a primary zone on the target.
- The window warns if the copied policy has the same processing order as another policy on the server: Windows DNS may shift the order of other policies.
- If the policy uses a server interface IP criterion, check by hand that it fits the target.
- Create missing zones creates a file-backed primary zone without dynamic updates and copies all scopes, records (except SOA and DNSSEC), networks and all zone policies. For an AD zone on domain controllers the copy is blocked: AD replication is used instead. Signed and reverse zones are not copied this way.
- Replacing CIDRs affects all policies on that server that refer to the network.
- Before writing, the window compares the plan with the preview. If the source or target changed, preview again.
- A network policy matches the source address of the query. For a branch behind a router that forwards queries or uses NAT, put the router's address into the network; do not include subnets that overlap with other sites.

## See also

- [How Split DNS works](01-concepts.md)
- [Server and zone query policies](05-policies.md)
- [Client networks](04-client-networks.md)
- [Zone Scopes](03-zone-scopes.md)
- [Check zone on NS servers](../30-replication/01-zone-on-ns.md)
- [Comparing records between servers](../30-replication/02-compare-records.md)
- [AD zone replication across controllers](../30-replication/03-ad-replication.md)
- [DNS response table](08-response-table.md)
