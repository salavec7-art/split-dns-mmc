<!-- topic-id: forwarders -->
# Forwarders and conditional forwarders

**Where to open:** server forwarders — tree → server node → DNS server settings, row Server forwarders; conditional forwarders — tree → server node → Conditional forwarders  

## Purpose

- **Server forwarders** are upstream DNS servers that receive queries this server cannot answer from its own zones and cache.
- A **conditional forwarder** is a separate zone of the forwarder type: queries for one domain (for example, a partner domain or another forest) go to the listed addresses.

The snap-in shows and changes both lists, tells which public resolver is behind a forwarder address, and checks whether the addresses of a conditional forwarder answer from every domain controller.

## When to use

- Replace or align the server forwarders on all domain controllers.
- Find mixed forwarders: for example, the basic and the "safe" Yandex DNS together. The answer then depends on which server replied first.
- Add, change or delete a conditional forwarder, move it from a file to AD or between AD replication scopes.
- After a branch is closed or addresses change, find conditional forwarders that point to dead addresses.

## Steps

### Server forwarders

1. Open the **DNS server settings** node and point at the **Server forwarders** row. For each known address the tooltip shows the public resolver profile and filtering level; unknown addresses are listed on a separate line.
2. Select the row and click **Edit**.
3. Enter the addresses one per line (IPv4 or IPv6) and click OK.
4. Confirm "Apply Server forwarders on …?".

### Conditional forwarders

1. Select the **Conditional forwarders** node in the tree.
2. To add a forwarder, click **Add**. In the **Add conditional forwarder** window enter the domain name in the first field and the addresses in **Master server IP addresses**, one per line.
3. In the **Store conditional forwarder** window choose where to store it (see the table below).
4. To change the addresses, select the row and click **Edit**. The name cannot be changed in the **Edit conditional forwarder** window.
5. To move the forwarder to another AD replication scope, select the row, click **Change AD replication scope...**, choose the scope and confirm "Move conditional forwarder … to AD replication scope …?".
6. To delete a forwarder, select the row, click **Remove** and confirm.
7. To check the addresses from every controller, click **Check forwarding from DCs...** (see the separate topic).

## Fields and options

**Columns of the Conditional forwarders page**

| Column | Shows |
|---|---|
| Name | The domain whose queries are forwarded. |
| Master server IP addresses | Addresses the queries go to. |
| AD partition | Directory partition where the forwarder is stored; empty for a file-stored forwarder. |
| AD integrated | True if the forwarder is stored in AD. |

**Where a conditional forwarder is stored**

| Value in the list | Meaning |
|---|---|
| File | The forwarder exists only on this server, in the server registry and files. Other DNS servers do not get it. Available only when adding. |
| Domain | DomainDnsZones partition: all DNS servers on the domain controllers of this domain. |
| Forest | ForestDnsZones partition: all DNS servers on the domain controllers of the forest. |
| Legacy | Domain partition: all domain controllers, compatible with Windows 2000. |

**Tooltip of the Server forwarders row**

- For a known public address: "profile (level): addresses". Levels: None — no filtering, Malware — malware and phishing, Ads — ads, trackers and malware, Family — adult content and malware, Account — filtering is set in the provider account.
- If known addresses have different filtering levels, the value is highlighted and the tooltip adds "Forwarders use different filtering levels: answers depend on which forwarder replies."
- Recommended: 2–3 reachable resolvers with the same filtering level, the same list on all domain controllers. An empty list means the server resolves through root hints.

## Result and how to verify it

- After a change the page is read again: the new addresses are in the row or in the table.
- For a conditional forwarder run **Check forwarding from DCs...**: every controller should show SOA for every address over UDP and TCP.
- An AD-stored forwarder appears on other DNS servers after AD replication. A file-stored forwarder must be created on each server separately.
- Changes are written to the change journal on the MMC computer.

## Limitations and warnings

- The server forwarder list cannot be made empty: the snap-in requires at least one address. Forwarding can be turned off in the standard DNS console.
- The snap-in does not show or change the forwarder timeout and the "Use root hints if no forwarders are available" flag. With that flag on, filtering on the forwarders is bypassed through the root servers.
- Server forwarders are a setting of each DNS server and are not replicated through AD. Change them on every controller.
- A forwarder cannot be moved back from AD to a file: File is not accepted in Change AD replication scope....
- The Conditional forwarders node shows only the forwarders of the connected server. Check file-stored forwarders on other servers on each server or through DNS server overview....

## See also

- [Checking forwarding from domain controllers](05-dc-forwarding.md)
- [DNS server settings](01-server-settings.md)
- [Root hints, recursion and cache](03-root-hints-recursion.md)
- [Cleanup after a retired domain controller](09-dc-cleanup.md)
- [DNS server overview](../30-replication/04-server-overview.md)
- [Audit check reference](../40-audit/03-checks.md)
