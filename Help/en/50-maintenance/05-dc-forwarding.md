<!-- topic-id: dc-forwarding -->
# Checking forwarding from domain controllers

**Where to open:** tree → server node → Conditional forwarders → select a row → Actions ▾ → Check forwarding from DCs...  

## Purpose

The command checks whether every domain controller in the forest gets an answer from the addresses of the selected conditional forwarder. From each controller, an SOA query for the forwarded domain is sent to each forwarder address over UDP and over TCP. This shows which address does not answer and from which controller: for example, because of a branch firewall or a server that is switched off.

The command only reads. No settings are changed.

## When to use

- After creating or changing a conditional forwarder, especially an AD-stored one: it takes effect on all controllers, and their network access to the addresses differs.
- An audit or users report that names of a partner domain do not resolve everywhere.
- Before removing an old address from a forwarder: make sure the remaining addresses answer from all controllers.
- When looking for forwarders that point to dead addresses after a branch is closed or a server is retired.

## Steps

1. Select the **Conditional forwarders** node in the tree.
2. Select the row of the forwarder.
3. Click **Check forwarding from DCs...** (**Actions ▾** menu or the MMC Actions pane).
4. Wait until the table is filled. The bottom of the window shows "Items: N".
5. Close the window with **Close**.

## Fields and options

| Column | Shows |
|---|---|
| Server | The domain controller the query was sent from. |
| Address | The master server address from the conditional forwarder. |
| Transport | UDP or TCP. |
| Status | `SOA` — the address answered with the SOA record of the domain; No SOA in answer — an answer came, but without SOA in the answer section; an error code, for example `RCODE_NAME_ERROR` (the domain does not exist on that server), `RCODE_SERVER_FAILURE`, `RCODE_REFUSED` or `ERROR_TIMEOUT` (no answer); Not verified — the controller could not be reached. |
| Details | The text of the name resolution error or of the connection error to the controller. |

How it runs:

- The list of controllers is read from AD through the connected server: all domain controllers of the forest, including RODCs.
- The queries run on the controllers themselves through PowerShell Remoting with Kerberos authentication, up to 8 controllers at a time. Connection timeout 8 seconds, operation timeout 20 seconds.
- `Resolve-DnsName` is used with `-DnsOnly -NoHostsFile -QuickTimeout`: no hosts file and no client cache.

## Result and how to verify it

- Normal result: every controller shows `SOA` for every address over both UDP and TCP.
- `SOA` only over UDP: TCP 53 is blocked on the way. Large answers will not get through.
- Errors only on some controllers: check routing and firewalls of those sites.
- Errors on all controllers for one address: the address is dead. Remove it from the forwarder (Edit).
- Not verified: WinRM does not work on the controller or Kerberos access is missing. This is not a forwarding error.

## Limitations and warnings

- The forwarder addresses configured on the **connected** server are checked. If other controllers keep the forwarder in a file with different addresses, their addresses are not checked.
- The command checks network reachability of the addresses from the controllers. It does not check that the controller itself has this conditional forwarder or uses it.
- WinRM and Kerberos to every controller are required. Connecting by IP address or from another, untrusted forest does not work.
- Server-level forwarders (not conditional) are not checked by this command; the audit does that.

## See also

- [Forwarders and conditional forwarders](02-forwarders.md)
- [Remote operations: WinRM and Kerberos](../90-reference/03-remoting.md)
- [Audit check reference](../40-audit/03-checks.md)
- [DNS server overview](../30-replication/04-server-overview.md)
