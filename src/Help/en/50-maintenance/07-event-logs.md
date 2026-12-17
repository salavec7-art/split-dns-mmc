<!-- topic-id: event-logs -->
# DNS event logs

**Where to open:** tree → server node or DNS server settings → Actions ▾ → DNS event logs...  

## Purpose

The command shows the DNS server events of the last 7 days in one table, without logging on to the server and without Event Viewer:

- the audit log **Microsoft-Windows-DNSServer/Audit** — all events: who changed zones, records and server settings, and when;
- the **DNS Server** log — only events that matter for a domain controller and for secondary zones (IDs below).

The command only reads.

## When to use

- You need to find out who changed or deleted a record or setting.
- An AD zone does not load or DNS takes long to start after a controller reboot.
- A secondary zone stopped answering.
- After the IP address of a domain controller changed: check that the server refreshed its own records.

## Steps

1. Select the server node or **DNS server settings** in the tree.
2. Click **DNS event logs...**.
3. Wait for the table. The bottom of the window shows "Items: N".
4. Close the window with **Close**.

## Fields and options

| Column | Shows |
|---|---|
| Log | `Microsoft-Windows-DNSServer/Audit` or `DNS Server`. |
| Time | Event time in UTC. |
| Id | Event ID. |
| Account | SID of the account that performed the action (for audit events). |
| Details | Event text, or the error text if the log could not be read. |

**DNS Server log events that are selected**

| ID | Meaning |
|---|---|
| 4013 | The DNS service is waiting for the initial AD synchronization and does not load AD zones yet. |
| 4015 | The DNS service got a critical error from AD. |
| 6527 | A secondary zone expired: the server did not get it from the primary for too long. |
| 6702 | The server updated its own A records (for example, after an address change); other controllers must get them through replication. |

At most 200 events are read from each log.

## Result and how to verify it

- An empty table means there were no events in 7 days.
- If a log could not be read (for example, the audit log is disabled or access is denied), a row with that log and the error text in Details appears.
- For the full text and older events, open Event Viewer on the server itself.

## Limitations and warnings

- The period is fixed at 7 days; there are no filters or search.
- The DNS analytic log (client queries, RRL hits) is not read.
- On a remote server the command runs through PowerShell Remoting with Kerberos: WinRM on the server and a connection by DNS name are required.
- Changes made by the snap-in itself are easier to review in the change journal on the MMC computer (**Change journal...** on the server node): it also keeps the state before the change.

## See also

- [Remote operations: WinRM and Kerberos](../90-reference/03-remoting.md)
- [Troubleshooting](../90-reference/02-troubleshooting.md)
- [DNS server overview](../30-replication/04-server-overview.md)
- [Audit check reference](../40-audit/03-checks.md)
