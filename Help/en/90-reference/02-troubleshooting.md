<!-- topic-id: troubleshooting -->
# Troubleshooting

## Purpose

This topic lists common errors, their causes and what to do. The snap-in shows the error text in the status line at the bottom of the page or in a separate message box.

## When to use

- The snap-in does not open or does not connect to a server.
- A command failed with an access error.
- The server answers differently from what is configured in the snap-in.

## Installation and start

| Symptom | Cause | What to do |
|---|---|---|
| **Split DNS** is not in the **Ctrl+M** list. | The DLL is not registered, or 32-bit MMC is open. | Run `Install.ps1` as administrator. Use the normal `mmc.exe`. |
| `Install.ps1`: "Close all MMC windows first". | An MMC window is open; the DLL may be in use. | Close all MMC windows and try again. |
| `Install.ps1`: "Checksum mismatch". | The DLL is damaged or not from this package. | Get the package again. |
| An `.msc` file opens with an error. | The snap-in was removed, or the DLL was moved after registration. | Install the snap-in again with `Install.ps1`. |
| Any page: error loading the `DnsServer` module. | The MMC computer has no DNS Server Tools (RSAT). | Install RSAT "DNS Server Tools". See [Requirements and permissions](../00-start/02-requirements.md). |

## Connection

| Symptom | Cause | What to do |
|---|---|---|
| "Enter the server DNS name, for example dc01.example.com." | An IP address or a mistyped name was entered. | Type the full DNS name of the server. |
| "Incorrect user name or password.", the snap-in disconnected. | Wrong password or UPN. | Check the account's UPN suffix in AD: `dnsadmin@EXAMPLE` works only if `EXAMPLE` is its UPN suffix. |
| WinRM error: "The WinRM client cannot process the request", or the server is not found. | WinRM is off on the server, port 5985 is closed, or the name does not resolve. | Run `Enable-PSRemoting` on the server. Check the port and name with `Test-WSMan dc01.example.com -Authentication Kerberos`. |
| Kerberos error on connect. | Connection through an alias (CNAME) or to a server in an untrusted domain, clock skew. | Connect by the real computer name. Check the time and the domain trust. |
| "Unverified" stays in the header. | No page has been read yet. | Read the error text in the status line. |
| "Could not read saved connections." | No access to the `HKEY_CURRENT_USER\Software\SplitDns` registry key. | Check the permissions on this key. |

## Access rights

| Symptom | Cause | What to do |
|---|---|---|
| "Access is denied" or `WIN32 5` with the local server. | MMC runs without elevation (UAC). | Start MMC as administrator. |
| "Access is denied" when connecting to a domain controller. | The account has no WinRM access to the DC. A CIM session to a DC from an account that is not an administrator is usually refused. | Connect with an administrative account (clear "Use current Windows user" and type its UPN). |
| Reading works, a change fails with "Access is denied" or `WIN32 5`. | The account is not in DnsAdmins or Domain Admins, or has no rights on the zone. | Connect with an account that has DNS rights. |
| "Access denied for this DNS command.", the button is disabled. | The server already refused this command in the current session. The snap-in remembered the refusal. | Get the rights, then disconnect and connect again: the list of refusals is cleared on disconnect. |

## Split DNS and answers

| Symptom | Cause | What to do |
|---|---|---|
| The policy exists and is enabled, but the server answers from the default scope. | The zone scope reached this server by AD replication and the DNS service has not loaded it yet. | Restart the DNS service on this server. In the policy copy dialog, rows with "Policy not applied" have a "Restart DNS service..." button. After the restart, check the answer with `nslookup` from a client in the right network. |
| A policy works on one DC and not on the others. | Policies and client networks are not replicated; the other servers do not have them. | Copy the policy to all NS servers of the zone, RODCs included. See [Copying Split DNS to other NS](../20-split/09-ns-sync.md). |
| The answer check shows "Not verified" for a branch network. | The snap-in sends queries only from its own computer and cannot check the answer for a client in another network. | Check with `nslookup` from a client in that network. |
| A record was deleted with ADSI Edit, but the server still returns it. | The DNS service keeps the record in memory. | Restart the DNS service on this server. In future delete records through the DNS API (the snap-in, `dnsmgmt.msc`, `Remove-DnsServerResourceRecord`). |
| The simulator stops with "Not verified". | The decision depends on a criterion the simulator cannot evaluate (interface, ECS, transport). | Check the answer with a real query from the right network. |

## Multi-server checks

| Symptom | Cause | What to do |
|---|---|---|
| An NS, RODC or branch server is "Not verified", "NS could not be reached from this computer", or takes long. | WinRM, RPC or DNS between sites is slow or closed. | Check that server from a computer in its site, or connect to it directly. If access is closed on purpose, you can ignore the row. |
| A secondary server is "Not verified" with a reason about the name. | Kerberos needs a DNS name, and the address has neither a PTR nor an NS record. | Add a PTR record for the server address or an NS record with its name. |
| SOA serial numbers match, records do not. | A serial number does not guarantee that the records match. | Use "Compare records...". |

## Console window

| Symptom | Cause | What to do |
|---|---|---|
| A link "This page is open in another console window…" instead of the page. | A second console window is open. | Click the link; the page comes back to this window. |
| The interface is in English on Russian Windows. | The language follows the current user's Windows display language. | Check the Windows display language. |

## Result and how to verify it

After the fix, select the node and click Refresh. Check the server's answer independently of the snap-in: `Resolve-DnsName <name> -Server <server>` or `nslookup` from a client in the right network.

## Limitations and warnings

- Restarting the DNS service on a domain controller interrupts name resolution for its clients for a few seconds. Restart servers one at a time.

## See also

- [Known limitations](01-limitations.md)
- [Remote operations: WinRM and Kerberos](03-remoting.md)
- [Requirements and permissions](../00-start/02-requirements.md)
- [Connecting to a DNS server](../00-start/04-connect.md)
