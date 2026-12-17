<!-- topic-id: limitations -->
# Known limitations

## Purpose

This topic collects the limitations you should know before you start. Some of them are properties of Windows DNS, some belong to the snap-in.

## When to use

- Before you change production servers.
- When the result in the snap-in differs from what you expected.

## Windows DNS limitations

| Limitation | What it means in practice |
|---|---|
| Query resolution policies, client subnets, recursion scopes, zone transfer policies and server settings are stored on each DNS server separately and are not replicated through AD. | A policy created on one domain controller has to be copied to every other DNS server of the zone, RODCs included. Use [copy and synchronize to NS](../20-split/09-ns-sync.md). |
| Zone scopes of an AD-integrated zone and their records are replicated through AD. The DNS service on another controller does not start using a scope that arrived by replication until the service is restarted. | After you create a scope on one DC, a policy that uses it does not work on the other DCs: they answer from the default scope. Disabling and re-enabling the policy does not help; only a DNS service restart on those servers does. The policy copy dialog checks the answers and offers "Restart DNS service...". |
| Zone scopes are not supported in reverse lookup zones and in TrustAnchors. | Such zones have no "Zone Scopes" node. |
| Windows cannot rename a zone scope. | "Rename scope on servers..." creates a new scope, moves the records and policy references, then deletes the old scope. |
| The `DnsServer` module does not support NAPTR records. | The snap-in adds and removes NAPTR records with `dnscmd` on the server itself. |
| A record deleted from AD directly (ADSI Edit, LDAP) stays in the DNS service memory until the service restarts. | Delete records through the DNS API: in the snap-in, `dnsmgmt.msc` or `Remove-DnsServerResourceRecord`. The snap-in deletes records this way. |

## Snap-in limitations

| Limitation | Details |
|---|---|
| One connection | The snap-in is connected to one DNS server. Other servers are queried only by the functions that need them. |
| Kerberos and DNS names only | Connections by IP address, NTLM and CredSSP are not supported. To check a secondary server or an NS, the snap-in needs its DNS name, taken from a PTR record or from the zone's NS records. Without a name the row is "Not verified" with the reason. |
| No undo | Changes reach the server immediately. Only records can be rolled back from the change journal; server settings are restored by hand using the journal. Zones have the `*.sdns.xml` backup. |
| Local journal | The change journal is written on the MMC computer: `%LOCALAPPDATA%\SplitDns\journal`. A shared folder can be set with the `SPLITDNS_JOURNAL` environment variable. Changes made from another computer or in `dnsmgmt.msc` are not in the journal. |
| Answer checks from this computer only | "DNS response table...", the NS check and the answer check after a policy copy send DNS queries from the MMC computer. The snap-in does not see the answer a client in another network (for example, a branch) gets: such rows get "Not verified". Check with `nslookup` from a client in that network. If port 53 to a server is closed, the server is shown as not responding. |
| Policy simulator | The simulator does not understand every criterion. If the decision depends on the server interface, ECS or transport, it stops at that rule with "Not verified". |
| Unreachable NS vs NS without the zone | The snap-in does not always distinguish "the server is unreachable" from "the server answers but does not have this zone": both are shown as an NS error. |
| Slow branch servers | Every page is read in a new CIM session. To RODCs and branch servers this takes noticeably longer; WinRM or RPC between sites may be closed, and the rows then get "Not verified". |
| SOA | The Refresh and Retry fields do not accept values below a built-in threshold, even if the server would allow them. |
| One page per console | With a second console window the page moves to the window shown last. The other window keeps a link to bring it back. |
| DC cleanup backup | The `*.sdns-cleanup.xml` file contains only the selected records and the transfer, NOTIFY and forwarder settings. It does not replace a zone or AD backup and does not contain ACLs. |
| 64-bit MMC | 32-bit MMC does not have the snap-in. |
| Help in dialogs without a topic | F1 in such a dialog opens the start page of the help. |
| Not every dialog is documented | The "DNSSEC...", "Zone transfer policies...", "Change journal..." and "Replace address or name..." dialogs do not have their own topics in this help yet. |

## Limitations and warnings

- Start with a test server or a test zone. On production domain controllers use only viewing, checks and the audit first: they change nothing.
- On production zones deploy policies and client networks with the policy copy dialog, not by hand server by server: the dialog checks the answer of every server.

## See also

- [Troubleshooting](02-troubleshooting.md)
- [Remote operations: WinRM and Kerberos](03-remoting.md)
- [How Split DNS works: scopes, networks, policies](../20-split/01-concepts.md)
- [Copying Split DNS to other NS: check, copy, synchronize](../20-split/09-ns-sync.md)
