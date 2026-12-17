<!-- topic-id: about -->
# What the Split DNS snap-in is

## Purpose

The Split DNS snap-in is an MMC snap-in for managing Windows Server DNS servers. Its main scenario is Split DNS: one DNS server gives different clients different answers for the same name. Windows DNS implements this with three kinds of objects: zone scopes, client subnets and query resolution policies. The standard `dnsmgmt.msc` console does not show these objects; they are available only from PowerShell. The snap-in shows them in the MMC tree and lets you change them in dialogs.

Besides Split DNS, the snap-in can:

- work with zones and records: forward and reverse zones, zone properties, A, AAAA, CNAME, DNAME, PTR, TXT, MX, SRV and NAPTR records, delegation, backups, CSV, search across all zones;
- check the copies of a zone on all NS servers (records, scopes, policies, client networks, SOA serial number) and bring them in line;
- start replication of an AD partition to a selected domain controller;
- audit a DNS server: hundreds of configuration, security and answer checks, with CSV export;
- maintain the server: settings, forwarders, root hints, cache, event logs, scavenging preview, cleanup after a retired domain controller;
- keep a change journal on the MMC computer.

## When to use

- You need to set up or check Split DNS on one or more DNS servers.
- You need to make sure that all NS servers of a zone give the same data: the same records, scopes and policies.
- You need to check a whole DNS server (audit) or find out why a client got the wrong address.
- You need to remove the traces of a retired domain controller from DNS.

For everyday zone work you can still use `dnsmgmt.msc`. The Split DNS snap-in does not replace it and does not interfere with it: both work with the same DNS server.

## How the snap-in works

- All reads and changes are done by a Windows PowerShell script embedded in the DLL. It uses the standard `DnsServer` module.
- The snap-in opens a remote server over CIM through WinRM with Kerberos authentication. Some functions run commands on the server itself through PowerShell Remoting. Details: [Remote operations: WinRM and Kerberos](../90-reference/03-remoting.md).
- The snap-in is connected to one DNS server at a time. It queries other servers (zone NS servers, domain controllers) when a function needs them.
- The interface language follows the Windows display language: Russian on Russian Windows, English on any other.

## Result and how to verify it

Changes reach the DNS server immediately, when you confirm them or click Apply. You can check the result in the snap-in (the Refresh command on the node), in `dnsmgmt.msc`, or with the `Get-DnsServer*` and `Resolve-DnsName` commands.

## Limitations and warnings

- A change that has been applied cannot be undone with Cancel. Records can be rolled back from the change journal; zones can be restored from a zone backup.
- Policies, client networks and server settings are stored on each DNS server separately and are not replicated through AD. A change on one server does not appear on the others by itself.
- Full list: [Known limitations](../90-reference/01-limitations.md).

## See also

- [Requirements and permissions](02-requirements.md)
- [How Split DNS works: scopes, networks, policies](../20-split/01-concepts.md)
- [Snap-in window and navigation](06-ui-overview.md)
- [Glossary](../90-reference/04-glossary.md)
