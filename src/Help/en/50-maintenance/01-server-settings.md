<!-- topic-id: server-settings -->
# DNS server settings

**Where to open:** tree → server node → DNS server settings  

## Purpose

The page shows the DNS service settings of the connected server as one "Name — Value" table. Every row has a tooltip: what the setting does and the recommended value. Dangerous or outdated values are shown in orange, and the reason is added to the tooltip. Most rows can be changed right here.

## When to use

- Check a server after installation or after an audit: the tooltips show deviations from the recommendations at once.
- Change a setting that the standard DNS console does not have or hides (UpdateOptions, UDP packet size, name checking, zone transfer timeouts).
- Compare the settings of different domain controllers: open the page on each of them.

## Steps

1. Connect to the DNS server and select the **DNS server settings** node in the tree.
2. Point at a row to read its tooltip and the recommended value.
3. To change a value, select the row and click **Edit** (toolbar button, **Actions ▾** menu or the MMC Actions pane). A double-click does not open the value on this page.
4. Enter the new value. For True/False and modes, pick a value from the list. For lists of addresses and names, enter one value per line.
5. Confirm the question "Apply … on …?". The table is read from the server again.

Rows without an internal setting name (for example, Socket pool size, Zone transfer policies) are display-only: Edit is not available for them.

## Fields and options

The settings below are not described in separate topics. Forwarding, root hints, recursion, cache, RRL, the block list and scavenging are described in the topics under "See also".

| Row | Meaning | Recommendation and allowed values |
|---|---|---|
| Listening addresses | IP addresses on which the DNS service accepts queries. Empty means all addresses of the server. | Only the server's own static addresses that clients use; exclude backup, iSCSI and other service networks. At least one address is required. |
| BIND secondaries | Zone transfers to non-Microsoft secondaries are sent one record per message instead of the fast format. | False (Windows default). Needed only for BIND older than 4.9.4. True is highlighted. |
| Dynamic update restrictions | UpdateOptions: record types dynamic updates may not change, for all zones of the server. Non-secure updates: 0x1 SOA, 0x2 NS at the zone root, 0x4 delegation NS, 0x8 address of the DNS server itself. Secure updates: 0x100, 0x200, 0x400, 0x800 — the same. | `0x0000070F` — the Windows default `0x0000030F` plus 0x400, so that secure updates cannot create delegations. Do not set 0x800: domain controllers register their own addresses by secure update. Input: hexadecimal (`0x0000070F`) or decimal. |
| Round robin | Rotates the order of records of the same name and type between answers. | True (Windows default). |
| Netmask ordering | Puts addresses from the client's own subnet first. | True on servers for clients. No effect for clients behind other resolvers. |
| Netmask ordering prefix length | Size of the subnet that netmask ordering treats as local to the client (LocalNetPriorityMask). | 24 (Windows default). Input: prefix length 8–32. A mask that is not a contiguous host part is highlighted. |
| Name checking | Which characters are allowed in queried names. | Multibyte (UTF8) (Windows default) on servers for clients; Non RFC (ANSI) on authoritative-only servers. Strict RFC (ANSI) breaks names with an underscore (AD SRV, DKIM, DMARC) and is highlighted; All names turns checking off and is highlighted too. |
| Zone transfer connect timeout (s) | XfrConnectTimeout: how long a secondary zone waits for the TCP connection to the primary. | 30 (default). Allowed 5–120. |
| Zone transfer throttle multiplier | XfrThrottleMultiplier: after a zone transfer, new transfers of the zone are refused for the transfer duration times this value, at most 10 minutes. | 10 (default). Allowed 0–100, 0 turns throttling off. |
| EDNS reception | Whether the server accepts EDNS0 queries from clients (answers over 512 bytes, DNSSEC records). | True. With False clients get at most 512 bytes over UDP. |
| EDNS probes | Whether the server uses EDNS0 in its own queries to other servers. | True. Needed for DNSSEC validation and large UDP answers. |
| EDNS cache timeout (s) | How long the server remembers that another server does not understand EDNS. | 900 (default). Allowed 1–604800; more than a day is highlighted. |
| Maximum UDP packet size (bytes) | The largest answer over UDP; a larger answer is truncated and repeated over TCP. | 1232 (DNS Flag Day 2020), Windows default 4000. Allowed 512–16384. 512 or less, or more than 1232, is highlighted. |
| Socket pool size | Number of random source ports for outgoing queries. Display only. | 2500 or more. Less than 2500 is highlighted. If SendPort is set the pool is not used: this is highlighted too, and the tooltip shows the port and excluded ranges. |
| Zone transfer policies | Number of DNS policies that allow or deny zone transfers. Display only. | 0 unless you restrict transfers by policy on purpose. |

### How Maximum UDP packet size is changed

The DNS API cannot change this setting. The snap-in writes the `MaximumUdpPacketSize` value to the server registry (`HKLM\SYSTEM\CurrentControlSet\Services\DNS\Parameters`) through CIM, restarts the DNS Server service and reads the effective value back. Before applying, a separate warning appears: the server does not answer for a few seconds.

If the service does not stop, does not start within 60 seconds, or uses a different size after the start, the snap-in puts the previous registry value back (or removes the value if there was none), starts the service again and names its state and the size in use in the error message.

## Result and how to verify it

- After applying, the table is read again: the new value is in the Value column, and the highlight and tooltip are recalculated.
- For the UDP packet size, check that the DNS Server service is running and the row shows the new value.
- The change is written to the change journal on the MMC computer (**Change journal...** on the server node). Server setting changes are journaled for reference and cannot be rolled back from the journal.

## Limitations and warnings

- Settings are kept by each DNS server separately and are not replicated through AD. Change them on every domain controller.
- Changing the UDP packet size restarts the DNS service: do it in a maintenance window and not on all DCs at once.
- The listening address list cannot be cleared from the snap-in: "all addresses" can only be restored in the standard DNS console.
- The snap-in does not change the socket pool size, SendPort or excluded ports.
- You need rights to manage the DNS server (for example, DnsAdmins). Without them Edit is blocked or the server returns an error.

## See also

- [Forwarders and conditional forwarders](02-forwarders.md)
- [Root hints, recursion and cache](03-root-hints-recursion.md)
- [Response rate limiting and global query block list](04-rrl-gqbl.md)
- [Aging, scavenging and scavenging preview](06-scavenging.md)
- [Audit check reference](../40-audit/03-checks.md)
- [Requirements and permissions](../00-start/02-requirements.md)
