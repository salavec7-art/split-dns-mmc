<!-- topic-id: zone-properties-transfers -->
# Zone properties: Zone Transfers

**Where to open:** Zone properties... → Zone Transfers (**Transfers** tab)  
**Window:** `ZonePropertiesDialog`

## Purpose

The tab sets which servers may receive the primary zone via AXFR/IXFR and which servers get NOTIFY messages about changes.

## When to use

- Add a new secondary server.
- Close zone transfers entirely or allow only specific addresses.
- Choose who is notified about zone changes.

## Steps

1. Open **Zone properties...** → **Transfers** tab.
2. Choose the mode in **Allow zone transfers**.
3. For **TransferToSecureServers**, fill in **Allowed secondary IP addresses**.
4. Choose the mode in **Notify secondary servers**.
5. For **NotifyServers**, fill in **Notify server IP addresses**.
6. Click **Apply** or **OK**. For **TransferAnyServer** the snap-in asks a separate question.

## Fields and options

| Field | Values |
|---|---|
| Allow zone transfers | **NoTransfer**; **TransferToZoneNameServer** (servers from the NS records); **TransferToSecureServers** (the list below); **TransferAnyServer**. |
| Allowed secondary IP addresses | IPv4 or IPv6 addresses, one per line. Used only with **TransferToSecureServers**, and required there. |
| Notify secondary servers | **NoNotify**; **Notify** (all secondaries); **NotifyServers** (listed servers only). |
| Notify server IP addresses | Addresses for **NotifyServers**, required there. |

**Resolve selected line...** under the address lists shows the name for an address (reverse lookup from the MMC computer). It helps to confirm the address belongs to the intended server.

## Result and how to verify it

- `Get-DnsServerZone -Name <zone> -ComputerName <server>` → `SecureSecondaries`, `SecondaryServers`, `Notify`, `NotifyServers`.
- On the secondary server: **Zone properties...** → **General** → **Start full transfer...**, then compare the SOA serials.
- The server audit tests transfers of AD zones with a real AXFR attempt from the MMC computer (see [Audit check reference](../40-audit/03-checks.md)).

## Limitations and warnings

- The tab exists only for a writable primary zone.
- **TransferAnyServer** lets any host download the whole zone. Do not use it for zones reachable from the internet.
- For AD-integrated zones, transfer and NOTIFY settings are stored on each DNS server separately and do not replicate through AD. A change here affects only the connected server. Differences between controllers are shown by [DNS server overview](../30-replication/04-server-overview.md).
- With **TransferToZoneNameServer**, a server removed from the NS list loses the right to transfer (see [Zone properties: Name Servers](03-04-name-servers.md)).
- Zone transfer policies (**Zone transfer policies...**) are evaluated by the server separately and can block a transfer allowed on this tab.
- The lists accept IP addresses only.

## See also

- [Zone properties: Name Servers](03-04-name-servers.md)
- [Zone properties: General](03-01-general.md)
- [DNS server overview](../30-replication/04-server-overview.md)
- [Check zone on NS servers](../30-replication/01-zone-on-ns.md)
