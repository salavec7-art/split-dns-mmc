<!-- topic-id: zone-properties-general -->
# Zone properties: General

**Where to open:** Zone properties... → General  
**Window:** `ZonePropertiesDialog`

## Purpose

The tab shows the zone type, file, AD partition and state. Here you pause or resume the zone, choose the dynamic update mode, and for secondary, stub and conditional forwarder zones change the master servers.

## When to use

- Find out where the zone is stored: in a file or in an AD partition.
- Temporarily stop the server from answering for the zone.
- Turn dynamic updates on or off.
- Change the masters of a secondary zone or start a full transfer.

## Steps

**Pause or resume the zone**

1. Open **Zone properties...** → **General**.
2. Click **Pause zone** and confirm. For a paused zone the button is **Resume zone**.
3. The action runs immediately and the window closes.

**Dynamic updates**

1. Choose a value in **Dynamic updates**.
2. Click **Apply** or **OK**. For **NonsecureAndSecure** the snap-in asks a separate question.

**Masters and full transfer (secondary, stub, conditional forwarder)**

1. In **Master server IP addresses**, enter the addresses, one per line.
2. Click **Apply**.
3. For a secondary zone, click **Start full transfer...** and confirm to request a full copy of the zone (AXFR) right away.

## Fields and options

| Field | Description |
|---|---|
| Type | Zone type: primary, secondary, stub, conditional forwarder. Read-only. |
| Zone file | Zone file name. Empty for an AD zone. Read-only. |
| AD partition | AD partition of the zone, for example `DomainDnsZones.example.com`. Empty for a file-backed zone. Read-only. |
| Status | **Running** or **Paused**. |
| Dynamic updates | Writable primary zones only. AD zone: **None**, **Secure**, **NonsecureAndSecure**. File-backed zone: **None**, **NonsecureAndSecure**. |
| Master server IP addresses | Secondary, stub and conditional forwarder zones. At least one address is required. IP addresses only, names are rejected. |

## Result and how to verify it

- A paused zone shows **Paused** the next time you open its properties. The server stops answering for it.
- Dynamic updates: `Get-DnsServerZone -Name <zone>` → `DynamicUpdate`.
- After **Start full transfer...**, compare the SOA serial of the secondary copy with the master (SOA tab or [Check zone on NS servers](../30-replication/01-zone-on-ns.md)).

## Limitations and warnings

- Pausing affects only the connected server. While the zone is paused, clients of this server get no answers for it.
- **NonsecureAndSecure** lets any client change zone records without authentication. AD zones normally use **Secure**.
- A full transfer works only if the master allows zone transfers to this server.
- For a read-only primary zone (for example on an RODC) the **Dynamic updates** field is not shown.

## See also

- [Zone properties](03-zone-properties.md)
- [Zone properties: Type and storage](03-02-type-storage.md)
- [Zone properties: Zone Transfers](03-05-zone-transfers.md)
- [Check zone on NS servers](../30-replication/01-zone-on-ns.md)
