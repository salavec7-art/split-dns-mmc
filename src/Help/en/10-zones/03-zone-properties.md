<!-- topic-id: zone-properties -->
# Zone properties

**Where to open:** a zone or a zone row → **Zone properties...**  
**Window:** `ZonePropertiesDialog`

## Purpose

The **Properties of <zone>** window shows and changes the settings of one zone on the connected server: state, type and storage, dynamic updates, SOA, name servers, zone transfers, notification, WINS and aging.

## When to use

- Check the zone type, file or AD partition.
- Change SOA, the NS list, zone transfers or notification.
- Convert a zone from file to AD, between AD partitions, or to a secondary zone.
- Pause a zone or start a full transfer of a secondary zone.

## Steps

1. Select the zone in a zone list or open its node.
2. Click **Zone properties...**. The snap-in reads the zone settings from the server.
3. Open the tab you need and change the fields.
4. Click **Apply** to write the changes and keep the window open, or **OK** to write and close.
5. For risky changes the snap-in asks a separate question. Answering **No** cancels writing all changes of that click.

## Fields and options

The tabs depend on the zone type:

| Tab | Writable primary | Secondary | Stub | Conditional forwarder |
|---|---|---|---|---|
| [General](03-01-general.md) | yes | yes | yes | yes |
| [Storage](03-02-type-storage.md) (Zone type and storage) | yes | yes | yes | no |
| [SOA](03-03-soa.md) | edit | read-only | read-only | no |
| [Name servers](03-04-name-servers.md) | edit | read-only | read-only | no |
| [Transfers](03-05-zone-transfers.md) (Zone transfers) | yes | no | no | no |
| [WINS](03-06-wins.md) / WINS reverse lookup | yes | no | no | no |
| [Aging](03-07-aging.md) | yes | no | no | no |

The banner shows the server and the zone. At the bottom are the status line and **OK**, **Cancel**, **Apply**.

**How changes are saved**

- Tab fields are written by **Apply** or **OK**. Every tab with changed fields is written, one after another. If one write fails, the remaining ones are not run, and those already written stay.
- Buttons inside tabs (**Pause zone**, **Start full transfer...**, **Change zone type or storage...**) act immediately, without **Apply**.
- **Apply** is enabled only when there are changes. If your account lacks the right for a command, **OK** and **Apply** are disabled and the status line reads "Access denied for this DNS command.".
- Durations (SOA intervals, TTL, aging) are entered as a number and a unit: **Seconds**, **Minutes**, **Hours**, **Days**. The unit is chosen automatically when the window opens.
- **Resolve selected line...** under address and name lists resolves the line under the cursor from the MMC computer: name → addresses or address → name. It is a check only; nothing is written to the zone.

## Result and how to verify it

After a write the status line shows "Changes saved.", and after the window closes the page is read again from the server. Verify in `dnsmgmt.msc` or with `Get-DnsServerZone -Name <zone> -ComputerName <server>`.

## Limitations and warnings

- **Cancel** does not undo changes already written.
- The window works with one copy of the zone, on the connected server. Transfer and notification settings of an AD zone are stored on each DNS server separately and do not replicate through AD.
- If the zone changed on the server after the window was opened, SOA writes, NS list changes and AD partition moves stop and ask you to reopen the properties.

## See also

- [Zone properties: General](03-01-general.md)
- [Zone properties: Type and storage](03-02-type-storage.md)
- [Zone properties: Start of Authority (SOA)](03-03-soa.md)
- [Zone properties: Name Servers](03-04-name-servers.md)
- [Zone properties: Zone Transfers](03-05-zone-transfers.md)
- [Zone properties: WINS](03-06-wins.md)
- [Zone properties: Aging](03-07-aging.md)
- [Moving a zone between AD partitions](09-zone-move.md)
