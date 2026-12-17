<!-- topic-id: zone-properties-aging -->
# Zone properties: Aging

**Where to open:** Zone properties... → Aging  
**Window:** `ZonePropertiesDialog`

## Purpose

The tab enables aging for the zone records and sets its intervals. Aging applies only to records with a timestamp (usually registered dynamically). Scavenging deletes such records when they have not been refreshed for a long time.

## When to use

- Records of departed computers pile up in the zone.
- You need to change the intervals or limit which servers scavenge the zone.

## Steps

1. Open **Zone properties...** → **Aging**.
2. Select **Enable aging**.
3. Set **No-refresh interval** and **Refresh interval**.
4. If needed, enter **Scavenging server IP addresses**.
5. Click **Apply** or **OK** and confirm "Apply zone aging and scavenging settings?".

## Fields and options

| Field | Description |
|---|---|
| Enable aging | Turns aging on for the zone. |
| No-refresh interval | Period after a timestamp refresh during which the server does not accept another timestamp refresh. |
| Refresh interval | Period after the no-refresh interval when the record can refresh its timestamp. After it the record can be scavenged. |
| Scavenging server IP addresses | DNS servers allowed to scavenge the zone. An empty list means any server with scavenging enabled may do it. If the list had entries and you clear it, the restriction is removed. |

## Result and how to verify it

- `Get-DnsServerZoneAging -Name <zone> -ComputerName <server>` shows the new values.
- [Aging, scavenging and scavenging preview](../50-maintenance/06-scavenging.md) shows which records scavenging would delete. The preview deletes nothing.

## Limitations and warnings

- The tab exists only for a writable primary zone.
- Records are deleted only if scavenging is also enabled at the server level. Aging alone deletes nothing.
- Static records (without a timestamp) do not age.
- Before enabling scavenging for the first time, check the preview: records of servers that register rarely can be deleted.

## See also

- [Aging, scavenging and scavenging preview](../50-maintenance/06-scavenging.md)
- [Zone properties](03-zone-properties.md)
- [Zone properties: General](03-01-general.md)
