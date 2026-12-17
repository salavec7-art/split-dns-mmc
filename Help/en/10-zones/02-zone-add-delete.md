<!-- topic-id: zone-add-delete -->
# Adding and deleting a zone

**Where to open:** DNS server node or **Forward Lookup Zones** → **Add DNS zone...**; a zone or a zone row → **Delete DNS zone...**  

## Purpose

**Add DNS zone...** creates a new primary forward lookup zone. The same command opens the Split DNS wizard. **Delete DNS zone...** removes a zone from the connected server together with its records, scopes and policies.

## When to use

- You need a new standard zone stored in a file or in AD.
- You want to create a zone with Split DNS right away (see [Split DNS setup wizard](../20-split/02-wizard.md)).
- A zone is no longer needed on this server.

## Steps

**Create a standard zone**

1. Select the server node or **Forward Lookup Zones** and click **Add DNS zone...**. The **DNS zone setup wizard** opens.
2. Leave **DNS configuration** set to **Standard DNS zone**.
3. In **Zone type**, choose **Create a file-backed zone** or **Create an AD-integrated zone**.
4. In **New DNS zone**, enter the name, for example `test.example.com`.
5. Click **Next**. The snap-in validates the name and shows a summary (step 2 of 2).
6. Click **Finish**.

**Delete a zone**

1. Select the zone in a zone list or open its node.
2. Click **Delete DNS zone...**.
3. In the **Delete DNS zone** window, type the zone name exactly as shown.
4. Confirm the deletion in the next message.

## Fields and options

| Wizard field | Meaning |
|---|---|
| DNS configuration | **Standard DNS zone** or **Split DNS zone**. Opened through **Add DNS zone...**, the standard zone is preselected. |
| Zone type | **Create a file-backed zone** — file `<zone>.dns` in the server DNS folder. **Create an AD-integrated zone** — replication scope Domain (DomainDnsZones). **Use an existing zone** is available only in Split DNS mode. |
| New DNS zone | Forward lookup zone name. `*.in-addr.arpa` and `*.ip6.arpa` names are rejected. |

The new zone is created with dynamic updates set to **None**. The DNS server creates the SOA and NS records itself.

## Result and how to verify it

- After creation the snap-in opens **Forward Lookup Zones**; the new zone is in the list.
- Check type and storage in **Zone properties...** → **General**.
- After deletion the zone disappears from the list. Check: `Get-DnsServerZone -Name <zone> -ComputerName <server>` returns a "not found" error.

## Limitations and warnings

- Reverse lookup zones cannot be created in the snap-in.
- An AD zone is always created in DomainDnsZones. To replicate it to all DNS servers of the forest, change the replication scope afterwards (see [Zone properties: Type and storage](03-02-type-storage.md)).
- A zone with a name that already exists on the server cannot be created.
- Deleting an AD-integrated zone deletes its AD object. The deletion replicates to other domain controllers, and the zone disappears from every DNS server of that partition.
- Deleting a file-backed zone affects only the connected server. Secondary copies on other servers stay and stop answering after the Expire interval.
- Back up the zone before deleting it (see [Zone backup](10-backup.md)). Deletion cannot be undone.

## See also

- [Forward and reverse lookup zones](01-zone-lists.md)
- [Split DNS setup wizard](../20-split/02-wizard.md)
- [Zone properties: Type and storage](03-02-type-storage.md)
- [Zone backup](10-backup.md)
