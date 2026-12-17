<!-- topic-id: split-brain -->
# Split-brain zones and stale copies: finding and fixing

## Purpose

A "split-brain" zone is a zone name served by several independent copies with different data. A client gets one answer or another depending on which server it reached. The errors "float": the service works for some users and not for others.

Typical cases:

| Case | What it looks like |
|---|---|
| Internal and public copies of a zone | The zone `example.com` exists internally (AD or file zone) and externally at a provider. The data have drifted: an old service address inside and a new one outside, or the other way round. If the difference is intended, it is Split DNS, and it should be described by policies or kept on purpose. |
| Several independent primary copies | One zone is stored in two AD partitions, or there is an AD copy and a file copy on another server. Each changes separately, and the serials drift apart. |
| Conflict copy in AD | AD still holds a zone object with `CNF:` in its name, or a copy in another partition (event 4515). A domain controller loads one of the copies and may load the stale one after a restart. |
| Local overriding zone on a branch server | A separate zone, for example `app.example.com`, was created on a branch domain controller or RODC, although this name already exists in the zone `example.com`. Branch clients get the answer from the local zone. If it points to a retired server, the service fails in the branch and works at the head office. |
| Stale secondary copy | A secondary zone has not received a transfer for a long time but keeps answering with old data until Expire runs out. |

This topic describes how to find and fix them with the snap-in.

## When to use

- The same address works from one office and not from another.
- After moving a service to a new address some clients still go to the old one.
- The audit or "DNS server overview..." shows one of the findings listed below.
- Before retiring a domain controller, moving a zone or changing the DNS provider.

## Steps

**1. Find all copies of the zone**

1. Open "DNS server overview..." on any domain controller. In "Additional DNS servers (optional)" add non-domain DNS servers (DMZ, secondary, branch).
2. On the "Audit findings" tab look for "Multiple independent primary copies", "Secondary serial differs from master", "Secondary serial is ahead of master".
3. On the "Server inventory" tab filter by the zone name. Compare type, Serial and Expire on all servers. Also look for "child" zones (`app.example.com`) that exist only on one or two servers: these are candidates for local overriding zones.

**2. Check the answers**

1. Run "DNS server audit..." on the server you suspect, level "Full". For a public zone enable "Public DNS checks".
2. Look for these results:
   - "Zone hides records of its parent zone on this server";
   - "Zone found in several AD partitions (event 4515)", "Zone is stored in several AD partitions", "Conflict copy of a zone in AD (CNF)";
   - "Internet answer differs from the internal one", "Zones served on the internet contain internal addresses", "Unsigned internal copy of a zone that is signed on its public name servers";
   - "Name server returns another copy of the zone", "Addresses of a name server return different zone copies", "Name server has an older version of the zone";
   - "Resolver answers from its own copy of the zone differently", "Active test: server answers from another copy of the zone", "Branch: answer differs from the center".
3. For a specific name use "Scenarios ▾" → "Why do two DNS servers answer differently?". Enter the name, type and second server.
4. For branch servers that cannot be reached from the head office use "Branches ▾" → "Create branch script..." and load the answers.

**3. Choose the correct copy**

1. Decide which copy is the main one. Usually it is the AD copy in the partition where all domain controllers expect it, or the public copy at the provider for an external name.
2. Compare it with the others: "Check zone on NS servers" → "Compare records...". Add the missing records you need to the main copy.
3. Back up the zone you are going to delete.

**4. Remove the extra copies**

- Extra primary copy on another server: delete it or convert it to a secondary of the main copy.
- Copy in an extra AD partition or conflict copy (`CNF:`): delete it by hand after comparing. The snap-in does not delete such objects.
- Local overriding zone in a branch: delete it. If the branch really needs its own answer, set up Split DNS on the main zone: a zone scope and a policy for the branch subnet.
- Stale secondary copy: fix zone transfer and run "Start full transfer...".
- Internal and public copies: apply changes by hand to both copies, or keep internally only the records that must differ.

**5. Verify the result** (see below).

## Fields and options

There is no separate window. These tools are used:

| Tool | What it gives |
|---|---|
| [DNS server overview](04-server-overview.md) | All copies of the zone on domain controllers and added servers, findings for primary and secondary copies. |
| [Check zone on NS servers](01-zone-on-ns.md) | Comparison of the copies on the servers from the zone's NS records. |
| [DNS server audit](../40-audit/01-run.md) | Checks of answers, AD partitions, public visibility, scenarios, branch script. |
| [DNS response table](../20-split/08-response-table.md) | Which answer a client from each subnet gets according to the Split DNS policies. |

## Result and how to verify it

1. Run "DNS server overview..." again. There should be no "Multiple independent primary copies" and no serial mismatches.
2. Run the audit again at the same level. The findings from step 2 should be gone.
3. Clear the DNS cache on the servers that clients use to resolve the name, and check the answer from a branch client.
4. If you saved an audit baseline before the changes, click "Recheck baseline..." and make sure only the expected answers changed.

## Limitations and warnings

- The snap-in sees only servers reachable over WinRM from this computer. A server not reachable over the network is "Not verified", not "fine". For such servers use the branch script.
- The snap-in does not change public copies at a provider. They are visible only through "Public DNS checks".
- Deleting a zone cannot be undone without a backup. Before deleting, save a copy and make sure clients do not use this server as their only DNS.
- After the extra copy is deleted, old answers stay in resolver caches until the TTL expires (for negative answers — until SOA Minimum).
- Not every difference is an error. A planned Split DNS also gives different answers. Compare with the policies in the [DNS response table](../20-split/08-response-table.md).

## See also

- [DNS server overview](04-server-overview.md)
- [Check zone on NS servers](01-zone-on-ns.md)
- [Audit check reference](../40-audit/03-checks.md)
- [Zone backup](../10-zones/10-backup.md)
- [DNS delegation](../10-zones/07-delegation.md)
- [How Split DNS works](../20-split/01-concepts.md)
- [Cleanup after a retired domain controller](../50-maintenance/09-dc-cleanup.md)
