<!-- topic-id: zone-scopes -->
# Zone Scopes

**Where to open:** tree → server node → **Zone Scopes** (scopes of all zones on the server) or tree → zone → **Zone Scopes** (scopes of one zone).  

## Purpose

A zone scope is a separate set of records in the same zone. A zone policy sends the queries of selected clients to it. Here you create scopes, fill them with records, delete and rename them.

The default scope has the zone name and holds the ordinary records of the zone. It belongs to the zone: you cannot delete or rename it.

## When to use

- You need a second set of answers for some clients (an internal address instead of an external one, the address of the nearest server).
- You need to change the records that clients of a certain network get.
- A scope is no longer needed or must be renamed on all NS.

## Steps

**Create a scope**

1. Select the zone → **Zone Scopes**.
2. Click **Add scope...**.
3. In the "Add zone scope" window enter the **Name**.
4. Select **Copy all records from the default scope** if the new scope should start with the same records.
5. Click OK. When copying, the snap-in shows how many records were copied, updated and already present.

**Edit scope records**

1. Select the scope and click **Edit scope records**, or double-click the row.
2. The record table of the scope opens. Add and change records as in the default scope (see [Records: create, edit, delete](../10-zones/04-records.md)).

**Delete a scope**

1. Select a custom scope and click **Delete scope...**.
2. Confirm. All records of the scope are deleted with it.

**Rename a scope on servers**

1. Select a custom scope and click **Rename scope on servers...**. On the Check zone on NS servers page the same command asks for the old and the new name.
2. Enter the **New name**.
3. In the "Rename Zone Scope on selected servers" window select the servers: the connected server and the NS of the zone apex.
4. Click **Preview**. Select a server row: the bottom pane shows the scope records and the policies that will be repointed to the new name.
5. Click **Apply ready changes** and confirm. The snap-in first prepares all selected servers: it creates the new scope with the same records and switches the policies to it. Only after all servers are prepared does it delete the old scope.

## Fields and options

| Item | Description |
|---|---|
| Zone | Zone of the scope (in the server-wide Zone Scopes list). |
| Scope | Scope name. |
| Default | Marks the default scope of the zone. |
| Status | Error reading the scopes of the zone, if any. |
| Show default scopes | Also show the default scopes of the zones. By default only custom scopes are shown. |
| Add scope... | Create a scope in the selected zone. In the all-zones list it asks for the zone first. |
| Edit scope records | Open the records of the scope. |
| Delete scope... | Delete a custom scope and all its records. |
| Rename scope on servers... | Create a scope with the new name on the selected servers, move the records and policy references, delete the old scope. |
| Copy all records from the default scope | On creation, copies all records of the default scope, including types without their own edit forms. Matching records that Windows DNS created automatically are not added again. |

For a zone with Split DNS configured the tree has a **Names in custom scopes** node: names that have records in custom scopes, and names from FQDN criteria of policies.

## Result and how to verify it

- The new scope appears in the Zone Scopes list. A zone with a scope but no enabled policy shows "Scopes only" in the Split DNS column.
- The scope records are shown in its record table.
- Which client gets the scope records is decided by a policy. Check it with the [simulator](07-policy-simulator.md) or the [response table](08-response-table.md).
- After a rename each server row shows "Applied", with the details "Scope '<new>' verified. Scope '<old>' is absent."

## Limitations and warnings

- **Scopes in an AD-integrated zone replicate** to all DNS servers of the partition. Creating, deleting and renaming on one DC reach the others.
- **A server that received a new scope by AD replication may not apply it until the DNS service is restarted.** After creating a scope, check the answers on all servers that have a policy for it and restart the service where needed (see [Copying Split DNS to other NS](09-ns-sync.md)).
- You cannot delete a scope that a policy refers to. Change or delete those policies first. The server reports their names.
- Windows DNS cannot rename a scope. **Rename scope on servers...** creates a new scope and deletes the old one. The name must not contain spaces, commas or semicolons. Renaming works only in a primary zone.
- If preparing any server fails, the old scopes are kept on all servers. Fix the error and preview again.
- If copying records fails partly, the scope stays created. The snap-in shows the errors and the number of records processed.
- Scopes are not supported in reverse lookup zones and in TrustAnchors.

## See also

- [How Split DNS works](01-concepts.md)
- [Server and zone query policies](05-policies.md)
- [Records: create, edit, delete](../10-zones/04-records.md)
- [Copying Split DNS to other NS](09-ns-sync.md)
- [Check zone on NS servers](../30-replication/01-zone-on-ns.md)
