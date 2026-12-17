<!-- topic-id: ad-permissions -->
# AD record permissions

**Where to open:** scope `<zone> (default)` or a zone folder → select a record → **AD record permissions...**  

## Purpose

Shows the owner and the access list (DACL) of the Active Directory `dnsNode` object that stores the selected record. The window is read-only: permissions cannot be changed in it.

## When to use

- Dynamic update of a record fails and you need to know who owns the node (often the computer account that created the record).
- A record is not "visible" to all administrators or cannot be read during comparison and audit.
- You need to check that no extra account has the right to change an important record.

## Steps

1. Open an AD-integrated zone and select a record in the default scope (`<zone> (default)`) or in a zone folder.
2. Click **AD record permissions...**.
3. In the window titled "AD permissions for the DNS node <name>", review the table rows.

## Fields and options

| Column | Contents |
|---|---|
| Account | Account or group name. If the name cannot be resolved, only the SID is shown. |
| Sid | SID of the principal. |
| Rule | **Owner** — the owner of the object; **AccessAllowed** or **AccessDenied** — a DACL entry. |
| Rights | AD rights (`GenericAll`, `WriteProperty`, `ReadProperty`, `GenericRead`, etc.). Empty for the owner row. |
| Inherited | `True` if the right is inherited from the zone or above. |

The permissions apply to the whole node (name), not to a single record: all records of one name are stored in one `dnsNode` object.

## Result and how to verify it

The window changes nothing. To cross-check, open the same object in ADSI Edit or Active Directory Users and Computers (Security tab): `DC=<name>,DC=<zone>,CN=MicrosoftDNS,DC=DomainDnsZones,...`.

## Limitations and warnings

- Only for AD-integrated zones. For file-backed zones: "AD record permissions are available for AD-integrated zones."
- The button is available only for a record in the default scope. Records of other zone scopes are stored differently; permissions are not shown for them.
- The descriptor is read over LDAP from the connected domain controller under your account (or the one given when connecting). If the node permissions deny you read access, you get "The DNS node security descriptor could not be read."
- The object type and scope of a DACL entry (which attribute or class it applies to) are not shown. Rows with the same rights may refer to different attributes.
- Change permissions with standard tools (DNS Manager, ADSI Edit, `dsacls`).

## See also

- [Records: create, edit, delete](04-records.md)
- [Zone properties: Type and storage](03-02-type-storage.md)
- [Requirements and permissions](../00-start/02-requirements.md)
- [Remote operations: WinRM and Kerberos](../90-reference/03-remoting.md)
