<!-- topic-id: ui-overview -->
# Snap-in window and navigation

**Where to open:** MMC tree → the **Split DNS** node and every node under it  
**Window:** `DnsBrowser`

## Purpose

The snap-in uses the standard MMC window: the tree on the left, the content in the middle, the Actions pane on the right. This topic explains where things are and how to move between pages.

## When to use

Read this topic before you start if you do not know where to look for a command.

## MMC tree

| Node | What it shows |
|---|---|
| **Split DNS** | Root of the snap-in. Commands Connect and "Add...". While not connected, it shows the saved connections. |
| Saved connections | Server profiles. See [Saved connections](05-saved-connections.md). |
| Server node | Appears after you connect. Named after the server's DNS name or `<COMPUTERNAME> (local)`. |
| Client networks | All client subnets of the server. |
| Zone Scopes | Zone scopes of all zones on the server. |
| Zone policies | Query policies of all zones on the server. |
| Forward Lookup Zones, Reverse Lookup Zones | Zones of the server. The nodes expand to individual zones. |
| Conditional forwarders | Conditional forwarder zones. |
| DNS server settings | Server settings and maintenance commands. |
| Server query policies | Server-level policies, including recursion policies. |

Under each primary or secondary zone you find:

- "Zone Scopes" — not for reverse lookup zones: Windows DNS does not support scopes there;
- "Client networks" — only for zones where Split DNS is configured;
- "Names in custom scopes" — for zones that have custom scopes;
- "Zone query policies";
- "Check zone on NS servers".

A zone with Split DNS configured is marked in the tree with the Split DNS icon and the `[Split DNS]` suffix.

A node with a "+" reads its content from the server when you expand it. To read a node again, choose Refresh in its shortcut menu or in the Actions pane.

## Content area

From top to bottom:

1. Header band: the words "Split DNS" and, on the right, the current connection and the account you work as, for example `dc01.example.com | Kerberos | EXAMPLE\dnsadmin`. Without a connection it says "Not connected". If the server refused access to this account anywhere, a yellow "Limited rights" mark appears on the right; its tooltip lists the pages where rights were missing. Data on those pages may be incomplete, and changes there will fail. The mark is cleared when you disconnect.
2. Page title and a context line under it (zone, scope, account used for queries).
3. Search bar — on list pages.
4. The data table.
5. Status line: the row count ("Items: 25", or "Items: 10 of 25" with a filter), a check summary, or an error text.

## Actions pane

The pane has two blocks:

- node commands: Refresh and, depending on the node, "Add DNS zone...", "DNS server audit...", "Back up..." and others;
- page commands: they depend on the selected table row. For example, "Record properties..." for a record, "Enable / Disable" for a policy.

A command is disabled if it does not fit the selection, or if the server has already refused access to this command in the current session.

## Shortcut menu and keyboard

- Right-click a table row to get a menu with commands for that row. Right-clicking an empty area of the table shows the page commands.
- From the keyboard, open the menu with the context-menu key or **Shift+F10**.
- **F1** or the Help menu → Help opens this help on the topic for the current page; in dialogs F1 opens the topic for that dialog.

## Double-click

| Where | What opens |
|---|---|
| Zone row in a zone list | The zone page |
| Scope row in "Zone Scopes" | The records of the scope |
| Policy row | Policy properties |
| Record row | Record properties |
| Client network row | The policies that reference this network |
| "Different" in the Records column on "Check zone on NS servers" | Record comparison with that NS |
| Profile row on the "Saved connections" page | Connection with that profile |

## Search and filters

| Element | Purpose |
|---|---|
| Search | Text to search in the current list. The filter applies as you type. |
| Search field | On the records page: "Name or value", "Name only", "Value only". |
| Type or action filter | "All types" for records and zones, "All actions" for policies. |
| State or storage filter | "All states" for policies, "All storage" for zones. |
| Clear | Clears the search text and the filters. |
| Show zones without policies | On the "Zone policies" page, also lists zones that have no policies. |
| Show default scopes | On scope pages, also lists the default scope of each zone. |

In "Client networks" the search also matches CIDRs and IP addresses: type an address to find the networks that contain it.

## Back and forward

To return to a previous page, use the Back and Forward buttons on the MMC toolbar.

## Several console windows

The snap-in has one content area for the whole console. If you open a second window (View → New Window from Here), the page moves to the window shown last. The other window shows the link "This page is open in another console window. Click here to show it in this window."

## Limitations and warnings

- The snap-in remembers the size and position of its large dialogs for each user.
- In Windows high-contrast mode the status colours are turned off; only the text remains.

## See also

- [Statuses and colours](07-status-guide.md)
- [Connecting to a DNS server](04-connect.md)
- [Forward and reverse lookup zones](../10-zones/01-zone-lists.md)
- [Search all zones](../10-zones/12-search.md)
