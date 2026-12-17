<!-- topic-id: cache-lookup -->
# Finding a name in the DNS cache

**Where to open:** tree → server node or DNS server settings → Actions ▾ → Find DNS cache name...  

## Purpose

The command shows what the DNS server keeps in its cache for one name, and lets you remove that name with all its child names from the cache. This removes an outdated answer without clearing the whole cache or restarting the service.

## When to use

- A record in an external or partner zone changed, but the server keeps returning the old address until the TTL ends.
- The server cached a negative answer (name does not exist), but the name has been created since.
- You need to know where the server took an answer from: the cache or its own zone.

## Steps

1. Select the server node or **DNS server settings** in the tree.
2. Click **Find DNS cache name...**.
3. Enter the exact DNS name (for example, `www.example.com`) and click OK.
4. The window shows the cache lines for this name. The bottom shows "Items: N".
5. To remove the name from the cache, click **Remove cache name and descendants...** and confirm "Remove … and its descendants from the cache on …?".
6. After removal the bottom of the window shows "Completed". Close the window.

## Fields and options

| Item | Meaning |
|---|---|
| Input field | The exact name: Latin letters, digits, hyphen and underscore, up to 253 characters. Wildcards (`*`) are not allowed. A trailing dot is optional. |
| Name column | The entered name. |
| Details column | A line of `dnscmd /enumrecords ..Cache <name> /node` output: record type, TTL and data. |
| Remove cache name and descendants... | Runs `dnscmd /nodedelete ..Cache <name> /tree /f`: removes the name and all names below it. |

## Result and how to verify it

- After removal, run Find DNS cache name... again with the same name: the name should not be in the cache. The server resolves the next client query anew.
- Check what the server answers now with DNS response table....
- Removal from the cache is written to the change journal on the MMC computer.

## Limitations and warnings

- The whole subtree is removed: for example, removing `example.com` also removes `www.example.com` and all other names of that domain from the cache.
- If the name is not in the cache, `dnscmd` returns an error: it is shown at the bottom of the window, and the remove button stays unavailable.
- The snap-in cannot clear the whole cache. Use `Clear-DnsServerCache` or the standard DNS console.
- On a remote server the command runs through PowerShell Remoting with Kerberos and starts `dnscmd.exe` on the server itself.
- Every DNS server has its own cache. Removing a name on one server does not affect the others.

## See also

- [Root hints, recursion and cache](03-root-hints-recursion.md)
- [DNS response table](../20-split/08-response-table.md)
- [Remote operations: WinRM and Kerberos](../90-reference/03-remoting.md)
