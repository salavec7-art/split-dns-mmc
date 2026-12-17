<!-- topic-id: rrl-gqbl -->
# Response rate limiting and global query block list

**Where to open:** tree → server node → DNS server settings, rows DNS response rate limiting, Responses per second, Errors per second, Global query block list enabled, Global query block list  

## Purpose

- **Response rate limiting (RRL)** protects against DNS amplification attacks: the server stops answering one client subnet with identical answers more often than the set number per second.
- The **global query block list** holds names the server never answers, even if such records exist in a zone. By default these are `wpad` and `isatap`: an attacker cannot register these names by dynamic update and intercept traffic.

## When to use

- The server is reachable from the internet (public address or published through NAT): turn RRL on, starting with LogOnly.
- An audit reported that the block list is off or empty.
- WPAD or ISATAP really is used through DNS on your network and the name must be removed from the list.

## Steps

1. Open **DNS server settings** and find the row.
2. Select the row and click **Edit**.
3. Enter the value:
   - DNS response rate limiting — choose Disable, LogOnly or Enable;
   - Responses per second, Errors per second — a non-negative integer;
   - Global query block list enabled — True or False;
   - Global query block list — names one per line (comma, semicolon and space also work).
4. Confirm "Apply … on …?".

Recommended order for RRL: LogOnly → a few days of observation → Enable.

## Fields and options

| Row | Meaning | Recommendation |
|---|---|---|
| DNS response rate limiting | RRL mode: Disable, LogOnly (the server only records that an answer would have been dropped), Enable. | Enable on servers reachable from the internet; Disable on internal servers (Windows default). |
| Responses per second | Identical answers per second to one client subnet before answers are dropped. | 5 (Windows default). |
| Errors per second | The same for error answers (REFUSED, SERVFAIL and others). | 5 (Windows default). |
| Global query block list enabled | Whether the server refuses to answer names from the list. | True (Windows default). |
| Global query block list | Names the server does not answer. | `wpad`, `isatap` (Windows default). Remove a name only if the service really works through DNS. |

## Result and how to verify it

- After applying, the page is read again and shows the new value.
- The snap-in does not show RRL hits: DNS event logs... does not read them.
- Check a blocked name with DNS response table...: the server does not return the record of a blocked name, although it exists in the zone.
- Changes are written to the change journal on the MMC computer.

## Limitations and warnings

- The snap-in changes only the RRL mode, responses per second and errors per second. Change the window, LeakRate, TruncateRate, prefix lengths and RRL exceptions with `Set-DnsServerResponseRateLimiting` or `Add-DnsServerResponseRateLimitingExceptionlist`.
- RRL on an internal server can drop answers to clients behind NAT or a proxy: many clients look like one subnet. Add exceptions for your monitoring systems before turning it on.
- The block list is replaced as a whole by the entered value. To turn blocking off temporarily, set Global query block list enabled to False instead of clearing the list.
- These settings are kept by each DNS server separately and must be changed on every controller.

## See also

- [DNS server settings](01-server-settings.md)
- [DNS response table](../20-split/08-response-table.md)
- [Audit check reference](../40-audit/03-checks.md)
