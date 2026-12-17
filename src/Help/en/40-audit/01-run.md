<!-- topic-id: audit-run -->
# DNS server audit: running and options

**Where to open:** DNS server node, "Forward Lookup Zones" / "Reverse Lookup Zones" node, or zone node → "DNS server audit..." → "Run audit". If a report was already built and the window was closed, bring it back with "Back to the audit report".  
**Window:** `DnsAuditDialog`

## Purpose

The "DNS server audit" window checks the connected server and the checked zones: server settings, SOA and TTL, NS records and delegation, zone transfer, policies and Split DNS, DNSSEC, mail records, links to AD and DHCP. Some checks send real DNS queries from this computer ("active tests").

The audit detects the server type itself and chooses the set of checks. The check level sets how deep to go.

## When to use

- Regularly, for example weekly or monthly: level "Standard".
- Quarterly and after big changes (zone moves, domain controller retirement, provider change, Split DNS rework): level "Full".
- Before a change: save a baseline of answers. After the change: "Recheck baseline...".
- For a specific complaint: "Scenarios ▾".

## Steps

1. Select the server node or a zone and click "DNS server audit...". If a zone was open, it is already checked in the list.
2. On the left, in the "Zones to audit" tree, check the zones. Buttons "Select all" and "Clear". Counter "Selected zones: N of M".
3. Wait until the server type is detected: the "Detected: …" line shows the reasons. Until then the run is not available.
4. If needed, change "Server type" and "Check level".
5. For a public zone, if you need to see how the internet sees it, enable "Public DNS checks (zone names go to the public resolver)".
6. If needed, open "Parameters ▾" and fill in the fields (see the table below).
7. Click "Run audit". The audit goes zone by zone, then checks the server as a whole. The status line shows "Zones checked: N of M · findings: K".
8. To interrupt, click "Stop after current zone". Results already received stay.
9. Review the results. See [Audit results](02-results.md).

## Fields and options

**Server type**

| Value | When to choose |
|---|---|
| "Auto (detecting...)" | Default. "Internal (AD)" if the server has AD-integrated zones or is a domain controller. "Public" if the server has public addresses or recursion is disabled. Otherwise "Internal". |
| "Internal (AD)" | Domain controller or server with AD zones. AD checks are enabled. |
| "Internal" | Internal server without AD. |
| "Public" | Server whose zones are visible from the internet. A/PTR and DHCP checks are not run; dynamic updates of a public zone are rated Critical. |

During auto-detection the audit also fills "AD inventory server (optional)" (another writable domain controller, preferably from the same site) and "Other DNS servers to compare (optional)" (transfer partners of file zones that are not domain controllers).

**Check level**

Always run: SOA, TTL, NS, delegation, zone transfers, policies, AD inventory.

| Level | Adds | Event logs |
|---|---|---|
| "Quick" | — | not read |
| "Standard" | Custom zone scopes, active tests, mail DNS | 7 days |
| "Full" | The same plus DKIM selector probing, A and PTR consistency, DHCP leases (A/PTR and DHCP — except on a public server) | 30 days |
| "Custom" | Selected automatically when you change the check boxes or the log period | as set |

**Check boxes**

| Check box | What it does |
|---|---|
| "Public DNS checks (zone names go to the public resolver)" | Queries a public resolver: delegation, NS visibility, internet answers. Zone names go to an external service. Never enabled by a level. |
| "Audit custom zone scopes" | Checks records in all zone scopes, not only the default one. |
| "Active DNS tests (queries from this computer)" | Large UDP/TCP answers, negative answers, query series, wildcards, resolver, forwarders, DC Locator. |
| "Mail DNS (MX, SPF, DMARC, DKIM)" | Checks the mail records of the zone. |
| "Try common DKIM selectors" | Tries widely used DKIM selector names. |
| "Check A and PTR consistency" | Compares forward and reverse records. |
| "DHCP leases and dynamic updates" | Compares DHCP leases with DNS records and the DNS update settings of DHCP. |

**"Parameters ▾"**

| Field | Meaning |
|---|---|
| "Additional minimum TTL (s)", "Additional maximum TTL (s)" | Your own TTL limits. Records outside them give "TTL outside configured limits". |
| "Maximum DHCP lease (hours)" | For comparison with the aging window. |
| "AD inventory server (optional)" | A second domain controller for comparing AD data. |
| "Public DNS resolver IP" | 1.1.1.1 by default. Used only with the public DNS checks box. |
| "Event log period (days, 0 = off)" | 0–365. |
| "Other DNS servers to compare (optional)" | Servers to compare Split DNS and answers with. |
| "DKIM selectors: sel1 sel2; domain: sel3 sel4" | Known selectors, general or per domain. |
| "Baseline file to compare (optional)" | After the audit a recheck against this baseline runs automatically. |
| "Services to check: name:port or https://name (optional)" | Checks name resolution and connection to the service; for https also the certificate. |
| "DHCP servers (optional, default: authorized in AD)" | Which DHCP servers to read. |
| "Saved profile", "Save profile...", "Delete profile" | Parameter sets. Stored in `%APPDATA%\SplitDns\audit-profiles.json`. |

**"Scenarios ▾"** — analysis of a specific complaint; changes nothing:

- "Why do two DNS servers answer differently?" — name, type (A, AAAA, CNAME, MX, TXT, SRV) and second DNS server.
- "Why did the client get this address?" — name, type and client IP address; Split DNS policies are taken into account.
- "Why is the secondary zone not updated?" — for the selected secondary zone.

Scenario result window: "What was checked", "What was confirmed", "What to do next", "Details for specialists". The copy button copies the text; a double-click opens the object in the snap-in.

**Baseline and branches**

- "Save baseline..." — after the audit saves the answers to the control queries to `dns-baseline-<server>-<time>.json`.
- "Recheck baseline..." — repeats the queries from the baseline (in parts of 100, 4 in parallel) and shows what changed.
- "Branches ▾" → "Create branch script..." — creates `SplitDnsBranchCheck-yyyyMMdd.ps1`. The script is run on a computer in the branch and saves the answers to JSON. "Load branch answers..." — load one or more such files and compare them with the head office.

**"PowerShell command..."** — shows the same audit as a command. The command uses the snap-in script `%LOCALAPPDATA%\SplitDns\Read-Dns.ps1` and saves the result to `dns-audit-<server>.csv` on the desktop (delimiter ";"). Handy for Task Scheduler.

## Result and how to verify it

- The table gets rows for each zone and for the server. The last row of the server part is "Aging and scavenging summary".
- If a zone could not be read, there is a "Not verified" row with the check "Read zone".
- The report is kept while you are connected to this server. A double-click on a row closes the window and opens the object; to return, use "Back to the audit report".

## Limitations and warnings

- The audit runs as the current user or as the connection account. AD checks, event logs and DHCP need the corresponding rights.
- Active tests and NS checks send queries from the computer where MMC runs. If the network to the server is closed, the result is "Not verified". This points to the network or access rules (DNS or RPC between sites is often closed), not to a server error.
- The Full level on a large server can take a long time: event logs for 30 days, A/PTR and DHCP lease checks.
- With "Public DNS checks" your zone names go to the public resolver. Do not enable it for internal zones if your security policy forbids it.
- The baseline is kept in the console memory for 24 hours. To compare later, save it to a file.
- The audit does not fix what it finds. Fixes are made in the corresponding snap-in windows.

## See also

- [Audit results, filters and CSV export](02-results.md)
- [Audit check reference](03-checks.md)
- [Severity levels](04-severity.md)
- [DNS server overview](../30-replication/04-server-overview.md)
- [Remote operations: WinRM and Kerberos](../90-reference/03-remoting.md)
