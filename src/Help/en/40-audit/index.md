<!-- topic-id: audit -->
# DNS audit

The audit checks the DNS server and the selected zones and shows findings with a severity, evidence and advice on what to do. The audit only reads data and sends DNS queries. Changes are possible only through separate commands in the audit window (deleting records, full zone transfer), and each one asks for confirmation.

The audit detects the server type itself (public, internal with AD, other internal). For regular checks the "Standard" level is enough. Run the "Full" level quarterly and after big changes: it reads the event logs for 30 days, checks A/PTR pairs and DHCP leases, and tries DKIM selectors.

## Sections

- [DNS server audit: running and options](01-run.md) — zone selection, server type, check level, options, scenarios, baseline and branches.
- [Audit results, filters and CSV export](02-results.md) — reading the table, filters, evidence, export and actions from the window.
- [Audit check reference](03-checks.md) — all checks by area: what is checked, typical cause, what to do.
- [Severity levels](04-severity.md) — what "Critical", "Warning", "Review", "Not verified" and "Information" mean.
