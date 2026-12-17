<!-- topic-id: audit-severity -->
# Severity levels

## Purpose

Each audit row has a severity in the "Severity" column. It tells how urgently you need to act. The "Show" filter and the summary line above the table are built from the severities.

## When to use

- To decide where to start reviewing results.
- To explain to colleagues or management what is urgent.
- To tell a real problem from something the audit simply could not check.

## Fields and options

| Severity | Meaning | What to do |
|---|---|---|
| "Critical" | A failure already exists or will happen without action, or a serious security risk. Examples: secondary zone has expired, open resolver on a public address, parent DS does not match the zone keys, DNS server plug-in DLL is configured. | Fix immediately. |
| "Warning" | A configuration error that already affects some clients or will hit during a failure. Examples: zone transfer allowed to any server, policy refers to a missing zone scope, delegation NS differ from the zone NS. | Fix as planned work, soon. |
| "Review" | A sign of a possible problem. The audit cannot decide by itself whether it is an error or intended. Examples: zone is not delegated, DHCP lease has no DNS record, the answer changed against the baseline. | Look and decide. If it is intended, leave it. |
| "Not verified" | The check could not run. It is not a server error and not "fine". | Find out why: network, WinRM, RPC, rights. Repeat from a computer that has access, or with the branch script. |
| "Information" | Reference data or confirmation that a check passed. | No action needed. |

**Groups of the "Show" filter**

| Group | Rows |
|---|---|
| "Problems" | "Critical" and "Warning". |
| "Review" | "Review". |
| "Partly checked" | The check ran only partly, for example "Split DNS answer: only simulation", "Split DNS control queries limited", "Split DNS answer could not be predicted". Their severity can be "Information" or "Not verified". |
| "Not run" | "Not verified" (except partial ones). |
| "Fine" | All other "Information" rows. |

## Steps

1. Choose "Show" → "Problems". Start with "Critical".
2. Then work through "Warning".
3. Choose "Review". For each row decide: error or intended.
4. Choose "Not run". For each row find out why the check did not run.
5. Run the audit again after the fixes.

## Result and how to verify it

- Summary line above the table: "Problems: … · to review: … · partly checked: … · not run: … · fine: …". After fixes the number of problems should go down.
- Compare reports of the same check level: the "Full" level has more checks and may give more rows.

## Limitations and warnings

- The severity of the same check can depend on the situation. For example, recursion for all clients is "Critical" on a server visible from the internet and "Information" on an internal one.
- "Not verified" often means that the network between sites is closed or RPC is denied, not that the server has an error. But such a row does not mean "fine" either.

## See also

- [Audit check reference](03-checks.md)
- [Audit results, filters and CSV export](02-results.md)
- [Statuses and colours](../00-start/07-status-guide.md)
