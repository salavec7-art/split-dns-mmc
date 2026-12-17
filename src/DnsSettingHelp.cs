using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Management.Automation;
using System.Windows.Forms;

namespace SplitDns
{
    // Tooltips for the "DNS server settings" page: what each setting does and the recommended value.
    // Keys are the English row names from DnsMaintenance.ps1 (New-DnsSettingRow labels); texts go through DnsText.
    internal static class DnsSettingHelp
    {
        private const string RootHintPrefix = "Root hint: ";

        private static readonly Dictionary<string, string> Help = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            { "Server forwarders",
                "Upstream DNS servers that receive queries this server cannot answer from its own zones or cache.\n" +
                "Recommended: 2-3 reachable resolvers with the same filtering level (do not mix filtering and non-filtering ones), " +
                "the same list on all domain controllers. Empty: the server resolves through root hints." },
            { "Recursion",
                "Whether the server resolves names of other domains for clients.\n" +
                "Recommended: True on internal servers that clients use; False on public authoritative-only servers." },
            { "Listening addresses",
                "IP addresses on which the DNS service accepts queries. Empty means all addresses of the server.\n" +
                "Recommended: only the server's own static addresses that clients use; exclude backup, iSCSI and other service networks." },
            { "Global query block list enabled",
                "Whether the server refuses to answer names from the global query block list.\n" +
                "Recommended: True (Windows default)." },
            { "Global query block list",
                "Names the server never answers, even if such records exist in a zone. Protects against hijacking of WPAD and ISATAP.\n" +
                "Recommended: wpad, isatap (Windows default). Remove a name only if the service is really used through DNS." },
            { "DNS response rate limiting",
                "Response rate limiting (RRL) against DNS amplification attacks.\n" +
                "Recommended: Enable on servers reachable from the internet (try LogOnly first); Disable on internal servers (Windows default)." },
            { "Responses per second",
                "RRL: identical responses per second to one client subnet before responses are dropped.\n" +
                "Recommended: 5 (Windows default)." },
            { "Errors per second",
                "RRL: error responses (REFUSED, SERVFAIL and others) per second to one client subnet.\n" +
                "Recommended: 5 (Windows default)." },
            { "Cache locking (%)",
                "Part of the record TTL (in percent) during which a cached record cannot be overwritten by a new reply. " +
                "Makes cache poisoning (Kaminsky attack) harder: a forged reply cannot replace a record that is already cached.\n" +
                "Recommended: 100 (Windows default). 0 turns the protection off. Matters only when recursion is enabled." },
            { "Socket pool size",
                "Number of random source ports for outgoing queries. Together with the random query ID it makes forged replies " +
                "hard to match, which protects against cache poisoning (Kaminsky attack).\n" +
                "Recommended: 2500 (Windows default) or more, up to 10000, on servers with heavy recursion; SendPort 0 " +
                "(a fixed SendPort turns the pool off)." },
            { "BIND secondaries",
                "\"Enable BIND secondaries\": zone transfers to non-Microsoft secondary servers are sent one record per message " +
                "instead of the fast format (many records per message). Needed only for BIND older than 4.9.4 (1996).\n" +
                "Recommended: False (Windows default). Modern BIND, NSD, Knot and PowerDNS use the fast format; " +
                "the slow one makes transfers of large and signed zones much longer." },
            { "EDNS reception",
                "Whether the server accepts EDNS0 queries (RFC 6891) from clients: UDP answers larger than 512 bytes and DNSSEC records " +
                "for clients that set the DO bit.\nRecommended: True (Windows default)." },
            { "EDNS probes",
                "Whether the server uses EDNS0 in its own queries to other servers when it resolves names. Needed for DNSSEC validation " +
                "and for large answers over UDP.\nRecommended: True (Windows default)." },
            { "EDNS cache timeout (s)",
                "How long the server remembers that another server did not understand EDNS and queries it without EDNS.\n" +
                "Recommended: 900 seconds (15 minutes, Windows default)." },
            { "Maximum UDP packet size (bytes)",
                "EDNS UDP buffer size: the largest answer sent over UDP; larger answers are truncated and repeated over TCP.\n" +
                "Recommended: 1232 (DNS Flag Day 2020) - no IP fragmentation on the internet and lower amplification; " +
                "Windows default 4000. Allowed 512-16384.\n" +
                "The DNS API cannot change it: the snap-in writes the registry value MaximumUdpPacketSize and restarts the DNS Server service." },
            { "Dynamic update restrictions",
                "UpdateOptions: record types that dynamic updates may not change, for all zones of the server.\n" +
                "Non-secure updates: 0x1 SOA, 0x2 NS at the zone root, 0x4 delegation NS, 0x8 address of the DNS server itself.\n" +
                "Secure updates: 0x100 SOA, 0x200 NS at the zone root, 0x400 delegation NS, 0x800 address of the DNS server itself.\n" +
                "Recommended: 0x0000070F - the Windows default 0x0000030F plus 0x400, so that secure updates cannot create delegations. " +
                "Do not set 0x800: domain controllers register their own addresses by secure update." },
            { "Round robin",
                "Rotates the order of records of the same name and type between answers, so clients spread over all addresses.\n" +
                "Recommended: True (Windows default). Types listed in the registry value DoNotRoundRobinTypes are never rotated." },
            { "Netmask ordering",
                "Puts addresses from the client's own subnet first in the answer (the subnet size is set by the prefix length below); " +
                "the other addresses follow in round robin order.\n" +
                "Recommended: True (Windows default) on servers for clients; it has no effect for clients behind other resolvers." },
            { "Netmask ordering prefix length",
                "Size of the subnet that netmask ordering treats as local to the client (LocalNetPriorityMask).\n" +
                "Recommended: 24 (Windows default, mask 0x000000FF). Use a shorter prefix, for example 16, if one site uses a larger network." },
            { "Name checking",
                "Which characters are allowed in queried names; a query with other characters is rejected as an error.\n" +
                "Strict RFC (ANSI) - letters, digits and hyphen (RFC 952, RFC 1123); breaks names with an underscore " +
                "(AD SRV records, DKIM, DMARC).\nNon RFC (ANSI) - plus underscore.\nMultibyte (UTF8) - UTF-8 names (RFC 2181), Windows default.\n" +
                "All names - no check.\nRecommended: Multibyte (UTF8) on caching servers for clients; Non RFC (ANSI) on " +
                "authoritative-only servers without names in national alphabets. Length limits (63 bytes per label, 255 in total) always apply." },
            { "Zone transfer connect timeout (s)",
                "XfrConnectTimeout: how long this server, as a secondary, waits for the TCP connection to the primary " +
                "before it treats the primary as unreachable and tries the next one.\n" +
                "Recommended: 30 seconds (Windows default), allowed 5-120. Raise it only for primaries behind slow links." },
            { "Zone transfer throttle multiplier",
                "XfrThrottleMultiplier: after a zone transfer, this server as a primary refuses new transfers of the zone " +
                "for the duration of that transfer multiplied by this value, at most 10 minutes. Protects against repeated full transfers.\n" +
                "Recommended: 10 (Windows default), allowed 0-100. 0 turns the throttling off." },
            { "Zone transfer policies",
                "Number of DNS policies that allow or deny zone transfers in addition to the zone settings.\n" +
                "Recommended: 0 unless you intentionally restrict transfers by policy; review every policy otherwise." },
            { "Add root hint...",
                "Adds a root server to the root hints. Normally not needed: the list should match the IANA root list." },
            { "Automatic scavenging",
                "Periodic deletion of stale dynamic records in zones with aging enabled.\n" +
                "Recommended: enable on one DNS server per AD zone, after aging is enabled on the zone and the result of " +
                "\"Scavenging preview\" has been checked." },
            { "Scavenging interval (hours)",
                "How often automatic scavenging runs.\n" +
                "Recommended: 168 hours (7 days, Windows default)." }
        };

        private const string RootHintHelp =
            "Root hints are the root DNS servers used when there are no forwarders or they do not answer.\n" +
            "Recommended: the current IANA list (named.root). Outdated addresses still work while the old address answers, " +
            "but should be updated.";

        // IANA root servers (named.root), IPv4 and IPv6.
        private static readonly Dictionary<string, string[]> RootServers = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            { "a", new[] { "198.41.0.4", "2001:503:ba3e::2:30" } },
            { "b", new[] { "170.247.170.2", "2801:1b8:10::b" } },
            { "c", new[] { "192.33.4.12", "2001:500:2::c" } },
            { "d", new[] { "199.7.91.13", "2001:500:2d::d" } },
            { "e", new[] { "192.203.230.10", "2001:500:a8::e" } },
            { "f", new[] { "192.5.5.241", "2001:500:2f::f" } },
            { "g", new[] { "192.112.36.4", "2001:500:12::d0d" } },
            { "h", new[] { "198.97.190.53", "2001:500:1::53" } },
            { "i", new[] { "192.36.148.17", "2001:7fe::53" } },
            { "j", new[] { "192.58.128.30", "2001:503:c27::2:30" } },
            { "k", new[] { "193.0.14.129", "2001:7fd::1" } },
            { "l", new[] { "199.7.83.42", "2001:500:9f::42" } },
            { "m", new[] { "202.12.27.33", "2001:dc3::35" } }
        };

        private static readonly Dictionary<string, string> Values = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            { "True", "True" }, { "False", "False" },
            { "Enable", "Setting value: Enable" }, { "Disable", "Setting value: Disable" }, { "LogOnly", "Setting value: LogOnly" }
        };

        internal static void Apply(DataGridViewRow gridRow, PSObject row, Color warning)
        {
            string name = Convert.ToString(row.Properties["Name"] == null ? null : row.Properties["Name"].Value) ?? "";
            string value = Convert.ToString(row.Properties["Value"] == null ? null : row.Properties["Value"].Value) ?? "";
            string help = null;
            bool outdated = false;
            if (name.StartsWith(RootHintPrefix, StringComparison.Ordinal))
            {
                string server = name.Substring(RootHintPrefix.Length).Trim().TrimEnd('.');
                SetCell(gridRow, "Name", DnsText.Get("Root hint:") + " " + server + ".");
                help = DnsText.Get(RootHintHelp);
                string expected = ExpectedRootAddresses(server);
                if (expected != null)
                {
                    var actual = value.Split(',').Select(item => item.Trim()).Where(item => item.Length > 0).ToArray();
                    var wanted = expected.Split(',').Select(item => item.Trim()).ToArray();
                    outdated = actual.Length != actual.Distinct(StringComparer.OrdinalIgnoreCase).Count() ||
                        actual.Any(item => !wanted.Contains(item, StringComparer.OrdinalIgnoreCase)) ||
                        !actual.Contains(wanted[0], StringComparer.OrdinalIgnoreCase);
                    help += "\n" + DnsText.Format("IANA addresses: {0}", expected);
                    if (outdated) help += "\n" + DnsText.Get("The addresses differ from the IANA list: update this root hint.");
                }
            }
            else
            {
                string text;
                if (Help.TryGetValue(name, out text)) help = DnsText.Get(text);
                SetCell(gridRow, "Name", DnsText.Get(name));
                string display;
                if (Values.TryGetValue(value, out display)) SetCell(gridRow, "Value", DnsText.Get(display));
                // Extra lines computed by the script, for example the public resolver and filtering level of each forwarder
                string extra = Convert.ToString(row.Properties["_Help"] == null ? null : row.Properties["_Help"].Value);
                if (!string.IsNullOrEmpty(extra))
                    help = (help == null ? "" : help + "\n\n") + DnsText.Report(extra.Replace("\r\n", "\n"));
                if (row.Properties["_Warning"] != null && row.Properties["_Warning"].Value is bool && (bool)row.Properties["_Warning"].Value)
                {
                    outdated = true;
                    help += "\n" + DnsText.Get("Forwarders use different filtering levels: answers depend on which forwarder replies.");
                }
                // A warning computed by the script for this value (for example cache locking below 100 %)
                string warningText = Convert.ToString(row.Properties["_WarningText"] == null ? null : row.Properties["_WarningText"].Value);
                if (!string.IsNullOrEmpty(warningText))
                {
                    outdated = true;
                    help += "\n" + DnsText.Get(warningText);
                }
            }
            if (help == null) return;
            foreach (DataGridViewCell cell in gridRow.Cells)
                cell.ToolTipText = help;
            if (outdated && gridRow.DataGridView.Columns.Contains("Value"))
                gridRow.Cells["Value"].Style.ForeColor = warning;
        }

        private static string ExpectedRootAddresses(string server)
        {
            const string suffix = ".root-servers.net";
            if (!server.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) return null;
            string letter = server.Substring(0, server.Length - suffix.Length);
            string[] addresses;
            return RootServers.TryGetValue(letter, out addresses) ? string.Join(", ", addresses) : null;
        }

        private static void SetCell(DataGridViewRow gridRow, string column, string text)
        {
            if (gridRow.DataGridView.Columns.Contains(column))
                gridRow.Cells[column].Value = text;
        }
    }
}
