using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace SplitDns
{
    internal sealed class DnsAuditDialog : Form
    {
        internal PSObject Destination { get; private set; }
        internal bool RecordsRemoved { get; private set; }

        // The snap-in shows the same report again after a double-click took the user to a finding.
        internal void PrepareShow()
        {
            Destination = null;
            RecordsRemoved = false;
        }

        // Zones are grouped by direction (forward, reverse, other) and storage (AD, file, secondary):
        // with many zones a flat list was hard to pick from. Leaf nodes carry the zone name in Tag.
        private static readonly string[] Directions = { "Forward", "Reverse", "Other" };
        private static readonly string[] Storages = { "AD", "File", "Secondary" };

        private static TreeView BuildZoneTree(IList<AuditZone> zones, string selected)
        {
            var tree = new CheckBoxTreeView { Dock = DockStyle.Fill, CheckBoxes = true, HideSelection = false };
            TreeNode selectedNode = null;
            foreach (string direction in Directions)
            {
                var inDirection = zones.Where(zone => zone.Direction == direction).ToList();
                if (inDirection.Count == 0) continue;
                var directionNode = tree.Nodes.Add(GroupText(DirectionTitle(direction), inDirection.Count));
                foreach (string storage in direction == "Other" ? new string[] { null } : Storages)
                {
                    var group = inDirection.Where(zone => storage == null || zone.Storage == storage).ToList();
                    if (group.Count == 0) continue;
                    var parent = storage == null ? directionNode
                        : directionNode.Nodes.Add(GroupText(StorageTitle(storage), group.Count));
                    foreach (var zone in group)
                    {
                        var node = parent.Nodes.Add(zone.Name);
                        node.Tag = zone.Name;
                        if (string.Equals(zone.Name, selected, StringComparison.OrdinalIgnoreCase))
                        {
                            node.Checked = true;
                            selectedNode = node;
                        }
                    }
                }
                directionNode.Expand();
            }
            if (selectedNode != null)
            {
                selectedNode.EnsureVisible();
                tree.SelectedNode = selectedNode;
                UpdateParents(selectedNode);
            }
            tree.AfterCheck += (sender, args) =>
            {
                if (args.Action == TreeViewAction.Unknown) return; // our own cascade below
                SetChildren(args.Node, args.Node.Checked);
                UpdateParents(args.Node);
            };
            return tree;
        }

        private static string GroupText(string title, int count)
        {
            return title + " (" + count + ")";
        }

        private static string DirectionTitle(string direction)
        {
            return DnsText.Get(direction == "Forward" ? "Forward Lookup Zones"
                : direction == "Reverse" ? "Reverse Lookup Zones" : "Other zones");
        }

        private static string StorageTitle(string storage)
        {
            return DnsText.Get(storage == "AD" ? "Primary, AD-integrated"
                : storage == "File" ? "Primary, file-backed" : "Secondary zones");
        }

        private static void SetChildren(TreeNode node, bool value)
        {
            foreach (TreeNode child in node.Nodes)
            {
                if (child.Checked != value) child.Checked = value;
                SetChildren(child, value);
            }
        }

        private static void UpdateParents(TreeNode node)
        {
            for (var parent = node.Parent; parent != null; parent = parent.Parent)
            {
                bool value = parent.Nodes.Cast<TreeNode>().All(child => child.Checked);
                if (parent.Checked != value) parent.Checked = value;
            }
        }

        private static void SetAllChecked(TreeView tree, bool value)
        {
            foreach (TreeNode node in tree.Nodes)
            {
                if (node.Checked != value) node.Checked = value;
                SetChildren(node, value);
            }
        }

        private static IEnumerable<string> CheckedZones(TreeView tree)
        {
            var stack = new Stack<TreeNode>(tree.Nodes.Cast<TreeNode>().Reverse());
            while (stack.Count > 0)
            {
                var node = stack.Pop();
                var zone = node.Tag as string;
                if (zone != null && node.Checked) yield return zone;
                foreach (TreeNode child in node.Nodes.Cast<TreeNode>().Reverse()) stack.Push(child);
            }
        }

        // WinForms TreeView with check boxes toggles the box on double-click without raising AfterCheck,
        // so the view and the selection disagree. Ignore double-clicks on the check box itself.
        private sealed class CheckBoxTreeView : TreeView
        {
            protected override void WndProc(ref Message m)
            {
                const int WM_LBUTTONDBLCLK = 0x203;
                if (m.Msg == WM_LBUTTONDBLCLK)
                {
                    var point = new Point((short)(m.LParam.ToInt64() & 0xFFFF), (short)((m.LParam.ToInt64() >> 16) & 0xFFFF));
                    if (HitTest(point).Location == TreeViewHitTestLocations.StateImage) return;
                }
                base.WndProc(ref m);
            }
        }

        internal DnsAuditDialog(string server, IList<AuditZone> zones, string selected,
            Func<string, IDictionary<string, string>, Task<IList<PSObject>>> audit, Func<PSObject, Task> remove)
        {
            Text = DnsText.Get("DNS server audit...").TrimEnd('.', '…');
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            ClientSize = new Size(1120, 760);
            MinimumSize = new Size(900, 600);
            Padding = new Padding(12);
            var title = new Label
            {
                Dock = DockStyle.Top, Height = 44, Font = DnsTheme.Heading,
                Text = Text + " · " + server
            };
            var targets = BuildZoneTree(zones, selected);
            var left = new Panel { Dock = DockStyle.Left, Width = 235, Padding = new Padding(0, 0, 10, 0) };
            var all = new Button { Text = DnsText.Get("Select all"), AutoSize = true };
            var none = new Button { Text = DnsText.Get("Clear"), AutoSize = true };
            var selectionBar = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, WrapContents = false };
            selectionBar.Controls.AddRange(new Control[] { all, none });
            var chosenCount = new Label { Dock = DockStyle.Bottom, Height = 24, TextAlign = ContentAlignment.MiddleLeft };
            Action updateChosen = () => chosenCount.Text = DnsText.Format("Selected zones: {0} of {1}",
                CheckedZones(targets).Count(), zones.Count);
            targets.AfterCheck += (sender, args) => updateChosen();
            updateChosen();
            left.Controls.Add(targets);
            left.Controls.Add(chosenCount);
            left.Controls.Add(selectionBar);
            left.Controls.Add(new Label { Text = DnsText.Get("Zones to audit"), Dock = DockStyle.Top, Height = 24 });

            // Rarely needed values live under "Parameters"; the dialog fills most of them itself (Operation Defaults).
            var settings = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 3, Visible = false };
            for (int column = 0; column < settings.ColumnCount; column++)
                settings.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f / settings.ColumnCount));
            var minimum = AddSetting(settings, "Additional minimum TTL (s)", 0, 0);
            var maximum = AddSetting(settings, "Additional maximum TTL (s)", 1, 0);
            var lease = AddSetting(settings, "Maximum DHCP lease (hours)", 2, 0);
            var directory = AddSetting(settings, "AD inventory server (optional)", 0, 1);
            var publicResolver = AddSetting(settings, "Public DNS resolver IP", 1, 1);
            // Cloudflare until the dialog has found a public resolver that answers from this computer.
            publicResolver.Text = "1.1.1.1";
            var logDays = AddSetting(settings, "Event log period (days, 0 = off)", 2, 1);
            logDays.Text = "7";
            var compareServers = AddSetting(settings, "Other DNS servers to compare (optional)", 0, 2);
            var dkimSelectors = AddSetting(settings, "DKIM selectors: sel1 sel2; domain: sel3 sel4", 1, 2);
            var baselineFile = AddSetting(settings, "Baseline file to compare (optional)", 2, 2);
            var services = AddSetting(settings, "Services to check: name:port or https://name (optional)", 0, 3);
            var dhcpServers = AddSetting(settings, "DHCP servers (optional, default: authorized in AD)", 1, 3);

            // What to check: the server type (detected) and a level; each level sets the checks below, a changed check makes it "Custom".
            var tips = new ToolTip { AutoPopDelay = 20000, InitialDelay = 300 };
            Disposed += (sender, args) => tips.Dispose();
            var profile = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 4 };
            var serverType = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 210, AccessibleName = DnsText.Get("Server type") };
            string[] roles = { "Auto", "Internal (AD)", "Internal", "Public" };
            serverType.Items.AddRange(roles.Select(role => (object)DnsText.Get(role == "Auto" ? "Auto (detecting...)" : role)).ToArray());
            serverType.SelectedIndex = 0;
            var level = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 160, AccessibleName = DnsText.Get("Check level") };
            string[] levels = { "Quick", "Standard", "Full", "Custom" };
            level.Items.AddRange(levels.Select(name => (object)DnsText.Get(name)).ToArray());
            level.SelectedIndex = 1;
            profile.Controls.Add(new Label { Text = DnsText.Get("Server type"), AutoSize = true, Margin = new Padding(3, 7, 3, 0) }, 0, 0);
            profile.Controls.Add(serverType, 1, 0);
            profile.Controls.Add(new Label { Text = DnsText.Get("Check level"), AutoSize = true, Margin = new Padding(16, 7, 3, 0) }, 2, 0);
            profile.Controls.Add(level, 3, 0);
            var detected = new Label { AutoSize = true, ForeColor = DnsTheme.Muted, Margin = new Padding(3, 4, 3, 2) };
            profile.Controls.Add(detected, 0, 1);
            profile.SetColumnSpan(detected, 4);
            var levelHint = new Label { AutoSize = true, Margin = new Padding(3, 2, 3, 4) };
            profile.Controls.Add(levelHint, 0, 2);
            profile.SetColumnSpan(levelHint, 4);
            var checks = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, WrapContents = true };
            var publicChecks = new CheckBox { AutoSize = true, Text = DnsText.Get("Public DNS checks (zone names go to the public resolver)") };
            var customScopes = new CheckBox { AutoSize = true, Text = DnsText.Get("Audit custom zone scopes") };
            var activeTests = new CheckBox { AutoSize = true, Text = DnsText.Get("Active DNS tests (queries from this computer)") };
            var mailDns = new CheckBox { AutoSize = true, Text = DnsText.Get("Mail DNS (MX, SPF, DMARC, DKIM)") };
            var dkimProbe = new CheckBox { AutoSize = true, Text = DnsText.Get("Try common DKIM selectors") };
            var addressPairs = new CheckBox { AutoSize = true, Text = DnsText.Get("Check A and PTR consistency") };
            var dhcp = new CheckBox { AutoSize = true, Text = DnsText.Get("DHCP leases and dynamic updates") };
            var allChecks = new[] { publicChecks, customScopes, activeTests, mailDns, dkimProbe, addressPairs, dhcp };
            checks.Controls.AddRange(allChecks);
            profile.Controls.Add(checks, 0, 3);
            profile.SetColumnSpan(checks, 4);
            var more = new CheckBox { Appearance = Appearance.Button, AutoSize = true, Text = DnsText.Get("Parameters") + " ▾" };
            more.CheckedChanged += (sender, args) => settings.Visible = more.Checked;
            // Scenarios start from a question; profiles keep a set of values; the PowerShell command repeats the run outside the snap-in.
            var tools = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, WrapContents = true, Margin = new Padding(0, 2, 0, 2) };
            var scenarios = new Button { Text = DnsText.Get("Scenarios") + " ▾", AutoSize = true };
            var scenarioMenu = new ContextMenuStrip();
            var compareScenario = new ToolStripMenuItem(DnsText.Get("Why do two DNS servers answer differently?"));
            var explainScenario = new ToolStripMenuItem(DnsText.Get("Why did the client get this address?"));
            var secondaryScenario = new ToolStripMenuItem(DnsText.Get("Why is the secondary zone not updated?"));
            scenarioMenu.Items.AddRange(new ToolStripItem[] { compareScenario, explainScenario, secondaryScenario });
            scenarios.Click += (sender, args) => scenarioMenu.Show(scenarios, new Point(0, scenarios.Height));
            Disposed += (sender, args) => scenarioMenu.Dispose();
            var profileList = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 190, AccessibleName = DnsText.Get("Saved profile") };
            var saveProfile = new Button { Text = DnsText.Get("Save profile..."), AutoSize = true };
            var deleteProfile = new Button { Text = DnsText.Get("Delete profile"), AutoSize = true, Enabled = false };
            var showCommand = new Button { Text = DnsText.Get("PowerShell command..."), AutoSize = true };
            tools.Controls.AddRange(new Control[] { more, scenarios, showCommand });
            // Profiles are for repeated runs: they live with the other rare values under "Parameters".
            var profileBar = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, WrapContents = false, Margin = new Padding(0, 6, 0, 0) };
            profileBar.Controls.AddRange(new Control[] {
                new Label { Text = DnsText.Get("Saved profile"), AutoSize = true, Margin = new Padding(3, 7, 4, 0) }, profileList, saveProfile, deleteProfile });
            settings.Controls.Add(profileBar, 0, 4);
            settings.SetColumnSpan(profileBar, 3);
            profile.Controls.Add(tools, 0, 4);
            profile.SetColumnSpan(tools, 4);
            tips.SetToolTip(scenarios, DnsText.Get("Start from a question: the scenario says where the queries go, which servers are checked and what you get."));
            tips.SetToolTip(profileList, DnsText.Get("A saved set of server type, level, checks and parameters. Choose one to fill the dialog."));
            tips.SetToolTip(showCommand, DnsText.Get("The same audit as a PowerShell command: to run it on a schedule or on another computer."));
            tips.SetToolTip(serverType, DnsText.Get("Detected from the server itself: AD-integrated zones mean an internal AD server; public addresses or disabled recursion mean a public server. Nothing is sent to public DNS. Choose by hand if the detection is wrong."));
            tips.SetToolTip(level, DnsText.Get("Quick: zone settings, NS, delegation, transfers and policies. Standard: plus custom zone scopes, queries from this computer, mail DNS and 7 days of event log. Full: plus A/PTR pairs, common DKIM selectors, DHCP (internal servers) and 30 days of event log."));
            tips.SetToolTip(publicChecks, DnsText.Get("Compares zones and NS with what the public DNS sees: needed for public zones and to find internal zones that hide a public domain. Zone and NS names are sent to the public resolver."));
            tips.SetToolTip(customScopes, DnsText.Get("Records of the Split DNS zone scopes: duplicates, missing names, TTL. Needed when the zones have scopes."));
            tips.SetToolTip(activeTests, DnsText.Get("Queries from this computer: Split DNS answers, forwarders, DC locator, wildcards. Slower; results depend on where this computer is."));
            tips.SetToolTip(mailDns, DnsText.Get("MX, SPF, DMARC and DKIM of the zones that have mail records or are public."));
            tips.SetToolTip(dkimProbe, DnsText.Get("Also asks the usual selector names (selector1, google, mail, default...) for each mail domain; only the ones that exist are shown. Selectors of a domain can be named under Parameters."));
            tips.SetToolTip(addressPairs, DnsText.Get("A records without PTR and PTR that point elsewhere. Many rows in large AD zones."));
            tips.SetToolTip(dhcp, DnsText.Get("DHCP leases against DNS records and dynamic update settings. Only for internal servers with DHCP."));
            tips.SetToolTip(more, DnsText.Get("TTL limits, public resolver, servers to compare, DKIM selectors per domain, services, baseline, DHCP servers. Most values are filled in automatically."));
            bool applying = false;
            // The audit cannot start while the defaults are read: it would run with part of the values filled in.
            bool detecting = true;
            string detectedRole = "";
            Func<string> currentRole = () => serverType.SelectedIndex > 0 ? roles[serverType.SelectedIndex] : detectedRole.Length > 0 ? detectedRole : "Internal";
            System.Action applyLevel = () =>
            {
                string name = levels[level.SelectedIndex];
                bool isPublic = currentRole() == "Public";
                if (name != "Custom")
                {
                    applying = true;
                    bool standard = name != "Quick", full = name == "Full";
                    customScopes.Checked = standard;
                    activeTests.Checked = standard;
                    mailDns.Checked = standard;
                    dkimProbe.Checked = full;
                    addressPairs.Checked = full && !isPublic;
                    dhcp.Checked = full && !isPublic;
                    logDays.Text = full ? "30" : standard ? "7" : "0";
                    applying = false;
                }
                var on = allChecks.Where(box => box.Checked).Select(box => box.Text).ToArray();
                levelHint.Text = DnsText.Get("Always: SOA, TTL, NS, delegation, zone transfers, policies, AD inventory.") + Environment.NewLine +
                    DnsText.Get("Enabled") + ": " + (on.Length > 0 ? string.Join("; ", on) : "-") + "; " +
                    DnsText.Format("event log {0} days", logDays.Text.Trim()) +
                    (publicChecks.Checked ? "" : Environment.NewLine + DnsText.Get("Public DNS checks are off: nothing goes to a public resolver. Turn them on to compare the zones with the public DNS."));
            };
            // Public DNS checks send zone names outside: only the user turns them on, no level does, and the choice is not part of a level.
            foreach (var box in allChecks.Where(box => box != publicChecks))
                box.CheckedChanged += (sender, args) =>
                {
                    if (applying) return;
                    if (level.SelectedIndex != 3) { applying = true; level.SelectedIndex = 3; applying = false; }
                    applyLevel();
                };
            publicChecks.CheckedChanged += (sender, args) => { if (!applying) applyLevel(); };
            level.SelectedIndexChanged += (sender, args) => { if (!applying) applyLevel(); };
            serverType.SelectedIndexChanged += (sender, args) => applyLevel();
            // A typed period is kept: like a changed check, it makes the level "Custom".
            logDays.TextChanged += (sender, args) =>
            {
                if (applying) return;
                if (level.SelectedIndex != 3) { applying = true; level.SelectedIndex = 3; applying = false; }
                applyLevel();
            };
            profile.ClientSizeChanged += (sender, args) =>
            {
                var limit = new Size(Math.Max(200, profile.ClientSize.Width - 12), 0);
                detected.MaximumSize = levelHint.MaximumSize = limit;
            };
            applyLevel();
            // Server type, a second DC and zone transfer partners: read once when the dialog opens, from the server only (nothing goes to public DNS).
            Shown += async (sender, args) =>
            {
                detected.Text = DnsText.Get("Detecting the server type...");
                try
                {
                    var found = (await audit(null, new Dictionary<string, string> { { "Operation", "Defaults" } })).FirstOrDefault();
                    if (found == null || IsDisposed)
                        return;
                    detectedRole = Field(found, "Role");
                    serverType.Items[0] = DnsText.Get("Auto") + ": " + DnsText.Get(detectedRole);
                    if (directory.Text.Trim().Length == 0)
                        directory.Text = Field(found, "DirectoryServer");
                    if (compareServers.Text.Trim().Length == 0)
                        compareServers.Text = Field(found, "CompareServers");
                    detected.Text = DnsText.Get("Detected") + ": " + DnsText.Get(detectedRole) + Environment.NewLine + DnsText.Report(Field(found, "RoleReasons")).Replace("\n", "; ");
                    applyLevel();
                }
                catch (Exception error)
                {
                    if (!IsDisposed)
                        detected.Text = DnsText.Get("The server type could not be detected") + ": " + DnsText.Report(error.Message);
                }
                finally { detecting = false; }
            };
            var grid = new DataGridView
            {
                Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, RowHeadersVisible = false,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = true,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
                AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.DisplayedCells
            };
            // The row shows a short conclusion; the evidence (all detail lines) is in the pane below the grid and in the CSV.
            string[] columns = { "Zone", "Severity", "Check", "Object", "NS visibility", "Details", "Conclusion" };
            foreach (string column in columns)
                grid.Columns.Add(column, DnsText.Get(column));
            grid.Columns["Severity"].AutoSizeMode = DataGridViewAutoSizeColumnMode.AllCells;
            grid.Columns["Details"].Visible = false;
            grid.Columns["Conclusion"].FillWeight = 235;
            grid.Columns["Conclusion"].DisplayIndex = 5;
            grid.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
            // Rows added by hand (errors of a step) have no conclusion: a short form of their details stands in.
            grid.RowsAdded += (sender, args) =>
            {
                for (int index = args.RowIndex; index < args.RowIndex + args.RowCount && index < grid.Rows.Count; index++)
                {
                    var added = grid.Rows[index];
                    if (string.IsNullOrEmpty(Convert.ToString(added.Cells["Conclusion"].Value)))
                        added.Cells["Conclusion"].Value = ShortText(Convert.ToString(added.Cells["Details"].Value));
                }
            };
            var notes = new Label { AutoSize = true, Dock = DockStyle.Top, Margin = new Padding(4, 4, 4, 6),
                Text = string.Join(Environment.NewLine, new[] {
                    DnsText.Get("SOA ranges and zero TTL are checked automatically."),
                    DnsText.Get("Double-click to open. Use Ctrl+click to select controller records for deletion.") }) };
            var evidence = new TextBox { Dock = DockStyle.Bottom, Height = 110, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
                AccessibleName = DnsText.Get("Evidence") };
            var evidenceSplitter = new Splitter { Dock = DockStyle.Bottom, Height = 5 };
            grid.SelectionChanged += (sender, args) =>
            {
                var current = grid.CurrentRow;
                evidence.Text = current == null ? notes.Text : Evidence(current);
            };
            var filters = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 35, WrapContents = false };
            var visibility = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 180,
                AccessibleName = DnsText.Get("NS visibility") };
            string[] visibilityValues = { "", "Public NS", "Internal only", "Could not verify" };
            visibility.Items.AddRange(new[] { DnsText.Get("All NS visibility results") }
                .Concat(visibilityValues.Skip(1).Select(DnsText.Get)).Cast<object>().ToArray());
            visibility.SelectedIndex = 0;
            var findingsOnly = new CheckBox { Text = DnsText.Get("Findings only"), AutoSize = true,
                Margin = new Padding(10, 6, 8, 0) };
            // What a row means: a problem, something to review, a partial check, a check that did not run, or fine.
            string[] kinds = { "", "Problems", "To review", "Partly checked", "Not run", "Fine" };
            var kind = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 170, AccessibleName = DnsText.Get("Show") };
            kind.Items.AddRange(new[] { DnsText.Get("All results") }.Concat(kinds.Skip(1).Select(DnsText.Get)).Cast<object>().ToArray());
            kind.SelectedIndex = 0;
            var rowCount = new Label { AutoSize = true, Margin = new Padding(8, 7, 0, 0) };
            filters.Controls.Add(new Label { Text = DnsText.Get("NS visibility"), AutoSize = true,
                Margin = new Padding(4, 7, 4, 0) });
            filters.Controls.AddRange(new Control[] { visibility, findingsOnly,
                new Label { Text = DnsText.Get("Show"), AutoSize = true, Margin = new Padding(8, 7, 4, 0) }, kind, rowCount });
            var resultSummary = new Label { Dock = DockStyle.Top, Height = 22, TextAlign = ContentAlignment.MiddleLeft, Font = new Font(Font, FontStyle.Bold) };
            var transfer = new Button { Text = DnsText.Get("Start full transfer..."), AutoSize = true, Enabled = false };
            var transferBar = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 36, Visible = false };
            transferBar.Controls.Add(transfer);
            var right = new Panel { Dock = DockStyle.Fill };
            right.Controls.Add(grid);
            right.Controls.Add(evidenceSplitter);
            right.Controls.Add(evidence);
            right.Controls.Add(transferBar);
            right.Controls.Add(resultSummary);
            right.Controls.Add(filters);
            right.Controls.Add(settings);
            right.Controls.Add(profile);
            var status = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft };
            // With no row selected the evidence pane explains the grid.
            evidence.Text = notes.Text;
            var footer = new Panel { Dock = DockStyle.Bottom, Height = 44 };
            var buttons = new FlowLayoutPanel { Dock = DockStyle.Right, AutoSize = true, FlowDirection = FlowDirection.RightToLeft, WrapContents = false };
            var start = new Button { Text = DnsText.Get("Run audit"), AutoSize = true };
            var stop = new Button { Text = DnsText.Get("Stop after current zone"), AutoSize = true, Enabled = false };
            var close = new Button { Text = DnsText.Get("Close"), AutoSize = true, DialogResult = DialogResult.Cancel };
            var delete = new Button { Text = DnsText.Get("Review deletion..."), AutoSize = true, Enabled = false };
            var export = new Button { Text = DnsText.Get("Export CSV..."), AutoSize = true, Enabled = false };
            var saveBaseline = new Button { Text = DnsText.Get("Save baseline..."), AutoSize = true, Enabled = false };
            var recheck = new Button { Text = DnsText.Get("Recheck baseline..."), AutoSize = true };
            // Split DNS answers from branches: a script made from the baseline is run in each branch, its result files are loaded here.
            var branches = new Button { Text = DnsText.Get("Branches") + " ▾", AutoSize = true };
            var branchMenu = new ContextMenuStrip();
            var branchScript = new ToolStripMenuItem(DnsText.Get("Create branch script..."));
            var branchLoad = new ToolStripMenuItem(DnsText.Get("Load branch answers..."));
            branchMenu.Items.AddRange(new ToolStripItem[] { branchScript, branchLoad });
            branches.Click += (sender, args) => branchMenu.Show(branches, new Point(0, branches.Height));
            buttons.Controls.AddRange(new Control[] { close, delete, export, branches, saveBaseline, recheck, stop, start });
            footer.Controls.Add(status);
            footer.Controls.Add(buttons);
            Controls.Add(right);
            Controls.Add(left);
            Controls.Add(footer);
            Controls.Add(title);
            CancelButton = close;
            DnsTheme.Dialog(this, start, "diagnostics");
            DnsTheme.RememberLayout(this, "Audit");
            bool running = false;
            bool stopRequested = false;
            // Id of the last audit run: its control queries can be saved as a baseline.
            string lastRunId = null;
            Action<IEnumerable<PSObject>> addFindings = findings =>
            {
                foreach (var finding in findings)
                {
                    int rowIndex = grid.Rows.Add(columns.Select(column => (object)AuditCell(finding, column)).ToArray());
                    grid.Rows[rowIndex].Tag = finding;
                }
            };
            // The baseline is repeated in parts of BaselinePart queries, BaselineParallel parts at once (each part is a new PowerShell).
            // "Stop" ends the recheck at once: parts still running are left to finish and their results are dropped.
            Func<string, Task> runBaselineRecheck = async path =>
            {
                const int BaselinePart = 100;
                const int BaselineParallel = 4;
                Func<int, int, Task<IList<PSObject>>> part = (first, count) => audit(null, new Dictionary<string, string>
                    { { "Operation", "BaselineCompare" }, { "AuditBaselinePath", path }, { "AuditBaselineStart", first.ToString() }, { "AuditBaselineCount", count.ToString() } });
                status.Text = DnsText.Get("Repeating the baseline queries...");
                int total;
                try
                {
                    total = int.Parse(Field((await part(0, 0)).LastOrDefault(), "Total"));
                }
                catch (Exception error)
                {
                    grid.Rows.Add("", DnsText.Get("Not verified"), DnsText.Get("Baseline recheck"), path, "", DnsText.Report(error.Message));
                    return;
                }
                // done, same, ttl only, fixed, broken, changed
                var counts = new int[6];
                var ttlLines = new List<string>();
                var pending = new List<Task<IList<PSObject>>>();
                int next = 0;
                string failure = null;
                while ((next < total || pending.Count > 0) && !stopRequested && failure == null)
                {
                    while (next < total && pending.Count < BaselineParallel)
                    {
                        pending.Add(part(next, Math.Min(BaselinePart, total - next)));
                        next += BaselinePart;
                    }
                    var finished = await Task.WhenAny(pending);
                    pending.Remove(finished);
                    try
                    {
                        var rows = await finished;
                        var batch = rows.LastOrDefault(row => Field(row, "BaselineBatch") == "True");
                        addFindings(rows.Where(row => row != batch));
                        if (batch != null)
                        {
                            string[] names = { "Done", "Same", "TtlOnly", "Fixed", "Broken", "Changed" };
                            for (int i = 0; i < names.Length; i++)
                            {
                                int value;
                                if (int.TryParse(Field(batch, names[i]), out value))
                                    counts[i] += value;
                            }
                            ttlLines.AddRange(Field(batch, "TtlLines").Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries));
                        }
                    }
                    catch (Exception error)
                    {
                        failure = error.Message;
                    }
                    status.Text = DnsText.Format("Repeating the baseline queries: {0} of {1}...", counts[0], total);
                }
                foreach (var abandoned in pending)
                {
                    var observed = abandoned.ContinueWith(task => { var ignored = task.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                }
                if (failure != null)
                    grid.Rows.Add("", DnsText.Get("Not verified"), DnsText.Get("Baseline recheck"), path, "", failure);
                try
                {
                    addFindings(await audit(null, new Dictionary<string, string>
                    {
                        { "Operation", "BaselineSummary" }, { "AuditBaselinePath", path },
                        { "AuditBaselineCounts", string.Join(",", counts) }, { "AuditBaselineTtl", string.Join("\n", ttlLines.Take(40)) }
                    }));
                }
                catch (Exception error)
                {
                    grid.Rows.Add("", DnsText.Get("Not verified"), DnsText.Get("Baseline recheck"), path, "", DnsText.Report(error.Message));
                }
            };
            Action updateCount = () =>
            {
                rowCount.Text = DnsText.Format("Showing {0} of {1} rows", grid.Rows.GetRowCount(DataGridViewElementStates.Visible), grid.Rows.Count);
                var rowKinds = grid.Rows.Cast<DataGridViewRow>().Select(row => KindOf(row)).ToList();
                resultSummary.Text = rowKinds.Count == 0 ? "" : DnsText.Format("Problems: {0} · to review: {1} · partly checked: {2} · not run: {3} · fine: {4}",
                    rowKinds.Count(item => item == "Problems"), rowKinds.Count(item => item == "To review"), rowKinds.Count(item => item == "Partly checked"),
                    rowKinds.Count(item => item == "Not run"), rowKinds.Count(item => item == "Fine"));
            };
            updateCount();
            Action applyFilters = () =>
            {
                ApplyResultFilters(grid, visibilityValues[visibility.SelectedIndex], findingsOnly.Checked, kinds[kind.SelectedIndex]);
                updateCount();
            };
            visibility.SelectedIndexChanged += (sender, args) => applyFilters();
            findingsOnly.CheckedChanged += (sender, args) => applyFilters();
            kind.SelectedIndexChanged += (sender, args) => applyFilters();
            Action<bool> exportRows = filtered =>
            {
                var rows = ExportRows(grid, filtered).ToArray();
                using (var file = new SaveFileDialog
                {
                    Filter = DnsText.Get("CSV files") + " (*.csv)|*.csv",
                    FileName = "dns-audit-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".csv"
                })
                {
                    if (file.ShowDialog(this) != DialogResult.OK)
                        return;
                    try
                    {
                        using (var writer = new StreamWriter(file.FileName, false, new UTF8Encoding(true)))
                        {
                            writer.WriteLine(CsvRow(new[] { "Server" }.Concat(columns)
                                .Concat(new[] { "Scope", "Name", "Type", "Data" }).Select(DnsText.Get)));
                            foreach (DataGridViewRow row in rows)
                            {
                                var finding = row.Tag as PSObject;
                                writer.WriteLine(CsvRow(new[] { server }
                                    .Concat(columns.Select(column => Convert.ToString(row.Cells[column].Value)))
                                    .Concat(new[] { "RecordScope", "RecordName", "RecordType", "RecordData" }
                                        .Select(name => Field(finding, name)))));
                            }
                        }
                        status.Text = DnsText.Format("Exported findings: {0}", rows.Length);
                    }
                    catch (Exception error)
                    {
                        DnsText.Message(this, error.Message, "Export CSV...", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                }
            };
            var exportMenu = new ContextMenuStrip();
            exportMenu.Items.Add(DnsText.Get("Entire report"), DnsIcons.CommandImage("backup"),
                (sender, args) => exportRows(false));
            exportMenu.Items.Add(DnsText.Get("Filtered rows only"), DnsIcons.CommandImage("backup"),
                (sender, args) => exportRows(true));
            export.Click += (sender, args) => exportMenu.Show(export, new Point(0, export.Height));
            Disposed += (sender, args) => exportMenu.Dispose();
            Func<DataGridViewRow[]> selectedCandidates = () => grid.SelectedRows.Cast<DataGridViewRow>()
                .Where(row => row.Visible && Field(row.Tag as PSObject, "CanDelete") == "True")
                .OrderBy(row => row.Index).ToArray();
            Func<DataGridViewRow> secondarySelection = () =>
            {
                if (grid.SelectedRows.Count != 1)
                    return null;
                var row = grid.SelectedRows[0];
                return row.Visible && Field(row.Tag as PSObject, "CanTransfer") == "True" ? row : null;
            };
            Action updateRowActions = () =>
            {
                delete.Enabled = !running && selectedCandidates().Length > 0;
                transferBar.Visible = transfer.Enabled = !running && secondarySelection() != null;
            };
            grid.SelectionChanged += (sender, args) => updateRowActions();
            transfer.Click += async (sender, args) =>
            {
                var selectedRow = secondarySelection();
                if (running || selectedRow == null)
                    return;
                var finding = (PSObject)selectedRow.Tag;
                string zone = Field(finding, "Zone");
                string address = Field(finding, "SecondaryAddress");
                string host = Field(finding, "SecondaryHost");
                if (DnsText.Message(this, DnsText.Format("Start a full transfer of {0} on {1} using its configured masters?", zone, host),
                    Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    return;
                running = true;
                export.Enabled = start.Enabled = close.Enabled = grid.Enabled = filters.Enabled = false;
                updateRowActions();
                string transferError = null;
                try
                {
                    status.Text = DnsText.Format("Starting full transfer on {0}...", host);
                    try
                    {
                        await audit(zone, new Dictionary<string, string> { { "Operation", "Sync" }, { "Peer", address }, { "Name", host } });
                    }
                    catch (Exception error) { transferError = DnsText.Get(error.Message); }
                    PSObject result = finding;
                    int[] delays = transferError == null ? new[] { 0, 2000, 4000 } : new[] { 0 };
                    foreach (int delay in delays)
                    {
                        status.Text = DnsText.Format("Rechecking secondary DNS {0}...", host);
                        if (delay > 0)
                            await Task.Delay(delay);
                        result = (await audit(zone, new Dictionary<string, string> { { "Operation", "Verify" }, { "Peer", address } })).Single();
                        if (Field(result, "SoaConfirmed") == "True")
                            break;
                    }
                    selectedRow.Tag = result;
                    selectedRow.SetValues(columns.Select(column => (object)AuditCell(result, column)).ToArray());
                    string outcome = Field(result, "SoaConfirmed") == "True" ? "Secondary DNS returned zone SOA" :
                        "Transfer requested; zone SOA is still unconfirmed.";
                    status.Text = transferError ?? DnsText.Get(outcome);
                    if (transferError != null)
                        DnsText.Message(this, transferError, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    applyFilters();
                    if (selectedRow.Visible)
                    {
                        grid.CurrentCell = selectedRow.Cells["Object"];
                        selectedRow.Selected = true;
                    }
                }
                catch (Exception error)
                {
                    status.Text = string.Join(Environment.NewLine, new[] { transferError, DnsText.Report(error.Message) }.Where(value => !string.IsNullOrEmpty(value)));
                    DnsText.Message(this, status.Text, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                finally
                {
                    running = false;
                    export.Enabled = start.Enabled = close.Enabled = grid.Enabled = filters.Enabled = true;
                    updateRowActions();
                }
            };
            grid.CellDoubleClick += (sender, args) =>
            {
                if (running || args.RowIndex < 0)
                    return;
                var row = grid.Rows[args.RowIndex];
                if (string.IsNullOrEmpty(Convert.ToString(row.Cells["Zone"].Value)))
                    return;
                Destination = row.Tag as PSObject ?? new PSObject();
                if (Destination.Properties["Zone"] == null)
                    Destination.Properties.Add(new PSNoteProperty("Zone", row.Cells["Zone"].Value));
                DialogResult = DialogResult.OK;
            };
            delete.Click += async (sender, args) =>
            {
                var candidates = selectedCandidates();
                if (running || candidates.Length == 0)
                    return;
                // The user can leave out single rows before anything is deleted.
                candidates = ConfirmDeletion(server, candidates);
                if (candidates == null || candidates.Length == 0)
                    return;
                running = true;
                delete.Enabled = export.Enabled = start.Enabled = close.Enabled = grid.Enabled = filters.Enabled = false;
                updateRowActions();
                int removed = 0;
                try
                {
                    foreach (var candidate in candidates)
                    {
                        var item = (PSObject)candidate.Tag;
                        try
                        {
                            await remove(item);
                            RecordsRemoved = true;
                            removed++;
                            grid.Rows.Remove(candidate);
                        }
                        catch (Exception error)
                        {
                            candidate.Cells["Details"].Value = Field(item, "Details") + Environment.NewLine + DnsText.Report(error.Message);
                        }
                    }
                    status.Text = DnsText.Format("Removed: {0} · failed: {1}", removed, candidates.Length - removed);
                }
                finally
                {
                    running = false;
                    export.Enabled = start.Enabled = close.Enabled = grid.Enabled = filters.Enabled = true;
                    updateRowActions();
                    updateCount();
                }
            };
            FormClosing += (sender, args) => args.Cancel = running;
            all.Click += (sender, args) => SetAllChecked(targets, true);
            none.Click += (sender, args) => SetAllChecked(targets, false);
            stop.Click += (sender, args) =>
            {
                stopRequested = true;
                stop.Enabled = false;
            };
            // The options of one run, checked once: the zone audit, the server checks and the PowerShell command use the same values.
            Func<Dictionary<string, string>> collectOptions = () =>
            {
                if (!ValidLimits(minimum.Text, maximum.Text, lease.Text))
                {
                    status.Text = DnsText.Get("Enter valid TTL limits and DHCP lease hours.");
                    return null;
                }
                System.Net.IPAddress resolver;
                string resolverAddress = publicChecks.Checked ? publicResolver.Text.Trim() : "";
                if (resolverAddress.Length > 0 && !System.Net.IPAddress.TryParse(resolverAddress, out resolver))
                {
                    status.Text = DnsText.Get("Enter the IP address of a public DNS resolver.");
                    return null;
                }
                int period;
                if (!int.TryParse(logDays.Text.Trim(), out period) || period < 0 || period > 365)
                {
                    status.Text = DnsText.Get("Enter the event log period from 0 to 365 days.");
                    return null;
                }
                return new Dictionary<string, string>
                {
                    { "AuditMinTtl", minimum.Text.Trim() }, { "AuditMaxTtl", maximum.Text.Trim() },
                    { "AuditLeaseHours", lease.Text.Trim() }, { "AuditDirectoryServer", directory.Text.Trim() },
                    { "AuditPublicResolver", resolverAddress }, { "AuditCustomScopes", customScopes.Checked.ToString() },
                    { "AuditAddressPairs", addressPairs.Checked.ToString() }, { "AuditLogDays", period.ToString() }, { "AuditCompareServers", compareServers.Text.Trim() }, { "AuditActiveTests", activeTests.Checked.ToString() }, { "AuditMailDns", mailDns.Checked.ToString() }, { "AuditDkimSelectors", dkimSelectors.Text.Trim() }, { "AuditDkimProbe", dkimProbe.Checked.ToString() }, { "AuditDhcp", dhcp.Checked.ToString() }, { "AuditDhcpServers", dhcpServers.Text.Trim() }, { "AuditRunId", Guid.NewGuid().ToString("N") }
                };
            };
            Func<Dictionary<string, string>, Dictionary<string, string>> serverOptionsOf = options => new Dictionary<string, string>
            {
                { "Operation", "Verify" }, { "AuditLogDays", options["AuditLogDays"] }, { "AuditActiveTests", options["AuditActiveTests"] },
                { "AuditCompareServers", options["AuditCompareServers"] }, { "AuditServices", services.Text.Trim() }, { "AuditDhcp", options["AuditDhcp"] },
                { "AuditDhcpServers", options["AuditDhcpServers"] }, { "AuditPublicResolver", options["AuditPublicResolver"] }, { "AuditRunId", options["AuditRunId"] }
            };
            start.Click += async (sender, args) =>
            {
                if (detecting)
                {
                    status.Text = DnsText.Get("Wait until the server type is detected.");
                    return;
                }
                string[] chosen = CheckedZones(targets).ToArray();
                if (running || chosen.Length == 0)
                {
                    status.Text = DnsText.Get("Select at least one zone.");
                    return;
                }
                var options = collectOptions();
                if (options == null)
                    return;
                string runId = options["AuditRunId"];
                // Server-wide checks use the same values as the zones: read once, before anything runs.
                var serverOptions = serverOptionsOf(options);
                string baselinePath = baselineFile.Text.Trim();
                running = true;
                updateRowActions();
                stopRequested = false;
                start.Enabled = close.Enabled = settings.Enabled = profile.Enabled = left.Enabled = filters.Enabled = false;
                delete.Enabled = export.Enabled = saveBaseline.Enabled = recheck.Enabled = branches.Enabled = false;
                stop.Enabled = true;
                grid.Rows.Clear();
                updateCount();
                int scanned = 0;
                int agingEnabled = 0;
                int agingDisabled = 0;
                try
                {
                    foreach (string zone in chosen)
                    {
                        if (stopRequested)
                            break;
                        status.Text = DnsText.Format("Auditing {0} ({1} of {2})...", zone, scanned + 1, chosen.Length);
                        try
                        {
                            var rows = await audit(zone, options);
                            foreach (var row in rows)
                            {
                                string agingState = Field(row, "AgingSummaryState");
                                if (agingState.Length > 0)
                                {
                                    if (agingState == "Enabled")
                                        agingEnabled++;
                                    else if (agingState == "DisabledDynamic")
                                        agingDisabled++;
                                    continue;
                                }
                                int index = grid.Rows.Add(columns.Select(column => (object)AuditCell(row, column)).ToArray());
                                grid.Rows[index].Tag = row;
                            }
                        }
                        catch (Exception error)
                        {
                            grid.Rows.Add(zone, DnsText.Get("Not verified"), DnsText.Get("Read zone"), "", "", DnsText.Report(error.Message));
                        }
                        scanned++;
                    }
                    if (scanned > 0)
                    {
                        status.Text = DnsText.Get("Reading server scavenging...");
                        string severity = "Not verified";
                        string state = DnsText.Get("Could not verify");
                        try
                        {
                            var scavenging = await audit(null, serverOptions);
                            bool enabled;
                            if (bool.TryParse(Field(scavenging.FirstOrDefault(), "ScavengingState"), out enabled))
                            {
                                state = DnsText.Get(enabled ? "Scavenging enabled" : "Scavenging disabled");
                                severity = !enabled && agingEnabled > 0 ? "Warning" : "Information";
                            }
                            addFindings(scavenging.Skip(1));
                        }
                        catch (Exception error)
                        {
                            state += " · " + DnsText.Report(error.Message);
                        }
                        var summary = new PSObject();
                        summary.Properties.Add(new PSNoteProperty("Severity", severity));
                        int index = grid.Rows.Add("", DnsText.Get(severity), DnsText.Get("Aging and scavenging summary"), server, "",
                            DnsText.Format("Aging enabled in zones: {0}. Dynamic zones without aging: {1}. {2}",
                                agingEnabled, agingDisabled, state));
                        grid.Rows[index].Tag = summary;
                        lastRunId = runId;
                        if (baselinePath.Length > 0 && !stopRequested)
                            await runBaselineRecheck(baselinePath);
                    }
                    status.Text = DnsText.Format("Zones checked: {0} of {1} · findings: {2}", scanned, chosen.Length, grid.Rows.Count);
                }
                finally
                {
                    running = false;
                    stop.Enabled = false;
                    export.Enabled = start.Enabled = close.Enabled = settings.Enabled = profile.Enabled = left.Enabled = filters.Enabled = true;
                    recheck.Enabled = branches.Enabled = true;
                    saveBaseline.Enabled = lastRunId != null;
                    applyFilters();
                    updateRowActions();
                }
            };
            saveBaseline.Click += async (sender, args) =>
            {
                if (running || lastRunId == null)
                    return;
                using (var file = new SaveFileDialog
                {
                    Filter = DnsText.Get("Baseline files") + " (*.json)|*.json",
                    FileName = "dns-baseline-" + server + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".json"
                })
                {
                    if (file.ShowDialog(this) != DialogResult.OK)
                        return;
                    try
                    {
                        var saved = await audit(null, new Dictionary<string, string>
                            { { "Operation", "BaselineSave" }, { "AuditRunId", lastRunId }, { "AuditBaselinePath", file.FileName } });
                        baselineFile.Text = file.FileName;
                        status.Text = DnsText.Format("Baseline saved: {0}", DnsText.Report(Field(saved.FirstOrDefault(), "Details")).Replace("\n", " · "));
                    }
                    catch (Exception error)
                    {
                        DnsText.Message(this, error.Message, "Save baseline...", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }
            };
            recheck.Click += async (sender, args) =>
            {
                if (running)
                    return;
                string path = baselineFile.Text.Trim();
                if (path.Length == 0)
                {
                    using (var file = new OpenFileDialog { Filter = DnsText.Get("Baseline files") + " (*.json)|*.json" })
                    {
                        if (file.ShowDialog(this) != DialogResult.OK)
                            return;
                        path = file.FileName;
                        baselineFile.Text = path;
                    }
                }
                running = true;
                updateRowActions();
                stopRequested = false;
                start.Enabled = close.Enabled = settings.Enabled = profile.Enabled = left.Enabled = filters.Enabled = false;
                delete.Enabled = export.Enabled = saveBaseline.Enabled = recheck.Enabled = branches.Enabled = false;
                stop.Enabled = true;
                grid.Rows.Clear();
                updateCount();
                try
                {
                    await runBaselineRecheck(path);
                    status.Text = DnsText.Format(stopRequested ? "Baseline recheck stopped · rows: {0}" : "Baseline rechecked · rows: {0}", grid.Rows.Count);
                }
                finally
                {
                    running = false;
                    stop.Enabled = false;
                    export.Enabled = start.Enabled = close.Enabled = settings.Enabled = profile.Enabled = left.Enabled = filters.Enabled = recheck.Enabled = branches.Enabled = true;
                    // The grid no longer shows the audit run, but its queries can still be saved.
                    saveBaseline.Enabled = lastRunId != null;
                    applyFilters();
                    updateRowActions();
                }
            };
            // The baseline the branch queries come from: the one in the settings, else chosen now.
            Func<string> branchBaseline = () =>
            {
                string path = baselineFile.Text.Trim();
                if (path.Length > 0)
                    return path;
                using (var file = new OpenFileDialog { Title = DnsText.Get("Baseline file to compare (optional)"), Filter = DnsText.Get("Baseline files") + " (*.json)|*.json" })
                {
                    if (file.ShowDialog(this) != DialogResult.OK)
                        return null;
                    baselineFile.Text = file.FileName;
                    return file.FileName;
                }
            };
            branchScript.Click += async (sender, args) =>
            {
                if (running)
                    return;
                string path = branchBaseline();
                if (path == null)
                    return;
                using (var file = new SaveFileDialog
                {
                    Filter = DnsText.Get("PowerShell scripts") + " (*.ps1)|*.ps1",
                    FileName = "SplitDnsBranchCheck-" + DateTime.Now.ToString("yyyyMMdd") + ".ps1"
                })
                {
                    if (file.ShowDialog(this) != DialogResult.OK)
                        return;
                    try
                    {
                        var made = await audit(null, new Dictionary<string, string>
                            { { "Operation", "BranchScript" }, { "AuditBaselinePath", path }, { "AuditBranchFiles", file.FileName } });
                        var row = made.FirstOrDefault();
                        if (Field(row, "Severity") == "Information")
                            status.Text = DnsText.Get("Branch script created") + ": " + file.FileName;
                        else
                            DnsText.Message(this, DnsText.Report(Field(row, "Details")), "Create branch script...", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                    catch (Exception error)
                    {
                        DnsText.Message(this, error.Message, "Create branch script...", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }
            };
            branchLoad.Click += async (sender, args) =>
            {
                if (running)
                    return;
                string path = branchBaseline();
                if (path == null)
                    return;
                string files;
                using (var file = new OpenFileDialog { Multiselect = true, Filter = DnsText.Get("Branch answers") + " (*.json)|*.json" })
                {
                    if (file.ShowDialog(this) != DialogResult.OK)
                        return;
                    files = string.Join("|", file.FileNames);
                }
                running = true;
                updateRowActions();
                start.Enabled = close.Enabled = settings.Enabled = profile.Enabled = left.Enabled = filters.Enabled = branches.Enabled = false;
                delete.Enabled = export.Enabled = saveBaseline.Enabled = recheck.Enabled = false;
                grid.Rows.Clear();
                updateCount();
                status.Text = DnsText.Get("Comparing the branch answers...");
                try
                {
                    addFindings(await audit(null, new Dictionary<string, string>
                        { { "Operation", "BranchImport" }, { "AuditBaselinePath", path }, { "AuditBranchFiles", files } }));
                    status.Text = DnsText.Format("Branch answers compared · rows: {0}", grid.Rows.Count);
                }
                catch (Exception error)
                {
                    grid.Rows.Add("", DnsText.Get("Not verified"), DnsText.Get("Branch answers"), path, "", DnsText.Report(error.Message));
                }
                finally
                {
                    running = false;
                    export.Enabled = start.Enabled = close.Enabled = settings.Enabled = profile.Enabled = left.Enabled = filters.Enabled = recheck.Enabled = branches.Enabled = true;
                    saveBaseline.Enabled = lastRunId != null;
                    applyFilters();
                    updateRowActions();
                }
            };

            // ---- Scenarios: one question, read-only queries. The result opens in its own window: the report in the table stays as it was. ----
            Func<string, Dictionary<string, string>, string, Task> runScenario = async (question, parameters, asking) =>
            {
                var locked = new Control[] { start, close, settings, profile, left, filters, branches, delete, export, saveBaseline, recheck };
                bool[] wasEnabled = locked.Select(control => control.Enabled).ToArray();
                string[] plan = scenarioPlan;
                string before = status.Text;
                running = true;
                updateRowActions();
                foreach (var control in locked)
                    control.Enabled = false;
                status.Text = asking;
                IList<PSObject> found = null;
                string failure = null;
                try { found = await audit(null, parameters); }
                catch (Exception error) { failure = DnsText.Report(error.Message); }
                finally
                {
                    running = false;
                    for (int i = 0; i < locked.Length; i++)
                        locked[i].Enabled = wasEnabled[i];
                    updateRowActions();
                    status.Text = before;
                }
                PSObject destination = ShowScenarioResult(question, plan, found ?? new List<PSObject>(), failure);
                if (destination != null)
                {
                    Destination = destination;
                    DialogResult = DialogResult.OK;
                }
            };

            compareScenario.Click += async (sender, args) =>
            {
                if (running)
                    return;
                string other = compareServers.Text.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? directory.Text.Trim();
                string[] question = AskCompareScenario(server, other);
                if (question == null)
                    return;
                await runScenario(DnsText.Get("Why do two DNS servers answer differently?"), new Dictionary<string, string>
                    { { "Operation", "CompareAnswers" }, { "Name", question[0] }, { "RecordType", question[1] }, { "Peer", question[2] } },
                    DnsText.Format("Asking {0} and {1}...", server, question[2]));
            };

            explainScenario.Click += async (sender, args) =>
            {
                if (running)
                    return;
                string[] question = AskExplainScenario(server);
                if (question == null)
                    return;
                await runScenario(DnsText.Get("Why did the client get this address?"), new Dictionary<string, string>
                    { { "Operation", "ExplainAnswer" }, { "Name", question[0] }, { "RecordType", question[1] }, { "ClientAddress", question[2] } },
                    DnsText.Format("Reading the policies of {0}...", server));
            };

            secondaryScenario.Click += async (sender, args) =>
            {
                if (running)
                    return;
                var secondaries = zones.Where(zone => zone.Storage == "Secondary").Select(zone => zone.Name).ToList();
                string current = CheckedZones(targets).FirstOrDefault(name => secondaries.Contains(name, StringComparer.OrdinalIgnoreCase))
                    ?? (secondaries.Contains(selected ?? "", StringComparer.OrdinalIgnoreCase) ? selected : secondaries.FirstOrDefault());
                string zoneName = AskSecondaryScenario(server, secondaries, current);
                if (zoneName == null)
                    return;
                await runScenario(DnsText.Get("Why is the secondary zone not updated?"), new Dictionary<string, string>
                    { { "Operation", "SecondaryWhy" }, { "Name", zoneName } },
                    DnsText.Format("Asking {0} and the masters of {1}...", server, zoneName));
            };

            // ---- Saved profiles: server type, level, checks and the parameters that do not belong to one server ----
            var profileFields = new Dictionary<string, TextBox>
            {
                { "MinTtl", minimum }, { "MaxTtl", maximum }, { "LeaseHours", lease }, { "PublicResolver", publicResolver }, { "LogDays", logDays },
                { "DkimSelectors", dkimSelectors }, { "Services", services }, { "DhcpServers", dhcpServers }
            };
            string[] checkNames = { "PublicChecks", "CustomScopes", "ActiveTests", "MailDns", "DkimProbe", "AddressPairs", "Dhcp" };
            var savedProfiles = LoadProfiles();
            Action fillProfiles = () =>
            {
                profileList.Items.Clear();
                profileList.Items.Add(DnsText.Get("(not saved)"));
                foreach (string name in savedProfiles.Keys.OrderBy(name => name, StringComparer.CurrentCultureIgnoreCase))
                    profileList.Items.Add(name);
                profileList.SelectedIndex = 0;
            };
            fillProfiles();
            profileList.SelectedIndexChanged += (sender, args) =>
            {
                deleteProfile.Enabled = profileList.SelectedIndex > 0;
                Dictionary<string, string> values;
                if (profileList.SelectedIndex <= 0 || !savedProfiles.TryGetValue(Convert.ToString(profileList.SelectedItem), out values))
                    return;
                string text;
                int index;
                applying = true;
                if (values.TryGetValue("ServerType", out text) && int.TryParse(text, out index) && index >= 0 && index < roles.Length)
                    serverType.SelectedIndex = index;
                if (values.TryGetValue("Level", out text) && int.TryParse(text, out index) && index >= 0 && index < levels.Length)
                    level.SelectedIndex = index;
                for (int i = 0; i < checkNames.Length; i++)
                    if (values.TryGetValue(checkNames[i], out text))
                        allChecks[i].Checked = text == "True";
                foreach (var field in profileFields)
                    if (values.TryGetValue(field.Key, out text))
                        field.Value.Text = text;
                applying = false;
                // A stored level sets its checks again; a stored "Custom" keeps the stored checks.
                applyLevel();
                status.Text = DnsText.Format("Profile applied: {0}", profileList.SelectedItem);
            };
            saveProfile.Click += (sender, args) =>
            {
                string name = AskText(DnsText.Get("Save profile..."), DnsText.Get("Profile name"), profileList.SelectedIndex > 0 ? Convert.ToString(profileList.SelectedItem) : "");
                if (string.IsNullOrWhiteSpace(name))
                    return;
                name = name.Trim();
                var values = new Dictionary<string, string> { { "ServerType", serverType.SelectedIndex.ToString() }, { "Level", level.SelectedIndex.ToString() } };
                for (int i = 0; i < checkNames.Length; i++)
                    values[checkNames[i]] = allChecks[i].Checked.ToString();
                foreach (var field in profileFields)
                    values[field.Key] = field.Value.Text.Trim();
                savedProfiles[name] = values;
                try { SaveProfiles(savedProfiles); }
                catch (Exception error) { DnsText.Message(this, error.Message, "Save profile...", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
                fillProfiles();
                profileList.SelectedItem = name;
                status.Text = DnsText.Format("Profile saved: {0}", name);
            };
            deleteProfile.Click += (sender, args) =>
            {
                string name = Convert.ToString(profileList.SelectedItem);
                if (profileList.SelectedIndex <= 0 || DnsText.Message(this, DnsText.Format("Delete the profile {0}?", name), Text,
                    MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    return;
                savedProfiles.Remove(name);
                try { SaveProfiles(savedProfiles); }
                catch (Exception error) { DnsText.Message(this, error.Message, "Delete profile", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
                fillProfiles();
            };

            // ---- The same run as a PowerShell command ----
            showCommand.Click += (sender, args) =>
            {
                string[] chosen = CheckedZones(targets).ToArray();
                if (chosen.Length == 0)
                {
                    status.Text = DnsText.Get("Select at least one zone.");
                    return;
                }
                var options = collectOptions();
                if (options == null)
                    return;
                string script;
                try { script = SaveQueryScript(); }
                catch (Exception error)
                {
                    DnsText.Message(this, error.Message, "PowerShell command...", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                ShowCommand(AuditCommand(server, script, typeof(DnsAuditDialog).Assembly.Location, chosen, options, serverOptionsOf(options)));
            };
        }

        // Single-quoted PowerShell string.
        private static string Quote(string value)
        {
            return "'" + (value ?? "").Replace("'", "''") + "'";
        }

        internal static string AuditCommand(string server, string script, string library, IEnumerable<string> zones,
            IDictionary<string, string> options, IDictionary<string, string> serverOptions)
        {
            Func<IDictionary<string, string>, string> table = values => "@{" + Environment.NewLine + string.Join(Environment.NewLine, values
                .Where(pair => pair.Key != "AuditRunId" && pair.Key != "Operation" && !string.IsNullOrEmpty(pair.Value))
                .Select(pair => "    " + pair.Key + " = " + Quote(pair.Value))) + Environment.NewLine + "}";
            var lines = new List<string>
            {
                "# DNS audit of " + server + " with the Split DNS snap-in scripts, " + DateTime.Now.ToString("yyyy-MM-dd HH:mm") + ".",
                "# Windows PowerShell 5.1 with the DNS Server tools. If the snap-in connects with another account, add -Credential (Get-Credential).",
                "Add-Type -Path " + Quote(library),
                "$script = " + Quote(script),
                "$server = " + Quote(server),
                "$zones = @(" + string.Join(", ", zones.Select(Quote)) + ")",
                "$options = " + table(options),
                "$serverOptions = " + table(serverOptions),
                "$rows = @(foreach ($zone in $zones) { & $script -Computer $server -Page DnsAudit -Zone $zone @options })",
                "# The first row of the server checks is the scavenging state, not a finding.",
                "$rows += @(& $script -Computer $server -Page DnsAudit -Operation Verify @serverOptions | Select-Object -Skip 1)",
                "$rows | Where-Object { $_.Check } | Select-Object Zone, Severity, Check, Object, Details |",
                "    Export-Csv -Path \"$env:USERPROFILE\\Desktop\\dns-audit-$server.csv\" -Delimiter ';' -Encoding UTF8 -NoTypeInformation"
            };
            return string.Join(Environment.NewLine, lines);
        }

        // The query script of the snap-in (all modules in one file), saved next to the user's settings for the command.
        private static string SaveQueryScript()
        {
            string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SplitDns");
            Directory.CreateDirectory(folder);
            string path = Path.Combine(folder, "Read-Dns.ps1");
            using (var stream = typeof(DnsAuditDialog).Assembly.GetManifestResourceStream("Read-Dns.ps1"))
            using (var file = File.Create(path))
                stream.CopyTo(file);
            return path;
        }

        private void ShowCommand(string command)
        {
            using (var window = new Form { Text = DnsText.Get("PowerShell command..."), StartPosition = FormStartPosition.CenterParent, ShowInTaskbar = false,
                ClientSize = new Size(900, 480), Padding = new Padding(12) })
            {
                var text = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, WordWrap = false, ScrollBars = ScrollBars.Both,
                    Font = new Font(FontFamily.GenericMonospace, 9f), Text = command };
                var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 40, FlowDirection = FlowDirection.RightToLeft };
                var close = new Button { Text = DnsText.Get("Close"), DialogResult = DialogResult.Cancel, AutoSize = true };
                var copy = new Button { Text = DnsText.Get("Copy"), AutoSize = true };
                copy.Click += (sender, args) => Clipboard.SetText(command);
                buttons.Controls.AddRange(new Control[] { close, copy });
                window.Controls.Add(text);
                window.Controls.Add(buttons);
                window.Controls.Add(new Label { Dock = DockStyle.Top, Height = 40,
                    Text = DnsText.Get("The command runs the same checks with the values of this dialog. The script of the snap-in is saved to the path in the command.") });
                window.CancelButton = close;
                DnsTheme.Dialog(window, close, "diagnostics");
                window.ShowDialog(this);
            }
        }

        private static string ProfilePath()
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "SplitDns", "audit-profiles.json");
        }

        private static Dictionary<string, Dictionary<string, string>> LoadProfiles()
        {
            var result = new Dictionary<string, Dictionary<string, string>>(StringComparer.CurrentCultureIgnoreCase);
            try
            {
                if (!File.Exists(ProfilePath()))
                    return result;
                var serializer = new System.Web.Script.Serialization.JavaScriptSerializer();
                var stored = serializer.Deserialize<Dictionary<string, Dictionary<string, string>>>(File.ReadAllText(ProfilePath(), Encoding.UTF8));
                if (stored != null)
                    foreach (var pair in stored)
                        result[pair.Key] = pair.Value ?? new Dictionary<string, string>();
            }
            catch (Exception) { }
            return result;
        }

        private static void SaveProfiles(Dictionary<string, Dictionary<string, string>> profiles)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(ProfilePath()));
            var serializer = new System.Web.Script.Serialization.JavaScriptSerializer();
            File.WriteAllText(ProfilePath(), serializer.Serialize(profiles), new UTF8Encoding(false));
        }

        private string AskText(string caption, string label, string value)
        {
            using (var prompt = new Form { Text = caption, StartPosition = FormStartPosition.CenterParent, ShowInTaskbar = false, ClientSize = new Size(420, 110),
                Padding = new Padding(12), FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false })
            {
                var input = new TextBox { Dock = DockStyle.Top, Text = value };
                var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 36, FlowDirection = FlowDirection.RightToLeft };
                var cancel = new Button { Text = DnsText.Get("Cancel"), DialogResult = DialogResult.Cancel, AutoSize = true };
                var ok = new Button { Text = DnsText.Get("OK"), DialogResult = DialogResult.OK, AutoSize = true };
                buttons.Controls.AddRange(new Control[] { cancel, ok });
                prompt.Controls.Add(input);
                prompt.Controls.Add(new Label { Text = label, Dock = DockStyle.Top, Height = 22 });
                prompt.Controls.Add(buttons);
                prompt.AcceptButton = ok;
                prompt.CancelButton = cancel;
                DnsTheme.Dialog(prompt, ok, "diagnostics");
                return prompt.ShowDialog(this) == DialogResult.OK ? input.Text : null;
            }
        }

        // A scenario question: fields on top, below what will be asked and what the user gets; nothing is changed.
        private bool AskScenario(string title, IList<KeyValuePair<string, Control>> fields, Func<IEnumerable<string>> plan, Func<string> invalid)
        {
            using (var form = new Form { Text = title, StartPosition = FormStartPosition.CenterParent,
                ShowInTaskbar = false, ClientSize = new Size(620, 330), Padding = new Padding(12), FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false, MinimizeBox = false })
            {
                var table = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2 };
                table.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
                table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
                var text = new Label { Dock = DockStyle.Fill, Padding = new Padding(3, 10, 3, 3) };
                Action describe = () => text.Text = string.Join(Environment.NewLine + Environment.NewLine, plan());
                for (int i = 0; i < fields.Count; i++)
                {
                    fields[i].Value.AccessibleName = fields[i].Key;
                    table.Controls.Add(new Label { Text = fields[i].Key, AutoSize = true, Margin = new Padding(3, 7, 8, 3) }, 0, i);
                    table.Controls.Add(fields[i].Value, 1, i);
                    fields[i].Value.TextChanged += (sender, args) => describe();
                }
                describe();
                var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 36, FlowDirection = FlowDirection.RightToLeft };
                var cancel = new Button { Text = DnsText.Get("Cancel"), DialogResult = DialogResult.Cancel, AutoSize = true };
                var run = new Button { Text = DnsText.Get("Check"), AutoSize = true };
                run.Click += (sender, args) =>
                {
                    string problem = invalid();
                    if (problem != null)
                    {
                        DnsText.Message(form, problem, form.Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
                        return;
                    }
                    form.DialogResult = DialogResult.OK;
                };
                buttons.Controls.AddRange(new Control[] { cancel, run });
                form.Controls.Add(text);
                form.Controls.Add(table);
                form.Controls.Add(buttons);
                form.AcceptButton = run;
                form.CancelButton = cancel;
                DnsTheme.Dialog(form, run, "diagnostics");
                if (form.ShowDialog(this) != DialogResult.OK)
                    return false;
                scenarioPlan = plan().Where(line => !string.IsNullOrEmpty(line)).ToArray();
                return true;
            }
        }

        private static ComboBox RecordTypeBox()
        {
            var type = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 110 };
            type.Items.AddRange(new object[] { "A", "AAAA", "CNAME", "MX", "TXT", "SRV" });
            type.SelectedIndex = 0;
            return type;
        }

        // Name, record type and the client address (empty: this computer).
        private string[] AskExplainScenario(string server)
        {
            var name = new TextBox { Dock = DockStyle.Fill };
            var type = RecordTypeBox();
            var client = new TextBox { Dock = DockStyle.Fill };
            var fields = new List<KeyValuePair<string, Control>>
            {
                new KeyValuePair<string, Control>(DnsText.Get("Name"), name),
                new KeyValuePair<string, Control>(DnsText.Get("Type"), type),
                new KeyValuePair<string, Control>(DnsText.Get("Client IP address"), client)
            };
            System.Net.IPAddress parsed;
            bool ok = AskScenario(DnsText.Get("Why did the client get this address?"), fields, () => new[]
            {
                client.Text.Trim().Length == 0
                    ? DnsText.Format("Client: this computer ({0}). {1} is asked for real, without recursion.", Environment.MachineName, server)
                    : DnsText.Format("Client: {0}. Queries can only leave from this computer, so {1} is not asked: its policies are applied to this address.", client.Text.Trim(), server),
                DnsText.Get("Checked on the server: every policy in processing order, the client networks of the address, the chosen zone scope and its records; conditional forwarders and forwarders when the server holds no zone."),
                DnsText.Get("Result: the policy, the network and the zone scope that give the answer, and what to check on the client. Nothing is changed.")
            }, () => name.Text.Trim().Length == 0 ? "Enter the name the client asked for."
                : client.Text.Trim().Length > 0 && !System.Net.IPAddress.TryParse(client.Text.Trim(), out parsed) ? "Enter the IP address of the client, or leave it empty for this computer." : null);
            return ok ? new[] { name.Text.Trim().TrimEnd('.'), Convert.ToString(type.SelectedItem), client.Text.Trim() } : null;
        }

        // The secondary zone: its copy here against every master.
        private string AskSecondaryScenario(string server, IList<string> secondaries, string current)
        {
            var zone = new ComboBox { Dock = DockStyle.Fill, DropDownStyle = ComboBoxStyle.DropDown };
            zone.Items.AddRange(secondaries.Cast<object>().ToArray());
            zone.Text = current ?? "";
            var fields = new List<KeyValuePair<string, Control>> { new KeyValuePair<string, Control>(DnsText.Get("Secondary zone"), zone) };
            bool ok = AskScenario(DnsText.Get("Why is the secondary zone not updated?"), fields, () => new[]
            {
                secondaries.Count == 0 ? DnsText.Format("{0} holds no secondary zones: enter the zone name to check it anyway.", server) : "",
                DnsText.Format("Read on {0}: the state of the copy, the last transfer and its result, the SOA serial and the masters.", server),
                DnsText.Get("Queries: from this computer to every master, SOA over UDP and a transfer attempt over TCP 53; where WinRM allows, the transfer and notify settings of the master are read."),
                DnsText.Get("Result: the most likely cause in one line, every cause and the evidence of each master below. Nothing is changed.")
            }.Where(text => text.Length > 0), () => zone.Text.Trim().Length == 0 ? "Enter the secondary zone." : null);
            return ok ? zone.Text.Trim().TrimEnd('.') : null;
        }

        // What the last scenario question said it would check: the "What was checked" block of its result.
        private string[] scenarioPlan = new string[0];

        // The result of a scenario in its own window, for a beginner three labelled blocks (what was checked, what was
        // confirmed, what to do next), for a specialist every row with its evidence (source address, response codes,
        // the result of each server). Returns the row to open when the user double-clicks one, else null.
        private PSObject ShowScenarioResult(string question, string[] plan, IList<PSObject> rows, string failure)
        {
            PSObject summary = rows.LastOrDefault();
            using (var form = new Form { Text = question, StartPosition = FormStartPosition.CenterParent, ShowInTaskbar = false,
                ClientSize = new Size(960, 860), MinimumSize = new Size(760, 680), Padding = new Padding(12), MinimizeBox = false })
            {
                var heading = new Label { Dock = DockStyle.Top, Height = 34, Font = DnsTheme.Heading, Text = question };
                string conclusion = failure ?? (summary == null ? DnsText.Get("The scenario returned no result.") : AuditCell(summary, "Conclusion"));
                var answer = new Label { Dock = DockStyle.Top, AutoSize = false, Height = 52, Font = DnsTheme.Emphasis, Text = conclusion,
                    Padding = new Padding(0, 4, 0, 8) };
                Func<string, string, IEnumerable<string>> templates = (property, prefix) => summary == null ? new string[0]
                    : Field(summary, property).Split('\n').Where(line => line.Length > 0).Select(line =>
                    {
                        int bar = line.IndexOf('|');
                        return prefix + (bar < 0 ? DnsText.Get(line) : FormatTemplate(line.Substring(0, bar), line.Substring(bar + 1)));
                    });
                int step = 0;
                var next = failure != null ? new[] { failure } : templates("Causes", "").Select(line => (++step) + ". " + line).ToArray();
                if (next.Length == 0 && summary != null)
                    next = new[] { conclusion };
                var confirmed = templates("Confirmed", "- ").ToArray();
                var blocks = new TableLayoutPanel { Dock = DockStyle.Top, Height = 312, ColumnCount = 1, RowCount = 6 };
                Action<string, IEnumerable<string>, int> addBlock = (title, lines, height) =>
                {
                    blocks.RowStyles.Add(new RowStyle(SizeType.Absolute, 24));
                    blocks.RowStyles.Add(new RowStyle(SizeType.Absolute, height));
                    blocks.Controls.Add(new Label { Text = title, Font = DnsTheme.Emphasis, Dock = DockStyle.Fill, TextAlign = ContentAlignment.BottomLeft });
                    var text = lines.ToArray();
                    blocks.Controls.Add(new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill,
                        Text = text.Length > 0 ? string.Join(Environment.NewLine, text) : DnsText.Get("Nothing could be confirmed."), AccessibleName = title });
                };
                addBlock(DnsText.Get("What was checked"), plan.Where(line => !string.IsNullOrEmpty(line)), 64);
                addBlock(DnsText.Get("What was confirmed"), confirmed, 76);
                addBlock(DnsText.Get("What to do next"), next, 100);
                var detailsTitle = new Label { Dock = DockStyle.Top, Height = 26, Font = DnsTheme.Emphasis, Text = DnsText.Get("Details for specialists"),
                    TextAlign = ContentAlignment.BottomLeft };
                var table = new DataGridView { Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false,
                    SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = false, RowHeadersVisible = false,
                    AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, AccessibleName = DnsText.Get("Details for specialists") };
                table.Columns.Add("Severity", DnsText.Get("Severity"));
                table.Columns.Add("Check", DnsText.Get("Check"));
                table.Columns.Add("Object", DnsText.Get("Object"));
                table.Columns.Add("Conclusion", DnsText.Get("Conclusion"));
                table.Columns["Severity"].FillWeight = 14;
                table.Columns["Check"].FillWeight = 24;
                table.Columns["Object"].FillWeight = 24;
                table.Columns["Conclusion"].FillWeight = 60;
                foreach (var row in rows)
                {
                    int index = table.Rows.Add(AuditCell(row, "Severity"), AuditCell(row, "Check"), Field(row, "Object"), AuditCell(row, "Conclusion"));
                    table.Rows[index].Tag = row;
                }
                var evidence = new TextBox { Dock = DockStyle.Bottom, Height = 130, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
                    AccessibleName = DnsText.Get("Evidence") };
                table.SelectionChanged += (sender, args) =>
                {
                    var row = table.CurrentRow == null ? null : table.CurrentRow.Tag as PSObject;
                    evidence.Text = row == null ? "" : AuditCell(row, "Details");
                };
                PSObject chosen = null;
                table.CellDoubleClick += (sender, args) =>
                {
                    if (args.RowIndex < 0)
                        return;
                    var row = table.Rows[args.RowIndex].Tag as PSObject;
                    if (row == null || Field(row, "Zone").Length == 0)
                        return;
                    chosen = row;
                    form.DialogResult = DialogResult.OK;
                };
                var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 38, FlowDirection = FlowDirection.RightToLeft };
                var closeResult = new Button { Text = DnsText.Get("Close"), DialogResult = DialogResult.Cancel, AutoSize = true };
                var copy = new Button { Text = DnsText.Get("Copy"), AutoSize = true };
                copy.Click += (sender, args) =>
                {
                    var text = new List<string> { question, conclusion, "", DnsText.Get("What was checked") };
                    text.AddRange(plan.Where(line => !string.IsNullOrEmpty(line)));
                    text.Add("");
                    text.Add(DnsText.Get("What was confirmed"));
                    text.AddRange(confirmed);
                    text.Add("");
                    text.Add(DnsText.Get("What to do next"));
                    text.AddRange(next);
                    foreach (DataGridViewRow row in table.Rows)
                    {
                        text.Add("");
                        text.Add(string.Join(" | ", new[] { row.Cells[0].Value, row.Cells[1].Value, row.Cells[2].Value }.Select(Convert.ToString)));
                        text.Add(Convert.ToString(row.Cells[3].Value));
                        var finding = row.Tag as PSObject;
                        if (finding != null)
                            text.Add(AuditCell(finding, "Details"));
                    }
                    Clipboard.SetText(string.Join(Environment.NewLine, text));
                };
                buttons.Controls.AddRange(new Control[] { closeResult, copy });
                var hint = new Label { Dock = DockStyle.Bottom, Height = 22, Text = DnsText.Get("Double-click a row to open its zone, policy or comparison. The audit report stays as it was.") };
                form.Controls.Add(table);
                form.Controls.Add(evidence);
                form.Controls.Add(detailsTitle);
                form.Controls.Add(blocks);
                form.Controls.Add(answer);
                form.Controls.Add(heading);
                form.Controls.Add(hint);
                form.Controls.Add(buttons);
                form.CancelButton = closeResult;
                DnsTheme.Dialog(form, closeResult, "diagnostics");
                // The summary row is the last one: selected when the window opens, its evidence shown below the table.
                form.Shown += (sender, args) =>
                {
                    if (table.Rows.Count == 0)
                        return;
                    var last = table.Rows[table.Rows.Count - 1];
                    table.CurrentCell = last.Cells[0];
                    last.Selected = true;
                    var finding = last.Tag as PSObject;
                    evidence.Text = finding == null ? "" : AuditCell(finding, "Details");
                };
                return form.ShowDialog(this) == DialogResult.OK ? chosen : null;
            }
        }

        // Name, record type and the second server; the text says where the queries go and what the user gets.
        private string[] AskCompareScenario(string server, string other)
        {
            var name = new TextBox { Dock = DockStyle.Fill };
            var type = RecordTypeBox();
            var second = new TextBox { Dock = DockStyle.Fill, Text = other ?? "" };
            var fields = new List<KeyValuePair<string, Control>>
            {
                new KeyValuePair<string, Control>(DnsText.Get("Name"), name),
                new KeyValuePair<string, Control>(DnsText.Get("Type"), type),
                new KeyValuePair<string, Control>(DnsText.Get("Second DNS server"), second)
            };
            bool ok = AskScenario(DnsText.Get("Why do two DNS servers answer differently?"), fields, () => new[]
            {
                DnsText.Format("Queries: from this computer ({0}) to {1} and {2}, without recursion.", Environment.MachineName, server,
                    second.Text.Trim().Length > 0 ? second.Text.Trim() : "?"),
                DnsText.Get("Checked on each server: the zone copy (SOA serial), policies and client networks, zone scopes and the records of the name."),
                DnsText.Get("Result: the most likely cause in one line, every cause and the evidence of each server below. Nothing is changed.")
            }, () => name.Text.Trim().Length == 0 || second.Text.Trim().Length == 0 ? "Enter the name to check and the second DNS server." : null);
            return ok ? new[] { name.Text.Trim().TrimEnd('.'), Convert.ToString(type.SelectedItem), second.Text.Trim() } : null;
        }

        private static string AuditCell(PSObject row, string column)
        {
            string value = Field(row, column);
            if (column == "Details")
            {
                var details = new List<string>();
                foreach (var item in new[]
                {
                    new[] { "SecondaryHost", "Management host: {0}" }, new[] { "SecondaryMasters", "Masters: {0}" },
                    new[] { "TransferAttempt", "Last transfer attempt: {0}" }, new[] { "TransferSuccess", "Last successful transfer: {0}" },
                    new[] { "TransferCode", "Transfer result code: {0}" }, new[] { "SoaCheck", "Last successful SOA check: {0}" }
                })
                {
                    string text = Field(row, item[0]);
                    if (text.Length > 0)
                        details.Add(DnsText.Format(item[1], text));
                }
                details.Insert(0, DnsText.Get(Field(row, "SecondaryState")));
                details.Insert(1, DnsText.Get(Field(row, "TransferState")));
                // Whole text first; multi-line details ("Label: value" lines) are translated line by line.
                string translated = DnsText.Get(value);
                details.Add(translated == value ? DnsText.Report(value.Replace("\r\n", "\n")).Replace("\n", Environment.NewLine) : translated);
                // Scenario rows list every cause, most likely first.
                string causes = Field(row, "Causes");
                if (causes.Length > 0)
                {
                    details.Add(DnsText.Get("Causes, most likely first:"));
                    foreach (string cause in causes.Split('\n'))
                    {
                        int bar = cause.IndexOf('|');
                        details.Add(" - " + (bar < 0 ? DnsText.Get(cause) : FormatTemplate(cause.Substring(0, bar), cause.Substring(bar + 1))));
                    }
                }
                return string.Join(Environment.NewLine, details.Where(text => text.Length > 0));
            }
            if (column == "Conclusion")
            {
                string template = Field(row, "Conclusion");
                return template.Length > 0 ? FormatTemplate(template, Field(row, "ConclusionArgs")) : ShortText(AuditCell(row, "Details"));
            }
            return column == "Severity" || column == "Check" || column == "NS visibility" ? DnsText.Get(value) : value;
        }

        // A conclusion template from the script ("Policy {0} is missing on {1}...") with its values, translated.
        private static string FormatTemplate(string template, string values)
        {
            if (string.IsNullOrEmpty(template))
                return "";
            // Values that are words of the script ("no records", a zone type) are translated too; names and addresses are not in the dictionary.
            object[] arguments = (values ?? "").Split('|').Select(value => (object)DnsText.Get(value)).ToArray();
            try { return DnsText.Format(template, arguments); }
            catch (FormatException) { return DnsText.Get(template); }
        }

        // Without a conclusion from the script: the sentence of the details that explains (not a "Label: value" line), else the first line.
        private static string ShortText(string details)
        {
            var lines = (details ?? "").Replace("\r\n", "\n").Split('\n').Select(line => line.Trim()).Where(line => line.Length > 0).ToArray();
            if (lines.Length == 0)
                return "";
            string sentence = lines.LastOrDefault(line =>
            {
                int colon = line.IndexOf(": ", StringComparison.Ordinal);
                return colon < 0 || colon > 40;
            }) ?? lines[0];
            return sentence.Length > 220 ? sentence.Substring(0, 217) + "..." : sentence;
        }

        // Problems, To review, Partly checked, Not run or Fine: for the summary line and the "Show" filter.
        private static string KindOf(DataGridViewRow row)
        {
            var finding = row.Tag as PSObject;
            string severity = finding != null ? Field(finding, "Severity") : "";
            if (finding == null)
            {
                // Rows added by hand carry the translated severity in the cell.
                string shown = Convert.ToString(row.Cells["Severity"].Value);
                foreach (string name in new[] { "Critical", "Warning", "Review", "Not verified", "Information" })
                    if (shown == DnsText.Get(name)) severity = name;
            }
            if (Field(finding, "Coverage") == "Partial")
                return "Partly checked";
            switch (severity)
            {
                case "Critical":
                case "Warning":
                    return "Problems";
                case "Review":
                    return "To review";
                case "Not verified":
                    return "Not run";
                default:
                    return "Fine";
            }
        }

        // The pane under the grid: the conclusion, then the evidence, then where a double-click leads.
        private static string Evidence(DataGridViewRow row)
        {
            var finding = row.Tag as PSObject;
            var parts = new List<string>
            {
                Convert.ToString(row.Cells["Conclusion"].Value),
                string.Join(" · ", new[] { Convert.ToString(row.Cells["Severity"].Value), Convert.ToString(row.Cells["Check"].Value),
                    Convert.ToString(row.Cells["Object"].Value) }.Where(text => text.Length > 0)),
                Convert.ToString(row.Cells["Details"].Value)
            };
            string page = Field(finding, "OpenPage");
            string target = page == "Policies" ? DnsText.Format("the policy {0}", Field(finding, "PolicyName"))
                : page == "Scopes" ? DnsText.Format("the zone scope {0}", Field(finding, "ScopeName"))
                : page == "Replication" ? DnsText.Get("the comparison of the zone on its servers")
                : Field(finding, "RecordName").Length > 0 ? DnsText.Format("the record {0}", Field(finding, "RecordName"))
                : Convert.ToString(row.Cells["Zone"].Value).Length > 0 ? DnsText.Format("the zone {0}", Convert.ToString(row.Cells["Zone"].Value)) : "";
            if (target.Length > 0)
                parts.Add(DnsText.Format("Double-click opens {0}.", target));
            return string.Join(Environment.NewLine + Environment.NewLine, parts.Where(text => !string.IsNullOrEmpty(text)));
        }

        private static void ApplyResultFilters(DataGridView grid, string visibility, bool findingsOnly, string kind)
        {
            // A DataGridView cannot hide its current row.
            grid.CurrentCell = null;
            grid.ClearSelection();
            // Hiding a row with AutoSizeRowsMode = DisplayedCells re-measures the displayed rows every time:
            // thousands of rows took minutes. Measure once after the loop instead.
            // The same for columns sized to all cells (Severity): each hidden row re-measured the whole column.
            var autoSize = grid.AutoSizeRowsMode;
            var columnModes = grid.Columns.Cast<DataGridViewColumn>()
                .Where(column => column.AutoSizeMode == DataGridViewAutoSizeColumnMode.AllCells ||
                    column.AutoSizeMode == DataGridViewAutoSizeColumnMode.AllCellsExceptHeader)
                .ToDictionary(column => column, column => column.AutoSizeMode);
            foreach (var column in columnModes.Keys)
                column.AutoSizeMode = DataGridViewAutoSizeColumnMode.None;
            grid.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None;
            grid.SuspendLayout();
            try
            {
                foreach (DataGridViewRow row in grid.Rows)
                {
                    var finding = row.Tag as PSObject;
                    bool visible = (visibility.Length == 0 || Field(finding, "NS visibility") == visibility) &&
                        (kind.Length == 0 || KindOf(row) == kind) &&
                        (!findingsOnly || Field(finding, "Severity") != "Information" ||
                            Field(finding, "Check") == "Public NS scope is ambiguous");
                    if (row.Visible != visible) row.Visible = visible;
                }
            }
            finally
            {
                foreach (var pair in columnModes)
                    pair.Key.AutoSizeMode = pair.Value;
                grid.AutoSizeRowsMode = autoSize;
                grid.ResumeLayout();
            }
        }

        private static IEnumerable<DataGridViewRow> ExportRows(DataGridView grid, bool filtered)
        {
            return grid.Rows.Cast<DataGridViewRow>().Where(row => !filtered || row.Visible);
        }

        private static string CsvRow(IEnumerable<string> cells)
        {
            string separator = System.Globalization.CultureInfo.CurrentCulture.TextInfo.ListSeparator;
            return string.Join(separator, cells.Select(cell =>
            {
                string value = cell ?? "";
                string trimmed = value.TrimStart();
                if (value.Length > 0 && (char.IsControl(value[0]) ||
                    (trimmed.Length > 0 && "=+-@".IndexOf(trimmed[0]) >= 0)))
                    value = "'" + value;
                return "\"" + value.Replace("\"", "\"\"") + "\"";
            }));
        }

        private static string Field(PSObject row, string name)
        {
            var property = row == null ? null : row.Properties[name];
            return property == null ? "" : Convert.ToString(property.Value);
        }

        private DataGridViewRow[] ConfirmDeletion(string server, DataGridViewRow[] candidates)
        {
            using (var confirmation = new Form
            {
                Text = DnsText.Get("Confirm DNS record deletion"), StartPosition = FormStartPosition.CenterParent,
                ShowInTaskbar = false, ClientSize = new Size(840, 400), Padding = new Padding(12)
            })
            {
                var list = new CheckedListBox { Dock = DockStyle.Fill, CheckOnClick = true, HorizontalScrollbar = true, IntegralHeight = false };
                foreach (var row in candidates)
                {
                    var item = (PSObject)row.Tag;
                    list.Items.Add(string.Join("  |  ", Field(item, "Zone"), Field(item, "RecordScope"),
                        Field(item, "RecordName"), Field(item, "RecordType"), Field(item, "RecordData")), true);
                }
                var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 40, FlowDirection = FlowDirection.RightToLeft };
                var cancel = new Button { Text = DnsText.Get("Cancel"), DialogResult = DialogResult.Cancel, AutoSize = true };
                var apply = new Button { Text = DnsText.Get("Delete selected records"), DialogResult = DialogResult.OK, AutoSize = true };
                buttons.Controls.AddRange(new Control[] { cancel, apply });
                confirmation.Controls.Add(list);
                confirmation.Controls.Add(buttons);
                confirmation.Controls.Add(new Label { Dock = DockStyle.Top, Height = 48,
                    Text = DnsText.Format("Delete {0} DNS records from {1}? AD membership and record data will be checked again.", candidates.Length, server) + " " +
                        DnsText.Get("Clear the rows to keep.") });
                list.ItemCheck += (sender, args) => BeginInvoke((Action)(() => apply.Enabled = list.CheckedIndices.Count > 0));
                confirmation.CancelButton = cancel;
                DnsTheme.Dialog(confirmation, cancel, "records");
                if (confirmation.ShowDialog(this) != DialogResult.OK)
                    return null;
                return list.CheckedIndices.Cast<int>().Select(index => candidates[index]).ToArray();
            }
        }

        private static TextBox AddSetting(TableLayoutPanel panel, string label, int x, int y)
        {
            var column = new TableLayoutPanel { AutoSize = true, ColumnCount = 1, Dock = DockStyle.Bottom };
            var caption = new Label { Text = DnsText.Get(label), AutoSize = true, Dock = DockStyle.Top };
            column.Controls.Add(caption, 0, 0);
            var input = new TextBox { Dock = DockStyle.Top, AccessibleName = caption.Text };
            column.Controls.Add(input, 0, 1);
            panel.Controls.Add(column, x, y);
            column.ClientSizeChanged += (sender, args) => caption.MaximumSize = new Size(Math.Max(80, column.ClientSize.Width - caption.Margin.Horizontal), 0);
            return input;
        }

        private static bool ValidLimits(string minimum, string maximum, string lease)
        {
            uint min = 0, max = 0, hours;
            return (string.IsNullOrWhiteSpace(minimum) || uint.TryParse(minimum, out min)) &&
                (string.IsNullOrWhiteSpace(maximum) || uint.TryParse(maximum, out max)) &&
                (string.IsNullOrWhiteSpace(lease) || uint.TryParse(lease, out hours)) &&
                (max == 0 || min <= max);
        }
    }

    internal sealed class AuditZone
    {
        internal readonly string Name;
        internal readonly string Direction;
        internal readonly string Storage;

        internal AuditZone(string name, string direction, string storage)
        {
            Name = name;
            // Unknown values still show the zone: in "Other zones" or as a file-backed primary.
            Direction = direction == "Forward" || direction == "Reverse" ? direction : "Other";
            Storage = storage == "AD" || storage == "Secondary" ? storage : "File";
        }
    }
}
