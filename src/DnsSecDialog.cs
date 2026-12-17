using System;
using System.Collections;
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
    // DNSSEC of one server: zone list on the left, state, keys, registrar handover and name servers of the selected zone on the right.
    internal sealed class DnsSecDialog : Form
    {
        private readonly Func<string, Task<PSObject>> read;
        private readonly Func<string, string, IDictionary<string, object>, Task<PSObject>> apply;
        private readonly string server;
        private readonly DataGridView zones = NewGrid();
        private readonly DataGridView checks = NewGrid();
        private readonly DataGridView keys = NewGrid();
        private readonly DataGridView dnsKeys = NewGrid();
        private readonly DataGridView nameServers = NewGrid();
        private readonly TextBox handover = new TextBox
        {
            Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false,
            Font = new Font("Consolas", 9F)
        };
        private readonly TableLayoutPanel summary = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 4 };
        private readonly Label zoneTitle = new Label { Dock = DockStyle.Top, Height = 30, Font = DnsTheme.Heading, AutoEllipsis = true };
        private readonly Label status = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true };
        private readonly Button sign = new Button { Text = DnsText.Get("Sign zone..."), AutoSize = true };
        private readonly Button resign = new Button { Text = DnsText.Get("Re-sign now"), AutoSize = true };
        private readonly Button rollZsk = new Button { Text = DnsText.Get("Roll over ZSK..."), AutoSize = true };
        private readonly Button startKsk = new Button { Text = DnsText.Get("Start KSK rollover..."), AutoSize = true };
        private readonly Button completeKsk = new Button { Text = DnsText.Get("Complete KSK rollover..."), AutoSize = true };
        private readonly Button addDs = new Button { Text = DnsText.Get("Add DS to parent zone..."), AutoSize = true };
        private readonly Button exportKeys = new Button { Text = DnsText.Get("Back up keys..."), AutoSize = true };
        private readonly Button restoreKeys = new Button { Text = DnsText.Get("Restore keys..."), AutoSize = true };
        private readonly Button unsign = new Button { Text = DnsText.Get("Remove signing..."), AutoSize = true };
        private readonly Button copyHandover = new Button { Text = DnsText.Get("Copy"), AutoSize = true, Enabled = false };
        private readonly Button saveHandover = new Button { Text = DnsText.Get("Save to file..."), AutoSize = true, Enabled = false };
        private readonly Button refresh = new Button { Text = DnsText.Get("Refresh"), AutoSize = true };
        private PSObject state;
        private string current;
        private bool busy;
        private bool shown;
        private int generation;

        internal bool Changed { get; private set; }

        internal DnsSecDialog(string server, IList<PSObject> overview, string selected,
            Func<string, Task<PSObject>> read, Func<string, string, IDictionary<string, object>, Task<PSObject>> apply)
        {
            this.server = server;
            this.read = read;
            this.apply = apply;
            Text = "DNSSEC";
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            ClientSize = new Size(1120, 680);
            MinimumSize = new Size(900, 520);
            Padding = new Padding(12);

            var title = new Label { Dock = DockStyle.Top, Height = 34, Font = DnsTheme.Heading, Text = "DNSSEC · " + server };
            var serverInfo = new Label { Dock = DockStyle.Top, AutoSize = false, Height = 40, ForeColor = DnsTheme.Muted };
            PSObject serverState = overview.FirstOrDefault(row => Field(row, "Kind") == "Server");
            serverInfo.Text = ServerText(serverState);
            if (List(serverState, "Checks").Any(check => Field(check, "Severity") == "Critical"))
                serverInfo.ForeColor = Color.FromArgb(150, 30, 40);

            zones.Columns.Add("Zone", DnsText.Get("Zone"));
            zones.Columns.Add("DNSSEC", "DNSSEC");
            zones.Columns.Add("Storage", DnsText.Get("Storage"));
            zones.Columns["DNSSEC"].AutoSizeMode = DataGridViewAutoSizeColumnMode.AllCells;
            zones.Columns["Storage"].AutoSizeMode = DataGridViewAutoSizeColumnMode.AllCells;
            zones.MultiSelect = false;
            foreach (PSObject row in overview.Where(row => Field(row, "Kind") == "Zone"))
            {
                bool signed = Bool(row, "Signed");
                string type = Field(row, "ZoneType");
                int index = zones.Rows.Add(Field(row, "Zone"),
                    DnsText.Get(signed ? "Signed" : type == "Secondary" ? "Secondary" : "Not signed"),
                    DnsText.Get("Storage " + Field(row, "Storage")));
                zones.Rows[index].Tag = Field(row, "Zone");
                if (signed)
                    zones.Rows[index].Cells["DNSSEC"].Style.ForeColor = Color.FromArgb(22, 97, 68);
            }
            var left = new Panel { Dock = DockStyle.Left, Width = 340, Padding = new Padding(0, 0, 10, 0) };
            left.Controls.Add(zones);
            left.Controls.Add(new Label { Text = DnsText.Get("Zones"), Dock = DockStyle.Top, Height = 24 });

            summary.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            summary.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
            summary.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            summary.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));

            checks.Columns.Add("Severity", DnsText.Get("Severity"));
            checks.Columns.Add("Check", DnsText.Get("Check"));
            checks.Columns.Add("Details", DnsText.Get("Details"));
            checks.Columns["Severity"].AutoSizeMode = DataGridViewAutoSizeColumnMode.AllCells;
            checks.Columns["Check"].FillWeight = 160;
            checks.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
            checks.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells;
            foreach (string column in new[] { "Type", "Algorithm", "Length", "State", "Rollover", "Rollover status", "Next rollover", "Last rollover", "Signature validity" })
                keys.Columns.Add(column, DnsText.Get(column));
            foreach (string column in new[] { "Key tag", "Role", "Algorithm", "In parent DS", "DS digest (SHA-256)" })
                dnsKeys.Columns.Add(column, DnsText.Get(column));
            dnsKeys.Columns["DS digest (SHA-256)"].FillWeight = 300;
            keys.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.AllCells;
            foreach (string column in new[] { "Name server", "Address", "Serial", "Key tags", "Signatures until", "State" })
                nameServers.Columns.Add(column, DnsText.Get(column));

            var tabs = new TabControl { Dock = DockStyle.Fill };
            tabs.TabPages.Add(Page("Checks", checks));
            var keyPanel = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, FixedPanel = FixedPanel.Panel1, SplitterDistance = 125 };
            keyPanel.Panel1.Controls.Add(keys);
            keyPanel.Panel1.Controls.Add(new Label { Text = DnsText.Get("Signing keys on the server"), Dock = DockStyle.Top, Height = 22 });
            keyPanel.Panel2.Controls.Add(dnsKeys);
            keyPanel.Panel2.Controls.Add(new Label { Text = DnsText.Get("DNSKEY records of the zone"), Dock = DockStyle.Top, Height = 22 });
            var keyPage = new TabPage(DnsText.Get("Keys")) { Padding = new Padding(6) };
            keyPage.Controls.Add(keyPanel);
            tabs.TabPages.Add(keyPage);
            var handoverPage = new TabPage(DnsText.Get("For the registrar")) { Padding = new Padding(6) };
            var handoverBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = false };
            handoverBar.Controls.AddRange(new Control[] { copyHandover, saveHandover });
            handoverPage.Controls.Add(handover);
            handoverPage.Controls.Add(handoverBar);
            tabs.TabPages.Add(handoverPage);
            tabs.TabPages.Add(Page("Name servers", nameServers));
            DnsTheme.Tabs(tabs);

            var actions = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(0, 6, 0, 0) };
            actions.Controls.AddRange(new Control[] { sign, resign, rollZsk, startKsk, completeKsk, addDs, exportKeys, restoreKeys, unsign });
            var right = new Panel { Dock = DockStyle.Fill };
            right.Controls.Add(tabs);
            right.Controls.Add(actions);
            right.Controls.Add(summary);
            right.Controls.Add(zoneTitle);

            var footer = new Panel { Dock = DockStyle.Bottom, Height = 44 };
            var buttons = new FlowLayoutPanel { Dock = DockStyle.Right, AutoSize = true, FlowDirection = FlowDirection.RightToLeft, WrapContents = false };
            var close = new Button { Text = DnsText.Get("Close"), AutoSize = true, DialogResult = DialogResult.Cancel };
            buttons.Controls.AddRange(new Control[] { close, refresh });
            footer.Controls.Add(status);
            footer.Controls.Add(buttons);
            Controls.Add(right);
            Controls.Add(left);
            Controls.Add(footer);
            Controls.Add(serverInfo);
            Controls.Add(title);
            CancelButton = close;
            DnsTheme.Dialog(this, null, "zone");
            foreach (var grid in new[] { zones, checks, keys, dnsKeys, nameServers })
                DnsTheme.Grid(grid);
            DnsTheme.Button(unsign, destructive: true);
            DnsTheme.RememberLayout(this, "DnsSec");
            // a hidden tab page has no size yet: place the divider when the Keys tab is opened the first time
            bool keySplitPlaced = false;
            tabs.SelectedIndexChanged += (sender, args) =>
            {
                if (keySplitPlaced || tabs.SelectedTab != keyPage || keyPanel.Height < 200)
                    return;
                keySplitPlaced = true;
                keyPanel.SplitterDistance = Math.Max(110, keyPanel.Height / 2);
            };

            checks.CellFormatting += (sender, args) =>
            {
                if (args.RowIndex >= 0 && args.ColumnIndex == 0)
                    SeverityColor(args.CellStyle, checks.Rows[args.RowIndex].Tag as string);
            };
            zones.SelectionChanged += async (sender, args) =>
            {
                if (zones.SelectedRows.Count == 1 && shown &&
                    !string.Equals(zones.SelectedRows[0].Tag as string, current, StringComparison.OrdinalIgnoreCase))
                    await LoadZone(zones.SelectedRows[0].Tag as string);
            };
            refresh.Click += async (sender, args) => await LoadZone(current);
            copyHandover.Click += (sender, args) => { if (handover.TextLength > 0) Clipboard.SetText(handover.Text); };
            saveHandover.Click += (sender, args) => SaveHandover();
            sign.Click += async (sender, args) => await Sign();
            resign.Click += async (sender, args) => await Run("Resign", "Re-sign the zone now with its current keys? Serial grows and secondaries get NOTIFY.", null);
            rollZsk.Click += async (sender, args) => await Run("RollZsk",
                "Start a ZSK rollover now? The server publishes the next ZSK and switches signing to it. The registrar is not involved.", null);
            startKsk.Click += async (sender, args) => await Run("StartKsk",
                "Start a KSK rollover?\n\n1. The server adds a new KSK next to the current one.\n2. The new DS appears on the 'For the registrar' tab: ADD it at the registrar, do not remove the old DS.\n3. When both DS are in the parent zone, click 'Complete KSK rollover'.\n4. The server waits for the DS TTL and removes the old KSK; only then remove the old DS at the registrar.", null);
            completeKsk.Click += async (sender, args) => await CompleteKsk();
            addDs.Click += async (sender, args) => await Run("AddDs",
                DnsText.Format("Add the DS of the zone KSK to the parent zone {0} on this server?", Field(state, "Parent")), null, translate: false);
            exportKeys.Click += async (sender, args) => await ExportKeys();
            restoreKeys.Click += async (sender, args) => await RestoreKeys();
            unsign.Click += async (sender, args) => await Unsign();
            FormClosing += (sender, args) => args.Cancel = busy;
            UpdateActions();

            Shown += async (sender, args) =>
            {
                // the first row is selected while the grid is filled, so SelectionChanged does not load it: load here
                string target = null;
                foreach (DataGridViewRow row in zones.Rows)
                    if (string.Equals(row.Tag as string, selected, StringComparison.OrdinalIgnoreCase))
                    {
                        zones.CurrentCell = row.Cells[0];
                        target = row.Tag as string;
                    }
                if (target == null && zones.SelectedRows.Count == 1)
                    target = zones.SelectedRows[0].Tag as string;
                shown = true;
                await LoadZone(target);
            };
        }

        private static DataGridView NewGrid()
        {
            return new DataGridView
            {
                Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false, RowHeadersVisible = false,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill
            };
        }

        private static TabPage Page(string title, Control content)
        {
            var page = new TabPage(DnsText.Get(title)) { Padding = new Padding(6) };
            page.Controls.Add(content);
            return page;
        }

        private static void SeverityColor(DataGridViewCellStyle style, string severity)
        {
            switch (severity)
            {
                case "Critical": style.BackColor = Color.FromArgb(249, 231, 234); style.ForeColor = Color.FromArgb(134, 37, 48); break;
                case "Warning": style.BackColor = Color.FromArgb(255, 239, 216); style.ForeColor = Color.FromArgb(123, 66, 13); break;
                case "Review": style.BackColor = Color.FromArgb(233, 240, 253); style.ForeColor = Color.FromArgb(38, 73, 127); break;
                case "Information": style.ForeColor = Color.FromArgb(22, 97, 68); break;
            }
        }

        private static string ServerText(PSObject serverState)
        {
            if (serverState == null)
                return "";
            string validation = Field(serverState, "ValidationEnabled");
            string anchors = Field(serverState, "RootTrustAnchors");
            var lines = new List<string>
            {
                DnsText.Format("Validation of DNSSEC answers on this server: {0}. Root trust anchors: {1}.",
                    DnsText.Get(validation == "True" ? "on" : validation == "False" ? "off" : "unknown"),
                    anchors.Length > 0 ? anchors : DnsText.Get("none (answers are not validated)"))
            };
            foreach (PSObject check in List(serverState, "Checks"))
                lines.Add(DnsText.Get(Field(check, "Severity")) + ": " + DnsText.Get(Field(check, "Check")));
            return string.Join(Environment.NewLine, lines);
        }

        private async Task LoadZone(string zone)
        {
            if (string.IsNullOrEmpty(zone) || busy)
                return;
            int ticket = ++generation;
            current = zone;
            state = null;
            zoneTitle.Text = zone;
            ClearState();
            SetBusy(true, DnsText.Get("Reading DNSSEC state (parent zone, name servers, validation)..."));
            try
            {
                var result = await read(zone);
                if (ticket != generation || IsDisposed)
                    return;
                state = result;
                ShowState();
                status.Text = DnsText.Format("Read at {0:HH:mm:ss}", DateTime.Now);
            }
            catch (Exception error)
            {
                if (ticket == generation && !IsDisposed)
                    status.Text = DnsText.Get(error.Message);
            }
            finally
            {
                if (!IsDisposed)
                    SetBusy(false, null);
            }
        }

        private void ClearState()
        {
            summary.Controls.Clear();
            summary.RowStyles.Clear();
            summary.RowCount = 0;
            foreach (var grid in new[] { checks, keys, dnsKeys, nameServers })
                grid.Rows.Clear();
            handover.Text = "";
            copyHandover.Enabled = saveHandover.Enabled = false;
        }

        private void ShowState()
        {
            ClearState();
            bool signed = Bool(state, "Signed");
            string parentKind = Field(state, "ParentKind");
            string parent = Field(state, "Parent");
            var parentDs = List(state, "ParentDs").ToList();
            string validation = Field(state, "Validation");
            AddSummary("Status", DnsText.Get(signed ? "Signed" : Field(state, "ZoneType") == "Secondary" ? "Secondary (signed on the primary)" : "Not signed"));
            AddSummary("Parent zone", parentKind == "Registrar" ? DnsText.Format("{0} (registrar)", parent)
                : parentKind == "Local" ? DnsText.Format("{0} (on this server)", parent) : DnsText.Get("not found in public DNS"));
            AddSummary("DS in parent zone", parentDs.Count == 0 ? DnsText.Get(parentKind == "Registrar" && Field(state, "ParentSource").Length == 0 ? "not verified" : "none")
                : string.Join(", ", parentDs.Select(ds => Field(ds, "KeyTag") + (Bool(ds, "MatchesKey") ? " ✓" : " ✗"))));
            AddSummary("Validation at public DNS", validation.Length == 0 ? "—" : DnsText.Get(string.Concat("Validation ", validation)));
            AddSummary("KSK", Field(state, "Ksk").Length > 0 ? Field(state, "Ksk") : "—");
            AddSummary("ZSK", Field(state, "Zsk").Length > 0 ? Field(state, "Zsk") : "—");
            AddSummary("Signatures valid until", Field(state, "SignaturesExpire").Length > 0 ? Field(state, "SignaturesExpire") : "—");
            AddSummary("DS TTL in parent zone", Field(state, "DsTtl").Length > 0 ? DnsText.Format("{0} s", Field(state, "DsTtl")) : "—");

            var checkRows = List(state, "Checks").ToList();
            foreach (string blocker in Strings(state, "SignBlockers"))
                checkRows.Add(PSObject.AsPSObject(new { Severity = "Review", Check = blocker, Details = "" }));
            foreach (PSObject check in checkRows)
            {
                int index = checks.Rows.Add(DnsText.Get(Field(check, "Severity")), DnsText.Get(Field(check, "Check")), DnsText.Report(Field(check, "Details")));
                checks.Rows[index].Tag = Field(check, "Severity");
            }
            if (checkRows.Count == 0)
                checks.Rows.Add("", DnsText.Get(signed ? "No problems found" : "Zone is not signed. Signing is available for this zone."), "");
            foreach (PSObject key in List(state, "Keys"))
                keys.Rows.Add(Field(key, "Type"), Field(key, "Algorithm"), Field(key, "Length"), DnsText.Get(Field(key, "State")),
                    DnsText.Get(Field(key, "Rollover")), DnsText.Get(Field(key, "RolloverStatus")), Field(key, "NextRollover"), Field(key, "LastRollover"),
                    Field(key, "Validity"));
            foreach (PSObject key in List(state, "DnsKeys"))
                dnsKeys.Rows.Add(Field(key, "KeyTag"), Field(key, "Role") + (Bool(key, "Revoked") ? " (revoked)" : ""),
                    Field(key, "Algorithm") + " " + Field(key, "AlgorithmName"),
                    Field(key, "Role") == "KSK" ? DnsText.Get(Bool(key, "InParent") ? "Yes" : "No") : "—", Field(key, "Role") == "KSK" ? Field(key, "Sha256") : "");
            foreach (PSObject view in List(state, "PublicServers"))
                nameServers.Rows.Add(Field(view, "Server"), Field(view, "Address"), Field(view, "Serial"), Field(view, "KeyTags"),
                    Field(view, "SignatureExpires"), DnsText.Get(Field(view, "State")));
            handover.Text = BuildHandover(state);
            handover.Select(0, 0);
            copyHandover.Enabled = saveHandover.Enabled = handover.TextLength > 0;
            UpdateActions();
        }

        private void AddSummary(string name, string value)
        {
            int position = summary.Controls.Count / 2;
            int row = position / 2;
            int column = position % 2 * 2;
            if (row >= summary.RowCount)
            {
                summary.RowCount = row + 1;
                summary.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            }
            summary.Controls.Add(new Label { Text = DnsText.Get(name), AutoSize = true, ForeColor = DnsTheme.Muted, Margin = new Padding(0, 3, 8, 3) }, column, row);
            summary.Controls.Add(new Label { Text = value, AutoSize = true, Margin = new Padding(0, 3, 16, 3) }, column + 1, row);
        }

        // DS and DNSKEY for the registrar, as full records (RU-CENTER accepts only these) and as form fields.
        private string BuildHandover(PSObject zoneState)
        {
            string zone = Field(zoneState, "Zone").TrimEnd('.');
            var ksks = List(zoneState, "DnsKeys").Where(key => Field(key, "Role") == "KSK" && !Bool(key, "Revoked")).ToList();
            if (ksks.Count == 0)
                return "";
            string parentKind = Field(zoneState, "ParentKind");
            var text = new StringBuilder();
            text.AppendLine("; " + DnsText.Format("DNSSEC of {0}, prepared {1:yyyy-MM-dd HH:mm} on {2}", zone, DateTime.Now, server));
            text.AppendLine("; " + (parentKind == "Registrar" ? DnsText.Format("Parent zone: {0}. Send the DS (and the DNSKEY if the registrar asks for it) to the registrar.", Field(zoneState, "Parent"))
                : parentKind == "Local" ? DnsText.Format("Parent zone {0} is on this server: use 'Add DS to parent zone'.", Field(zoneState, "Parent"))
                : DnsText.Get("The parent zone is not found in public DNS: give the DNSKEY to the resolvers as a trust anchor instead.")));
            text.AppendLine("; " + DnsText.Get("Digests are computed here from the DNSKEY of the zone, independently of the server."));
            text.AppendLine();
            foreach (PSObject key in ksks)
            {
                text.AppendLine("; " + DnsText.Format("KSK {0}, algorithm {1} ({2}): {3}", Field(key, "KeyTag"), Field(key, "Algorithm"), Field(key, "AlgorithmName"),
                    DnsText.Get(Bool(key, "InParent") ? "already published in the parent zone" : "not yet in the parent zone")));
                text.AppendLine(zone + ". IN DS " + Field(key, "KeyTag") + " " + Field(key, "Algorithm") + " 2 " + Field(key, "Sha256"));
                text.AppendLine(zone + ". IN DNSKEY " + Field(key, "Flags") + " 3 " + Field(key, "Algorithm") + " " + Field(key, "PublicKey"));
                text.AppendLine("; " + DnsText.Get("Fields for registrar forms:"));
                text.AppendLine(";   " + DnsText.Get("Key tag") + ": " + Field(key, "KeyTag"));
                text.AppendLine(";   " + DnsText.Get("Algorithm") + ": " + Field(key, "Algorithm"));
                text.AppendLine(";   " + DnsText.Get("Digest type") + ": 2 (SHA-256)");
                text.AppendLine(";   " + DnsText.Get("Digest") + ": " + Field(key, "Sha256"));
                text.AppendLine(";   " + DnsText.Get("Flags") + ": " + Field(key, "Flags") + ", " + DnsText.Get("protocol") + ": 3");
                text.AppendLine(";   " + DnsText.Get("Public key") + ": " + Field(key, "PublicKey"));
                text.AppendLine(";   " + DnsText.Get("SHA-384 digest (type 4), only if the registrar asks for it") + ": " + Field(key, "Sha384"));
                text.AppendLine();
            }
            if (Bool(zoneState, "KskRolling"))
                text.AppendLine("; " + DnsText.Get("KSK rollover is in progress: ADD the new DS, keep the old one until the rollover is completed."));
            text.AppendLine("; " + DnsText.Get("RU-CENTER accepts only full records with the name and IN; the short form 'tag alg type digest' is rejected."));
            text.AppendLine("; " + DnsText.Get("Never remove signing while a DS is published: the domain stops resolving at validating resolvers."));
            if (Field(zoneState, "DsTtl").Length > 0)
                text.AppendLine("; " + DnsText.Format("DS TTL in {0}: {1} s. Wait this long after every DS change before the next step.", Field(zoneState, "Parent"), Field(zoneState, "DsTtl")));
            return text.ToString();
        }

        private void SaveHandover()
        {
            using (var dialog = new SaveFileDialog { FileName = "dnssec-" + current + ".txt", Filter = DnsText.Get("Text files") + " (*.txt)|*.txt" })
                if (dialog.ShowDialog(this) == DialogResult.OK)
                    File.WriteAllText(dialog.FileName, handover.Text, new UTF8Encoding(true));
        }

        private void UpdateActions()
        {
            bool ready = state != null && !busy;
            sign.Enabled = ready && Bool(state, "CanSign");
            resign.Enabled = ready && Bool(state, "CanResign");
            rollZsk.Enabled = ready && Bool(state, "CanRollZsk");
            startKsk.Enabled = ready && Bool(state, "CanStartKsk");
            completeKsk.Enabled = ready && Bool(state, "CanCompleteKsk");
            addDs.Enabled = ready && Bool(state, "CanAddDs");
            exportKeys.Enabled = ready && Bool(state, "CanExportKeys");
            restoreKeys.Enabled = ready && Bool(state, "CanRestoreKeys");
            unsign.Enabled = ready && Bool(state, "CanUnsign");
            addDs.Visible = state != null && Field(state, "ParentKind") == "Local";
            completeKsk.Visible = state != null && Bool(state, "KskRolling");
            startKsk.Visible = !completeKsk.Visible;
            refresh.Enabled = !busy && current != null;
            zones.Enabled = !busy;
        }

        private void SetBusy(bool value, string message)
        {
            busy = value;
            UseWaitCursor = value;
            if (message != null)
                status.Text = message;
            UpdateActions();
        }

        // quiet: the caller shows the result itself (the key check asks whether to import).
        private async Task<PSObject> Run(string action, string question, IDictionary<string, object> values, bool translate = true, bool quiet = false)
        {
            if (state == null || busy)
                return null;
            if (question != null && DnsText.Message(this, translate ? DnsText.Get(question) : question, "DNSSEC", MessageBoxButtons.YesNo,
                MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return null;
            string zone = current;
            SetBusy(true, DnsText.Get("Applying..."));
            PSObject result = null;
            try { result = await apply(zone, action, values ?? new Dictionary<string, object>()); }
            catch (Exception error)
            {
                SetBusy(false, DnsText.Get(error.Message));
                DnsText.Message(this, error.Message, "DNSSEC", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return null;
            }
            if (action != "CheckKeys")
                Changed = true;
            SetBusy(false, null);
            string done = DnsText.Get(Field(result, "Result"));
            if (Field(result, "Directory").Length > 0)
                done += Environment.NewLine + Field(result, "Directory");
            if (Field(result, "Completed").Length > 0)
                done += Environment.NewLine + DnsText.Get("Completed") + ": " + Field(result, "Completed");
            if (Field(result, "Report").Length > 0)
                done += Environment.NewLine + Environment.NewLine + DnsText.Report(Field(result, "Report"));
            if (action != "CheckKeys")
                await LoadZone(zone);
            if (action != "ExportKeys" && action != "CheckKeys")
                UpdateZoneRow(zone);
            int failed;
            int.TryParse(Field(result, "Failed"), out failed);
            if (!quiet)
                DnsText.Message(this, done, "DNSSEC", MessageBoxButtons.OK, failed > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
            return result;
        }

        // Restore of a key backup: the PFX files are checked against the DNSKEY records of the zone and the parent DS first,
        // then imported into the MS-DNSSEC store of the server after a confirmation.
        private async Task RestoreKeys()
        {
            using (var dialog = new DnsSecRestoreDialog(current))
            {
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                var values = new Dictionary<string, object> { { "Directory", dialog.Directory }, { "Password", dialog.Password } };
                var check = await Run("CheckKeys", null, values, quiet: true);
                if (check == null)
                    return;
                string report = DnsText.Get(Field(check, "Result")) + Environment.NewLine + Environment.NewLine + DnsText.Report(Field(check, "Report"));
                int toImport;
                int.TryParse(Field(check, "ToImport"), out toImport);
                int usable;
                int.TryParse(Field(check, "Usable"), out usable);
                if (toImport == 0 || usable == 0)
                {
                    DnsText.Message(this, report + Environment.NewLine + Environment.NewLine + DnsText.Get("There is nothing to import."), "DNSSEC", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                if (DnsText.Message(this, report + Environment.NewLine + Environment.NewLine + DnsText.Format("Import {0} key(s) into the MS-DNSSEC store of the server?", toImport),
                    "DNSSEC", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    return;
                values["Confirmed"] = true;
                await Run("ImportKeys", null, values);
            }
        }

        private void UpdateZoneRow(string zone)
        {
            if (state == null)
                return;
            foreach (DataGridViewRow row in zones.Rows)
                if (string.Equals(row.Tag as string, zone, StringComparison.OrdinalIgnoreCase))
                {
                    bool signed = Bool(state, "Signed");
                    row.Cells["DNSSEC"].Value = DnsText.Get(signed ? "Signed" : "Not signed");
                    row.Cells["DNSSEC"].Style.ForeColor = signed ? Color.FromArgb(22, 97, 68) : zones.DefaultCellStyle.ForeColor;
                }
        }

        private async Task Sign()
        {
            if (state == null)
                return;
            using (var dialog = new DnsSecSignDialog(current, Field(state, "Storage") == "AD", Field(state, "ParentKind")))
            {
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                await Run("Sign", null, dialog.Values);
            }
            if (state != null && Bool(state, "Signed"))
                DnsText.Message(this, Field(state, "ParentKind") == "Registrar"
                    ? "The zone is signed. Nothing changes for resolvers until the DS is published.\n\nCheck the zone on the 'Name servers' tab (all servers serve the same keys), then send the DS from the 'For the registrar' tab."
                    : "The zone is signed. Publish the DS in the parent zone or distribute the DNSKEY as a trust anchor.",
                    "DNSSEC", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private async Task CompleteKsk()
        {
            string ttl = Field(state, "DsTtl");
            bool noParent = Field(state, "ParentKind") == "None";
            string question = noParent
                ? DnsText.Get("Complete the KSK rollover? The zone has no parent zone with a DS: the server retires the old KSK after its TTL.")
                : DnsText.Format("The new DS is published in the parent zone. Confirm the DS update?\n\nThe server then waits for the DS TTL ({0} s) and removes the old KSK. Remove the old DS at the registrar only after that.",
                    ttl.Length > 0 ? ttl : "?");
            if (DnsText.Message(this, question, "DNSSEC", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            await Run("CompleteKsk", null, new Dictionary<string, object> { { "Confirmed", true } });
            if (state != null && !noParent)
                DnsText.Message(this, "DS update confirmed. The server removes the old KSK after the DS TTL (see the Checks tab). After that remove the old DS at the registrar: the 'For the registrar' tab shows the DS that must stay.",
                    "DNSSEC", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private async Task ExportKeys()
        {
            using (var dialog = new DnsSecPasswordDialog())
            {
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                await Run("ExportKeys", null, new Dictionary<string, object> { { "Password", dialog.Password } });
            }
        }

        private async Task Unsign()
        {
            var confirm = DnsText.Format("Remove DNSSEC signing of {0}?\n\nDo this only after the DS is removed from the parent zone and its TTL has passed. The signing keys of the zone are deleted.", current);
            if (DnsText.Message(this, confirm, "DNSSEC", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            await Run("Unsign", null, new Dictionary<string, object> { { "Confirmed", true } });
        }

        internal static string Field(PSObject row, string name)
        {
            if (row == null || row.Properties[name] == null || row.Properties[name].Value == null)
                return "";
            return Convert.ToString(row.Properties[name].Value, System.Globalization.CultureInfo.InvariantCulture);
        }

        private static bool Bool(PSObject row, string name)
        {
            if (row == null || row.Properties[name] == null)
                return false;
            object value = row.Properties[name].Value;
            var wrapped = value as PSObject;
            if (wrapped != null)
                value = wrapped.BaseObject;
            return value is bool ? (bool)value : string.Equals(Convert.ToString(value), "True", StringComparison.OrdinalIgnoreCase);
        }

        private static IEnumerable<PSObject> List(PSObject row, string name)
        {
            if (row == null || row.Properties[name] == null || row.Properties[name].Value == null)
                yield break;
            object value = row.Properties[name].Value;
            var wrapped = value as PSObject;
            if (wrapped != null && wrapped.BaseObject is IEnumerable && !(wrapped.BaseObject is string))
                value = wrapped.BaseObject;
            var items = value as IEnumerable;
            if (items == null || value is string)
            {
                yield return PSObject.AsPSObject(value);
                yield break;
            }
            foreach (object item in items)
                if (item != null)
                    yield return PSObject.AsPSObject(item);
        }

        private static IEnumerable<string> Strings(PSObject row, string name)
        {
            return List(row, name).Select(item => Convert.ToString(item.BaseObject)).Where(item => !string.IsNullOrEmpty(item));
        }
    }

    // Signing parameters with the recommended values of the public DNS pilot.
    internal sealed class DnsSecSignDialog : Form
    {
        private readonly ComboBox algorithm = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 330 };
        private readonly ComboBox denial = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 330 };
        private readonly NumericUpDown validity = new NumericUpDown { Minimum = 1, Maximum = 30, Value = 21, Width = 80 };
        private readonly NumericUpDown zskRollover = new NumericUpDown { Minimum = 0, Maximum = 3650, Value = 90, Width = 80 };
        private readonly NumericUpDown kskRollover = new NumericUpDown { Minimum = 0, Maximum = 3650, Value = 0, Width = 80 };
        private readonly NumericUpDown ttl = new NumericUpDown { Minimum = 60, Maximum = 86400, Value = 3600, Increment = 300, Width = 80 };
        private readonly CheckBox backup = new CheckBox { Text = DnsText.Get("Export a copy of the zone before signing"), Checked = true, AutoSize = true };
        private readonly CheckBox trustAnchor = new CheckBox { Text = DnsText.Get("Distribute the trust anchor to other DNS servers through AD"), AutoSize = true };

        internal IDictionary<string, object> Values { get; private set; }

        internal DnsSecSignDialog(string zone, bool directoryZone, string parentKind)
        {
            Text = DnsText.Get("Sign zone...");
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(14);
            algorithm.Items.AddRange(new object[] { DnsText.Get("ECDSA P-256 / SHA-256, algorithm 13 (recommended)"), DnsText.Get("ECDSA P-384 / SHA-384, algorithm 14"), DnsText.Get("RSA / SHA-256, algorithm 8 (KSK 2048, ZSK 1024 bits)") });
            algorithm.SelectedIndex = 0;
            denial.Items.AddRange(new object[] { DnsText.Get("NSEC3 without iterations and salt (recommended, RFC 9276)"), DnsText.Get("NSEC (zone contents can be listed)") });
            denial.SelectedIndex = 0;
            trustAnchor.Visible = directoryZone;
            trustAnchor.Checked = directoryZone && parentKind == "None";

            var table = new TableLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 2 };
            table.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            table.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            Action<string, Control> add = (label, control) =>
            {
                table.Controls.Add(new Label { Text = DnsText.Get(label), AutoSize = true, Margin = new Padding(0, 7, 10, 3) });
                table.Controls.Add(control);
            };
            add("Algorithm", algorithm);
            add("Negative answers", denial);
            add("Signature validity (days)", validity);
            add("ZSK rollover (days, 0 = manual)", zskRollover);
            add("KSK rollover (days, 0 = manual)", kskRollover);
            add("DNSKEY and DS TTL (s)", ttl);
            var note = new Label
            {
                AutoSize = true, MaximumSize = new Size(560, 0), ForeColor = DnsTheme.Muted, Margin = new Padding(0, 10, 0, 6),
                Text = DnsText.Format("Zone {0}. Recommended: ECDSA P-256, NSEC3 without iterations, signatures 21 days (longer than SOA Expire), ZSK every 90 days automatically, KSK by hand: every KSK change needs a new DS at the parent zone.\n\nSigning does not change anything for resolvers until the DS is published at the registrar. The server keeps re-signing the zone; it must stay on and keep sending the zone to the secondaries.", zone)
            };
            var cancel = new Button { Text = DnsText.Get("Cancel"), AutoSize = true, DialogResult = DialogResult.Cancel };
            var ok = new Button { Text = DnsText.Get("Sign"), AutoSize = true };
            Controls.Add(DnsSecPasswordDialog.Stack(table, note, backup, trustAnchor, DnsSecPasswordDialog.Buttons(ok, cancel)));
            AcceptButton = ok;
            CancelButton = cancel;
            DnsTheme.Dialog(this, ok, "zone");
            ok.Click += (sender, args) =>
            {
                if (kskRollover.Value > 0 && parentKind == "Registrar" &&
                    DnsText.Message(this, "Automatic KSK rollover creates a new KSK without a DS at the registrar. The domain stops resolving unless the new DS is added in time. Continue?",
                        Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    return;
                Values = new Dictionary<string, object>
                {
                    { "Algorithm", new[] { "ECDsaP256Sha256", "ECDsaP384Sha384", "RsaSha256" }[algorithm.SelectedIndex] },
                    { "KskLength", algorithm.SelectedIndex == 2 ? 2048 : 0 },
                    { "ZskLength", algorithm.SelectedIndex == 2 ? 1024 : 0 },
                    { "Denial", denial.SelectedIndex == 0 ? "NSec3" : "NSec" },
                    { "SignatureDays", (int)validity.Value },
                    { "ZskRolloverDays", (int)zskRollover.Value },
                    { "KskRolloverDays", (int)kskRollover.Value },
                    { "TtlSeconds", (int)ttl.Value },
                    { "BackupZone", backup.Checked },
                    { "DistributeTrustAnchor", trustAnchor.Visible && trustAnchor.Checked ? "DnsKey" : "None" }
                };
                DialogResult = DialogResult.OK;
            };
        }
    }

    // Password for the PFX copies of the zone keys. It is sent to the server only to encrypt the files.
    // Folder of a key backup on the DNS server and its password.
    internal sealed class DnsSecRestoreDialog : Form
    {
        private readonly TextBox folder = new TextBox { Width = 360 };
        private readonly TextBox secret = new TextBox { UseSystemPasswordChar = true, Width = 360 };

        internal string Directory { get { return folder.Text.Trim(); } }
        internal string Password { get { return secret.Text; } }

        internal DnsSecRestoreDialog(string zone)
        {
            Text = DnsText.Get("Restore keys...");
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(14);
            folder.Text = "dnssec-keys-" + zone + "-";
            var note = new Label
            {
                AutoSize = true, MaximumSize = new Size(500, 0), Margin = new Padding(0, 0, 0, 8),
                Text = DnsText.Get("PFX files made by 'Back up keys...' are read on the DNS server. A folder name without a path is looked up in the backup folder of the DNS service (System32, dns, backup). The files are first checked against the DNSKEY records of the zone and the DS in the parent zone; nothing is imported before you confirm.")
            };
            var table = new TableLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 2 };
            table.Controls.Add(new Label { Text = DnsText.Get("Folder on the server"), AutoSize = true, Margin = new Padding(0, 7, 10, 3) });
            table.Controls.Add(folder);
            table.Controls.Add(new Label { Text = DnsText.Get("Password of the key files"), AutoSize = true, Margin = new Padding(0, 7, 10, 3) });
            table.Controls.Add(secret);
            var cancel = new Button { Text = DnsText.Get("Cancel"), AutoSize = true, DialogResult = DialogResult.Cancel };
            var ok = new Button { Text = DnsText.Get("Check"), AutoSize = true };
            Controls.Add(DnsSecPasswordDialog.Stack(note, table, DnsSecPasswordDialog.Buttons(ok, cancel)));
            AcceptButton = ok;
            CancelButton = cancel;
            DnsTheme.Dialog(this, ok, "zone");
            ok.Click += (sender, args) =>
            {
                if (Directory.Length == 0 || secret.Text.Length == 0)
                {
                    DnsText.Message(this, "Enter the folder and the password of the key files.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                DialogResult = DialogResult.OK;
            };
        }
    }
    internal sealed class DnsSecPasswordDialog : Form
    {
        private readonly TextBox first = new TextBox { UseSystemPasswordChar = true, Width = 260 };
        private readonly TextBox second = new TextBox { UseSystemPasswordChar = true, Width = 260 };

        internal string Password { get { return first.Text; } }

        internal DnsSecPasswordDialog()
        {
            Text = DnsText.Get("Back up keys...");
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(14);
            var note = new Label
            {
                AutoSize = true, MaximumSize = new Size(440, 0), Margin = new Padding(0, 0, 0, 8),
                Text = DnsText.Get("The private keys of the zone are exported to PFX files in the backup folder of the DNS service on the server (System32, dns, backup), readable only by administrators. Keep the password in the password manager: without the keys the zone cannot be re-signed, and new keys need a new DS.")
            };
            var table = new TableLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 2 };
            table.Controls.Add(new Label { Text = DnsText.Get("Password (12+ characters)"), AutoSize = true, Margin = new Padding(0, 7, 10, 3) });
            table.Controls.Add(first);
            table.Controls.Add(new Label { Text = DnsText.Get("Repeat password"), AutoSize = true, Margin = new Padding(0, 7, 10, 3) });
            table.Controls.Add(second);
            var cancel = new Button { Text = DnsText.Get("Cancel"), AutoSize = true, DialogResult = DialogResult.Cancel };
            var ok = new Button { Text = DnsText.Get("Export"), AutoSize = true };
            Controls.Add(Stack(note, table, Buttons(ok, cancel)));
            AcceptButton = ok;
            CancelButton = cancel;
            DnsTheme.Dialog(this, ok, "zone");
            ok.Click += (sender, args) =>
            {
                if (first.Text.Length < 12 || first.Text != second.Text)
                {
                    DnsText.Message(this, "Enter the same password of at least 12 characters twice.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                DialogResult = DialogResult.OK;
            };
        }

        // One column of controls for a small auto-sized dialog (docking inside an auto-sized form overlaps the controls).
        internal static TableLayoutPanel Stack(params Control[] controls)
        {
            var stack = new TableLayoutPanel
            {
                AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 1, Location = new Point(14, 14),
                Margin = new Padding(0)
            };
            foreach (Control control in controls)
                stack.Controls.Add(control);
            return stack;
        }

        internal static FlowLayoutPanel Buttons(Button ok, Button cancel)
        {
            var buttons = new FlowLayoutPanel
            {
                AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, FlowDirection = FlowDirection.RightToLeft, WrapContents = false,
                Anchor = AnchorStyles.Right, Margin = new Padding(0, 12, 0, 0)
            };
            buttons.Controls.AddRange(new Control[] { cancel, ok });
            return buttons;
        }
    }
}
