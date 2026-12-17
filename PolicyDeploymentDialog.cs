using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Management.Automation;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace SplitDns
{
    internal sealed class PolicyDeploymentDialog : Form
    {
        private sealed class Target
        {
            public readonly string Name;
            public string Status;
            public bool Checked;
            public string Error;

            public Target(string name, bool checking)
            {
                Name = name;
                Status = checking ? "Checking..." : "Not checked";
            }

            public override string ToString()
            {
                return DnsText.Get(Status) + "  ·  " + Name;
            }
        }

        private const string CidrChoice = "CIDR choice";
        private static readonly string Choose = DnsText.Get("Choose...");
        private static readonly string Keep = DnsText.Get("Keep current");
        private static readonly string Replace = DnsText.Get("Replace with source");
        private readonly CheckedListBox targets = new CheckedListBox { Dock = DockStyle.Fill, CheckOnClick = true, HorizontalScrollbar = true };
        private readonly DataGridView plan = new DataGridView
        {
            Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false,
            RowHeadersVisible = false, MultiSelect = false, SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill
        };
        private readonly TextBox detail = new TextBox
        {
            Dock = DockStyle.Fill, ReadOnly = true, Multiline = true, ScrollBars = ScrollBars.Vertical,
            AccessibleName = DnsText.Get("Selected server policy differences and dependencies")
        };
        private readonly Label status = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft };
        private readonly Button preview = new Button { Text = DnsText.Get("Preview"), AutoSize = true, Enabled = false };
        private readonly Button apply = new Button { Text = DnsText.Get("Apply ready changes"), AutoSize = true, Enabled = false };
        private readonly CheckBox createNetworks = new CheckBox
        {
            Text = DnsText.Get("Create missing client networks"), AutoSize = true, Dock = DockStyle.Bottom
        };
        private readonly CheckBox copyScopes = new CheckBox
        {
            Text = DnsText.Get("Copy missing Zone Scopes"), AutoSize = true, Dock = DockStyle.Bottom
        };
        private readonly CheckBox createZones = new CheckBox
        {
            Text = DnsText.Get("Create missing zones"), AutoSize = true, Dock = DockStyle.Bottom
        };
        private const string CheckColumn = "Answer check";
        private const string NotApplied = "Policy not applied";
        // After a copy the target is asked whether it answers by the policy; a DC that got the zone scope by AD
        // replication may need a restart of its DNS service before it does.
        private readonly Button checkAnswers = new Button { Text = DnsText.Get("Check answers"), AutoSize = true, Enabled = false };
        private readonly Button restartDns = new Button { Text = DnsText.Get("Restart DNS service..."), AutoSize = true, Enabled = false };
        private readonly Dictionary<string, PSObject> checks = new Dictionary<string, PSObject>(StringComparer.OrdinalIgnoreCase);
        private readonly bool checkingAnswers;
        private readonly Func<string, string, string, bool, bool, bool, string, Task<PSObject>> request;
        private readonly bool copyingPolicy;
        private readonly bool bulkMissing;
        private readonly bool bulkPolicies;
        private readonly bool renamingScope;
        private readonly string initialTarget;
        private readonly Func<string> discoveryNote;
        private readonly bool fromSaved;
        private readonly Button discoverButton = new Button { Text = DnsText.Get("Add zone NS and DCs..."), AutoSize = true };
        private readonly Button addTarget = new Button { Text = DnsText.Get("Add server..."), AutoSize = true };
        private readonly CheckBox hideUnavailable = new CheckBox { Text = DnsText.Get("Hide unavailable"), AutoSize = true, Dock = DockStyle.Bottom };
        private readonly List<Target> candidates = new List<Target>();
        private readonly SemaphoreSlim probeSlots = new SemaphoreSlim(4);
        private readonly ToolTip targetTooltip = new ToolTip();
        private readonly Func<string, Task> probe;
        private bool renderingTargets;
        private bool busy;

        public PolicyDeploymentDialog(string title, bool copyingPolicy, Func<Task<IList<string>>> loadTargets,
            Func<string, string, string, bool, bool, bool, string, Task<PSObject>> request,
            bool bulkMissing = false, Func<string> discoveryNote = null, bool bulkPolicies = false,
            Func<IWin32Window, Task<IList<string>>> discover = null, Func<IWin32Window, string> enterServer = null,
            Func<string, Task> probe = null, bool renamingScope = false, string initialTarget = null, bool repair = false,
            Func<IWin32Window, string[], Task> repairRecords = null, bool createDependencies = false, bool provisionZones = false)
        {
            this.request = request;
            this.copyingPolicy = copyingPolicy;
            this.bulkMissing = bulkMissing;
            this.bulkPolicies = bulkPolicies;
            this.renamingScope = renamingScope;
            this.initialTarget = initialTarget;
            this.discoveryNote = discoveryNote;
            this.probe = probe;
            checkingAnswers = copyingPolicy && !renamingScope;
            fromSaved = discover != null;
            Text = DnsText.Get(renamingScope ? "Rename Zone Scope on selected servers" : repair ? "Repair Split DNS on selected NS" :
                copyingPolicy ? bulkPolicies ? "Copy zone policies to NS servers" : "Copy DNS policy to NS servers" :
                bulkMissing ? "Copy missing client networks to NS servers" : "Copy client network to NS servers");
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(950, 620);
            MinimumSize = new Size(700, 440);
            ShowInTaskbar = false;

            var header = new Label
            {
                Dock = DockStyle.Top, Height = 53, Padding = new Padding(16, 0, 12, 0), AutoEllipsis = true,
                Font = DnsTheme.Heading, TextAlign = ContentAlignment.MiddleLeft, Text = title
            };
            var area = new SplitContainer
            {
                Dock = DockStyle.Fill, Size = new Size(920, 500), SplitterDistance = 260, FixedPanel = FixedPanel.Panel1
            };
            area.Panel1.Padding = new Padding(12, 0, 5, 6);
            area.Panel1.Controls.Add(targets);
            area.Panel1.Controls.Add(new Label { Text = DnsText.Get("Target NS servers"), Dock = DockStyle.Top, Height = 26, Font = DnsTheme.Emphasis });
            if (copyingPolicy)
            {
                createNetworks.Checked = repair || createDependencies;
                copyScopes.Checked = repair || createDependencies;
                area.Panel1.Controls.Add(createNetworks);
                area.Panel1.Controls.Add(copyScopes);
                if (provisionZones)
                    area.Panel1.Controls.Add(createZones);
            }
            if (probe != null)
                area.Panel1.Controls.Add(hideUnavailable);
            if (discover != null)
            {
                var targetTools = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true };
                targetTools.Controls.AddRange(new Control[] { discoverButton, addTarget });
                area.Panel1.Controls.Add(targetTools);
                discoverButton.Click += async (sender, args) => await LoadTargets(() => discover(this), true);
                addTarget.Click += (sender, args) =>
                {
                    string server = enterServer == null ? null : enterServer(this);
                    if (server != null)
                    {
                        AddTargets(new[] { server });
                        InvalidatePreview();
                        preview.Enabled = targets.Items.Count > 0;
                    }
                };
            }
            area.Panel2.Padding = new Padding(5, 0, 12, 6);
            var results = new SplitContainer
            {
                Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, Size = new Size(620, 490), SplitterDistance = 195
            };
            results.Panel1.Controls.Add(plan);
            results.Panel2.Controls.Add(detail);
            results.Panel2.Controls.Add(new Label { Text = DnsText.Get("Selected server details"), Dock = DockStyle.Top, Height = 25, Font = DnsTheme.Emphasis });
            area.Panel2.Controls.Add(results);
            area.Panel2.Controls.Add(new Label { Text = DnsText.Get("Proposed changes"), Dock = DockStyle.Top, Height = 26, Font = DnsTheme.Emphasis });

            plan.Columns.Add("Server", "Server");
            plan.Columns.Add("Status", "Status");
            plan.Columns.Add("Dependencies", renamingScope ? "Policies to update" :
                bulkMissing ? "Networks to create" : bulkPolicies ? "Ready / dependencies" : "Dependencies");
            if (copyingPolicy)
            {
                plan.ReadOnly = false;
                foreach (DataGridViewColumn column in plan.Columns) column.ReadOnly = true;
                var resolution = new DataGridViewComboBoxColumn
                {
                    Name = CidrChoice, HeaderText = CidrChoice, FillWeight = 110, SortMode = DataGridViewColumnSortMode.NotSortable
                };
                resolution.Items.AddRange("", Choose, Keep, Replace);
                plan.Columns.Add(resolution);
                if (checkingAnswers)
                    plan.Columns.Add(new DataGridViewTextBoxColumn { Name = CheckColumn, HeaderText = CheckColumn, ReadOnly = true, FillWeight = 85 });
                plan.CurrentCellDirtyStateChanged += (sender, args) =>
                {
                    if (plan.IsCurrentCellDirty && plan.CurrentCell is DataGridViewComboBoxCell)
                        plan.CommitEdit(DataGridViewDataErrorContexts.Commit);
                };
                plan.CellValueChanged += (sender, args) =>
                {
                    if (!busy && args.RowIndex >= 0 && args.ColumnIndex == resolution.Index)
                    {
                        UpdateReadyStatus();
                        ShowDetails();
                    }
                };
            }
            plan.Columns["Server"].FillWeight = 125;
            plan.Columns["Status"].FillWeight = 75;
            plan.SelectionChanged += (sender, args) => ShowDetails();
            plan.CellFormatting += (sender, args) =>
            {
                if (args.ColumnIndex == 1 || (checkingAnswers && args.ColumnIndex == plan.Columns[CheckColumn].Index))
                {
                    DnsTheme.StatusColor(args.CellStyle, Convert.ToString(args.Value));
                    DnsText.FormatStatus(args);
                    // Coverage in the status itself: "Policy works · 3 of 3 answers matched".
                    PSObject check;
                    if (args.ColumnIndex != 1 && args.RowIndex >= 0 &&
                        checks.TryGetValue(Convert.ToString(plan.Rows[args.RowIndex].Cells["Server"].Value), out check))
                    {
                        int asked, matched;
                        if (int.TryParse(Value(check, "Asked"), out asked) && asked > 0 && int.TryParse(Value(check, "Matched"), out matched))
                            args.Value = Convert.ToString(args.Value) + " · " + DnsText.Format("{0} of {1} answers matched", matched, asked);
                    }
                }
            };
            var footer = new Panel { Dock = DockStyle.Bottom, Height = 49, Padding = new Padding(12, 6, 12, 6) };
            var buttons = new FlowLayoutPanel { Dock = DockStyle.Right, AutoSize = true, WrapContents = false };
            var close = new Button { Text = DnsText.Get("Close"), AutoSize = true, DialogResult = DialogResult.Cancel };
            buttons.Controls.AddRange(new Control[] { preview, apply });
            if (checkingAnswers)
            {
                buttons.Controls.AddRange(new Control[] { checkAnswers, restartDns });
                DnsTheme.Button(checkAnswers);
                DnsTheme.Button(restartDns);
                checkAnswers.Click += async (sender, args) => await CheckAnswers(null);
                restartDns.Click += async (sender, args) => await RestartDns();
            }
            buttons.Controls.Add(close);
            if (repairRecords != null)
            {
                var records = new Button { Text = DnsText.Get("Review record changes..."), AutoSize = true };
                records.Click += async (sender, args) =>
                {
                    if (busy)
                        return;
                    var selected = candidates.Where(target => target.Checked && IsVisibleTarget(target))
                        .Select(target => target.Name).ToArray();
                    if (selected.Length == 0)
                    {
                        status.Text = DnsText.Get("Check at least one target NS server.");
                        return;
                    }
                    await repairRecords(this, selected);
                };
                buttons.Controls.Add(records);
                DnsTheme.Button(records);
            }
            footer.Controls.Add(status);
            footer.Controls.Add(buttons);
            Controls.Add(area);
            Controls.Add(header);
            Controls.Add(footer);
            CancelButton = close;
            DnsTheme.Dialog(this, apply, renamingScope ? "scopes" : repair ? "diagnostics" :
                copyingPolicy ? "policies" : "networks");
            DnsTheme.RememberLayout(this, "PolicyDeployment", area, results);
            DnsTheme.Grid(plan);
            targets.BorderStyle = BorderStyle.FixedSingle;
            targets.BackColor = DnsTheme.Surface;
            detail.BackColor = DnsTheme.Surface;
            DnsTheme.Button(preview);
            DnsTheme.Button(apply, true);
            DnsTheme.Button(close);
            status.ForeColor = DnsTheme.Muted;

            targets.ItemCheck += (sender, args) =>
            {
                if (renderingTargets || busy)
                    return;
                var target = (Target)targets.Items[args.Index];
                target.Checked = args.NewValue == CheckState.Checked;
                InvalidatePreview();
            };
            targets.SelectedIndexChanged += (sender, args) =>
            {
                var target = targets.SelectedItem as Target;
                targetTooltip.SetToolTip(targets, target == null ? "" : target.Error ?? target.Status);
            };
            hideUnavailable.CheckedChanged += (sender, args) =>
            {
                InvalidatePreview();
                RenderTargets();
            };
            createNetworks.CheckedChanged += (sender, args) => InvalidatePreview();
            copyScopes.CheckedChanged += (sender, args) => InvalidatePreview();
            createZones.CheckedChanged += (sender, args) => InvalidatePreview();
            preview.Click += async (sender, args) => await Preview();
            apply.Click += async (sender, args) => await Apply();
            FormClosing += (sender, args) => args.Cancel = busy;
            Shown += async (sender, args) => await LoadTargets(loadTargets);
        }

        private void InvalidatePreview()
        {
            if (busy)
                return;
            plan.Rows.Clear();
            checks.Clear();
            restartDns.Enabled = false;
            detail.Clear();
            apply.Enabled = false;
            status.Text = DnsText.Get("Preview the selected servers before applying.");
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                targetTooltip.Dispose();
            base.Dispose(disposing);
        }

        private static string Value(PSObject row, string property)
        {
            return row == null || row.Properties[property] == null ? "" : Convert.ToString(row.Properties[property].Value);
        }

        private void AddTargets(IEnumerable<string> serverNames)
        {
            var known = new HashSet<string>(candidates.Select(item => item.Name), StringComparer.OrdinalIgnoreCase);
            var added = new List<Target>();
            foreach (string server in serverNames)
                if (!string.IsNullOrWhiteSpace(server) && known.Add(server))
                {
                    var target = new Target(server, probe != null)
                    {
                        Checked = string.Equals(server, initialTarget, StringComparison.OrdinalIgnoreCase)
                    };
                    candidates.Add(target);
                    added.Add(target);
                }
            RenderTargets();
            if (probe != null)
                foreach (Target target in added)
                    ProbeTarget(target);
        }

        private bool IsVisibleTarget(Target target)
        {
            return !hideUnavailable.Checked || target.Status != "Unavailable";
        }

        private void RenderTargets()
        {
            Target selected = targets.SelectedItem as Target;
            int top = targets.Items.Count > 0 ? targets.TopIndex : 0;
            renderingTargets = true;
            targets.BeginUpdate();
            try
            {
                targets.Items.Clear();
                foreach (Target target in candidates.Where(IsVisibleTarget))
                    targets.Items.Add(target, target.Checked);
                int index = selected == null ? -1 : targets.Items.IndexOf(selected);
                if (index >= 0)
                    targets.SelectedIndex = index;
                if (targets.Items.Count > 0)
                    targets.TopIndex = Math.Min(top, targets.Items.Count - 1);
            }
            finally
            {
                targets.EndUpdate();
                renderingTargets = false;
            }
            preview.Enabled = !busy && targets.Items.Count > 0;
            apply.Enabled = !busy && plan.Rows.Cast<DataGridViewRow>().Any(Ready);
            checkAnswers.Enabled = !busy && targets.Items.Count > 0;
        }

        private async void ProbeTarget(Target target)
        {
            await probeSlots.WaitAsync();
            try
            {
                if (IsDisposed || Disposing)
                    return;
                await probe(target.Name);
                target.Status = "Available";
            }
            catch (Exception error)
            {
                target.Status = "Unavailable";
                target.Error = DnsText.Report(error.Message);
            }
            finally
            {
                probeSlots.Release();
                if (!IsDisposed && !Disposing && !busy)
                    RenderTargets();
            }
        }

        private async Task LoadTargets(Func<Task<IList<string>>> load, bool addFromZone = false)
        {
            if (addFromZone)
                InvalidatePreview();
            SetBusy(true, fromSaved && !addFromZone ? "Loading saved servers..." : "Reading NS records from one zone...");
            try
            {
                var servers = await load();
                AddTargets(servers);
                string note = discoveryNote == null ? "" : discoveryNote() ?? "";
                status.Text = DnsText.Get(targets.Items.Count == 0
                    ? fromSaved ? "Add a server or read NS records from one zone." : "No other NS servers found."
                    : "Check the servers to preview.");
                if (note.Length > 0)
                {
                    status.Text += " " + note;
                    status.AutoEllipsis = true;
                    detail.Text = note;
                }
            }
            catch (Exception error)
            {
                status.Text = DnsText.Report(error.Message);
            }
            finally { SetBusy(false, status.Text); }
        }

        private void SetBusy(bool value, string message)
        {
            busy = value;
            targets.Enabled = !value;
            createNetworks.Enabled = !value;
            copyScopes.Enabled = !value;
            createZones.Enabled = !value;
            hideUnavailable.Enabled = !value;
            discoverButton.Enabled = addTarget.Enabled = !value;
            preview.Enabled = !value && targets.Items.Count > 0;
            plan.Enabled = !value;
            apply.Enabled = !value && plan.Rows.Cast<DataGridViewRow>().Any(Ready);
            checkAnswers.Enabled = !value && targets.Items.Count > 0;
            restartDns.Enabled = !value && checks.Values.Any(check => Value(check, "Check") == NotApplied);
            status.Text = DnsText.Get(message);
            if (!value)
                RenderTargets();
        }

        private bool Ready(DataGridViewRow row)
        {
            var result = row.Tag as PSObject;
            string state = Value(result, "Status");
            var target = candidates.FirstOrDefault(candidate =>
                string.Equals(candidate.Name, Convert.ToString(row.Cells["Server"].Value), StringComparison.OrdinalIgnoreCase));
            if (target != null && !IsVisibleTarget(target))
                return false;
            return Value(result, "_Plan").Length > 0 &&
                (state == "Create" || state == "Update" || (state == "Review CIDRs" && GetDecision(row) != "Undecided"));
        }

        private string GetDecision(DataGridViewRow row)
        {
            if (!copyingPolicy) return "Undecided";
            string selected = Convert.ToString(row.Cells[CidrChoice].Value);
            return selected == Keep ? "Keep" : selected == Replace ? "Replace" : "Undecided";
        }

        private void UpdateReadyStatus()
        {
            int ready = plan.Rows.Cast<DataGridViewRow>().Count(Ready);
            int pending = plan.Rows.Cast<DataGridViewRow>().Count(row => Value(row.Tag as PSObject, "Status") == "Review CIDRs" &&
                GetDecision(row) == "Undecided");
            bool offer = copyingPolicy && !createNetworks.Checked && plan.Rows.Cast<DataGridViewRow>().Any(
                row => Value(row.Tag as PSObject, "Missing networks").Length > 0);
            status.Text = offer ? DnsText.Format("Ready: {0}. To add missing networks, enable creation and preview again.", ready)
                : pending > 0 ? DnsText.Format("Ready: {0}. Choose how to handle different CIDRs on {1} NS.", ready, pending)
                : DnsText.Format("Servers ready: {0}.", ready);
            bool allReady = !renamingScope || plan.Rows.Cast<DataGridViewRow>().All(row =>
                Ready(row) || Value(row.Tag as PSObject, "Status") == "Identical");
            if (!allReady)
                status.Text = DnsText.Get("Resolve blocked servers or change the selection and preview again.");
            apply.Enabled = !busy && ready > 0 && allReady;
        }

        private async Task Preview()
        {
            string[] selected = candidates.Where(target => target.Checked && IsVisibleTarget(target)).Select(target => target.Name).ToArray();
            if (selected.Length == 0)
            {
                status.Text = DnsText.Get("Check at least one target NS server.");
                return;
            }
            plan.Rows.Clear();
            SetBusy(true, "Checking target servers...");
            try
            {
                foreach (string server in selected)
                {
                    status.Text = DnsText.Get("Checking ") + server + "...";
                    PSObject result = await RunForServer("Preview", server, "", "Undecided");
                    int index = plan.Rows.Add(server, Value(result, "Status"), Summary(result));
                    plan.Rows[index].Tag = result;
                    if (copyingPolicy)
                    {
                        var cell = plan.Rows[index].Cells[CidrChoice];
                        bool requiresDecision = Value(result, "Status") == "Review CIDRs";
                        cell.ReadOnly = !requiresDecision;
                        cell.Value = requiresDecision ? Choose : "";
                        ((DataGridViewComboBoxCell)cell).DisplayStyle = requiresDecision
                            ? DataGridViewComboBoxDisplayStyle.DropDownButton : DataGridViewComboBoxDisplayStyle.Nothing;
                    }
                }
                if (plan.Rows.Count > 0)
                    plan.Rows[0].Selected = true;
                ShowDetails();
                UpdateReadyStatus();
            }
            finally { SetBusy(false, status.Text); }
        }

        private async Task Apply()
        {
            if (!plan.EndEdit())
                return;
            var rows = plan.Rows.Cast<DataGridViewRow>().Where(Ready).ToList();
            string item = copyingPolicy ? (bulkPolicies ? "the ready zone policies" : "the policy") +
                (createNetworks.Checked ? " and create missing client networks" : "") +
                (copyScopes.Checked ? " and copy missing Zone Scopes with records" : "")
                : bulkMissing ? "only missing client networks" : "the client network, replacing differing CIDRs";
            var replacements = rows.Where(row => GetDecision(row) == "Replace").Select(row => Value(row.Tag as PSObject, "Server")).ToList();
            var preserved = rows.Where(row => GetDecision(row) == "Keep").Select(row => Value(row.Tag as PSObject, "Server")).ToList();
            string message = renamingScope
                ? DnsText.Format("Rename the scope on {0} server(s)?\n\nAll selected servers will be prepared before cleanup. AD-integrated scope changes may replicate to other DNS servers.", rows.Count)
                : DnsText.Format("Copy {0} on {1} ready NS server(s)?", item, rows.Count);
            if (replacements.Count > 0)
                message += "\n\n" + DnsText.Get("Replace CIDRs on:") + " " + string.Join(", ", replacements) +
                    "\n" + DnsText.Get("The replacement affects other policies that reference those networks.");
            if (preserved.Count > 0)
                message += "\n\n" + DnsText.Get("Keep current CIDRs on:") + " " + string.Join(", ", preserved);
            var provisioning = rows.Select(row => row.Tag as PSObject).Where(row => Value(row, "Missing zone").Length > 0)
                .Select(row => Value(row, "Server") + " — " + Value(row, "Missing zone")).ToArray();
            if (provisioning.Length > 0)
                message += "\n\n" + DnsText.Get("Create primary file-backed zones and copy their DNS configuration:") +
                    "\n" + string.Join("\n", provisioning);
            if (rows.Count == 0 || DnsText.Message(this, message,
                Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            SetBusy(true, "Applying changes...");
            try
            {
                foreach (string operation in renamingScope ? new[] { "Prepare", "Apply" } : new[] { "Apply" })
                {
                    foreach (DataGridViewRow row in rows)
                    {
                        var before = (PSObject)row.Tag;
                        string server = Convert.ToString(row.Cells["Server"].Value);
                        status.Text = DnsText.Format(operation == "Prepare" ? "Preparing {0}..." : "Applying to {0}...", server);
                        var result = await RunForServer(operation, server, Value(before, "_Plan"), GetDecision(row));
                        row.Tag = result;
                        row.Cells["Status"].Value = Value(result, "Status");
                        row.Cells["Dependencies"].Value = Summary(result);
                        if (copyingPolicy)
                            row.Cells[CidrChoice].ReadOnly = true;
                    }
                    if (operation == "Prepare" && rows.Any(row => Value(row.Tag as PSObject, "Status") != "Prepared"))
                    {
                        ShowDetails();
                        status.Text = DnsText.Get("Preparation failed. Old scopes were kept. Preview again after resolving errors.");
                        return;
                    }
                }
                ShowDetails();
                status.Text = DnsText.Format("Applied: {0} of {1}.", rows.Count(row => Value(row.Tag as PSObject, "Status") == "Applied"), rows.Count);
            }
            finally { SetBusy(false, status.Text); }
            var applied = rows.Where(row => Value(row.Tag as PSObject, "Status") == "Applied")
                .Select(row => Convert.ToString(row.Cells["Server"].Value)).ToArray();
            if (checkingAnswers && applied.Length > 0)
                await CheckAnswers(applied, status.Text + " ");
        }

        // Ask each server from this computer whether it answers by its policies (operation Verify).
        private async Task CheckAnswers(string[] servers, string prefix = "")
        {
            if (busy)
                return;
            if (servers == null)
                servers = candidates.Where(target => target.Checked && IsVisibleTarget(target)).Select(target => target.Name).ToArray();
            if (servers.Length == 0)
            {
                status.Text = DnsText.Get("Check at least one target NS server.");
                return;
            }
            SetBusy(true, "Checking answers...");
            try
            {
                foreach (string server in servers)
                {
                    status.Text = DnsText.Format("Checking answers of {0}...", server);
                    SetCheck(server, await RunCheck("Verify", server));
                }
                status.Text = prefix + CheckSummary(servers);
            }
            finally { SetBusy(false, status.Text); }
            ShowDetails();
        }

        private async Task RestartDns()
        {
            if (busy)
                return;
            var servers = checks.Where(pair => Value(pair.Value, "Check") == NotApplied).Select(pair => pair.Key).ToArray();
            if (servers.Length == 0)
                return;
            string message = DnsText.Get("Restart the DNS Server service on these servers one by one?") + "\n\n" + string.Join("\n", servers) +
                "\n\n" + DnsText.Get("While a server restarts (usually under a minute) its clients use their other DNS servers. After each restart the answers are checked again.");
            if (DnsText.Message(this, message, Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            SetBusy(true, "Restarting the DNS Server service...");
            try
            {
                string stoppedAt = null;
                foreach (string server in servers)
                {
                    status.Text = DnsText.Format("Restarting the DNS Server service on {0}...", server);
                    SetCheck(server, await RunCheck("RestartDns", server));
                    // The next NS is restarted only after this one answers DNS again: two NS down at once leave clients without DNS.
                    if (Value(checks[server], "Check") == "Restart failed")
                    {
                        stoppedAt = server;
                        break;
                    }
                }
                status.Text = CheckSummary(servers);
                if (stoppedAt != null)
                    status.Text += " " + DnsText.Format("Stopped: {0} does not answer after the restart. The other servers were not restarted.", stoppedAt);
            }
            finally { SetBusy(false, status.Text); }
            ShowDetails();
        }

        private async Task<PSObject> RunCheck(string operation, string server)
        {
            try { return await request(operation, server, "", false, false, false, "Undecided"); }
            catch (Exception error)
            {
                var row = new PSObject();
                row.Properties.Add(new PSNoteProperty("Server", server));
                row.Properties.Add(new PSNoteProperty("Check", operation == "RestartDns" ? "Restart failed" : "Not verified"));
                row.Properties.Add(new PSNoteProperty("Check details", error.Message));
                return row;
            }
        }

        private void SetCheck(string server, PSObject check)
        {
            checks[server] = check;
            var row = plan.Rows.Cast<DataGridViewRow>().FirstOrDefault(item =>
                string.Equals(Convert.ToString(item.Cells["Server"].Value), server, StringComparison.OrdinalIgnoreCase));
            if (row == null)
                row = plan.Rows[plan.Rows.Add(server, "", "")];
            row.Cells[CheckColumn].Value = Value(check, "Check");
            if (plan.SelectedRows.Count == 0)
                row.Selected = true;
        }

        private string CheckSummary(IEnumerable<string> servers)
        {
            var results = servers.Select(server => checks.ContainsKey(server) ? Value(checks[server], "Check") : "").ToArray();
            int works = results.Count(result => result == "Policy works");
            int failed = results.Count(result => result == NotApplied || result == "Restart failed");
            int other = results.Count(result => result == "Answer differs" || result == "Server returned an error" || result == "Partly verified");
            string text = DnsText.Format("Answers checked: works {0}, not applied {1}, differ, errors or partly checked {2}, not verified {3}.",
                works, failed, other, results.Length - works - failed - other);
            if (results.Any(result => result == NotApplied))
                text += " " + DnsText.Get("Restart the DNS Server service where the policy is not applied.");
            return text;
        }

        private async Task<PSObject> RunForServer(string operation, string server, string token, string resolution)
        {
            try { return await request(operation, server, token, copyingPolicy && createNetworks.Checked,
                copyingPolicy && copyScopes.Checked, createZones.Checked, resolution); }
            catch (Exception error)
            {
                var row = new PSObject();
                row.Properties.Add(new PSNoteProperty("Server", server));
                row.Properties.Add(new PSNoteProperty("Status", operation == "Apply" ? "Failed" : "Not verified"));
                row.Properties.Add(new PSNoteProperty("Details", error.Message));
                return row;
            }
        }

        private static string Dependencies(PSObject row)
        {
            var labels = new List<string>();
            if (Value(row, "Missing networks").Length > 0) labels.Add("Missing networks");
            if (Value(row, "Different networks").Length > 0) labels.Add("Different prefixes");
            if (Value(row, "Missing scopes").Length > 0) labels.Add("Missing scopes");
            if (Value(row, "Missing zone").Length > 0) labels.Add("Missing zone");
            return string.Join(", ", labels.Select(DnsText.Get));
        }

        private string Summary(PSObject row)
        {
            if (renamingScope) return Value(row, "Policy count");
            if (bulkMissing) return Value(row, "Network count");
            string dependencies = Dependencies(row);
            return bulkPolicies && Value(row, "Policy count").Length > 0
                ? Value(row, "Policy count") + " ready" + (dependencies.Length == 0 ? "" : " · " + dependencies)
                : dependencies;
        }

        private void ShowDetails()
        {
            var selected = plan.SelectedRows.Count == 1 ? plan.SelectedRows[0] : null;
            var row = selected == null ? null : selected.Tag as PSObject;
            var parts = (bulkMissing ? new[] { "Differences", "Details" }
                    : new[] { "Differences", "Missing networks", "Different networks", "Missing scopes", "Details" })
                    .Where(property => Value(row, property).Length > 0)
                    .Select(property => DnsText.Get(property == "Differences" && bulkMissing ? "Networks to create" :
                        property == "Differences" && bulkPolicies ? "Policy changes by name" : property) +
                        Environment.NewLine + DnsText.Report(Value(row, property))).ToList();
            PSObject check;
            if (checkingAnswers && selected != null && checks.TryGetValue(Convert.ToString(selected.Cells["Server"].Value), out check))
                parts.Add(DnsText.Get(CheckColumn) + ": " + DnsText.Get(Value(check, "Check")) + Environment.NewLine +
                    DnsText.Report(Value(check, "Check details")).Replace("\n", Environment.NewLine));
            detail.Text = string.Join(Environment.NewLine + Environment.NewLine, parts);
        }
    }
}
