using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Management.Automation;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace SplitDns
{
    internal sealed class ReplicationDetailsDialog : Form
    {
        private readonly DataGridView records = new DataGridView
        {
            Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false,
            RowHeadersVisible = false, SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.DisplayedCells
        };
        private readonly TextBox filter = new TextBox { Width = 265, AccessibleName = DnsText.Get("Filter by record name, scope, type or data") };
        private readonly CheckBox onlyDifferences = new CheckBox { Text = DnsText.Get("Only differences"), Checked = true, AutoSize = true };
        private readonly Label status = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft };
        private readonly Label readState = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleCenter, Text = DnsText.Get("Reading records...") };
        private IList<PSObject> rows;
        private readonly string[] columns;
        private readonly string itemName;
        private readonly Func<Task<IList<PSObject>>> load;
        private readonly Func<string, string, string, Task<PSObject>> networkAction;
        private readonly Button copy = new Button { Text = DnsText.Get("Copy / resolve selected..."), AutoSize = true, Enabled = false };
        private bool busy;

        public ReplicationDetailsDialog(string destination, string summary, Func<Task<IList<PSObject>>> load, bool networks = false,
            Func<string, string, string, Task<PSObject>> networkAction = null, Func<IWin32Window, Task> repairRecords = null)
        {
            this.load = load;
            this.networkAction = networkAction;
            itemName = networks ? "networks" : "records";
            columns = networks ? new[] { "Network", "Status", "Source CIDRs", "NS CIDRs", "Source policies", "NS policies" }
                : new[] { "Scope", "Name", "Type", "Status", "Source TTL", "NS TTL", "Source data", "NS data" };
            Text = DnsText.Get(networks ? "Compare client networks" : "Compare DNS records");
            filter.AccessibleName = networks ? DnsText.Get("Filter by client network, CIDR or policy") : filter.AccessibleName;
            readState.Text = DnsText.Get(networks ? "Reading client networks..." : "Reading records...");
            onlyDifferences.Checked = !networks;
            ClientSize = new Size(920, 575);
            MinimumSize = new Size(675, 380);
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            var header = new Panel { Dock = DockStyle.Top, Height = 64, Padding = new Padding(14, 8, 14, 4) };
            header.Controls.Add(new Label { Text = destination, Dock = DockStyle.Fill, Font = DnsTheme.Heading, AutoEllipsis = true });
            header.Controls.Add(new Label { Text = summary, Dock = DockStyle.Bottom, Height = 24, ForeColor = DnsTheme.Muted });
            var tools = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(11, 2, 11, 7) };
            tools.Controls.Add(new Label { Text = DnsText.Get("Search"), AutoSize = true, Margin = new Padding(3, 7, 7, 0) });
            tools.Controls.Add(filter);
            onlyDifferences.Margin = new Padding(10, 6, 3, 0);
            tools.Controls.Add(onlyDifferences);
            if (repairRecords != null)
            {
                var repair = new Button { Text = DnsText.Get("Review record changes..."), AutoSize = true };
                repair.Click += async (sender, args) =>
                {
                    if (busy)
                        return;
                    await repairRecords(this);
                    await ReloadRows();
                };
                tools.Controls.Add(repair);
            }
            if (networkAction != null)
            {
                tools.Controls.Add(copy);
                records.MultiSelect = true;
                records.SelectionChanged += (sender, args) => UpdateCopyButton();
                copy.Click += async (sender, args) => await CopySelectedNetworks();
                FormClosing += (sender, args) => args.Cancel = busy;
            }
            var footer = new Panel { Dock = DockStyle.Bottom, Height = 43, Padding = new Padding(14, 7, 14, 7) };
            var close = new Button { Text = DnsText.Get("Close"), Dock = DockStyle.Right, Width = 90, DialogResult = DialogResult.Cancel };
            footer.Controls.Add(status);
            footer.Controls.Add(close);
            var body = new Panel { Dock = DockStyle.Fill, Padding = new Padding(14, 0, 14, 0) };
            body.Controls.Add(records);
            body.Controls.Add(readState);
            readState.BringToFront();
            records.Visible = false;
            Controls.Add(body);
            Controls.Add(footer);
            Controls.Add(tools);
            Controls.Add(header);
            CancelButton = close;
            DnsTheme.Dialog(this, close, networks ? "networks" : "diagnostics");
            DnsTheme.RememberLayout(this, networks ? "NetworkComparison" : "ReplicationComparison");
            readState.BackColor = DnsTheme.Surface;
            readState.Font = DnsTheme.Heading;

            foreach (string name in columns)
            {
                int index = records.Columns.Add(name, DnsText.Get(name));
                bool data = name.EndsWith(" data", StringComparison.Ordinal);
                records.Columns[index].FillWeight = data ? 160 : name == "Type" || name.EndsWith("TTL", StringComparison.Ordinal) ? 60 : 95;
                if (data || (networks && name != "Status"))
                    records.Columns[index].DefaultCellStyle.WrapMode = DataGridViewTriState.True;
            }
            records.CellFormatting += (sender, args) =>
            {
                if (args.ColumnIndex >= 0 && args.ColumnIndex < records.Columns.Count &&
                    records.Columns[args.ColumnIndex].Name == "Status")
                {
                    DnsTheme.StatusColor(args.CellStyle, Convert.ToString(args.Value));
                    DnsText.FormatStatus(args);
                }
            };
            filter.TextChanged += (sender, args) => ShowRows();
            onlyDifferences.CheckedChanged += (sender, args) => ShowRows();
            Shown += async (sender, args) => await ReloadRows();
        }

        private async Task ReloadRows()
        {
            try
            {
                var result = await load();
                if (IsDisposed || Disposing)
                    return;
                rows = result;
                ShowRows();
            }
            catch (Exception error)
            {
                if (!IsDisposed && !Disposing)
                {
                    rows = null;
                    records.Rows.Clear();
                    records.Visible = false;
                    readState.Visible = true;
                    readState.Text = DnsText.Get("Could not compare ") + itemName + ".\r\n" + DnsText.Report(error.Message);
                    UpdateCopyButton();
                }
            }
        }

        private static string Cell(PSObject row, string name)
        {
            return row == null || row.Properties[name] == null ? "" : Convert.ToString(row.Properties[name].Value);
        }

        private static bool CanCopy(PSObject row)
        {
            string state = Cell(row, "Status");
            return (state == "Missing on NS" || state == "Different") && Cell(row, "Source CIDRs").Length > 0;
        }

        private IList<PSObject> SelectedNetworks()
        {
            return records.SelectedRows.Cast<DataGridViewRow>().OrderBy(row => row.Index)
                .Select(row => row.Tag as PSObject).Where(CanCopy).ToList();
        }

        private void UpdateCopyButton()
        {
            copy.Enabled = networkAction != null && !busy && SelectedNetworks().Count > 0;
        }

        private async Task CopySelectedNetworks()
        {
            if (busy)
                return;
            var selected = SelectedNetworks();
            busy = true;
            records.Enabled = filter.Enabled = onlyDifferences.Enabled = false;
            UpdateCopyButton();
            int applied = 0, kept = 0;
            var errors = new List<string>();
            try
            {
                foreach (PSObject network in selected)
                {
                    string name = Cell(network, "Network");
                    try
                    {
                        status.Text = DnsText.Get("Checking ") + name + "...";
                        PSObject plan = await networkAction("Preview", name, "");
                        string state = Cell(plan, "Status");
                        if (state == "Identical")
                            continue;
                        if (state != "Create" && state != "Update")
                            throw new InvalidOperationException("This network is not ready to copy.");
                        DialogResult decision = ConfirmNetworkCopy(name, state, Cell(plan, "Server"), Cell(plan, "Differences"));
                        if (decision == DialogResult.Cancel)
                            break;
                        if (decision == DialogResult.Ignore)
                        {
                            kept++;
                            continue;
                        }
                        await networkAction("Apply", name, Cell(plan, "_Plan"));
                        applied++;
                    }
                    catch (Exception error) { errors.Add(name + ": " + DnsText.Report(error.Message)); }
                }
                await ReloadRows();
                if (rows != null)
                    status.Text = DnsText.Format("Copied: {0} · Kept: {1} · Failed: {2}", applied, kept, errors.Count);
                if (errors.Count > 0)
                    DnsText.Message(this, string.Join(Environment.NewLine, errors), "Some networks could not be copied",
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                busy = false;
                records.Enabled = filter.Enabled = onlyDifferences.Enabled = true;
                UpdateCopyButton();
            }
        }

        private DialogResult ConfirmNetworkCopy(string name, string state, string server, string differences)
        {
            bool replacing = state == "Update";
            using (var dialog = new Form
            {
                Text = DnsText.Get(replacing ? "Resolve different CIDRs" : "Copy missing network"),
                ClientSize = new Size(650, 274), MinimumSize = new Size(540, 255),
                StartPosition = FormStartPosition.CenterParent, ShowInTaskbar = false, Padding = new Padding(14)
            })
            {
                var place = new Label { Text = name + "  →  " + server, Dock = DockStyle.Top, Height = 36, Font = DnsTheme.Heading };
                var detail = new TextBox { Text = differences.Replace("\n", Environment.NewLine), Dock = DockStyle.Fill,
                    ReadOnly = true, Multiline = true, ScrollBars = ScrollBars.Vertical };
                var footer = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 49, FlowDirection = FlowDirection.RightToLeft,
                    Padding = new Padding(0, 4, 0, 0) };
                var cancel = new Button { Text = DnsText.Get("Cancel"), AutoSize = true, DialogResult = DialogResult.Cancel };
                var apply = new Button { Text = DnsText.Get(replacing ? "Replace with source" : "Create on NS"), AutoSize = true, DialogResult = DialogResult.OK };
                footer.Controls.Add(cancel);
                footer.Controls.Add(apply);
                if (replacing)
                    footer.Controls.Add(new Button { Text = DnsText.Get("Keep current"), AutoSize = true, DialogResult = DialogResult.Ignore });
                var note = new Label { Dock = DockStyle.Bottom, Height = 36, Text = DnsText.Get(replacing
                    ? "Replacement affects all policies on this NS that reference the network."
                    : "Create the network with the source prefixes.") };
                dialog.Controls.Add(detail);
                dialog.Controls.Add(footer);
                dialog.Controls.Add(note);
                dialog.Controls.Add(place);
                dialog.CancelButton = cancel;
                DnsTheme.Dialog(dialog, apply, "networks");
                detail.BackColor = DnsTheme.Surface;
                return dialog.ShowDialog(this);
            }
        }

        private void ShowRows()
        {
            if (rows == null)
                return;
            string query = filter.Text.Trim();
            var matches = rows.Where(row => (!onlyDifferences.Checked || Cell(row, "Status") != "Match") &&
                (query.Length == 0 || columns.Any(
                    column => Cell(row, column).IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0))).ToList();
            records.Rows.Clear();
            foreach (PSObject row in matches)
                records.Rows[records.Rows.Add(columns.Select(column => (object)Cell(row, column)).ToArray())].Tag = row;
            records.Visible = matches.Count > 0;
            readState.Visible = matches.Count == 0;
            readState.Text = DnsText.Get(query.Length > 0 ? "No entries match this search."
                : onlyDifferences.Checked ? "No differences. Clear Only differences to see matches."
                : itemName == "networks" ? "No networks referenced by enabled zone policies." : "No records.");
            status.Text = DnsText.Format("Shown: {0} · Matching: {1}", matches.Count, rows.Count(row => Cell(row, "Status") == "Match"));
            UpdateCopyButton();
        }
    }
}
