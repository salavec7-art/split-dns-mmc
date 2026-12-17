using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Management.Automation;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace SplitDns
{
    internal sealed class ZoneMoveDialog : Form
    {
        private static readonly string[] Columns =
        {
            "Server", "DNS partition", "Zone objects in AD", "Move replication", "In-progress objects", "Details"
        };
        private static readonly string[] DifferenceColumns =
        {
            "Scope", "Name", "Type", "Status", "Source TTL", "NS TTL", "Source data", "NS data"
        };
        private readonly Func<IDictionary<string, string>, Task<IList<PSObject>>> query;
        private readonly Func<Task> move;
        private readonly Func<IWin32Window, string[], string, Task> repair;
        private readonly string destination;
        private readonly TabControl tabs = new TabControl { Dock = DockStyle.Fill };
        private readonly DataGridView before = CreateGrid();
        private readonly DataGridView after = CreateGrid();
        private readonly DataGridView differences = CreateGrid(DifferenceColumns);
        private readonly Label comparisonStatus = new Label { Dock = DockStyle.Top, Height = 33, AutoEllipsis = true };
        private readonly Button replicate = new Button { Text = DnsText.Get("Replicate AD to selected NS..."), AutoSize = true, Enabled = false };
        private readonly Button fix = new Button { Text = DnsText.Get("Fix remaining differences..."), AutoSize = true, Enabled = false };
        private readonly Dictionary<string, string> replicationResults = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Label summary = new Label { Dock = DockStyle.Top, AutoSize = true, Visible = false };
        private readonly Label status = new Label { Dock = DockStyle.Bottom, Height = 46, AutoEllipsis = true };
        private readonly Button check = new Button { Text = DnsText.Get("Check again"), AutoSize = true };
        private readonly Button apply = new Button { Text = DnsText.Get("Move zone..."), AutoSize = true, Enabled = false };
        private readonly Button close = new Button { Text = DnsText.Get("Close"), AutoSize = true, DialogResult = DialogResult.Cancel };
        private string[] servers;
        private string originPartition;
        private string destinationPartition;
        private string plan;
        private bool busy;
        private bool replicationSourceReady;
        private string moveError;
        internal bool MoveAttempted { get; private set; }

        internal ZoneMoveDialog(string zone, string destination, string warning,
            Func<IDictionary<string, string>, Task<IList<PSObject>>> query, Func<Task> move,
            Func<IWin32Window, string[], string, Task> repair)
        {
            this.query = query;
            this.move = move;
            this.repair = repair;
            this.destination = destination;
            Text = DnsText.Get("Verify AD zone move") + " · " + zone;
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            ClientSize = new Size(1150, 600);
            MinimumSize = new Size(825, 460);
            Padding = new Padding(12);
            DnsTheme.Tabs(tabs);
            AddTab("Before move", before);
            after.ReadOnly = false;
            foreach (DataGridViewColumn column in after.Columns)
                column.ReadOnly = true;
            after.Columns.Insert(0, new DataGridViewCheckBoxColumn
            {
                Name = "Replicate", HeaderText = DnsText.Get("Select"), Width = 58,
                AutoSizeMode = DataGridViewAutoSizeColumnMode.None, SortMode = DataGridViewColumnSortMode.NotSortable
            });
            after.Columns.Add("Record comparison", DnsText.Get("Records"));
            after.Columns.Add("Replication result", DnsText.Get("AD replication result"));
            after.Columns["Record comparison"].ReadOnly = after.Columns["Replication result"].ReadOnly = true;
            var afterView = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, Height = 440, SplitterDistance = 220 };
            afterView.Panel1.Controls.Add(after);
            afterView.Panel2.Controls.Add(differences);
            afterView.Panel2.Controls.Add(comparisonStatus);
            AddTab("After move", afterView);
            var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 42, FlowDirection = FlowDirection.RightToLeft };
            replicate.Visible = fix.Visible = false;
            buttons.Controls.AddRange(new Control[] { close, check, apply, fix, replicate });
            Controls.Add(tabs);
            Controls.Add(status);
            Controls.Add(buttons);
            Controls.Add(summary);
            CancelButton = close;
            FormClosing += (sender, args) => args.Cancel = busy;
            DnsTheme.Dialog(this, check, "diagnostics");
            DnsTheme.RememberLayout(this, "ZoneMove", afterView);
            after.SelectionChanged += (sender, args) => ShowDifferences();
            after.CurrentCellDirtyStateChanged += (sender, args) =>
            {
                if (after.IsCurrentCellDirty)
                    after.CommitEdit(DataGridViewDataErrorContexts.Commit);
            };
            after.CellValueChanged += (sender, args) => UpdateReplicationButton();
            tabs.SelectedIndexChanged += (sender, args) => UpdateReplicationButton();
            replicate.Click += async (sender, args) => await ReplicateSelected();
            fix.Click += async (sender, args) =>
            {
                string[] targets = RepairTargets().ToArray();
                if (busy || targets.Length == 0)
                    return;
                SetBusy(true);
                try { await repair(this, targets, destinationPartition); }
                catch (Exception error) { DnsText.Message(this, error.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error); }
                finally { SetBusy(false); }
                await Verify();
            };
            Shown += async (sender, args) => await Verify();
            check.Click += async (sender, args) => await Verify();
            apply.Click += async (sender, args) =>
            {
                if (busy || MoveAttempted || DnsText.Message(this, warning, Text, MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    return;
                MoveAttempted = true;
                SetBusy(true);
                status.Text = DnsText.Get("Moving zone...");
                try { await move(); }
                catch (Exception error) { moveError = error.Message; }
                finally { SetBusy(false); }
                await Verify();
            };
        }

        private async Task Verify()
        {
            if (busy)
                return;
            SetBusy(true);
            var grid = MoveAttempted ? after : before;
            string activeServer = after.CurrentRow == null ? "" : Convert.ToString(after.CurrentRow.Cells["Server"].Value);
            tabs.SelectedIndex = MoveAttempted ? 1 : 0;
            grid.Rows.Clear();
            status.Text = DnsText.Get("Checking DNS servers and AD partitions...");
            try
            {
                if (!MoveAttempted)
                {
                    servers = null;
                    var metadata = (await query(new Dictionary<string, string> { { "Name", destination } })).Single();
                    var source = Value(metadata, "Source");
                    var partitions = Values(metadata, "Partitions");
                    if (partitions.Length != 3 || source.Length == 0)
                        throw new InvalidOperationException(DnsText.Get("Could not determine the AD move partitions."));
                    originPartition = Value(metadata, "Origin");
                    destinationPartition = Value(metadata, "Destination");
                    plan = new JavaScriptSerializer().Serialize(new { Source = source, Partitions = partitions });
                    servers = Values(metadata, "Servers");
                    if (servers.Length == 0)
                        throw new InvalidOperationException(DnsText.Get("Could not determine the DNS servers to check."));
                    summary.Text = DnsText.Format("Source partition: {0}\nTarget partition: {1}", originPartition, destinationPartition);
                    summary.Visible = true;
                }
                string expected = MoveAttempted ? destinationPartition : originPartition;
                var sourceRow = await ReadServer(servers[0], expected, "", "");
                AddRow(grid, servers[0], sourceRow);
                string zoneId = Value(sourceRow, "ZoneId");
                string baseline = Value(sourceRow, "RecordBaseline");
                replicationSourceReady = MoveAttempted && zoneId.Length > 0 && string.Equals(
                    Value(sourceRow, "DNS partition"), expected, StringComparison.OrdinalIgnoreCase);
                for (int offset = 1; offset < servers.Length; offset += 4)
                {
                    var batch = servers.Skip(offset).Take(4).ToArray();
                    var rows = await Task.WhenAll(batch.Select(server => ReadServer(server, expected, zoneId, baseline)));
                    for (int index = 0; index < batch.Length; index++)
                        AddRow(grid, batch[index], rows[index]);
                }
                status.Text = moveError == null
                    ? DnsText.Format("Checked servers: {0} of {1}.", grid.Rows.Count, servers.Length)
                    : DnsText.Format("Move reported an error: {0}. The table shows the current state.", moveError);
            }
            catch (Exception error)
            {
                status.Text = error.Message;
                DnsText.Message(this, error.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                if (MoveAttempted && after.Rows.Count > 1)
                {
                    var activeRow = after.Rows.Cast<DataGridViewRow>().FirstOrDefault(row =>
                        string.Equals(Convert.ToString(row.Cells["Server"].Value), activeServer, StringComparison.OrdinalIgnoreCase));
                    after.CurrentCell = (activeRow ?? after.Rows[1]).Cells["Server"];
                }
                ShowDifferences();
                SetBusy(false);
            }
        }

        private async Task<PSObject> ReadServer(string server, string partition, string zoneId, string baseline)
        {
            try
            {
                var options = new Dictionary<string, string>
                {
                    { "Operation", "Verify" }, { "Peer", server }, { "Name", zoneId },
                    { "ExpectedPartition", partition }, { "ZoneSettings", plan }
                };
                if (MoveAttempted)
                {
                    options.Add("SyncKind", "CompareMoveRecords");
                    if (baseline.Length > 0)
                        options.Add("MoveRecordBaseline", baseline);
                }
                return (await query(options)).Single();
            }
            catch (Exception error)
            {
                var result = new PSObject();
                result.Properties.Add(new PSNoteProperty("Server", server));
                result.Properties.Add(new PSNoteProperty("Move replication", "Not verified"));
                result.Properties.Add(new PSNoteProperty("Details", error.Message));
                return result;
            }
        }

        private void AddRow(DataGridView grid, string server, PSObject result)
        {
            var cells = Columns.Select(column => column == "Server" ? server : DnsText.Get(Value(result, column))).ToArray();
            string unknown = Value(result, "UnattributedMarkers");
            if (unknown.Length > 0)
                cells[5] = (cells[5] + Environment.NewLine + DnsText.Format("Move objects without a confirmed zone: {0}", unknown)).Trim();
            if (grid != after)
            {
                grid.Rows.Add(cells.Cast<object>().ToArray());
                return;
            }
            string compare = Value(result, "Record comparison");
            string replicationResult;
            replicationResults.TryGetValue(server, out replicationResult);
            var values = new object[] { false }.Concat(cells)
                .Concat(new[] { DnsText.Get(compare.Length == 0 ? "Not verified" : compare), replicationResult }).ToArray();
            var row = grid.Rows[grid.Rows.Add(values)];
            row.Tag = result;
            row.Cells["Replicate"].ReadOnly = Value(result, "CanReplicate") != "True";
            if (row.Cells["Replicate"].ReadOnly)
                row.Cells["Replicate"].ToolTipText = DnsText.Get("AD replication is unavailable for this server.");
        }

        private void ShowDifferences()
        {
            differences.Rows.Clear();
            var selected = after.CurrentRow;
            var result = selected == null ? null : selected.Tag as PSObject;
            if (result == null)
            {
                comparisonStatus.Text = DnsText.Get("Select an NS to see record differences.");
                return;
            }
            string error = Value(result, "RecordError");
            string state = Value(result, "Record comparison");
            comparisonStatus.Text = string.Join(" · ", new[] { Value(result, "Server"),
                DnsText.Get(state.Length == 0 ? "Not verified" : state), error }.Where(part => part.Length > 0));
            foreach (var record in RecordDifferences(result))
            {
                differences.Rows.Add(DifferenceColumns.Select(column => (object)(column == "Status"
                    ? DnsText.Get(Value(record, column)) : Value(record, column))).ToArray());
            }
        }

        private static IEnumerable<PSObject> RecordDifferences(PSObject result)
        {
            var property = result == null ? null : result.Properties["RecordDifferences"];
            var records = property == null ? null : property.Value as IEnumerable;
            return records == null ? Enumerable.Empty<PSObject>() : records.Cast<object>().Select(PSObject.AsPSObject);
        }

        private IEnumerable<string> RepairTargets()
        {
            foreach (DataGridViewRow row in after.Rows)
            {
                var result = row.Tag as PSObject;
                if (result == null || Value(result, "CanRepair") != "True")
                    continue;
                if (RecordDifferences(result).Any(record =>
                {
                    string status = Value(record, "Status");
                    return Value(record, "Name").Length > 0 &&
                        (status == "Missing on NS" || status == "TTL differs" || status == "Data differs");
                }))
                    yield return Value(result, "Server");
            }
        }

        private IEnumerable<string> SelectedServers()
        {
            return after.Rows.Cast<DataGridViewRow>().Where(row => !row.Cells["Replicate"].ReadOnly &&
                Equals(row.Cells["Replicate"].Value, true)).Select(row => Convert.ToString(row.Cells["Server"].Value));
        }

        private void UpdateReplicationButton()
        {
            replicate.Visible = MoveAttempted && tabs.SelectedIndex == 1;
            replicate.Enabled = !busy && replicationSourceReady && SelectedServers().Any();
            fix.Visible = repair != null && MoveAttempted && tabs.SelectedIndex == 1;
            fix.Enabled = fix.Visible && !busy && replicationSourceReady && RepairTargets().Any();
        }

        private async Task ReplicateSelected()
        {
            string[] selected = SelectedServers().ToArray();
            if (busy || !replicationSourceReady || selected.Length == 0 || DnsText.Message(this,
                DnsText.Format("Replicate the entire shared AD partition from {0} to {1}?", servers[0], string.Join(", ", selected)),
                Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            SetBusy(true);
            try
            {
                foreach (string server in selected)
                {
                    status.Text = DnsText.Get("Replicating...") + " " + server;
                    try
                    {
                        await query(new Dictionary<string, string>
                        {
                            { "Operation", "Sync" }, { "Peer", server }, { "ExpectedPartition", destinationPartition },
                            { "ZoneSettings", plan }
                        });
                        replicationResults[server] = DnsText.Get("Completed");
                    }
                    catch (Exception error)
                    {
                        replicationResults[server] = DnsText.Get("Failed") + " · " + DnsText.Get(error.Message);
                    }
                }
            }
            finally { SetBusy(false); }
            await Verify();
        }

        private void SetBusy(bool value)
        {
            busy = value;
            close.Enabled = check.Enabled = !busy;
            after.Enabled = !busy;
            apply.Enabled = !busy && !MoveAttempted && servers != null && servers.Length > 0 && before.Rows.Count == servers.Length;
            UpdateReplicationButton();
        }

        private void AddTab(string title, Control grid)
        {
            var tab = new TabPage(DnsText.Get(title));
            tab.Controls.Add(grid);
            tabs.TabPages.Add(tab);
        }

        private static DataGridView CreateGrid(string[] columns = null)
        {
            var grid = new DataGridView
            {
                Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, RowHeadersVisible = false,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = false,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
                AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.DisplayedCells
            };
            foreach (string column in columns ?? Columns)
                grid.Columns.Add(column, DnsText.Get(column));
            if (columns == null)
                grid.Columns["Details"].FillWeight = 240;
            else
            {
                grid.Columns["Type"].AutoSizeMode = DataGridViewAutoSizeColumnMode.AllCells;
                grid.Columns["Source data"].FillWeight = grid.Columns["NS data"].FillWeight = 175;
            }
            grid.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
            return grid;
        }

        private static string Value(PSObject row, string name)
        {
            var property = row.Properties[name];
            return property == null ? "" : Convert.ToString(property.Value);
        }

        private static string[] Values(PSObject row, string name)
        {
            var property = row.Properties[name];
            var values = property == null ? null : property.Value as IEnumerable;
            return values == null ? new string[0] : values.Cast<object>().Select(Convert.ToString).ToArray();
        }
    }
}
