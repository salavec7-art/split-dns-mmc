using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace SplitDns
{
    internal sealed class DcCleanupDialog : Form
    {
        private static readonly string[] DnsColumns = { "Zone", "Scope", "Type", "Name", "Current", "Action", "Details" };
        private static readonly string[] AdColumns = { "Area", "Type", "Name", "Current", "Action", "Details" };
        // AD mode: leftovers of removed DCs and unfinished zone moves in AD (DnsAdMetadata.ps1), not DNS records of one DC.
        private readonly bool adMode;
        private readonly string[] Columns;
        private readonly string server;
        private readonly Func<string, string, string, Task<IList<PSObject>>> query;
        private readonly DataGridView grid = new DataGridView
        {
            Dock = DockStyle.Fill, AllowUserToAddRows = false, AllowUserToDeleteRows = false, RowHeadersVisible = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.DisplayedCells
        };
        private readonly TextBox controller = new TextBox { Width = 230 };
        private readonly TextBox addresses = new TextBox { Width = 210 };
        private readonly TextBox guid = new TextBox { Width = 245 };
        private readonly TextBox directory = new TextBox { Width = 245 };
        private readonly Label status = new Label { Dock = DockStyle.Bottom, Height = 42, AutoEllipsis = true };
        private readonly Button scan = new Button { Text = DnsText.Get("Preview"), AutoSize = true };
        private readonly Button apply = new Button { Text = DnsText.Get("Apply selected changes..."), AutoSize = true, Enabled = false };
        private readonly Button openBackup = new Button { Text = DnsText.Get("Open cleanup backup..."), AutoSize = true };
        private readonly Button close = new Button { Text = DnsText.Get("Close"), AutoSize = true, DialogResult = DialogResult.Cancel };
        private readonly FlowLayoutPanel inputs = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink };
        private readonly JavaScriptSerializer serializer = new JavaScriptSerializer();
        private string restoreFile;
        private string restoreToken;
        private bool busy;
        private bool previewReady;

        internal DcCleanupDialog(string server, Func<string, string, string, Task<IList<PSObject>>> query, bool adLeftovers = false)
        {
            this.server = server;
            this.query = query;
            adMode = adLeftovers;
            Columns = adMode ? AdColumns : DnsColumns;
            Text = DnsText.Get(adMode ? "AD leftovers cleanup" : "Retired DC cleanup") + " · " + server;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(1130, 650);
            MinimumSize = new Size(820, 460);
            Padding = new Padding(12);
            if (!adMode)
            {
                AddInput("DC name", controller);
                AddInput("Controller IP addresses (optional)", addresses);
                AddInput("Controller GUID (optional)", guid);
            }
            AddInput(adMode ? "AD server (optional)" : "AD inventory server (optional)", directory);
            grid.Columns.Add(new DataGridViewCheckBoxColumn { Name = "Choose", HeaderText = "☐", Width = 36,
                AutoSizeMode = DataGridViewAutoSizeColumnMode.None, SortMode = DataGridViewColumnSortMode.NotSortable,
                ToolTipText = DnsText.Get("Select all") });
            foreach (string column in Columns)
                grid.Columns.Add(new DataGridViewTextBoxColumn { Name = column, HeaderText = DnsText.Get(column), ReadOnly = true });
            grid.Columns["Current"].FillWeight = 160;
            if (adMode)
                grid.Columns["Name"].FillWeight = 260;
            else
                grid.Columns["Type"].AutoSizeMode = DataGridViewAutoSizeColumnMode.AllCells;
            grid.Columns["Details"].FillWeight = 240;
            var footer = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 42, FlowDirection = FlowDirection.RightToLeft };
            footer.Controls.AddRange(new Control[] { close, apply, scan, openBackup });
            Controls.Add(grid);
            Controls.Add(status);
            Controls.Add(footer);
            Controls.Add(inputs);
            CancelButton = close;
            DnsTheme.Dialog(this, scan, "diagnostics");
            DnsTheme.RememberLayout(this, adMode ? "AdCleanup" : "DcCleanup");
            grid.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
            status.Text = DnsText.Get(adMode
                ? "Preview reads AD. Nothing is changed during preview. Deleted objects can be restored from the AD Recycle Bin with the backup file."
                : "Preview searches the connected server. No DNS changes are made during preview.");
            FormClosing += (sender, args) => args.Cancel = busy;
            foreach (var field in new[] { controller, addresses, guid, directory })
                field.TextChanged += (sender, args) =>
                {
                    previewReady = false;
                    apply.Enabled = false;
                };
            grid.CurrentCellDirtyStateChanged += (sender, args) =>
            {
                if (grid.IsCurrentCellDirty && grid.CurrentCell is DataGridViewCheckBoxCell)
                    grid.CommitEdit(DataGridViewDataErrorContexts.Commit);
            };
            grid.CellValueChanged += (sender, args) => UpdateActions();
            grid.ColumnHeaderMouseClick += (sender, args) =>
            {
                if (busy || args.ColumnIndex != grid.Columns["Choose"].Index) return;
                var cells = grid.Rows.Cast<DataGridViewRow>().Select(row => row.Cells["Choose"]).Where(cell => !cell.ReadOnly).ToArray();
                bool select = cells.Any(cell => !Equals(cell.Value, true));
                foreach (var cell in cells) cell.Value = select;
            };
            scan.Click += async (sender, args) => await Preview();
            openBackup.Click += async (sender, args) =>
            {
                using (var file = new OpenFileDialog { Filter = BackupFilter() })
                {
                    if (file.ShowDialog(this) != DialogResult.OK)
                        return;
                    restoreFile = file.FileName;
                }
                inputs.Visible = false;
                apply.Text = DnsText.Get("Restore selected changes...");
                await Preview();
            };
            apply.Click += async (sender, args) => await Apply();
        }

        private void AddInput(string text, TextBox input)
        {
            var column = new FlowLayoutPanel { AutoSize = true, WrapContents = false, FlowDirection = FlowDirection.TopDown };
            column.Controls.AddRange(new Control[] { new Label { Text = DnsText.Get(text), AutoSize = true }, input });
            inputs.Controls.Add(column);
        }

        private string BackupExtension { get { return adMode ? "sdns-adcleanup.xml" : "sdns-cleanup.xml"; } }

        private string BackupFilter()
        {
            return DnsText.Get(adMode ? "AD cleanup backup" : "DC cleanup backup") + " (*." + BackupExtension + ")|*." + BackupExtension;
        }

        private string Request(string path, IEnumerable<string> ids)
        {
            return serializer.Serialize(new
            {
                Controller = controller.Text.Trim(), Addresses = addresses.Text.Trim(), Guid = guid.Text.Trim(),
                Directory = directory.Text.Trim(), Backup = path, Restore = restoreFile != null, Ids = ids.ToArray()
            });
        }

        private async Task Preview()
        {
            if (busy)
                return;
            if (!adMode && restoreFile == null && controller.Text.Trim().Length == 0)
            {
                status.Text = DnsText.Get("Enter the DNS name of the retired domain controller.");
                return;
            }
            previewReady = false;
            SetBusy(true);
            status.Text = DnsText.Get("Loading...");
            grid.Rows.Clear();
            try
            {
                var rows = await query("Preview", Request(restoreFile, new string[0]), "");
                if (restoreFile != null)
                {
                    restoreToken = Field(rows.FirstOrDefault(), "Token");
                    rows = rows.Skip(1).ToList();
                }
                ShowRows(rows);
                previewReady = true;
                status.Text = restoreFile == null
                    ? DnsText.Format("Items: {0}", rows.Count)
                    : DnsText.Format("Restore from {0} · items: {1}", restoreFile, rows.Count);
            }
            catch (Exception error) { status.Text = DnsText.Get(error.Message); }
            finally { SetBusy(false); }
        }

        private async Task Apply()
        {
            if (busy || !previewReady || !grid.EndEdit())
                return;
            string[] ids = SelectedIds().ToArray();
            if (ids.Length == 0)
                return;
            string path = restoreFile;
            if (path == null)
            {
                using (var file = new SaveFileDialog
                {
                    Filter = BackupFilter(), DefaultExt = BackupExtension, OverwritePrompt = false,
                    FileName = (adMode ? "ad-cleanup-" : "dc-cleanup-") + DateTime.Now.ToString("yyyyMMdd-HHmmss") + "." + BackupExtension
                })
                {
                    if (file.ShowDialog(this) != DialogResult.OK)
                        return;
                    path = file.FileName;
                }
                if (File.Exists(path))
                {
                    status.Text = DnsText.Get("Choose a new file. Existing cleanup backups are preserved.");
                    return;
                }
            }
            string confirmation = restoreFile == null
                ? DnsText.Format("Apply {0} selected cleanup changes on {1}? The backup will be saved to {2}.", ids.Length, server, path)
                : DnsText.Format("Restore {0} selected groups from the backup on {1}?", ids.Length, server);
            if (DnsText.Message(this, confirmation, Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            previewReady = false;
            SetBusy(true);
            status.Text = DnsText.Get("Applying changes...");
            try
            {
                var rows = await query("Apply", Request(path, ids), restoreToken ?? "");
                grid.Rows.Clear();
                ShowRows(rows);
                status.Text = restoreFile == null ? DnsText.Format("Cleanup results: {0} · backup: {1}", rows.Count, path)
                    : DnsText.Format("Restore results: {0}", rows.Count);
            }
            catch (Exception error)
            {
                status.Text = DnsText.Get(error.Message);
                DnsText.Message(this, error.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally { SetBusy(false); }
        }

        private void ShowRows(IEnumerable<PSObject> rows)
        {
            foreach (var row in rows)
            {
                int index = grid.Rows.Add(new object[] { false }.Concat(Columns.Select(column =>
                    (object)(column == "Action" || column == "Type" || column == "Area" ? DnsText.Get(Field(row, column))
                        : column == "Details" || (adMode && column == "Current") ? DnsText.Report(Field(row, column))
                        : Field(row, column)))).ToArray());
                var gridRow = grid.Rows[index];
                gridRow.Tag = Field(row, "Id");
                gridRow.Cells["Choose"].ReadOnly = string.IsNullOrEmpty(gridRow.Tag as string);
            }
        }

        private IEnumerable<string> SelectedIds()
        {
            return grid.Rows.Cast<DataGridViewRow>().Where(row => !row.Cells["Choose"].ReadOnly &&
                Equals(row.Cells["Choose"].Value, true)).Select(row => (string)row.Tag);
        }

        private void SetBusy(bool value)
        {
            busy = value;
            inputs.Enabled = grid.Enabled = scan.Enabled = openBackup.Enabled = close.Enabled = !busy;
            UpdateActions();
        }

        private void UpdateActions()
        {
            var cells = grid.Rows.Cast<DataGridViewRow>().Select(row => row.Cells["Choose"]).Where(cell => !cell.ReadOnly).ToArray();
            bool some = cells.Any(cell => Equals(cell.Value, true));
            bool all = cells.Length > 0 && cells.All(cell => Equals(cell.Value, true));
            grid.Columns["Choose"].HeaderText = all ? "☑" : some ? "▣" : "☐";
            grid.Columns["Choose"].ToolTipText = DnsText.Get(all ? "Clear selection" : "Select all");
            apply.Enabled = !busy && previewReady && some;
        }

        private static string Field(PSObject row, string name)
        {
            var property = row == null ? null : row.Properties[name];
            return property == null ? "" : Convert.ToString(property.Value);
        }
    }
}
