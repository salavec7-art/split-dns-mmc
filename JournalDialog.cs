using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace SplitDns
{
    // Change journal of this computer: what the snap-in changed, when, by whom and with what result. Record changes can be
    // checked on every name server of the zone, rolled back, or copied as PowerShell.
    internal sealed class JournalDialog : Form
    {
        private static readonly string[] Columns = { "Time", "User", "Server", "Zone", "Operation", "RecordType", "Name", "Result" };
        private readonly Func<Task<IList<PSObject>>> read;
        private readonly Func<string, string, string, Task<IList<PSObject>>> run;
        private readonly DataGridView entries = new DataGridView
        {
            Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false, RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill
        };
        private readonly TextBox details = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, Font = new Font(FontFamily.GenericMonospace, 9f) };
        private readonly TextBox filter = new TextBox { Width = 260 };
        private readonly Label status = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true };
        private readonly Button check = new Button { Text = DnsText.Get("Check on name servers"), AutoSize = true };
        private readonly Button rollback = new Button { Text = DnsText.Get("Roll back..."), AutoSize = true };
        private readonly Button copyScript = new Button { Text = DnsText.Get("Copy undo script"), AutoSize = true };
        private readonly Button refresh = new Button { Text = DnsText.Get("Refresh"), AutoSize = true };
        private readonly Button folder = new Button { Text = DnsText.Get("Open folder"), AutoSize = true };
        private IList<PSObject> all = new List<PSObject>();
        private bool busy;

        internal bool Changed { get; private set; }

        internal JournalDialog(string server, Func<Task<IList<PSObject>>> read, Func<string, string, string, Task<IList<PSObject>>> run)
        {
            this.read = read;
            this.run = run;
            Text = DnsText.Get("Change journal") + " - " + Environment.MachineName;
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            MinimizeBox = false;
            Size = new Size(1150, 720);
            MinimumSize = new Size(760, 480);
            foreach (string column in Columns)
                entries.Columns.Add(column, DnsText.Get(column == "RecordType" ? "Type" : column));
            entries.Columns["Time"].FillWeight = 110;
            var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(0, 0, 0, 6) };
            top.Controls.Add(new Label { Text = DnsText.Get("Filter"), AutoSize = true, Margin = new Padding(0, 7, 6, 0) });
            top.Controls.Add(filter);
            top.Controls.AddRange(new Control[] { check, rollback, copyScript, refresh, folder });
            var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal };
            split.Panel1.Controls.Add(entries);
            split.Panel2.Controls.Add(details);
            var footer = new Panel { Dock = DockStyle.Bottom, Height = 44 };
            var close = new Button { Text = DnsText.Get("Close"), AutoSize = true, DialogResult = DialogResult.Cancel, Dock = DockStyle.Right };
            footer.Controls.Add(status);
            footer.Controls.Add(close);
            Controls.Add(split);
            Controls.Add(top);
            Controls.Add(footer);
            CancelButton = close;
            DnsTheme.Dialog(this, null, "diagnostics");
            DnsTheme.Grid(entries);
            DnsTheme.RememberLayout(this, "Journal", split);
            entries.SelectionChanged += (sender, args) => ShowDetails();
            entries.CellFormatting += (sender, args) =>
            {
                if (args.RowIndex >= 0 && entries.Columns[args.ColumnIndex].Name == "Result" && Equals(args.Value, DnsText.Get("Error")))
                    args.CellStyle.ForeColor = Color.FromArgb(176, 0, 32);
            };
            filter.TextChanged += (sender, args) => Fill();
            refresh.Click += async (sender, args) => await Reload();
            check.Click += async (sender, args) => await Check();
            rollback.Click += async (sender, args) => await RollBack();
            copyScript.Click += async (sender, args) => await CopyScript();
            folder.Click += (sender, args) =>
            {
                string path = Environment.GetEnvironmentVariable("SPLITDNS_JOURNAL") ??
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SplitDns", "journal");
                if (Directory.Exists(path))
                    Process.Start("explorer.exe", "\"" + path + "\"");
            };
            FormClosing += (sender, args) => args.Cancel = busy;
            Shown += async (sender, args) => await Reload();
            UpdateActions();
        }

        private PSObject Selected()
        {
            return entries.SelectedRows.Count == 1 ? entries.SelectedRows[0].Tag as PSObject : null;
        }

        private void UpdateActions()
        {
            var row = Selected();
            bool records = row != null && Field(row, "Page") == "Records" && Field(row, "Result") == "OK";
            check.Enabled = !busy && records;
            copyScript.Enabled = !busy && records;
            rollback.Enabled = !busy && row != null && Field(row, "CanRollBack") == "True";
            refresh.Enabled = !busy;
        }

        private void SetBusy(bool value, string message)
        {
            busy = value;
            UseWaitCursor = value;
            if (message != null)
                status.Text = message;
            UpdateActions();
        }

        private async Task Reload()
        {
            SetBusy(true, DnsText.Get("Loading..."));
            try
            {
                all = (await read()).Where(row => Field(row, "Kind") == "Entry").ToList();
                Fill();
                SetBusy(false, DnsText.Format("Journal entries: {0}", all.Count));
            }
            catch (Exception error)
            {
                SetBusy(false, DnsText.Report(error.Message));
            }
        }

        private void Fill()
        {
            string text = filter.Text.Trim();
            entries.Rows.Clear();
            foreach (var row in all)
            {
                if (text.Length > 0 && !Columns.Concat(new[] { "Before", "After", "Parameters" }).Any(column =>
                    Field(row, column).IndexOf(text, StringComparison.OrdinalIgnoreCase) >= 0))
                    continue;
                int index = entries.Rows.Add(Columns.Select(column => (object)Cell(row, column)).ToArray());
                entries.Rows[index].Tag = row;
            }
            ShowDetails();
        }

        private static string Cell(PSObject row, string column)
        {
            string value = Field(row, column);
            if (column == "Operation")
                return Field(row, "RollbackOf").Length > 0 ? DnsText.Get("Rollback") : DnsText.Get(value);
            if (column == "Result")
                return DnsText.Get(value == "OK" ? "Done" : "Error");
            if (column == "Zone" && Field(row, "Scope").Length > 0 && Field(row, "Scope") != value)
                return value + " / " + Field(row, "Scope");
            return value;
        }

        private void ShowDetails()
        {
            var row = Selected();
            UpdateActions();
            if (row == null)
            {
                details.Text = "";
                return;
            }
            var text = new StringBuilder();
            text.AppendLine(DnsText.Get("Page") + ": " + Field(row, "Page") + "    Id: " + Field(row, "Id"));
            if (Field(row, "RollbackOf").Length > 0)
                text.AppendLine(DnsText.Get("Rolls back") + ": " + Field(row, "RollbackOf"));
            if (Field(row, "Error").Length > 0)
                text.AppendLine(DnsText.Get("Error") + ": " + Field(row, "Error"));
            if (Field(row, "RecordsUnknown").Length > 0)
                text.AppendLine(DnsText.Report(Field(row, "RecordsUnknown")));
            if (Field(row, "Parameters").Length > 0)
            {
                text.AppendLine();
                text.AppendLine(DnsText.Get("Parameters") + ":");
                foreach (string line in Field(row, "Parameters").Split('\n'))
                    text.AppendLine("  " + line);
            }
            if (Field(row, "Page") == "Records")
            {
                text.AppendLine();
                text.AppendLine(DnsText.Get("Before") + ":");
                foreach (string line in Field(row, "Before").Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    text.AppendLine("  " + line);
                text.AppendLine(DnsText.Get("After") + ":");
                foreach (string line in Field(row, "After").Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    text.AppendLine("  " + line);
            }
            details.Text = text.ToString().Replace("\r\n", "\n").Replace("\n", Environment.NewLine);
        }

        private async Task Check()
        {
            var row = Selected();
            if (row == null || busy)
                return;
            SetBusy(true, DnsText.Get("Asking the name servers of the zone..."));
            try
            {
                var answers = await run("Verify", Field(row, "Id"), "");
                var text = new StringBuilder();
                foreach (var answer in answers)
                    text.AppendLine(string.Format("{0} ({1}) {2}: {3}   [{4}]", Field(answer, "Server"), Field(answer, "Address"), Field(answer, "Type"),
                        DnsText.Get(Field(answer, "Result")), Field(answer, "Answer")));
                SetBusy(false, "");
                DnsText.Message(this, text.Length > 0 ? text.ToString() : DnsText.Get("The zone has no name servers to ask."), DnsText.Get("Check on name servers"),
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception error)
            {
                SetBusy(false, DnsText.Report(error.Message));
                DnsText.Message(this, DnsText.Report(error.Message), Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private async Task RollBack()
        {
            var row = Selected();
            if (row == null || busy)
                return;
            SetBusy(true, DnsText.Get("Checking..."));
            IList<PSObject> plan;
            try { plan = await run("Preview", Field(row, "Id"), ""); }
            catch (Exception error)
            {
                SetBusy(false, DnsText.Report(error.Message));
                DnsText.Message(this, DnsText.Report(error.Message), DnsText.Get("Roll back..."), MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            SetBusy(false, "");
            var step = plan.FirstOrDefault();
            var question = new StringBuilder();
            question.AppendLine(DnsText.Format("Roll back the change of {0} in {1} ({2}, {3})?", Field(row, "Name"), Field(row, "Zone"), Field(row, "Time"), Field(row, "User")));
            question.AppendLine();
            if (Field(step, "Remove").Length > 0)
            {
                question.AppendLine(DnsText.Get("Remove") + ":");
                question.AppendLine("  " + Field(step, "Remove").Replace("\n", Environment.NewLine + "  "));
            }
            if (Field(step, "Add").Length > 0)
            {
                question.AppendLine(DnsText.Get("Add") + ":");
                question.AppendLine("  " + Field(step, "Add").Replace("\n", Environment.NewLine + "  "));
            }
            if (DnsText.Message(this, question.ToString(), DnsText.Get("Roll back..."), MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            SetBusy(true, DnsText.Get("Applying..."));
            try
            {
                await run("Apply", Field(row, "Id"), "");
                Changed = true;
                SetBusy(false, DnsText.Get("Rolled back"));
            }
            catch (Exception error)
            {
                SetBusy(false, DnsText.Report(error.Message));
                DnsText.Message(this, DnsText.Report(error.Message), DnsText.Get("Roll back..."), MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            await Reload();
        }

        private async Task CopyScript()
        {
            var row = Selected();
            if (row == null || busy)
                return;
            try
            {
                var script = (await run("Export", Field(row, "Id"), "Undo")).FirstOrDefault();
                if (Field(script, "Script").Length > 0)
                {
                    Clipboard.SetText(Field(script, "Script"));
                    status.Text = DnsText.Get("The undo script is copied to the clipboard.");
                }
            }
            catch (Exception error)
            {
                DnsText.Message(this, DnsText.Report(error.Message), Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        internal static string Field(PSObject row, string name)
        {
            if (row == null || row.Properties[name] == null || row.Properties[name].Value == null)
                return "";
            return Convert.ToString(row.Properties[name].Value, System.Globalization.CultureInfo.InvariantCulture);
        }
    }
}
