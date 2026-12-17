using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Management.Automation;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace SplitDns
{
    internal sealed class AdBatchDialog : Form
    {
        internal bool Attempted { get; private set; }

        internal AdBatchDialog(string source, string zone, string[] servers, string selected,
            Func<string, Task> replicate, Func<string, Task<IList<PSObject>>> compare, Func<IWin32Window, string[], Task> repair)
        {
            Text = DnsText.Get("Replicate AD to selected NS...");
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            ClientSize = new Size(940, 545);
            MinimumSize = new Size(720, 400);
            Padding = new Padding(12);
            var header = new Label { Dock = DockStyle.Top, Height = 38, Text = source + " · " + zone, Font = DnsTheme.Heading };
            var targets = new CheckedListBox { Dock = DockStyle.Left, Width = 230, CheckOnClick = true };
            foreach (string server in servers)
                targets.Items.Add(server, string.Equals(server, selected, StringComparison.OrdinalIgnoreCase));
            var grid = new DataGridView
            {
                Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, RowHeadersVisible = false,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, SelectionMode = DataGridViewSelectionMode.FullRowSelect,
                MultiSelect = false
            };
            foreach (string column in new[] { "Server", "Replication", "Resolved differences", "Remaining differences" })
                grid.Columns.Add(column, DnsText.Get(column));
            var details = new TextBox { Dock = DockStyle.Bottom, Height = 212, ReadOnly = true, Multiline = true, ScrollBars = ScrollBars.Vertical };
            grid.SelectionChanged += (sender, args) => details.Text = grid.CurrentRow == null ? "" : grid.CurrentRow.Tag as string ?? "";
            var report = new Panel { Dock = DockStyle.Fill, Padding = new Padding(8, 0, 0, 0) };
            report.Controls.Add(grid);
            report.Controls.Add(details);
            var footer = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 44, FlowDirection = FlowDirection.RightToLeft };
            var apply = new Button { Text = DnsText.Get("Replicate selected"), AutoSize = true };
            var fix = new Button { Text = DnsText.Get("Fix remaining differences..."), AutoSize = true, Enabled = false };
            var close = new Button { Text = DnsText.Get("Close"), AutoSize = true, DialogResult = DialogResult.Cancel };
            footer.Controls.AddRange(new Control[] { close, fix, apply });
            Controls.Add(report);
            Controls.Add(targets);
            Controls.Add(footer);
            Controls.Add(header);
            CancelButton = close;
            DnsTheme.Dialog(this, apply, "server");
            bool busy = false;
            var results = new Dictionary<string, Comparison>(StringComparer.OrdinalIgnoreCase);
            FormClosing += (sender, args) => args.Cancel = busy;
            fix.Click += async (sender, args) =>
            {
                var unresolved = results.Where(pair => pair.Value.After != null && pair.Value.After.Length > 0)
                    .Select(pair => pair.Key).ToArray();
                if (busy || unresolved.Length == 0)
                    return;
                busy = true;
                close.Enabled = fix.Enabled = false;
                try
                {
                    await repair(this, unresolved);
                    foreach (string server in unresolved)
                    {
                        var result = results[server];
                        try { result.After = Differences(await compare(server)); result.ComparisonError = null; }
                        catch (Exception error) { result.After = null; result.ComparisonError = DnsText.Report(error.Message); }
                        Render(result);
                    }
                }
                catch (Exception error)
                {
                    DnsText.Message(this, error.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                finally
                {
                    busy = false;
                    close.Enabled = true;
                    fix.Enabled = results.Values.Any(result => result.After != null && result.After.Length > 0);
                    details.Text = grid.CurrentRow == null ? "" : grid.CurrentRow.Tag as string ?? "";
                }
            };
            apply.Click += async (sender, args) =>
            {
                var chosen = targets.CheckedItems.Cast<string>().ToArray();
                if (busy || chosen.Length == 0 || DnsText.Message(this,
                    DnsText.Format("Replicate the entire shared AD partition from {0} to {1}?", source, string.Join(", ", chosen)),
                    Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    return;
                busy = Attempted = true;
                targets.Enabled = apply.Enabled = close.Enabled = false;
                grid.Rows.Clear();
                try
                {
                    foreach (string server in chosen)
                    {
                        var row = grid.Rows[grid.Rows.Add(server, DnsText.Get("Checking..."))];
                        string[] before = null;
                        string beforeError = null;
                        string replicationError = null;
                        try { before = Differences(await compare(server)); }
                        catch (Exception error) { beforeError = DnsText.Get("Initial comparison failed:") + " " + DnsText.Report(error.Message); }
                        try
                        {
                            row.Cells[1].Value = DnsText.Get("Replicating...");
                            await replicate(server);
                            row.Cells[1].Value = DnsText.Get("Completed");
                        }
                        catch (Exception error)
                        {
                            replicationError = DnsText.Report(error.Message);
                            row.Cells[1].Value = DnsText.Get("Failed");
                        }

                        string[] after = null;
                        string comparisonError = null;
                        for (int attempt = 0; attempt < (replicationError == null ? 3 : 1); attempt++)
                        {
                            if (attempt > 0)
                                await Task.Delay(2000);
                            try
                            {
                                after = Differences(await compare(server));
                                comparisonError = null;
                                if (after.Length == 0)
                                    break;
                            }
                            catch (Exception error) { after = null; comparisonError = DnsText.Report(error.Message); }
                        }
                        var result = new Comparison
                        {
                            Row = row, Before = before, After = after, BeforeError = beforeError,
                            ReplicationError = replicationError, ComparisonError = comparisonError
                        };
                        results.Add(server, result);
                        Render(result);
                        if (grid.CurrentRow == row)
                            details.Text = (string)row.Tag;
                    }
                }
                finally
                {
                    busy = false;
                    close.Enabled = true;
                    fix.Enabled = results.Values.Any(result => result.After != null && result.After.Length > 0);
                }
            };
        }

        private sealed class Comparison
        {
            public DataGridViewRow Row;
            public string[] Before, After;
            public string BeforeError, ReplicationError, ComparisonError;
        }

        private static void Render(Comparison result)
        {
            string[] resolved = result.Before == null || result.After == null ? null :
                result.Before.Except(result.After, StringComparer.Ordinal).ToArray();
            result.Row.Cells[2].Value = resolved == null ? DnsText.Get("Not verified") : resolved.Length.ToString();
            result.Row.Cells[3].Value = result.After == null ? DnsText.Get("Not verified") : result.After.Length.ToString();
            result.Row.Tag = string.Join(Environment.NewLine, new[] { result.BeforeError, result.ReplicationError, result.ComparisonError,
                DnsText.Get("Resolved differences") + ":",
                resolved == null ? DnsText.Get("Not verified") : string.Join(Environment.NewLine, resolved),
                DnsText.Get("Remaining differences") + ":",
                result.After == null ? DnsText.Get("Not verified") : string.Join(Environment.NewLine, result.After)
            }.Where(line => !string.IsNullOrEmpty(line)));
        }

        private static string[] Differences(IList<PSObject> rows)
        {
            Func<PSObject, string, string> value = (row, key) => Convert.ToString(row.Properties[key].Value);
            return rows.Where(row => value(row, "Status") != "Match").Select(row => string.Join(" · ",
                new[] { value(row, "Scope"), value(row, "Name"), value(row, "Type"), DnsText.Get(value(row, "Status")),
                    DnsText.Format("Source: {0} {1}", value(row, "Source data"), value(row, "Source TTL")),
                    DnsText.Format("NS: {0} {1}", value(row, "NS data"), value(row, "NS TTL")) }
                    .Where(part => part.Length > 0))).Distinct(StringComparer.Ordinal).ToArray();
        }
    }
}
