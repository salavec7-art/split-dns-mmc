using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Management.Automation;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace SplitDns
{
    // Replace wizard: an IP address or a host name replaced everywhere on the server. The preview lists every place; only the
    // ticked ones are changed, each as its own journal entry.
    internal sealed class ReplaceDialog : Form
    {
        private static readonly string[] Columns = { "Place", "Zone", "Scope", "Name", "Type", "Current", "Proposed", "Note" };
        private readonly Func<string, IDictionary<string, object>, Task<IList<PSObject>>> run;
        private readonly ComboBox mode = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 200 };
        private readonly TextBox oldValue = new TextBox { Width = 240 };
        private readonly TextBox newValue = new TextBox { Width = 240 };
        private readonly Button preview = new Button { Text = DnsText.Get("Find"), AutoSize = true };
        private readonly Button apply = new Button { Text = DnsText.Get("Replace selected..."), AutoSize = true, Enabled = false };
        private readonly DataGridView places = new DataGridView
        {
            Dock = DockStyle.Fill, AllowUserToAddRows = false, AllowUserToDeleteRows = false, RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill
        };
        private readonly Label status = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true };
        private string previewed;
        private bool busy;

        internal bool Changed { get; private set; }

        internal ReplaceDialog(string server, Func<string, IDictionary<string, object>, Task<IList<PSObject>>> run)
        {
            this.run = run;
            Text = DnsText.Get("Replace address or name") + " - " + server;
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            MinimizeBox = false;
            Size = new Size(1150, 680);
            MinimumSize = new Size(760, 420);
            mode.Items.AddRange(new object[] { DnsText.Get("IP address"), DnsText.Get("Host name (FQDN)") });
            mode.SelectedIndex = 0;
            var note = new Label
            {
                Dock = DockStyle.Top, Height = 40,
                Text = DnsText.Get("Address: A and AAAA records of all zones and zone scopes, forwarders, conditional forwarders, masters of secondary and stub zones, transfer and NOTIFY lists; PTR records of the old address are shown for review. Name: targets of CNAME, MX, SRV, NS, PTR and DNAME records.")
            };
            var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(0, 0, 0, 6) };
            top.Controls.Add(mode);
            top.Controls.Add(new Label { Text = DnsText.Get("Old"), AutoSize = true, Margin = new Padding(12, 7, 4, 0) });
            top.Controls.Add(oldValue);
            top.Controls.Add(new Label { Text = DnsText.Get("New"), AutoSize = true, Margin = new Padding(12, 7, 4, 0) });
            top.Controls.Add(newValue);
            top.Controls.Add(preview);
            top.Controls.Add(apply);
            places.Columns.Add(new DataGridViewCheckBoxColumn { Name = "Apply", HeaderText = DnsText.Get("Change"), FillWeight = 40 });
            foreach (string column in Columns)
                places.Columns.Add(new DataGridViewTextBoxColumn { Name = column, HeaderText = DnsText.Get(column), ReadOnly = true });
            places.Columns["Note"].FillWeight = 160;
            var footer = new Panel { Dock = DockStyle.Bottom, Height = 44 };
            var close = new Button { Text = DnsText.Get("Close"), AutoSize = true, DialogResult = DialogResult.Cancel, Dock = DockStyle.Right };
            footer.Controls.Add(status);
            footer.Controls.Add(close);
            Controls.Add(places);
            Controls.Add(top);
            Controls.Add(note);
            Controls.Add(footer);
            CancelButton = close;
            AcceptButton = preview;
            DnsTheme.Dialog(this, preview, "records");
            DnsTheme.Grid(places);
            places.ReadOnly = false;
            DnsTheme.RememberLayout(this, "Replace");
            EventHandler stale = (sender, args) => { previewed = null; apply.Enabled = false; };
            mode.SelectedIndexChanged += stale;
            oldValue.TextChanged += stale;
            newValue.TextChanged += stale;
            preview.Click += async (sender, args) => await Preview();
            apply.Click += async (sender, args) => await Apply();
            places.CurrentCellDirtyStateChanged += (sender, args) => { if (places.IsCurrentCellDirty) places.CommitEdit(DataGridViewDataErrorContexts.Commit); };
            FormClosing += (sender, args) => args.Cancel = busy;
        }

        private Dictionary<string, object> Request(IEnumerable<string> selected, bool confirmed)
        {
            return new Dictionary<string, object>
            {
                { "Mode", mode.SelectedIndex == 0 ? "Address" : "Name" }, { "Old", oldValue.Text.Trim() }, { "New", newValue.Text.Trim() },
                { "Selected", (selected ?? new string[0]).ToArray() }, { "Confirmed", confirmed }
            };
        }

        private void SetBusy(bool value, string message)
        {
            busy = value;
            UseWaitCursor = value;
            preview.Enabled = !value;
            apply.Enabled = !value && previewed != null && places.Rows.Count > 0;
            if (message != null)
                status.Text = message;
        }

        private async Task Preview()
        {
            if (busy)
                return;
            SetBusy(true, DnsText.Get("Looking through the zones of the server..."));
            try
            {
                var rows = await run("Preview", Request(null, false));
                places.Rows.Clear();
                foreach (var row in rows.Where(item => Field(item, "Kind") == "Item"))
                {
                    bool applicable = Field(row, "Applicable") == "True";
                    int index = places.Rows.Add(new object[] { applicable }.Concat(Columns.Select(column => (object)Cell(row, column))).ToArray());
                    places.Rows[index].Tag = row;
                    if (!applicable)
                    {
                        places.Rows[index].Cells["Apply"].ReadOnly = true;
                        places.Rows[index].DefaultCellStyle.ForeColor = SystemColors.GrayText;
                    }
                }
                previewed = oldValue.Text.Trim() + "|" + newValue.Text.Trim() + "|" + mode.SelectedIndex;
                SetBusy(false, DnsText.Format("Places found: {0}", places.Rows.Count));
            }
            catch (Exception error)
            {
                previewed = null;
                SetBusy(false, DnsText.Report(error.Message));
                DnsText.Message(this, error.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private async Task Apply()
        {
            if (busy || previewed == null)
                return;
            var chosen = places.Rows.Cast<DataGridViewRow>().Where(row => Equals(row.Cells["Apply"].Value, true)).ToList();
            if (chosen.Count == 0)
            {
                DnsText.Message(this, "Tick the places to change.", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (DnsText.Message(this, DnsText.Format("Replace {0} with {1} in {2} place(s)? Each change is written to the change journal; record changes can be rolled back there.",
                oldValue.Text.Trim(), newValue.Text.Trim(), chosen.Count), Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            SetBusy(true, DnsText.Get("Applying..."));
            try
            {
                var results = await run("Apply", Request(chosen.Select(row => Field((PSObject)row.Tag, "Id")), true));
                Changed = true;
                int failed = 0;
                places.Rows.Clear();
                foreach (var row in results)
                {
                    string result = Field(row, "Result");
                    if (result != "Done")
                        failed++;
                    int index = places.Rows.Add(new object[] { false }.Concat(Columns.Select(column => (object)(column == "Note" ? DnsText.Get(result) : Cell(row, column)))).ToArray());
                    places.Rows[index].Cells["Apply"].ReadOnly = true;
                    places.Rows[index].DefaultCellStyle.ForeColor = result == "Done" ? Color.FromArgb(22, 97, 68) : Color.FromArgb(176, 0, 32);
                }
                previewed = null;
                SetBusy(false, DnsText.Format("Changed: {0} · failed: {1}", results.Count - failed, failed));
            }
            catch (Exception error)
            {
                SetBusy(false, DnsText.Report(error.Message));
                DnsText.Message(this, error.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private static string Cell(PSObject row, string column)
        {
            string value = Field(row, column);
            return column == "Place" || column == "Note" ? DnsText.Get(value) : value;
        }

        internal static string Field(PSObject row, string name)
        {
            if (row == null || row.Properties[name] == null || row.Properties[name].Value == null)
                return "";
            return Convert.ToString(row.Properties[name].Value, System.Globalization.CultureInfo.InvariantCulture);
        }
    }
}
