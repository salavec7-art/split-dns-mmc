using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Management.Automation;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace SplitDns
{
    // Zone transfer policies of one server (server and zone level) and what they mean for the secondaries of the zones.
    // Every change is previewed first: the secondaries that would lose the transfer are listed before it is applied.
    internal sealed class TransferPolicyDialog : Form
    {
        private static readonly string[] PolicyColumns = { "Level", "Name", "ProcessingOrder", "Enabled", "Action", "Condition", "Criteria" };
        private static readonly string[] SecondaryColumns = { "Zone", "Secondary", "Mode", "Result", "Policy" };
        private readonly Func<Task<IList<PSObject>>> read;
        private readonly Func<string, IDictionary<string, object>, Task<IList<PSObject>>> run;
        private readonly string selectedZone;
        private readonly DataGridView policies = NewGrid();
        private readonly DataGridView secondaries = NewGrid();
        private readonly Label status = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true };
        private readonly Button add = new Button { Text = DnsText.Get("Add..."), AutoSize = true };
        private readonly Button edit = new Button { Text = DnsText.Get("Edit..."), AutoSize = true };
        private readonly Button toggle = new Button { Text = DnsText.Get("Disable"), AutoSize = true };
        private readonly Button remove = new Button { Text = DnsText.Get("Remove"), AutoSize = true };
        private readonly Button refresh = new Button { Text = DnsText.Get("Refresh"), AutoSize = true };
        private List<string> zones = new List<string>();
        private List<string> networks = new List<string>();
        private bool busy;

        internal TransferPolicyDialog(string server, string selectedZone, Func<Task<IList<PSObject>>> read,
            Func<string, IDictionary<string, object>, Task<IList<PSObject>>> run)
        {
            this.read = read;
            this.run = run;
            this.selectedZone = selectedZone;
            Text = DnsText.Get("Zone transfer policies") + " - " + server;
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            MinimizeBox = false;
            Size = new Size(1100, 680);
            MinimumSize = new Size(760, 480);
            var title = new Label
            {
                Dock = DockStyle.Top, AutoSize = false, Height = 52, Padding = new Padding(0, 0, 0, 6),
                Text = DnsText.Get("Server-level policies apply to every zone and are checked before the zone-level ones; the first matching policy decides. A policy can refuse a transfer that the transfer list of the zone allows, never the other way round.")
            };
            foreach (string column in PolicyColumns)
                policies.Columns.Add(column, DnsText.Get(column == "ProcessingOrder" ? "Order" : column));
            foreach (string column in SecondaryColumns)
                secondaries.Columns.Add(column, DnsText.Get(column));
            policies.Columns["Criteria"].FillWeight = 260;
            var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal };
            split.Panel1.Controls.Add(policies);
            split.Panel1.Controls.Add(new Label { Dock = DockStyle.Top, Height = 22, Text = DnsText.Get("Policies") });
            split.Panel2.Controls.Add(secondaries);
            split.Panel2.Controls.Add(new Label { Dock = DockStyle.Top, Height = 22, Text = DnsText.Get("Secondaries of the zones: transfer list and NOTIFY list") });
            var actions = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(0, 0, 0, 6) };
            actions.Controls.AddRange(new Control[] { add, edit, toggle, remove, refresh });
            var footer = new Panel { Dock = DockStyle.Bottom, Height = 44 };
            var close = new Button { Text = DnsText.Get("Close"), AutoSize = true, DialogResult = DialogResult.Cancel, Dock = DockStyle.Right };
            footer.Controls.Add(status);
            footer.Controls.Add(close);
            Controls.Add(split);
            Controls.Add(actions);
            Controls.Add(footer);
            Controls.Add(title);
            CancelButton = close;
            DnsTheme.Dialog(this, null, "policies");
            DnsTheme.Grid(policies);
            DnsTheme.Grid(secondaries);
            DnsTheme.Button(remove, destructive: true);
            DnsTheme.RememberLayout(this, "TransferPolicies", split);
            secondaries.CellFormatting += (sender, args) =>
            {
                if (args.RowIndex >= 0 && secondaries.Columns[args.ColumnIndex].Name == "Result")
                {
                    string severity = secondaries.Rows[args.RowIndex].Tag as string;
                    if (severity == "Warning")
                        args.CellStyle.ForeColor = Color.FromArgb(176, 0, 32);
                    else if (severity == "OK")
                        args.CellStyle.ForeColor = Color.FromArgb(22, 97, 68);
                }
            };
            policies.SelectionChanged += (sender, args) => UpdateActions();
            policies.CellDoubleClick += async (sender, args) => { if (args.RowIndex >= 0) await Edit(); };
            add.Click += async (sender, args) => await Add();
            edit.Click += async (sender, args) => await Edit();
            toggle.Click += async (sender, args) =>
            {
                var row = Selected();
                if (row != null)
                    await Change(Field(row, "Enabled") == "True" ? "Disable" : "Enable", Values(row, row));
            };
            remove.Click += async (sender, args) =>
            {
                var row = Selected();
                if (row != null)
                    await Change("Remove", Values(row, row));
            };
            refresh.Click += async (sender, args) => await Reload();
            FormClosing += (sender, args) => args.Cancel = busy;
            Shown += async (sender, args) => await Reload();
            UpdateActions();
        }

        private static DataGridView NewGrid()
        {
            return new DataGridView
            {
                Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false, RowHeadersVisible = false,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill
            };
        }

        private PSObject Selected()
        {
            return policies.SelectedRows.Count == 1 ? policies.SelectedRows[0].Tag as PSObject : null;
        }

        private void UpdateActions()
        {
            var row = Selected();
            add.Enabled = !busy;
            edit.Enabled = remove.Enabled = toggle.Enabled = !busy && row != null;
            toggle.Text = DnsText.Get(row != null && Field(row, "Enabled") != "True" ? "Enable" : "Disable");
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
                var rows = await read();
                policies.Rows.Clear();
                secondaries.Rows.Clear();
                zones = rows.Where(row => Field(row, "Kind") == "Zone").Select(row => Field(row, "Zone")).ToList();
                networks = rows.Where(row => Field(row, "Kind") == "Network").Select(row => Field(row, "Name")).ToList();
                foreach (var row in rows.Where(item => Field(item, "Kind") == "Policy"))
                {
                    int index = policies.Rows.Add(PolicyColumns.Select(column => (object)Cell(row, column)).ToArray());
                    policies.Rows[index].Tag = row;
                    if (Field(row, "Enabled") != "True")
                        policies.Rows[index].DefaultCellStyle.ForeColor = SystemColors.GrayText;
                }
                int warnings = 0;
                foreach (var row in rows.Where(item => Field(item, "Kind") == "Secondary"))
                {
                    int index = secondaries.Rows.Add(SecondaryColumns.Select(column => (object)Cell(row, column)).ToArray());
                    secondaries.Rows[index].Tag = Field(row, "Severity");
                    if (Field(row, "Severity") == "Warning")
                        warnings++;
                }
                SetBusy(false, DnsText.Format("Policies: {0} · secondaries: {1} · losing the transfer: {2}", policies.Rows.Count, secondaries.Rows.Count, warnings));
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
            if (column == "Level" && value == "Server")
                return DnsText.Get("Server (all zones)");
            if (column == "Enabled")
                return DnsText.Get(value == "True" ? "Yes" : "No");
            if (column == "Mode" || column == "Result" || column == "Action")
                return DnsText.Get(value);
            return value;
        }

        // Values of an existing policy for the server: the original name and level identify it.
        private static Dictionary<string, object> Values(PSObject row, PSObject original)
        {
            var values = new Dictionary<string, object>();
            foreach (string name in new[] { "Level", "Name", "Action", "Condition", "ClientSubnet", "ServerInterfaceIP", "TimeOfDay", "InternetProtocol", "TransportProtocol" })
                values[name] = Field(row, name);
            int order;
            int.TryParse(Field(row, "ProcessingOrder"), out order);
            values["ProcessingOrder"] = order;
            values["Enabled"] = Field(row, "Enabled") == "True";
            if (original != null)
            {
                values["Original"] = Field(original, "Name");
                values["OriginalLevel"] = Field(original, "Level");
            }
            return values;
        }

        private async Task Add()
        {
            using (var editor = new TransferPolicyEditor(null, zones, networks, selectedZone))
            {
                if (editor.ShowDialog(this) == DialogResult.OK)
                    await Change("Add", editor.Values);
            }
        }

        private async Task Edit()
        {
            var row = Selected();
            if (row == null || busy)
                return;
            using (var editor = new TransferPolicyEditor(Values(row, null), zones, networks, selectedZone))
            {
                if (editor.ShowDialog(this) != DialogResult.OK)
                    return;
                var values = editor.Values;
                values["Original"] = Field(row, "Name");
                values["OriginalLevel"] = Field(row, "Level");
                await Change("Edit", values);
            }
        }

        // Preview, a confirmation that lists the secondaries whose transfer changes, then the change itself.
        private async Task Change(string operation, Dictionary<string, object> values)
        {
            if (busy)
                return;
            SetBusy(true, DnsText.Get("Checking the secondaries..."));
            IList<PSObject> preview;
            values["Operation"] = operation;
            try { preview = await run("Preview", values); }
            catch (Exception error)
            {
                SetBusy(false, error.Message);
                DnsText.Message(this, error.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            SetBusy(false, "");
            var effects = preview.Where(row => Field(row, "Kind") == "Effect").ToList();
            var summary = preview.FirstOrDefault(row => Field(row, "Kind") == "Preview");
            int blocked;
            int.TryParse(Field(summary, "Blocked"), out blocked);
            var text = new StringBuilder();
            text.AppendLine(DnsText.Format(OperationQuestion(operation), Convert.ToString(values["Name"]),
                Convert.ToString(values["Level"]) == "Server" ? DnsText.Get("Server (all zones)") : Convert.ToString(values["Level"])));
            text.AppendLine();
            if (effects.Count == 0)
                text.AppendLine(DnsText.Get("No secondary of the zones changes its transfer."));
            else
            {
                text.AppendLine(DnsText.Get("Secondaries whose transfer changes:"));
                foreach (var effect in effects.Take(25))
                    text.AppendLine(string.Format("  {0} {1}: {2} -> {3}", Field(effect, "Zone"), Field(effect, "Secondary"),
                        DnsText.Get(Field(effect, "Before")), DnsText.Get(Field(effect, "After"))));
                if (effects.Count > 25)
                    text.AppendLine(DnsText.Format("... and {0} more", effects.Count - 25));
            }
            if (blocked > 0)
            {
                text.AppendLine();
                text.AppendLine(DnsText.Format("{0} secondary(ies) may lose the zone transfer. Their copies expire after the SOA Expire time.", blocked));
            }
            if (DnsText.Message(this, text.ToString(), Text, MessageBoxButtons.YesNo, blocked > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            values["Confirmed"] = true;
            SetBusy(true, DnsText.Get("Applying..."));
            try
            {
                await run(operation, values);
                SetBusy(false, DnsText.Get("Done"));
            }
            catch (Exception error)
            {
                SetBusy(false, error.Message);
                DnsText.Message(this, error.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            await Reload();
        }

        private static string OperationQuestion(string operation)
        {
            switch (operation)
            {
                case "Add": return "Add the transfer policy {0} ({1})?";
                case "Edit": return "Change the transfer policy {0} ({1})?";
                case "Remove": return "Remove the transfer policy {0} ({1})?";
                case "Enable": return "Enable the transfer policy {0} ({1})?";
                default: return "Disable the transfer policy {0} ({1})?";
            }
        }

        internal static string Field(PSObject row, string name)
        {
            if (row == null || row.Properties[name] == null || row.Properties[name].Value == null)
                return "";
            return Convert.ToString(row.Properties[name].Value, System.Globalization.CultureInfo.InvariantCulture);
        }
    }

    // One zone transfer policy: level, action, condition, order and criteria in the cmdlet syntax (EQ,value1,value2;NE,value3).
    internal sealed class TransferPolicyEditor : Form
    {
        private readonly ComboBox level = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 360 };
        private readonly TextBox name = new TextBox { Width = 360 };
        private readonly ComboBox action = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 360 };
        private readonly ComboBox condition = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 360 };
        private readonly NumericUpDown order = new NumericUpDown { Minimum = 0, Maximum = 10000, Width = 80 };
        private readonly CheckBox enabled = new CheckBox { Text = DnsText.Get("Enabled"), AutoSize = true, Checked = true };
        private readonly TextBox subnet = new TextBox { Width = 360 };
        private readonly TextBox serverIp = new TextBox { Width = 360 };
        private readonly TextBox time = new TextBox { Width = 360 };
        private readonly ComboBox protocol = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 360 };
        private readonly ComboBox transport = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 360 };
        private static readonly string[] Actions = { "DENY", "IGNORE", "ALLOW" };
        private readonly List<string> levels = new List<string>();

        internal Dictionary<string, object> Values { get; private set; }

        internal TransferPolicyEditor(IDictionary<string, object> current, IList<string> zones, IList<string> networks, string selectedZone)
        {
            Text = DnsText.Get(current == null ? "Add zone transfer policy" : "Edit zone transfer policy");
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(14);
            levels.Add("Server");
            levels.AddRange(zones);
            level.Items.Add(DnsText.Get("Server (all zones)"));
            foreach (string zone in zones)
                level.Items.Add(zone);
            action.Items.AddRange(Actions.Select(item => (object)DnsText.Get(item)).ToArray());
            condition.Items.AddRange(new object[] { "AND", "OR" });
            protocol.Items.AddRange(new object[] { "", "EQ,IPv4", "EQ,IPv6" });
            transport.Items.AddRange(new object[] { "", "EQ,TCP", "EQ,UDP" });
            string currentLevel = current != null ? Convert.ToString(current["Level"]) : (zones.Contains(selectedZone ?? "") ? selectedZone : "Server");
            level.SelectedIndex = Math.Max(0, levels.IndexOf(currentLevel));
            action.SelectedIndex = Math.Max(0, Array.IndexOf(Actions, current != null ? Convert.ToString(current["Action"]) : "DENY"));
            condition.SelectedIndex = current != null && Convert.ToString(current["Condition"]) == "OR" ? 1 : 0;
            if (current != null)
            {
                name.Text = Convert.ToString(current["Name"]);
                order.Value = Math.Min(order.Maximum, Convert.ToInt32(current["ProcessingOrder"]));
                enabled.Checked = (bool)current["Enabled"];
                subnet.Text = Convert.ToString(current["ClientSubnet"]);
                serverIp.Text = Convert.ToString(current["ServerInterfaceIP"]);
                time.Text = Convert.ToString(current["TimeOfDay"]);
                protocol.SelectedItem = Convert.ToString(current["InternetProtocol"]);
                transport.SelectedItem = Convert.ToString(current["TransportProtocol"]);
            }
            if (protocol.SelectedIndex < 0)
                protocol.SelectedIndex = 0;
            if (transport.SelectedIndex < 0)
                transport.SelectedIndex = 0;
            var note = new Label
            {
                AutoSize = true, MaximumSize = new Size(560, 0), Margin = new Padding(0, 0, 0, 8),
                Text = DnsText.Get("Criteria use the syntax of the DNS server: EQ,value1,value2;NE,value3. Client subnets are the named networks of the server") +
                    (networks.Count > 0 ? ": " + string.Join(", ", networks.Take(30)) : ".") + " " +
                    DnsText.Get("Times are in steps of 15 minutes, for example EQ,22:00-23:45 or two ranges EQ,06:00-08:00,22:00-23:45. Order 0 puts the policy last.")
            };
            var table = new TableLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 2 };
            Row(table, "Applies to", level);
            Row(table, "Name", name);
            Row(table, "Action", action);
            Row(table, "Condition", condition);
            Row(table, "Order", order);
            Row(table, "", enabled);
            Row(table, "Client subnet", subnet);
            Row(table, "Server interface IP", serverIp);
            Row(table, "Time of day", time);
            Row(table, "Internet protocol", protocol);
            Row(table, "Transport protocol", transport);
            var cancel = new Button { Text = DnsText.Get("Cancel"), AutoSize = true, DialogResult = DialogResult.Cancel };
            var ok = new Button { Text = DnsText.Get("Check..."), AutoSize = true };
            Controls.Add(DnsSecPasswordDialog.Stack(note, table, DnsSecPasswordDialog.Buttons(ok, cancel)));
            AcceptButton = ok;
            CancelButton = cancel;
            DnsTheme.Dialog(this, ok, "policies");
            ok.Click += (sender, args) =>
            {
                if (name.Text.Trim().Length == 0 || (subnet.Text.Trim() + serverIp.Text.Trim() + time.Text.Trim() + protocol.Text + transport.Text).Length == 0)
                {
                    DnsText.Message(this, "Enter a name and at least one criterion.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                Values = new Dictionary<string, object>
                {
                    { "Level", levels[level.SelectedIndex] }, { "Name", name.Text.Trim() }, { "Action", Actions[action.SelectedIndex] },
                    { "Condition", condition.SelectedItem }, { "ProcessingOrder", (int)order.Value }, { "Enabled", enabled.Checked },
                    { "ClientSubnet", subnet.Text.Trim() }, { "ServerInterfaceIP", serverIp.Text.Trim() }, { "TimeOfDay", time.Text.Trim() },
                    { "InternetProtocol", protocol.Text }, { "TransportProtocol", transport.Text }
                };
                DialogResult = DialogResult.OK;
            };
        }

        private static void Row(TableLayoutPanel table, string label, Control control)
        {
            table.Controls.Add(new Label { Text = label.Length > 0 ? DnsText.Get(label) : "", AutoSize = true, Margin = new Padding(0, 7, 10, 3) });
            table.Controls.Add(control);
        }
    }
}
