using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace SplitDns
{
    internal sealed class ClientNetwork
    {
        public readonly string Name;
        public readonly string IPv4;
        public readonly string IPv6;
        public readonly bool Exists;

        public ClientNetwork(string name, string ipv4, string ipv6, bool exists = true)
        {
            Name = name;
            IPv4 = ipv4;
            IPv6 = ipv6;
            Exists = exists;
        }

        public override string ToString()
        {
            if (!Exists)
                return Name + "    (not found on server)";
            var prefixes = new[] { IPv4, IPv6 }.Where(value => !string.IsNullOrEmpty(value));
            string description = string.Join(", ", prefixes);
            return description.Length == 0 ? Name : Name + "    " + description;
        }
    }

    internal sealed class PolicyEditor : Form
    {
        private static readonly KeyValuePair<string, string>[] Criteria =
        {
            new KeyValuePair<string, string>("ClientSubnet", "Client networks"),
            new KeyValuePair<string, string>("ServerInterfaceIP", "DNS server interface IP"),
            new KeyValuePair<string, string>("Fqdn", "Query name (FQDN)"),
            new KeyValuePair<string, string>("QType", "DNS query type"),
            new KeyValuePair<string, string>("TransportProtocol", "Transport (UDP or TCP)"),
            new KeyValuePair<string, string>("InternetProtocol", "IP version (IPv4 or IPv6)"),
            new KeyValuePair<string, string>("TimeOfDay", "Time of day")
        };

        private readonly string target;
        private readonly Func<Task<IList<ClientNetwork>>> loadNetworks;
        private readonly Func<string, ClientNetwork, Task> changeNetwork;
        private readonly Func<string, Task<IList<string>>> loadChoices;
        private readonly Dictionary<string, TextBox[]> inputs = new Dictionary<string, TextBox[]>();
        private readonly Dictionary<string, string> original;
        private readonly TextBox nameBox = new TextBox();
        private readonly TextBox orderBox = new TextBox();
        private readonly TextBox scopeValue = new TextBox();
        private readonly Button scopeButton = new Button { Text = DnsText.Get("Select…") };
        private readonly TextBox preview = new TextBox
        {
            ReadOnly = true, Multiline = true, ScrollBars = ScrollBars.Vertical, WordWrap = true,
            AccessibleName = DnsText.Get("Live criteria and scopes")
        };
        private readonly ComboBox mode = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly ComboBox condition = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly Label scopeLabel = new Label();
        private readonly bool zoned;
        private readonly bool creating;
        public Dictionary<string, string> Changes { get; private set; }

        public PolicyEditor(string target, string server, bool zoned, bool creating, string name, string action, string appliesOn,
            string order, string match, IDictionary settings, Func<Task<IList<ClientNetwork>>> loadNetworks,
            Func<string, ClientNetwork, Task> changeNetwork, Func<string, Task<IList<string>>> loadChoices)
        {
            this.target = server;
            this.zoned = zoned;
            this.creating = creating;
            this.loadNetworks = loadNetworks;
            this.changeNetwork = changeNetwork;
            this.loadChoices = loadChoices;
            Text = DnsText.Get(creating ? "New DNS policy (disabled)" : "Edit DNS policy");
            StartPosition = FormStartPosition.CenterParent;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            ClientSize = new Size(820, 604);
            MaximizeBox = MinimizeBox = ShowInTaskbar = false;

            AddLabel(target, 16, 13, 787, DnsTheme.Emphasis);
            AddField("Name", nameBox, 40);
            nameBox.Text = creating ? "" : name;
            nameBox.ReadOnly = !creating;
            AddField("Action", mode, 70);
            string existingMode = (appliesOn == "Recursion" ? "Recursion " : "") + action.ToUpperInvariant();
            mode.Items.AddRange(creating
                ? zoned ? new[] { "ALLOW", "DENY", "IGNORE" }
                    : new[] { "DENY", "IGNORE", "Recursion ALLOW", "Recursion DENY", "Recursion IGNORE" }
                : new[] { existingMode });
            mode.SelectedIndex = 0;
            mode.Enabled = creating;
            AddField("Processing order", orderBox, 100);
            orderBox.Text = order;
            AddField("Combine criteria", condition, 130);
            condition.Items.AddRange(new[] { "AND (all criteria)", "OR (any criterion)" }.Select(DnsText.Get).ToArray());
            condition.SelectedIndex = string.Equals(match, "OR", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
            scopeLabel.SetBounds(16, 164, 164, 23);
            scopeValue.SetBounds(180, 160, 541, 25);
            scopeValue.Text = Setting(settings, zoned ? "PolicyScopes" : "RecursionScope");
            scopeValue.AccessibleName = DnsText.Get(zoned ? "Scope names and weights" : "Recursion scope name");
            scopeButton.AccessibleName = DnsText.Get(zoned ? "Select zone scopes" : "Select recursion scope");
            scopeButton.SetBounds(729, 158, 75, 27);
            Controls.AddRange(new Control[] { scopeLabel, scopeValue, scopeButton });
            scopeButton.Click += (sender, args) => PickScope();
            mode.SelectedIndexChanged += (sender, args) => UpdateScopeField();
            UpdateScopeField();

            Controls.Add(new Panel { BackColor = DnsTheme.Line, Bounds = new Rectangle(16, 193, 788, 1) });
            AddLabel("Criterion", 16, 203, 165, DnsTheme.Emphasis);
            AddLabel("Equals (EQ)", 180, 203, 300, DnsTheme.Emphasis);
            AddLabel("Excludes (NE)", 495, 203, 305, DnsTheme.Emphasis);
            for (int i = 0; i < Criteria.Length; i++)
                AddCriterion(Criteria[i], Setting(settings, Criteria[i].Key), 228 + i * 30);
            AddLabel(creating ? "Enter values separated by commas or use Select."
                : "Enter values or use Select. Clearing both fields keeps the existing criterion.", 16, 445, 784);
            AddLabel("Criteria and scopes preview", 16, 476, 780, DnsTheme.Emphasis);
            preview.SetBounds(16, 500, 788, 49);
            var apply = new Button { Text = DnsText.Get("Apply"), Bounds = new Rectangle(624, 564, 85, 30) };
            var cancel = new Button { Text = DnsText.Get("Cancel"), Bounds = new Rectangle(719, 564, 85, 30), DialogResult = DialogResult.Cancel };
            Controls.AddRange(new Control[] { preview, apply, cancel });
            apply.Click += (sender, args) => Confirm();
            AcceptButton = apply;
            CancelButton = cancel;
            original = GetSettings();
            condition.SelectedIndexChanged += (sender, args) => UpdatePreview();
            scopeValue.TextChanged += (sender, args) => UpdatePreview();
            mode.SelectedIndexChanged += (sender, args) => UpdatePreview();
            foreach (TextBox input in inputs.Values.SelectMany(pair => pair))
                input.TextChanged += (sender, args) => UpdatePreview();
            DnsTheme.Dialog(this, apply, "policies");
            preview.BackColor = DnsTheme.Surface;
            UpdatePreview();
        }

        private static string Setting(IDictionary settings, string key)
        {
            return settings == null ? "" : Convert.ToString(settings[key]);
        }

        private void AddLabel(string text, int x, int y, int width, Font font = null)
        {
            var label = new Label { Text = DnsText.Get(text), AutoEllipsis = true, Bounds = new Rectangle(x, y, width, 22) };
            if (font != null)
                label.Font = font;
            Controls.Add(label);
        }

        private void AddField(string label, Control field, int y)
        {
            AddLabel(label, 16, y + 4, 160);
            field.SetBounds(180, y, 624, 23);
            Controls.Add(field);
        }

        private void UpdateScopeField()
        {
            bool show = mode.Text == "Recursion ALLOW" || (zoned && mode.Text == "ALLOW");
            scopeLabel.Text = DnsText.Get(zoned ? "Zone Scopes" : "Recursion scope");
            scopeLabel.Visible = scopeValue.Visible = scopeButton.Visible = show;
        }

        private void PickScope()
        {
            using (var picker = new PolicyValuePicker(zoned ? "Zone scopes" : "Recursion scopes", scopeValue.Text.Trim(),
                () => loadChoices(zoned ? "Scopes" : "RecursionScopes"), zoned, !zoned))
            {
                if (picker.ShowDialog(this) == DialogResult.OK)
                    scopeValue.Text = picker.Selection;
            }
        }

        private void AddCriterion(KeyValuePair<string, string> criterion, string existing, int y)
        {
            Controls.Add(new Label { Text = DnsText.Get(criterion.Value), Bounds = new Rectangle(16, y, 160, 30),
                TextAlign = ContentAlignment.MiddleLeft });
            string[] values = SplitCriterion(existing);
            var controls = new TextBox[2];
            for (int i = 0; i < controls.Length; i++)
            {
                int x = 180 + 315 * i;
                string operation = i == 0 ? "Equals" : "Excludes";
                bool picker = criterion.Key == "ClientSubnet" || criterion.Key == "ServerInterfaceIP" ||
                    criterion.Key == "QType" || criterion.Key == "TransportProtocol" || criterion.Key == "InternetProtocol" ||
                    criterion.Key == "TimeOfDay";
                var field = new TextBox
                {
                    Text = values[i], AccessibleName = DnsText.Get(criterion.Value) + " " + DnsText.Get(operation),
                    Bounds = new Rectangle(x, y + 2, picker ? 232 : 309, 23)
                };
                controls[i] = field;
                Controls.Add(field);
                if (!picker)
                    continue;
                var button = new Button
                {
                    Text = DnsText.Get("Select…"), AccessibleName = DnsText.Get("Select ") + DnsText.Get(criterion.Value) + " " + DnsText.Get(operation),
                    Bounds = new Rectangle(x + 238, y, 71, 25)
                };
                button.Click += (sender, args) =>
                {
                    if (criterion.Key == "ClientSubnet") PickNetworks(field);
                    else if (criterion.Key == "TimeOfDay")
                    {
                        using (var time = new PolicyTimePicker(operation, field.Text))
                            if (time.ShowDialog(this) == DialogResult.OK)
                                field.Text = time.Selection;
                    }
                    else PickCriterionValues(criterion, field);
                };
                Controls.Add(button);
            }
            inputs.Add(criterion.Key, controls);
        }

        internal static string[] SplitCriterion(string value)
        {
            var result = new[] { "", "" };
            foreach (Match entry in Regex.Matches(value ?? "",
                @"(?:^|[;,])\s*(EQ|NE)\s*,\s*([^;]*?)(?=;|,\s*(?:EQ|NE)\s*,|$)", RegexOptions.IgnoreCase))
                result[string.Equals(entry.Groups[1].Value, "EQ", StringComparison.OrdinalIgnoreCase) ? 0 : 1] =
                    entry.Groups[2].Value.Trim();
            return result;
        }

        private void PickCriterionValues(KeyValuePair<string, string> criterion, TextBox field)
        {
            Func<Task<IList<string>>> read;
            switch (criterion.Key)
            {
                case "TransportProtocol": read = () => Task.FromResult<IList<string>>(new[] { "UDP", "TCP" }); break;
                case "InternetProtocol": read = () => Task.FromResult<IList<string>>(new[] { "IPv4", "IPv6" }); break;
                case "ServerInterfaceIP": read = () => loadChoices("ServerInterfaces"); break;
                default: read = () => loadChoices("QueryTypes"); break;
            }
            using (var picker = new PolicyValuePicker(criterion.Value, field.Text.Trim(), read))
            {
                if (picker.ShowDialog(this) == DialogResult.OK)
                    field.Text = picker.Selection;
            }
        }

        private void PickNetworks(TextBox field)
        {
            using (var picker = new ClientNetworkPicker(target, field.Text.Trim(), loadNetworks, ChangeNetwork))
            {
                if (picker.ShowDialog(this) == DialogResult.OK)
                    field.Text = picker.Selection;
            }
        }

        private async Task ChangeNetwork(string operation, ClientNetwork network)
        {
            await changeNetwork(operation, network);
            if (operation == "Remove")
                foreach (TextBox field in inputs["ClientSubnet"])
                    field.Text = string.Join(",", field.Text.Split(',')
                        .Where(name => !string.Equals(name.Trim(), network.Name, StringComparison.OrdinalIgnoreCase)));
        }

        private Dictionary<string, string> GetSettings()
        {
            var result = new Dictionary<string, string>
            {
                { "Name", nameBox.Text.Trim() },
                { "ProcessingOrder", orderBox.Text.Trim() },
                { "PolicyCondition", condition.SelectedIndex == 1 ? "OR" : "AND" }
            };
            if (mode.Text == "Recursion ALLOW" || (zoned && mode.Text == "ALLOW"))
                result[zoned ? "PolicyScopes" : "RecursionScope"] = scopeValue.Text.Trim();
            foreach (var criterion in inputs)
            {
                string eq = criterion.Value[0].Text.Trim();
                string ne = criterion.Value[1].Text.Trim();
                var parts = new List<string>();
                if (eq.Length > 0) parts.Add("EQ," + eq);
                if (ne.Length > 0) parts.Add("NE," + ne);
                result[criterion.Key] = string.Join(";", parts);
            }
            return result;
        }

        private void UpdatePreview()
        {
            var current = GetSettings();
            var expressions = new List<string>();
            foreach (var criterion in Criteria)
            {
                string value = current[criterion.Key];
                if (!creating && value.Length == 0)
                    value = original[criterion.Key];
                if (value.Length > 0)
                    expressions.Add(criterion.Key + "=" + value);
            }
            string criteria = string.Join(" " + current["PolicyCondition"] + " ", expressions);
            string key = zoned ? "PolicyScopes" : "RecursionScope";
            string scopes;
            if (current.TryGetValue(key, out scopes))
            {
                if (!creating && scopes.Length == 0)
                    scopes = original[key];
                if (scopes.Length > 0)
                    criteria += (criteria.Length > 0 ? Environment.NewLine : "") +
                        (zoned ? "ZoneScope=" : "RecursionScope=") + scopes;
            }
            if (preview.Text != criteria)
                preview.Text = criteria;
        }

        private void Confirm()
        {
            var proposed = GetSettings();
            if (proposed["Name"].Length == 0 || (creating && !Criteria.Any(item => proposed[item.Key].Length > 0)))
            {
                DnsText.Message(this, "Enter the policy name and at least one criterion.", Text);
                return;
            }
            if (creating && proposed.Any(item => (item.Key == "PolicyScopes" || item.Key == "RecursionScope") && item.Value.Length == 0))
            {
                DnsText.Message(this, "Specify the scope for this ALLOW policy.", Text);
                return;
            }
            string scopes;
            if (proposed.TryGetValue("PolicyScopes", out scopes) && scopes.Length > 0 &&
                (creating || scopes != original["PolicyScopes"]) && !PolicyValuePicker.ValidWeights(scopes))
            {
                DnsText.Message(this, "Use scope,weight pairs separated by semicolons, for example edge,1;internal,2.", Text);
                return;
            }
            Changes = new Dictionary<string, string> { { "Name", proposed["Name"] } };
            foreach (var item in proposed)
                if (item.Value.Length > 0 && (creating || item.Value != original[item.Key]))
                    Changes[item.Key] = item.Value;
            if (creating)
            {
                bool recursion = mode.Text.StartsWith("Recursion ", StringComparison.Ordinal);
                Changes["PolicyAction"] = recursion ? mode.Text.Substring("Recursion ".Length) : mode.Text;
                if (recursion)
                    Changes["PolicyAppliesOn"] = "Recursion";
            }
            DialogResult = DialogResult.OK;
        }
    }

    internal sealed class PolicyTimePicker : Form
    {
        private readonly ComboBox startHour = CreateClockPart(24, "Start hour");
        private readonly ComboBox startMinute = CreateClockPart(60, "Start minute");
        private readonly ComboBox endHour = CreateClockPart(24, "End hour");
        private readonly ComboBox endMinute = CreateClockPart(60, "End minute");
        private readonly ListBox intervals = new ListBox { AccessibleName = DnsText.Get("Time intervals") };
        private readonly Button update = new Button { Text = DnsText.Get("Update selected"), Enabled = false };
        private readonly Button remove = new Button { Text = DnsText.Get("Remove"), Enabled = false };
        private bool hasEditedList;
        public string Selection { get; private set; }

        public PolicyTimePicker(string operation, string existing)
        {
            Text = DnsText.Get("Time of day · ") + DnsText.Get(operation);
            ClientSize = new Size(460, 329);
            StartPosition = FormStartPosition.CenterParent;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = ShowInTaskbar = false;
            Controls.Add(new Label
            {
                Text = DnsText.Get("Use the DNS server’s local time."), Font = DnsTheme.Emphasis,
                Bounds = new Rectangle(15, 13, 420, 22)
            });
            AddClock("Starts", startHour, startMinute, 43);
            AddClock("Ends", endHour, endMinute, 79);
            startHour.SelectedIndex = 9;
            endHour.SelectedIndex = 18;
            var add = new Button { Text = DnsText.Get("Add interval"), Bounds = new Rectangle(245, 42, 198, 28) };
            update.Bounds = new Rectangle(245, 78, 198, 28);
            intervals.Bounds = new Rectangle(15, 122, 428, 126);
            remove.Bounds = new Rectangle(15, 263, 104, 30);
            var use = new Button { Text = DnsText.Get("Use intervals"), Bounds = new Rectangle(244, 280, 110, 30) };
            var cancel = new Button { Text = DnsText.Get("Cancel"), DialogResult = DialogResult.Cancel, Bounds = new Rectangle(364, 280, 79, 30) };
            Controls.AddRange(new Control[] { add, update, intervals, remove, use, cancel });
            foreach (string value in existing.Split(',').Select(item => item.Trim()).Where(item => item.Length > 0))
                intervals.Items.Add(value);
            intervals.SelectedIndexChanged += (sender, args) => LoadSelected();
            if (intervals.Items.Count > 0)
                intervals.SelectedIndex = 0;
            add.Click += (sender, args) => SaveInterval(-1);
            update.Click += (sender, args) => SaveInterval(intervals.SelectedIndex);
            remove.Click += (sender, args) =>
            {
                int index = intervals.SelectedIndex;
                if (index >= 0)
                {
                    hasEditedList = true;
                    intervals.Items.RemoveAt(index);
                    intervals.SelectedIndex = Math.Min(index, intervals.Items.Count - 1);
                }
            };
            use.Click += (sender, args) =>
            {
                Selection = string.Join(",", intervals.Items.Cast<string>());
                if (intervals.Items.Count == 0 && existing.Trim().Length == 0 && !hasEditedList)
                    Selection = FormatInterval(startHour.SelectedIndex, startMinute.SelectedIndex, endHour.SelectedIndex, endMinute.SelectedIndex);
                if (Selection == null)
                {
                    DnsText.Message(this, "Choose an end time later than the start time.", Text);
                    return;
                }
                DialogResult = DialogResult.OK;
            };
            CancelButton = cancel;
            AcceptButton = use;
            DnsTheme.Dialog(this, use, "policies");
            intervals.BackColor = DnsTheme.Surface;
            intervals.BorderStyle = BorderStyle.FixedSingle;
        }

        private static ComboBox CreateClockPart(int count, string name)
        {
            var picker = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, AccessibleName = DnsText.Get(name), MaxDropDownItems = 12 };
            picker.Items.AddRange(Enumerable.Range(0, count).Select(value => value.ToString("D2", System.Globalization.CultureInfo.InvariantCulture)).ToArray());
            picker.SelectedIndex = 0;
            return picker;
        }

        private void AddClock(string label, ComboBox hours, ComboBox minutes, int y)
        {
            hours.Bounds = new Rectangle(78, y, 63, 25);
            minutes.Bounds = new Rectangle(160, y, 63, 25);
            Controls.AddRange(new Control[]
            {
                new Label { Text = DnsText.Get(label), Bounds = new Rectangle(15, y + 4, 58, 20) }, hours,
                new Label { Text = DnsText.Get(":"), Bounds = new Rectangle(147, y + 3, 10, 20) }, minutes
            });
        }

        private static bool TryReadTime(string text, out int hour, out int minute)
        {
            hour = minute = 0;
            string[] values = text.Trim().Split(':');
            return values.Length == 2 && int.TryParse(values[0], out hour) && int.TryParse(values[1], out minute) &&
                hour >= 0 && hour < 24 && minute >= 0 && minute < 60;
        }

        private void LoadSelected()
        {
            update.Enabled = remove.Enabled = intervals.SelectedIndex >= 0;
            if (!update.Enabled)
                return;
            string[] times = ((string)intervals.SelectedItem).Split('-');
            int fromHour, fromMinute, toHour, toMinute;
            if (times.Length == 2 && TryReadTime(times[0], out fromHour, out fromMinute) &&
                TryReadTime(times[1], out toHour, out toMinute))
            {
                startHour.SelectedIndex = fromHour;
                startMinute.SelectedIndex = fromMinute;
                endHour.SelectedIndex = toHour;
                endMinute.SelectedIndex = toMinute;
            }
        }

        internal static string FormatInterval(int fromHour, int fromMinute, int toHour, int toMinute)
        {
            if (fromHour * 60 + fromMinute >= toHour * 60 + toMinute)
                return null;
            return string.Format(System.Globalization.CultureInfo.InvariantCulture, "{0:D2}:{1:D2}-{2:D2}:{3:D2}",
                fromHour, fromMinute, toHour, toMinute);
        }

        private void SaveInterval(int index)
        {
            string value = FormatInterval(startHour.SelectedIndex, startMinute.SelectedIndex, endHour.SelectedIndex, endMinute.SelectedIndex);
            if (value == null)
            {
                DnsText.Message(this, "Choose an end time later than the start time.", Text);
                return;
            }
            if (index < 0)
                index = intervals.Items.Add(value);
            else
                intervals.Items[index] = value;
            hasEditedList = true;
            intervals.SelectedIndex = index;
        }
    }

    internal sealed class PolicyValuePicker : Form
    {
        private readonly DataGridView values = new DataGridView
        {
            AllowUserToAddRows = false, AllowUserToDeleteRows = false, AllowUserToResizeRows = false,
            RowHeadersVisible = false, MultiSelect = false, SelectionMode = DataGridViewSelectionMode.FullRowSelect
        };
        private readonly Label status = new Label();
        private readonly Button apply = new Button { Text = DnsText.Get("Use selected"), Enabled = false };
        private readonly bool weighted;
        private readonly bool single;
        public string Selection { get; private set; }

        public PolicyValuePicker(string title, string selected, Func<Task<IList<string>>> read, bool weighted = false, bool single = false)
        {
            this.weighted = weighted;
            this.single = single;
            Text = DnsText.Get(title);
            ClientSize = new Size(470, 365);
            StartPosition = FormStartPosition.CenterParent;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MinimizeBox = MaximizeBox = ShowInTaskbar = false;
            status.Bounds = new Rectangle(12, 10, 445, 38);
            values.Bounds = new Rectangle(12, 48, 445, 265);
            values.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            values.Columns.Add(new DataGridViewCheckBoxColumn { Name = "Use", HeaderText = DnsText.Get("Use"), FillWeight = 18 });
            values.Columns.Add(new DataGridViewTextBoxColumn { Name = "Value", HeaderText = DnsText.Get(title), ReadOnly = true, FillWeight = 72 });
            if (weighted)
                values.Columns.Add(new DataGridViewTextBoxColumn { Name = "Weight", HeaderText = DnsText.Get("Weight"), FillWeight = 25 });
            if (single)
                values.Columns["Use"].Visible = false;
            apply.Bounds = new Rectangle(250, 326, 110, 27);
            var cancel = new Button { Text = DnsText.Get("Cancel"), DialogResult = DialogResult.Cancel, Bounds = new Rectangle(370, 326, 87, 27) };
            Controls.AddRange(new Control[] { status, values, apply, cancel });
            AcceptButton = apply;
            CancelButton = cancel;
            apply.Click += (sender, args) => Confirm();
            Shown += async (sender, args) => await LoadChoices(selected, read);
            DnsTheme.Dialog(this, apply, "policies");
            status.ForeColor = DnsTheme.Muted;
        }

        internal static IDictionary<string, string> ReadWeights(string selection)
        {
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string part in selection.Split(';'))
            {
                string[] pair = part.Split(',');
                if (pair.Length == 2 && pair[0].Trim().Length > 0)
                    result[pair[0].Trim()] = pair[1].Trim();
            }
            return result;
        }

        internal static bool ValidWeights(string selection)
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string item in selection.TrimEnd(';').Split(';'))
            {
                string[] pair = item.Split(',');
                uint weight;
                if (pair.Length != 2 || pair[0].Trim().Length == 0 || !names.Add(pair[0].Trim()) ||
                    !uint.TryParse(pair[1].Trim(), out weight) || weight == 0)
                    return false;
            }
            return true;
        }

        private async Task LoadChoices(string selected, Func<Task<IList<string>>> read)
        {
            status.Text = DnsText.Get("Loading...");
            try
            {
                var items = await read();
                if (IsDisposed || Disposing)
                    return;
                var weights = weighted ? ReadWeights(selected) : null;
                var names = new HashSet<string>(weighted ? weights.Keys : selected.Split(',').Select(item => item.Trim()),
                    StringComparer.OrdinalIgnoreCase);
                var existing = new HashSet<string>(items, StringComparer.OrdinalIgnoreCase);
                foreach (string item in items.Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    bool isSelected = names.Contains(item);
                    int index = weighted
                        ? values.Rows.Add(isSelected, item, isSelected ? weights[item] : "1")
                        : values.Rows.Add(isSelected, item);
                    if (single && isSelected)
                        values.CurrentCell = values.Rows[index].Cells["Value"];
                }
                bool missing = names.Any(name => name.Length > 0 && !existing.Contains(name));
                status.Text = DnsText.Get(missing ? "Some saved values are absent from this list. Cancel to keep them."
                    : weighted ? "Check each scope to use and set its weight."
                    : single ? "Select one row." : "Check the values to use.");
                if (single && (selected.Length == 0 || missing))
                    values.ClearSelection();
                apply.Enabled = !single || values.Rows.Count > 0;
            }
            catch (Exception error)
            {
                if (!IsDisposed && !Disposing)
                {
                    status.Text = DnsText.Get("Could not load available values.");
                    DnsText.Message(this, error.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private void Confirm()
        {
            if (!values.EndEdit())
                return;
            if (single)
            {
                if (values.SelectedRows.Count == 0)
                    return;
                Selection = Convert.ToString(values.SelectedRows[0].Cells["Value"].Value);
            }
            else
            {
                var parts = new List<string>();
                foreach (DataGridViewRow row in values.Rows)
                {
                    if (!Convert.ToBoolean(row.Cells["Use"].Value))
                        continue;
                    string name = Convert.ToString(row.Cells["Value"].Value);
                    if (weighted)
                    {
                        uint weight;
                        if (!uint.TryParse(Convert.ToString(row.Cells["Weight"].Value), out weight) || weight == 0)
                        {
                            DnsText.Message(this, DnsText.Format("Enter a positive integer weight for {0}.", name), Text);
                            return;
                        }
                        name += "," + weight;
                    }
                    parts.Add(name);
                }
                Selection = string.Join(weighted ? ";" : ",", parts);
            }
            DialogResult = DialogResult.OK;
        }
    }

    internal sealed class ClientNetworkPicker : Form
    {
        private readonly CheckedListBox list = new CheckedListBox { CheckOnClick = true, HorizontalScrollbar = true };
        private readonly Label status = new Label();
        private readonly Button select = new Button { Text = DnsText.Get("Use selected"), Enabled = false };
        private readonly Button add = new Button { Text = DnsText.Get("Add..."), Enabled = false };
        private readonly Button edit = new Button { Text = DnsText.Get("Edit..."), Enabled = false };
        private readonly Button remove = new Button { Text = DnsText.Get("Delete..."), Enabled = false };
        private readonly ContextMenuStrip networkActions = new ContextMenuStrip();
        private readonly Func<Task<IList<ClientNetwork>>> loadNetworks;
        private readonly Func<string, ClientNetwork, Task> changeNetwork;
        private readonly string target;
        private bool busy;
        private bool loaded;
        public string Selection { get; private set; }

        public ClientNetworkPicker(string target, string selected, Func<Task<IList<ClientNetwork>>> loadNetworks,
            Func<string, ClientNetwork, Task> changeNetwork)
        {
            this.target = target;
            this.loadNetworks = loadNetworks;
            this.changeNetwork = changeNetwork;
            Text = DnsText.Get("Client networks");
            ClientSize = new Size(585, 370);
            StartPosition = FormStartPosition.CenterParent;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MinimizeBox = MaximizeBox = ShowInTaskbar = false;
            status.SetBounds(12, 12, 560, 25);
            status.AutoEllipsis = true;
            list.SetBounds(12, 44, 560, 263);
            add.SetBounds(12, 326, 82, 28);
            edit.SetBounds(101, 326, 82, 28);
            remove.SetBounds(190, 326, 82, 28);
            select.SetBounds(365, 326, 115, 28);
            var cancel = new Button { Text = DnsText.Get("Cancel"), DialogResult = DialogResult.Cancel, Bounds = new Rectangle(490, 326, 82, 28) };
            Controls.AddRange(new Control[]
            {
                status, list, add, edit, remove, select, cancel,
                new Label { Text = DnsText.Get("Select a row to edit or delete. Check networks to use in the policy."),
                    Bounds = new Rectangle(12, 307, 560, 18) }
            });
            CancelButton = cancel;
            AcceptButton = select;
            Shown += async (sender, args) => await LoadNetworks(selected);
            list.SelectedIndexChanged += (sender, args) => UpdateButtons();
            add.Click += (sender, args) => EditNetwork(-1);
            edit.Click += (sender, args) => EditNetwork(list.SelectedIndex);
            remove.Click += async (sender, args) => await DeleteNetwork();
            var addMenu = networkActions.Items.Add("Add...", DnsIcons.CommandImage("add"), (sender, args) => add.PerformClick());
            var editMenu = networkActions.Items.Add("Edit...", DnsIcons.CommandImage("edit"), (sender, args) => edit.PerformClick());
            var removeMenu = networkActions.Items.Add("Delete...", DnsIcons.CommandImage("remove"), (sender, args) => remove.PerformClick());
            networkActions.Opening += (sender, args) =>
            {
                addMenu.Enabled = add.Enabled;
                editMenu.Enabled = edit.Enabled;
                removeMenu.Enabled = remove.Enabled;
                args.Cancel = !add.Enabled;
            };
            list.MouseDown += (sender, args) =>
            {
                if (args.Button == MouseButtons.Right && !busy)
                    list.SelectedIndex = list.IndexFromPoint(args.Location);
            };
            list.ContextMenuStrip = networkActions;
            select.Click += (sender, args) =>
            {
                Selection = string.Join(",", list.CheckedItems.Cast<ClientNetwork>().Select(item => item.Name));
                DialogResult = DialogResult.OK;
            };
            FormClosing += (sender, args) => args.Cancel = busy;
            DnsTheme.Dialog(this, select, "networks");
            status.ForeColor = DnsTheme.Muted;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                networkActions.Dispose();
            base.Dispose(disposing);
        }

        private void UpdateButtons()
        {
            var selected = list.SelectedItem as ClientNetwork;
            select.Enabled = add.Enabled = loaded && !busy;
            edit.Enabled = remove.Enabled = add.Enabled && selected != null && selected.Exists;
            list.Enabled = !busy;
        }

        private async Task LoadNetworks(string selected)
        {
            busy = true;
            UpdateButtons();
            status.Text = DnsText.Get("Reading networks from ") + target + "...";
            try
            {
                var checkedNames = new HashSet<string>(selected.Split(',')
                    .Select(value => value.Trim()).Where(value => value.Length > 0), StringComparer.OrdinalIgnoreCase);
                var networks = await loadNetworks();
                foreach (var network in networks)
                    list.Items.Add(network, checkedNames.Remove(network.Name));
                foreach (string name in checkedNames)
                    list.Items.Add(new ClientNetwork(name, DnsText.Get(""), "", false), true);
                status.Text = target + (networks.Count == 0 ? " | No configured client networks" : "");
                loaded = true;
            }
            catch (Exception error)
            {
                status.Text = DnsText.Get("Could not read client networks from ") + target;
                DnsText.Message(this, error.Message, Text);
            }
            finally
            {
                busy = false;
                UpdateButtons();
            }
        }

        private void EditNetwork(int index)
        {
            bool creating = index < 0;
            var existing = creating ? null : list.Items[index] as ClientNetwork;
            if (!creating && (existing == null || !existing.Exists))
                return;
            using (var dialog = new Form
            {
                Text = DnsText.Get(creating ? "Create client network" : "Edit client network"),
                ClientSize = new Size(540, 211), StartPosition = FormStartPosition.CenterParent,
                FormBorderStyle = FormBorderStyle.FixedDialog, MinimizeBox = false, MaximizeBox = false, ShowInTaskbar = false
            })
            {
                var name = new TextBox { Text = creating ? "" : existing.Name, ReadOnly = !creating, Bounds = new Rectangle(144, 45, 383, 23) };
                var v4 = new TextBox { Text = creating ? "" : existing.IPv4, Bounds = new Rectangle(144, 77, 383, 23) };
                var v6 = new TextBox { Text = creating ? "" : existing.IPv6, Bounds = new Rectangle(144, 109, 383, 23) };
                var save = new Button { Text = DnsText.Get(creating ? "Create" : "Save"), Bounds = new Rectangle(356, 166, 80, 26) };
                var cancel = new Button { Text = DnsText.Get("Cancel"), Bounds = new Rectangle(447, 166, 80, 26), DialogResult = DialogResult.Cancel };
                dialog.Controls.AddRange(new Control[]
                {
                    new Label { Text = DnsText.Get("Save changes directly on ") + target, AutoEllipsis = true, Bounds = new Rectangle(12, 12, 515, 24) },
                    new Label { Text = DnsText.Get("Name"), Bounds = new Rectangle(12, 48, 128, 23) },
                    new Label { Text = DnsText.Get("IPv4 CIDR prefixes"), Bounds = new Rectangle(12, 80, 128, 23) },
                    new Label { Text = DnsText.Get("IPv6 CIDR prefixes"), Bounds = new Rectangle(12, 112, 128, 23) },
                    new Label { Text = DnsText.Get("Separate multiple prefixes with commas."), Bounds = new Rectangle(144, 135, 380, 21) },
                    name, v4, v6, save, cancel
                });
                dialog.AcceptButton = save;
                dialog.CancelButton = cancel;
                DnsTheme.Dialog(dialog, save, "networks");
                bool saving = false;
                dialog.FormClosing += (sender, args) => args.Cancel = saving;
                save.Click += async (sender, args) =>
                {
                    string networkName = name.Text.Trim();
                    string ipv4 = v4.Text.Trim();
                    string ipv6 = v6.Text.Trim();
                    if (networkName.Length == 0 || (ipv4.Length == 0 && ipv6.Length == 0))
                    {
                        DnsText.Message(dialog, "Enter a name and at least one CIDR prefix.", dialog.Text);
                        return;
                    }
                    saving = true;
                    save.Enabled = cancel.Enabled = false;
                    try
                    {
                        var item = new ClientNetwork(networkName, ipv4, ipv6);
                        await changeNetwork(creating ? "Add" : "Edit", item);
                        if (creating)
                            list.SelectedIndex = list.Items.Add(item, true);
                        else
                        {
                            bool wasChecked = list.GetItemChecked(index);
                            list.Items[index] = item;
                            list.SetItemChecked(index, wasChecked);
                            list.SelectedIndex = index;
                        }
                        UpdateButtons();
                        saving = false;
                        dialog.DialogResult = DialogResult.OK;
                    }
                    catch (Exception error)
                    {
                        DnsText.Message(dialog, error.Message, dialog.Text);
                    }
                    finally
                    {
                        saving = false;
                        save.Enabled = cancel.Enabled = true;
                    }
                };
                dialog.ShowDialog(this);
            }
        }

        private async Task DeleteNetwork()
        {
            var selected = list.SelectedItem as ClientNetwork;
            if (selected == null || !selected.Exists || busy)
                return;
            if (DnsText.Message(this, "Delete " + selected.Name + " from " + target + "?",
                Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            busy = true;
            UpdateButtons();
            try
            {
                await changeNetwork("Remove", selected);
                list.Items.Remove(selected);
            }
            catch (Exception error)
            {
                DnsText.Message(this, error.Message, "Could not delete client network", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                busy = false;
                UpdateButtons();
            }
        }
    }
}
