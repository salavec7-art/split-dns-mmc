using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Management.Automation;
using System.Net;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace SplitDns
{
    internal sealed class ZonePropertiesDialog : Form
    {
        private readonly TabControl tabs = new TabControl
        {
            Dock = DockStyle.Fill, SizeMode = TabSizeMode.Normal, Padding = new Point(12, 7),
            DrawMode = TabDrawMode.OwnerDrawFixed, ShowToolTips = true
        };
        private readonly Label status = new Label { Dock = DockStyle.Bottom, AutoSize = true };
        private readonly Button applyAll = new Button { Text = DnsText.Get("Apply"), AutoSize = true, Enabled = false };
        private readonly Button ok = new Button { Text = DnsText.Get("OK"), AutoSize = true };
        private readonly List<EditSection> sections = new List<EditSection>();
        private readonly Func<string, IDictionary<string, object>, Task> apply;
        private readonly Func<string, bool> canApply;
        private readonly Dictionary<Button, string> writeButtons = new Dictionary<Button, string>();
        private readonly PSObject current;
        private readonly string zone;
        private string currentTransferMode;
        private bool busy;
        internal bool Changed { get; private set; }

        private sealed class Field
        {
            internal string Key;
            internal string Label;
            internal Control Control;
            internal Func<object> Read;
            internal object Original;
        }

        private sealed class EditSection
        {
            internal string Operation;
            internal Field[] Fields;
            internal bool ChangedOnly;
            internal Func<bool> Confirm;
        }

        internal ZonePropertiesDialog(string server, string zone, PSObject current, Func<string, IDictionary<string, object>, Task> apply,
            string soaScope = null, Func<IDictionary<string, string>, Task<IList<PSObject>>> moveCheck = null,
            Func<IWin32Window, string[], string, Task> moveRepair = null, Func<string, bool> canApply = null)
        {
            this.apply = apply;
            this.canApply = canApply ?? (operation => true);
            this.current = current;
            this.zone = zone;
            bool writable = Value("Writable") == "True";
            bool ad = Value("InAd") == "True";
            currentTransferMode = Value("SecureSecondaries");
            bool reverse = Value("Reverse") == "True";
            string type = Value("Type");
            Text = soaScope == null ? DnsText.Format("Properties of {0}", zone) : DnsText.Get("Record properties...");
            Text = Text.TrimEnd('.', '…');
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(800, 500);
            MinimumSize = new Size(620, 390);
            ShowInTaskbar = false;
            Padding = new Padding(12);
            var banner = new Label
            {
                Text = server + " · " + zone + (soaScope == null ? "" : " · " + soaScope),
                Font = DnsTheme.Heading, Dock = DockStyle.Top, Height = 45, Padding = new Padding(10, 0, 0, 0),
                TextAlign = ContentAlignment.MiddleLeft, BackColor = DnsTheme.Header, ForeColor = DnsTheme.HeaderText,
                AutoEllipsis = true
            };
            var footer = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
                WrapContents = false, Padding = new Padding(0, 6, 0, 0), FlowDirection = FlowDirection.RightToLeft };
            var close = new Button { Text = DnsText.Get("Cancel"), AutoSize = true, DialogResult = DialogResult.Cancel };
            footer.Controls.AddRange(new Control[] { applyAll, close, ok });
            Controls.Add(tabs);
            Controls.Add(status);
            Controls.Add(footer);
            Controls.Add(banner);
            CancelButton = close;
            AcceptButton = ok;
            applyAll.Click += async (sender, args) => await SaveChanges(false);
            ok.Click += async (sender, args) => await SaveChanges(true);
            FormClosing += (sender, args) => args.Cancel = busy;
            DnsTheme.Tabs(tabs);
            Shown += (sender, args) => FitToContent(banner, footer);
            if (soaScope != null)
            {
                AddSoaTab(true);
                DnsTheme.Dialog(this, ok, "records");
                return;
            }

            var general = AddTab("General");
            AddFields(general, ReadOnly("Type", DnsText.Get(type)), ReadOnly("Zone file", Value("ZoneFile")),
                ReadOnly("AD partition", Value("Partition")), ReadOnly("Status", DnsText.Get(Value("Paused") == "True" ? "Paused" : "Running")));
            bool paused = Value("Paused") == "True";
            var pause = AddWriteButton(general, paused ? "Resume zone" : "Pause zone", paused ? "Resume" : "Pause");
            pause.Click += async (sender, args) =>
            {
                if (!paused && !Confirm("Pause DNS answers for this zone on the connected server?"))
                    return;
                if (await Write(paused ? "Resume" : "Pause", new Dictionary<string, object>()))
                    Close();
            };
            if (writable)
            {
                var dynamicUpdate = Choice("DynamicUpdate", "Dynamic updates", ad
                    ? new[] { "None", "Secure", "NonsecureAndSecure" } : new[] { "None", "NonsecureAndSecure" });
                AddFields(general, dynamicUpdate);
                RegisterChanges("General", new[] { dynamicUpdate }, warning: () =>
                    Convert.ToString(dynamicUpdate.Read()) != "NonsecureAndSecure" ||
                    Confirm("Allow unauthenticated dynamic updates for this zone?"));
            }
            if (type == "Secondary" || type == "Stub" || type == "Forwarder")
            {
                var masters = AddressList("MasterServers", "Master server IP addresses");
                AddFields(general, masters);
                RegisterChanges("Masters", new[] { masters });
                if (type == "Secondary")
                    AddWriteButton(general, "Start full transfer...", "TransferNow").Click += async (sender, args) =>
                    {
                        if (Confirm("Start a full transfer from the configured masters?"))
                            await Write("TransferNow", new Dictionary<string, object>());
                    };
            }
            if (writable || type == "Secondary" || type == "Stub")
            {
                var conversion = AddTab("Zone type and storage", "Storage");
                var destination = Choice("Destination", "New zone type or AD scope", writable || type == "Stub"
                    ? new[] { "File", "Domain", "Forest", "Legacy", "Secondary" } : new[] { "File", "Domain", "Forest", "Legacy" });
                var file = Edit("ZoneFile", "Zone file", Value("ZoneFile").Length == 0 ? zone + ".dns" : Value("ZoneFile"));
                var masters = AddressList("MasterServers", "Master server IP addresses");
                AddFields(conversion, destination, file, masters);
                AddWriteButton(conversion, "Change zone type or storage...", "Convert").Click += async (sender, args) =>
                {
                    string selected = Convert.ToString(destination.Read());
                    string partition = Value("Partition");
                    bool adMove = ad && (selected == "Legacy" ||
                        selected == "Domain" && !IsAdPartition(partition, "DomainDnsZones") ||
                        selected == "Forest" && !IsAdPartition(partition, "ForestDnsZones"));
                    string warning = adMove
                        ? DnsText.Format("Move the zone from AD partition {0} to replication scope {1}? The move can leave ..InProgress-* objects in AD. Verify AD replication and the partition on the DNS servers after the move.",
                            partition, DnsText.Get(selected))
                        : DnsText.Get("Change the zone type or storage? This can change replication and which data the server serves.");
                    var values = Snapshot(new[] { destination, file, masters }, false);
                    values.Add("OriginalPartition", partition);
                    values.Add("OriginallyInAd", ad);
                    if (adMove && moveCheck != null &&
                        (IsAdPartition(partition, "DomainDnsZones") || IsAdPartition(partition, "ForestDnsZones")) &&
                        (selected == "Domain" || selected == "Forest"))
                    {
                        using (var report = new ZoneMoveDialog(zone, selected, warning, moveCheck, async () =>
                        {
                            // The report must read both partitions even when the server returns a move error.
                            await apply("Convert", values);
                            Changed = true;
                        }, moveRepair))
                        {
                            report.ShowDialog(this);
                            if (report.MoveAttempted)
                            {
                                Changed = true;
                                Close();
                            }
                        }
                        return;
                    }
                    if (Confirm(warning) && await Write("Convert", values))
                        Close();
                };
            }
            if (Value("HasSoa") == "True")
                AddSoaTab(writable);
            if (type == "Primary" || type == "Secondary" || type == "Stub")
            {
                var ns = AddTab("Name servers");
                AddNote(ns, "Enter one authoritative name server per line. Address records are managed in their own zones.");
                var names = AddressList("NameServers", "Name servers", readOnly: !writable);
                AddFields(ns, names);
                if (writable)
                    RegisterChanges("NS", new[] { names }, changedOnly: true);
            }
            if (writable)
            {
                var transfers = AddTab("Zone transfers", "Transfers");
                var transferMode = Choice("SecureSecondaries", "Allow zone transfers", new[]
                    { "NoTransfer", "TransferToZoneNameServer", "TransferToSecureServers", "TransferAnyServer" });
                var notify = Choice("Notify", "Notify secondary servers", new[] { "NoNotify", "Notify", "NotifyServers" });
                AddFields(transfers, transferMode, AddressList("SecondaryServers", "Allowed secondary IP addresses"), notify,
                    AddressList("NotifyServers", "Notify server IP addresses"));
                RegisterChanges("Transfers", fieldsByTab[transfers], warning: () =>
                    Convert.ToString(transferMode.Read()) != "TransferAnyServer" ||
                    Confirm("Allow zone transfers to any server?"));

                var wins = AddTab(reverse ? "WINS reverse lookup" : "WINS");
                AddFields(wins, Flag("WinsEnabled", "Enable WINS lookup"),
                    reverse ? Edit("ResultDomain", "Result domain") : AddressList("WinsServers", "WINS IPv4 servers"),
                    Flag("WinsReplicate", "Replicate WINS record"), Duration("LookupTimeout", "Lookup timeout"),
                    Duration("CacheTimeout", "Cache timeout"));
                RegisterChanges("WINS", fieldsByTab[wins]);

                var aging = AddTab("Aging");
                AddNote(aging, "Aging intervals apply to timestamped records. Scavenging can remove records that are not refreshed.");
                AddFields(aging, Flag("Aging", "Enable aging"), Duration("NoRefreshInterval", "No-refresh interval"),
                    Duration("AgingRefreshInterval", "Refresh interval"), AddressList("ScavengeServers", "Scavenging server IP addresses"));
                RegisterChanges("Aging", fieldsByTab[aging], warning: () => Confirm("Apply zone aging and scavenging settings?"));
            }
            DnsTheme.Dialog(this, ok, "zone");
        }

        private void AddSoaTab(bool writable)
        {
            var soa = AddTab("Start of Authority (SOA)", "SOA");
            var serial = Edit("SerialNumber", "SOA serial");
            var fields = new[] { serial, Edit("PrimaryServer", "Primary server"), Edit("ResponsiblePerson", "Responsible person"),
                Duration("RefreshInterval", "Refresh interval"), Duration("RetryDelay", "Retry interval"),
                Duration("ExpireLimit", "Expire interval"), Duration("MinimumTimeToLive", "Minimum TTL"), Duration("RecordTtl", "Record TTL") };
            AddFields(soa, fields);
            if (!writable)
            {
                foreach (var field in fields)
                {
                    var text = field.Control as TextBox;
                    if (text != null)
                        text.ReadOnly = true;
                    else
                        field.Control.Enabled = false;
                }
                return;
            }
            AddButton(soa, "Increment serial").Click += (sender, args) =>
            {
                uint value;
                if (uint.TryParse(Convert.ToString(serial.Read()), out value) && value < uint.MaxValue)
                    serial.Control.Text = (value + 1).ToString();
            };
            RegisterChanges("SOA", fields, changedOnly: true);
        }

        private readonly Dictionary<FlowLayoutPanel, List<Field>> fieldsByTab = new Dictionary<FlowLayoutPanel, List<Field>>();

        private string Value(string key)
        {
            return current.Properties[key] == null ? "" : Convert.ToString(current.Properties[key].Value, System.Globalization.CultureInfo.InvariantCulture);
        }

        private FlowLayoutPanel AddTab(string title, string shortTitle = null)
        {
            var tab = new TabPage(DnsText.Get(shortTitle ?? title)) { BackColor = DnsTheme.Surface, ToolTipText = DnsText.Get(title) };
            var content = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false,
                AutoScroll = true, Padding = new Padding(12), BackColor = DnsTheme.Surface };
            tab.Controls.Add(content);
            tabs.TabPages.Add(tab);
            fieldsByTab.Add(content, new List<Field>());
            return content;
        }

        private void FitToContent(Control banner, Control footer)
        {
            int contentHeight = fieldsByTab.Keys.Max(tab => tab.GetPreferredSize(Size.Empty).Height);
            int desiredHeight = contentHeight + tabs.Height - tabs.DisplayRectangle.Height + banner.Height + footer.Height +
                Padding.Vertical + status.Height + 8;
            var area = Screen.FromControl(this).WorkingArea;
            ClientSize = new Size(ClientSize.Width, Math.Min(desiredHeight, area.Height - (Height - ClientSize.Height) - 16));
            if (!area.Contains(Bounds))
                Location = new Point(Math.Max(area.Left, Math.Min(Left, area.Right - Width)),
                    Math.Max(area.Top, Math.Min(Top, area.Bottom - Height)));
        }

        private static void AddNote(FlowLayoutPanel tab, string note)
        {
            var label = new Label { Text = DnsText.Get(note), AutoSize = true };
            tab.ClientSizeChanged += (sender, args) => label.MaximumSize = new Size(Math.Max(100, tab.ClientSize.Width - tab.Padding.Horizontal - 22), 0);
            tab.Controls.Add(label);
        }

        private void AddFields(FlowLayoutPanel tab, params Field[] fields)
        {
            fieldsByTab[tab].AddRange(fields);
            foreach (var field in fields)
            {
                var row = new TableLayoutPanel { ColumnCount = 2, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink };
                row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 39));
                row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 61));
                row.Controls.Add(new Label { Text = DnsText.Get(field.Label), AutoSize = true, Anchor = AnchorStyles.Left }, 0, 0);
                field.Control.Anchor = AnchorStyles.Left | AnchorStyles.Right;
                row.Controls.Add(field.Control, 1, 0);
                tab.ClientSizeChanged += (sender, args) =>
                    row.MinimumSize = new Size(Math.Max(300, tab.ClientSize.Width - tab.Padding.Horizontal - 22), 0);
                tab.Controls.Add(row);
            }
        }

        private Field Edit(string key, string label, string initial = null, bool multiline = false)
        {
            var text = new TextBox { Text = initial ?? Value(key), Multiline = multiline, Height = multiline ? 105 : 24,
                ScrollBars = multiline ? ScrollBars.Vertical : ScrollBars.None };
            return new Field { Key = key, Label = label, Control = text, Original = text.Text.Trim(), Read = () => text.Text.Trim() };
        }

        private static string[] SplitAddresses(string value)
        {
            return value.Split(new[] { ',', ';', ' ', '\r', '\n', '\t' }, StringSplitOptions.RemoveEmptyEntries);
        }

        private Field AddressList(string key, string label, bool readOnly = false)
        {
            var panel = new TableLayoutPanel { ColumnCount = 1, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink };
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            var text = new TextBox
            {
                Text = string.Join(Environment.NewLine, SplitAddresses(Value(key))),
                Multiline = true, ReadOnly = readOnly, ScrollBars = ScrollBars.Vertical, Height = 87, Dock = DockStyle.Fill,
                AccessibleName = DnsText.Get(label)
            };
            text.Leave += (sender, args) =>
            {
                var normalized = string.Join(Environment.NewLine, SplitAddresses(text.Text));
                if (text.Text != normalized && !text.Focused)
                {
                    int lineStart = text.GetFirstCharIndexOfCurrentLine();
                    int index = SplitAddresses(text.Text.Substring(0, Math.Max(0, lineStart))).Length;
                    text.Text = normalized;
                    text.SelectionStart = index < text.Lines.Length
                        ? text.GetFirstCharIndexFromLine(index) : text.TextLength;
                }
            };
            var resolve = new Button { Text = DnsText.Get("Resolve selected line..."), AutoSize = true };
            resolve.Click += async (sender, args) =>
            {
                int index = text.GetLineFromCharIndex(text.SelectionStart);
                string host = index >= 0 && index < text.Lines.Length ? text.Lines[index].Trim().TrimEnd('.') : "";
                if (busy || host.Length == 0)
                    return;
                busy = true;
                resolve.Enabled = false;
                status.Text = DnsText.Format("Resolving {0}...", host);
                try
                {
                    IPAddress address;
                    string result;
                    if (IPAddress.TryParse(host, out address))
                        result = (await Dns.GetHostEntryAsync(address)).HostName;
                    else if (Uri.CheckHostName(host) == UriHostNameType.Dns)
                        result = string.Join(", ", (await Dns.GetHostAddressesAsync(host)).Select(ip => ip.ToString()));
                    else
                        result = DnsText.Get("Not resolved");
                    DnsText.Message(this, host + " → " + result, "DNS lookup");
                }
                catch (System.Net.Sockets.SocketException)
                {
                    DnsText.Message(this, host + " → " + DnsText.Get("Not resolved"), "DNS lookup");
                }
                finally { busy = false; resolve.Enabled = true; status.Text = ""; }
            };
            panel.Controls.Add(text, 0, 0);
            panel.Controls.Add(resolve, 0, 1);
            Func<object> read = () => string.Join(", ", SplitAddresses(text.Text));
            return new Field { Key = key, Label = label, Control = panel, Original = read(), Read = read };
        }

        private Field Duration(string key, string label)
        {
            var fields = new DnsDurationField(label, Value(key));
            return new Field
            {
                Key = key, Label = label, Control = fields, Original = fields.Seconds, Read = () => fields.Seconds
            };
        }

        private Field ReadOnly(string label, string value)
        {
            return new Field { Label = label, Control = new Label { Text = value, AutoSize = true }, Read = () => value, Original = value };
        }

        private Field Choice(string key, string label, string[] values)
        {
            var box = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
            box.Items.AddRange(values.Select(DnsText.Get).ToArray());
            box.SelectedIndex = Math.Max(0, Array.IndexOf(values, Value(key)));
            return new Field { Key = key, Label = label, Control = box, Original = values[box.SelectedIndex], Read = () => values[box.SelectedIndex] };
        }

        private Field Flag(string key, string label)
        {
            var box = new CheckBox { Checked = Value(key) == "True" };
            return new Field { Key = key, Label = label, Control = box, Original = box.Checked, Read = () => box.Checked };
        }

        private static Button AddButton(FlowLayoutPanel tab, string label)
        {
            var button = new Button { Text = DnsText.Get(label), AutoSize = true };
            tab.Controls.Add(button);
            DnsTheme.Button(button);
            return button;
        }

        private Button AddWriteButton(FlowLayoutPanel tab, string label, string operation)
        {
            var button = AddButton(tab, label);
            writeButtons.Add(button, operation);
            button.Enabled = canApply(operation);
            return button;
        }

        private void RegisterChanges(string operation, IEnumerable<Field> fields, bool changedOnly = false, Func<bool> warning = null)
        {
            var section = new EditSection { Operation = operation, Fields = fields.ToArray(), ChangedOnly = changedOnly, Confirm = warning };
            sections.Add(section);
            foreach (var field in section.Fields)
                WatchChanges(field.Control);
        }

        private void WatchChanges(Control control)
        {
            control.TextChanged += (sender, args) => UpdateSaveButtons();
            var combo = control as ComboBox;
            if (combo != null) combo.SelectedIndexChanged += (sender, args) => UpdateSaveButtons();
            var flag = control as CheckBox;
            if (flag != null) flag.CheckedChanged += (sender, args) => UpdateSaveButtons();
            var number = control as NumericUpDown;
            if (number != null) number.ValueChanged += (sender, args) => UpdateSaveButtons();
            foreach (Control child in control.Controls)
                WatchChanges(child);
        }

        private IEnumerable<EditSection> PendingSections()
        {
            return sections.Where(section => section.Fields.Any(field => !Equals(field.Original, field.Read())));
        }

        private void UpdateSaveButtons()
        {
            var pending = PendingSections().ToArray();
            bool permitted = pending.All(section => canApply(section.Operation));
            applyAll.Enabled = !busy && pending.Length > 0 && permitted;
            ok.Enabled = !busy && permitted;
            status.Text = !busy && !permitted ? DnsText.Get("Access denied for this DNS command.") : status.Text;
        }

        private async Task SaveChanges(bool close)
        {
            var pending = PendingSections().ToArray();
            if (busy || pending.Any(section => !canApply(section.Operation)))
                return;
            var prepared = new List<KeyValuePair<EditSection, Dictionary<string, object>>>();
            foreach (var section in pending)
            {
                var fields = section.Fields;
                string operation = section.Operation;
                var values = Snapshot(fields, section.ChangedOnly);
                if (section.Confirm != null && !section.Confirm())
                    return;
                if (operation == "SOA")
                {
                    var originals = fields.Where(field => values.ContainsKey(field.Key))
                        .ToDictionary(field => field.Key, field => field.Original);
                    object requested;
                    uint next, previous;
                    if (values.TryGetValue("SerialNumber", out requested) &&
                        uint.TryParse(Convert.ToString(requested), out next) &&
                        uint.TryParse(Convert.ToString(originals["SerialNumber"]), out previous) && next < previous)
                    {
                        ShowSaveError(DnsText.Format("SOA serial cannot be lower than the current value ({0}).", previous));
                        return;
                    }
                    values.Add("OriginalSoa", originals);
                }
                if (operation == "NS" && !ConfirmNameServerChanges(fields.Single(), values))
                    return;
                if (operation == "Aging")
                    values["ClearScavengeServers"] = Convert.ToString(fields.Single(field => field.Key == "ScavengeServers").Original).Length > 0 &&
                        Convert.ToString(values["ScavengeServers"]).Length == 0;
                prepared.Add(new KeyValuePair<EditSection, Dictionary<string, object>>(section, values));
            }
            foreach (var entry in prepared)
            {
                if (!await Write(entry.Key.Operation, entry.Value))
                    return;
                foreach (var field in entry.Key.Fields)
                    field.Original = entry.Value.ContainsKey(field.Key) ? entry.Value[field.Key] : field.Original;
                if (entry.Key.Operation == "Transfers")
                    currentTransferMode = Convert.ToString(entry.Value["SecureSecondaries"]);
            }
            UpdateSaveButtons();
            if (close) Close();
        }

        private static bool IsAdPartition(string value, string partition)
        {
            return value.StartsWith(partition + ".", StringComparison.OrdinalIgnoreCase) ||
                value.StartsWith("DC=" + partition + ",", StringComparison.OrdinalIgnoreCase);
        }

        private bool ConfirmNameServerChanges(Field field, IDictionary<string, object> values)
        {
            string[] original = SplitAddresses(Convert.ToString(field.Original)).Select(name => name.TrimEnd('.')).ToArray();
            var desired = SplitAddresses(Convert.ToString(values[field.Key])).Select(name => name.TrimEnd('.'));
            string[] removed = original.Except(desired, StringComparer.OrdinalIgnoreCase).ToArray();
            bool transferImpact = removed.Length > 0 && currentTransferMode == "TransferToZoneNameServer";
            bool adImpact = removed.Length > 0 && Value("InAd") == "True";
            string text = removed.Length == 0 ? DnsText.Get("Update the authoritative name server list?") :
                DnsText.Format("Remove these name servers from the zone?\n{0}", string.Join(", ", removed));
            if (transferImpact)
                text += Environment.NewLine + Environment.NewLine + DnsText.Get("These servers will lose permission to transfer this zone because transfers are limited to servers listed on the Name servers tab.");
            if (adImpact)
                text += Environment.NewLine + Environment.NewLine + DnsText.Get("A domain controller that hosts this AD-integrated zone may register its NS record again when the DNS service restarts.");
            if (!Confirm(text))
                return false;
            values.Add("OriginalNameServers", original);
            values.Add("ConfirmedTransferImpact", transferImpact);
            values.Add("ConfirmedAdNsRemoval", adImpact);
            return true;
        }

        private static Dictionary<string, object> Snapshot(IEnumerable<Field> fields, bool changedOnly)
        {
            return fields.Where(field => !changedOnly || !Equals(field.Original, field.Read())).ToDictionary(field => field.Key, field => field.Read());
        }

        private bool Confirm(string text)
        {
            return DnsText.Message(this, text, Text, MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
        }

        private async Task<bool> Write(string operation, IDictionary<string, object> fields)
        {
            if (busy || !canApply(operation))
                return false;
            busy = true;
            UpdateSaveButtons();
            tabs.Enabled = false;
            status.Text = DnsText.Get("Applying changes...");
            try
            {
                await apply(operation, fields);
                Changed = true;
                status.Text = DnsText.Get("Changes saved.");
                return true;
            }
            catch (Exception error)
            {
                const string serialError = "SOA_SERIAL_LOWER|";
                uint serial;
                string message = error.Message.StartsWith(serialError, StringComparison.Ordinal) &&
                    uint.TryParse(error.Message.Substring(serialError.Length), out serial)
                    ? DnsText.Format("SOA serial cannot be lower than the current value ({0}).", serial)
                    : DnsText.Get(error.Message);
                ShowSaveError(message);
                return false;
            }
            finally
            {
                busy = false;
                tabs.Enabled = true;
                foreach (var entry in writeButtons)
                    entry.Key.Enabled = canApply(entry.Value);
                UpdateSaveButtons();
            }
        }

        private void ShowSaveError(string message)
        {
            status.Text = message;
            DnsText.Message(this, message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    internal sealed class DnsDurationField : FlowLayoutPanel
    {
        private static readonly uint[] Multipliers = { 1, 60, 3600, 86400 };
        private readonly ComboBox unit = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 132 };
        private readonly NumericUpDown amount = new NumericUpDown { Maximum = uint.MaxValue, Width = 155 };

        internal DnsDurationField(string label, string initialSeconds)
        {
            AutoSize = true;
            WrapContents = false;
            uint seconds;
            uint.TryParse(initialSeconds, out seconds);
            unit.Items.AddRange(new[] { "Seconds", "Minutes", "Hours", "Days" }.Select(DnsText.Get).ToArray());
            unit.SelectedIndex = SelectUnit(seconds);
            amount.Value = seconds / Multipliers[unit.SelectedIndex];
            amount.AccessibleName = DnsText.Get(label);
            unit.AccessibleName = DnsText.Format("Unit for {0}", amount.AccessibleName);
            Controls.AddRange(new Control[] { amount, unit });
        }

        internal string Seconds
        {
            get { return (amount.Value * Multipliers[unit.SelectedIndex]).ToString(System.Globalization.CultureInfo.InvariantCulture); }
        }

        private static int SelectUnit(uint seconds)
        {
            if (seconds != 0)
                for (int index = Multipliers.Length - 1; index > 0; index--)
                    if (seconds % Multipliers[index] == 0)
                        return index;
            return 0;
        }
    }
}
