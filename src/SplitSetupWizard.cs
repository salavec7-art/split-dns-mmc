using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Management.Automation;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace SplitDns
{
    internal sealed class SplitSetupWizard : Form
    {
        private readonly ComboBox mode = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly ComboBox zoneUse = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly ComboBox existingZone = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly TextBox newZone = new TextBox();
        private readonly TextBox scope = new TextBox { Text = "internal" };
        private readonly CheckBox copy = new CheckBox { Checked = true, AutoSize = true };
        private readonly ComboBox existingNetwork = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly CheckBox createNetwork = new CheckBox { AutoSize = true };
        private readonly TextBox network = new TextBox();
        private readonly TextBox ipv4 = new TextBox();
        private readonly TextBox ipv6 = new TextBox();
        private readonly TextBox policy = new TextBox { Text = "Split-DNS" };
        private readonly TextBox host = new TextBox();
        private readonly TextBox standardAnswer = new TextBox();
        private readonly TextBox customAnswer = new TextBox();
        private readonly CheckBox enable = new CheckBox { AutoSize = true };
        private readonly Label header = new Label { Dock = DockStyle.Top, Height = 36, Font = DnsTheme.Heading };
        private readonly Label explanation = new Label { Dock = DockStyle.Top, Height = 88 };
        private readonly Label status = new Label { Dock = DockStyle.Bottom, Height = 44, AutoEllipsis = true };
        private readonly Panel body = new Panel { Dock = DockStyle.Fill };
        private readonly TextBox summary = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical };
        private readonly TextBox checkName = new TextBox { Width = 235 };
        private readonly TextBox answers = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical };
        private readonly Button check = new Button { AutoSize = true };
        private readonly Button sync = new Button { AutoSize = true };
        private readonly Button back = new Button { AutoSize = true };
        private readonly Button next = new Button { AutoSize = true };
        private readonly Button close = new Button { AutoSize = true, DialogResult = DialogResult.Cancel };
        private readonly Control[] pages;
        private readonly Func<string, string, IDictionary<string, string>, Task<PSObject>> request;
        private readonly string server;
        private int step;
        private bool busy;
        private Dictionary<string, string> prepared;
        private bool applied;
        internal bool Applied { get { return applied; } }
        private bool IsSplit { get { return zoneUse.SelectedIndex == 1; } }

        internal SplitSetupWizard(string server, string[] zones, string[] networks, string selectedZone,
            Func<string, string, IDictionary<string, string>, Task<PSObject>> request,
            Func<IWin32Window, string, string, Task> synchronize, bool create = false)
        {
            this.server = server;
            this.request = request;
            Text = DnsText.Get("DNS zone setup wizard");
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(720, 495);
            MinimumSize = new Size(630, 455);
            ShowInTaskbar = false;
            Padding = new Padding(14);
            zoneUse.Items.AddRange(new[] { "Standard DNS zone", "Split DNS zone" }.Select(DnsText.Get).ToArray());
            zoneUse.SelectedIndex = create ? 0 : 1;
            mode.Items.AddRange(new[] { "Use an existing zone", "Create a file-backed zone", "Create an AD-integrated zone" }.Select(DnsText.Get).ToArray());
            mode.SelectedIndex = create || zones.Length == 0 ? 1 : 0;
            existingZone.Items.AddRange(zones);
            existingZone.SelectedIndex = Array.IndexOf(zones, selectedZone);
            if (existingZone.SelectedIndex < 0 && zones.Length > 0)
                existingZone.SelectedIndex = 0;
            existingNetwork.Items.AddRange(networks);
            if (networks.Length > 0)
                existingNetwork.SelectedIndex = 0;
            createNetwork.Checked = networks.Length == 0;
            var verification = new Panel { Dock = DockStyle.Fill };
            var verificationTools = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true };
            check.Text = DnsText.Get("Check configured answers");
            sync.Text = DnsText.Get("Synchronize to NS...");
            verificationTools.Controls.AddRange(new Control[] { checkName, check, sync });
            verification.Controls.Add(answers);
            verification.Controls.Add(verificationTools);
            pages = new Control[]
            {
                Fields("DNS configuration", zoneUse, "Zone type", mode, "Existing primary zone", existingZone, "New DNS zone", newZone),
                Fields("Zone Scope", scope, "Copy default records", copy),
                Fields("Create a client network", createNetwork, "Existing client network", existingNetwork,
                    "New client network", network, "IPv4 CIDR prefixes", ipv4, "IPv6 CIDR prefixes", ipv6),
                Fields("Policy name", policy, "Test record (optional)", host, "Default IP address", standardAnswer,
                    "Custom scope IP address", customAnswer, "Enable the policy now", enable),
                summary, verification
            };
            foreach (Control page in pages)
                body.Controls.Add(page);
            var footer = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 45, FlowDirection = FlowDirection.RightToLeft };
            footer.Controls.AddRange(new Control[] { close, next, back });
            Controls.Add(body);
            Controls.Add(status);
            Controls.Add(footer);
            Controls.Add(explanation);
            Controls.Add(header);
            back.Text = DnsText.Get("Back");
            close.Text = DnsText.Get("Cancel");
            CancelButton = close;
            AcceptButton = next;
            mode.SelectedIndexChanged += (sender, args) => UpdateChoices();
            zoneUse.SelectedIndexChanged += (sender, args) => UpdateChoices();
            createNetwork.CheckedChanged += (sender, args) => UpdateChoices();
            back.Click += (sender, args) => { prepared = null; ShowStep(IsSplit ? step - 1 : 0); };
            next.Click += async (sender, args) => await Advance();
            check.Click += async (sender, args) => await VerifyAnswers();
            sync.Click += async (sender, args) => await synchronize(this, Zone, policy.Text.Trim());
            FormClosing += (sender, args) => args.Cancel = busy;
            DnsTheme.Dialog(this, next);
            UpdateChoices();
            ShowStep(0);
        }

        private static TableLayoutPanel Fields(params object[] fields)
        {
            var table = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, AutoScroll = true };
            table.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 235));
            table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            for (int index = 0; index < fields.Length; index += 2)
            {
                int row = index / 2;
                table.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                table.Controls.Add(new Label
                {
                    Text = DnsText.Get((string)fields[index]), Dock = DockStyle.Fill, AutoSize = true,
                    Margin = new Padding(3, 7, 3, 7), TextAlign = ContentAlignment.MiddleLeft
                }, 0, row);
                var input = (Control)fields[index + 1];
                input.Dock = DockStyle.Fill;
                table.Controls.Add(input, 1, row);
            }
            // Empty last row takes the spare height, so the last visible field keeps its own height
            // and its label stays next to it.
            table.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            table.RowCount = fields.Length / 2 + 1;
            return table;
        }

        private void UpdateChoices()
        {
            if (!IsSplit && mode.SelectedIndex == 0)
                mode.SelectedIndex = 1;
            bool existing = mode.SelectedIndex == 0;
            SetFieldVisible(existingZone, existing);
            SetFieldVisible(newZone, !existing);
            copy.Enabled = existing;
            SetFieldVisible(existingNetwork, !createNetwork.Checked);
            SetFieldVisible(network, createNetwork.Checked);
            SetFieldVisible(ipv4, createNetwork.Checked);
            SetFieldVisible(ipv6, createNetwork.Checked);
        }

        private static void SetFieldVisible(Control field, bool visible)
        {
            var table = (TableLayoutPanel)field.Parent;
            table.GetControlFromPosition(0, table.GetRow(field)).Visible = visible;
            field.Visible = visible;
        }

        private void ShowStep(int index)
        {
            step = index;
            var titles = new[] { "DNS zone", "Zone Scope", "Client networks", "Query policy", "Review the configuration", "Verify and synchronize" };
            var notes = new[]
            {
                "Split DNS lets the same DNS name return different answers to different clients. Choose a primary forward zone or create one. An AD-integrated zone is stored in Active Directory and requires a DNS server on a domain controller.",
                "A Zone Scope is a separate set of answers in the same zone. The default scope answers normally. The custom scope answers selected clients. For an existing zone, copy the default records if you want both groups to start with the same answers.",
                "A client network defines which clients get custom answers. Choose a saved DNS client network or create one using CIDR prefixes, for example 192.0.2.0/24. The DNS server looks at the address of the client that sends the query to it.",
                "A policy sends matching clients to the custom scope. For a safe trial, enter a new test name and two different IP addresses. With a test name the policy applies only to that name. Leave the policy disabled if you still need to prepare records.",
                "Review the planned changes on this server. Finish applies them. Existing rules may take precedence. Test both client networks before relying on the new configuration.",
                "These are the expected answers from the records and the new policy. Confirm them with DNS queries from within each network. Synchronization previews policy changes and can create a missing zone with its records, scopes, networks and policies."
            };
            header.Text = DnsText.Format("Step {0} of {1} · {2}", IsSplit ? index + 1 : index == 0 ? 1 : 2,
                IsSplit ? pages.Length : 2, DnsText.Get(titles[index]));
            explanation.Text = DnsText.Get(!IsSplit && index == 0 ? "A standard DNS zone serves one set of records. Choose where to store the new primary zone." : notes[index]);
            for (int i = 0; i < pages.Length; i++)
                pages[i].Visible = i == index;
            back.Enabled = index > 0 && !applied;
            next.Text = DnsText.Get(index == 5 ? "Close" : index == 4 ? "Finish" : "Next");
            close.Visible = !applied;
            status.Text = "";
        }

        private string Zone { get { return (mode.SelectedIndex == 0 ? existingZone.Text : newZone.Text).Trim().TrimEnd('.'); } }

        private async Task Advance()
        {
            if (busy)
                return;
            if (applied)
            {
                DialogResult = DialogResult.OK;
                Close();
                return;
            }
            if (step < 3 && IsSplit)
            {
                if ((step == 0 && Zone.Length == 0) || (step == 1 && scope.Text.Trim().Length == 0) ||
                    (step == 2 && (createNetwork.Checked ? network.Text : existingNetwork.Text).Trim().Length == 0))
                {
                    status.Text = DnsText.Get("Complete the required fields.");
                    return;
                }
                ShowStep(step + 1);
                return;
            }
            if (Zone.Length == 0)
            {
                status.Text = DnsText.Get("Complete the required fields.");
                return;
            }
            bool apply = step == 4;
            busy = true;
            next.Enabled = back.Enabled = close.Enabled = body.Enabled = false;
            status.Text = DnsText.Get(apply ? "Applying Split DNS configuration..." : "Checking configuration...");
            try
            {
                if (!apply)
                {
                    var values = new Dictionary<string, string>
                    {
                        { "Operation", "Preview" }, { "SetupZoneMode", new[] { "Existing", "File", "AD" }[mode.SelectedIndex] },
                        { "SetupSplit", IsSplit.ToString() },
                        { "CopyDefaultRecords", (copy.Checked && mode.SelectedIndex == 0).ToString() }, { "Name", policy.Text.Trim() },
                        { "ClientSubnet", (createNetwork.Checked ? network.Text : existingNetwork.Text).Trim() },
                        { "IPv4Prefixes", ipv4.Text.Trim() }, { "IPv6Prefixes", ipv6.Text.Trim() },
                        { "SetupCreateNetwork", createNetwork.Checked.ToString() }, { "SetupEnable", enable.Checked.ToString() },
                        { "SetupHost", host.Text.Trim() }, { "SetupDefaultAddress", standardAnswer.Text.Trim() },
                        { "SetupScopeAddress", customAnswer.Text.Trim() }
                    };
                    var preview = await request(Zone, scope.Text.Trim(), values);
                    prepared = values;
                    prepared["Operation"] = "Apply";
                    prepared["ExpectedPlan"] = Convert.ToString(preview.Properties["_Plan"].Value);
                    summary.Lines = !IsSplit ? new[]
                    {
                        DnsText.Format("Server: {0}", server), DnsText.Format("Zone: {0} · {1}", Zone, mode.Text)
                    } : new[]
                    {
                        DnsText.Format("Server: {0}", server),
                        DnsText.Format("Zone: {0} · {1}", Zone, mode.Text),
                        DnsText.Format("Create custom scope: {0}", scope.Text.Trim()),
                        DnsText.Format("Copy default records: {0}", DnsText.Get(copy.Checked && mode.SelectedIndex == 0 ? "Yes" : "No")),
                        DnsText.Format("Client network: {0} ({1}) · {2}", values["ClientSubnet"], preview.Properties["Cidrs"].Value,
                            DnsText.Get(createNetwork.Checked ? "Create" : "Reuse existing")),
                        DnsText.Format("Create policy: {0} · {1}", values["Name"], DnsText.Get(enable.Checked ? "Enabled" : "Disabled")),
                        DnsText.Format("Existing zonal policies: {0}", preview.Properties["ExistingPolicies"].Value),
                        values["SetupHost"].Length == 0 ? DnsText.Get("Policy applies to queries from the selected client network.")
                            : DnsText.Format("Test name: {0}.{1} · default {2} · custom {3}", values["SetupHost"], Zone, values["SetupDefaultAddress"], values["SetupScopeAddress"])
                    };
                    ShowStep(4);
                }
                else
                {
                    await request(Zone, scope.Text.Trim(), prepared);
                    applied = true;
                    busy = false;
                    if (IsSplit)
                    {
                        checkName.Text = host.Text.Trim().Length > 0 ? host.Text.Trim() + "." + Zone : Zone;
                        body.Enabled = true;
                        ShowStep(5);
                        await VerifyAnswers();
                    }
                    else
                    {
                        DialogResult = DialogResult.OK;
                        Close();
                    }
                }
            }
            catch (Exception error)
            {
                status.Text = DnsText.Report(error.Message);
            }
            finally
            {
                busy = false;
                next.Enabled = close.Enabled = body.Enabled = true;
                back.Enabled = step > 0 && !applied;
            }
        }

        private async Task VerifyAnswers()
        {
            if (busy)
                return;
            busy = true;
            check.Enabled = sync.Enabled = next.Enabled = false;
            status.Text = DnsText.Get("Checking configuration...");
            try
            {
                var values = new Dictionary<string, string>(prepared);
                values["Operation"] = "Verify";
                values["SetupCheckName"] = checkName.Text;
                var result = await request(Zone, scope.Text.Trim(), values);
                Func<string, string> read = key => Convert.ToString(result.Properties[key].Value);
                Func<string, string> answer = value => value.Length == 0 ? DnsText.Get("No explicit records for this name.") : value;
                string selectedScope = read("SelectedScope");
                answers.Lines = new[]
                {
                    read("Query"), "",
                    DnsText.Format("Selected network ({0}) · scope {1}", values["ClientSubnet"], selectedScope),
                    answer(read(string.Equals(selectedScope, Zone, StringComparison.OrdinalIgnoreCase) ? "Standard" : "Custom")), "",
                    DnsText.Format("Other networks · default scope {0}", Zone), answer(read("Standard")), "",
                    read("Enabled") == "False" ? DnsText.Get("The policy is disabled. Both groups use the standard scope under this setup.")
                        : read("MatchesTestName") == "False" ? DnsText.Get("This name is outside the new policy’s test-name criterion.") : "",
                    DnsText.Format("Earlier enabled zone policies: {0}", read("EarlierPolicies"))
                };
                status.Text = "";
            }
            catch (Exception error) { status.Text = DnsText.Report(error.Message); }
            finally { busy = false; check.Enabled = sync.Enabled = next.Enabled = true; }
        }
    }
}
