using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Management.Automation;
using System.Security;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.ManagementConsole;
using Microsoft.Win32;
using MmcAction = Microsoft.ManagementConsole.Action;

namespace SplitDns
{
    [RunInstaller(true)]
    public sealed class Installer : SnapInInstaller { }

    [SnapInSettings("{2C083166-13C9-4EF3-8429-7036078155A3}",
        DisplayName = "Split DNS", Description = "Browse Windows DNS scopes and policies", UseCustomHelp = true)]
    public sealed class SplitDnsSnapIn : SnapIn
    {
        private readonly DnsNavigation navigation;

        public SplitDnsSnapIn()
        {
            foreach (string icon in DnsIcons.CommandKeys)
            {
                SmallImages.Add(DnsIcons.CommandImage(icon));
                LargeImages.Add(DnsIcons.LargeCommandImage(icon));
            }
            navigation = new DnsNavigation(this);
            RootNode = navigation.Root;
        }

        protected override void OnInitialize()
        {
            base.OnInitialize();
            // MMC Help menu and F1: the snap-in help window instead of the generic MMC help.
            // The topic comes from the page of this snap-in instance: with the snap-in added twice, or with several
            // console windows, each instance answers for its own view, not for the one created last.
            SnapInCallbackService.RegisterSnapInHelpTopicCallback(this, topic =>
            {
                string key = topic as string;
                DnsHelp.Show(null, string.IsNullOrEmpty(key) ? navigation.HelpTopic() : key);
            });
        }

        protected override void OnShutdown(AsyncStatus status)
        {
            navigation.Dispose();
            base.OnShutdown(status);
        }
    }

    public sealed class DnsViewHost : UserControl, IFormViewControl
    {
        // One DnsBrowser serves the snap-in. With a second console window it moves to the window shown last;
        // the other window shows this link to take it back instead of a blank, dead pane.
        private readonly LinkLabel elsewhere = new LinkLabel
        {
            Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleCenter, Visible = false,
            Text = DnsText.Get("This page is open in another console window. Click here to show it in this window.")
        };
        private DnsFormView view;

        public DnsViewHost()
        {
            Controls.Add(elsewhere);
            elsewhere.LinkClicked += (sender, args) => TakeBack();
            ControlAdded += (sender, args) => { if (args.Control is DnsBrowser) elsewhere.Visible = false; };
            ControlRemoved += (sender, args) =>
            {
                if (args.Control is DnsBrowser && !IsDisposed && !Disposing) elsewhere.Visible = true;
            };
        }

        public void Initialize(FormView view)
        {
            this.view = view as DnsFormView;
            Dock = DockStyle.Fill;
            if (Parent != null)
                Size = Parent.ClientSize;
        }

        private void TakeBack()
        {
            var node = view == null ? null : view.ScopeNode as DnsScopeNode;
            if (node != null) node.Navigation.Show(view, this, node);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                foreach (var control in Controls.OfType<DnsBrowser>().ToArray())
                    Controls.Remove(control);
            base.Dispose(disposing);
        }
    }

    internal sealed class DnsScopeNode : ScopeNode
    {
        internal readonly DnsNavigation Navigation;
        internal readonly string Key;
        internal TreeNode Model;
        internal ConnectionProfile Profile;
        private readonly List<MmcAction> pageCommands = new List<MmcAction>();
        private string pageSignature;

        internal DnsScopeNode(DnsNavigation navigation, string key, string title, string icon, bool expandable)
            : base(!expandable) // MMC parameter is hideExpandIcon
        {
            Navigation = navigation;
            Key = key;
            LanguageIndependentName = key;
            DisplayName = title;
            ImageIndex = SelectedImageIndex = Array.IndexOf(DnsIcons.CommandKeys, icon);
            ViewDescriptions.Add(new FormViewDescription
            {
                DisplayName = "Split DNS", ViewType = typeof(DnsFormView), ControlType = typeof(DnsViewHost)
            });
            ViewDescriptions.DefaultIndex = 0;
        }

        protected override async void OnExpand(AsyncStatus status)
        {
            if (Model == null) return;
            status.EnableManualCompletion();
            string error = null;
            try
            {
                await Navigation.Expand(Model);
            }
            catch (Exception failure)
            {
                error = DnsText.Report(failure.Message);
            }
            // async void: an exception here would reach the MMC thread and close the console.
            // Complete can throw when the node was removed or the snap-in shut down meanwhile.
            try { status.Complete(error ?? "", error == null); }
            catch (Exception failure)
            {
                System.Diagnostics.Trace.TraceWarning("Could not complete MMC expand: {0}", failure);
            }
        }

        protected override void OnAction(MmcAction action, AsyncStatus status)
        {
            var command = action.Tag as System.Action;
            if (command != null)
                Navigation.Dispatch(command);
        }

        internal MmcAction AddCommand(string title, string icon, System.Action command, bool enabled = true)
        {
            var action = new MmcAction
            {
                DisplayName = DnsText.Get(title), Enabled = enabled, Tag = command,
                ImageIndex = Array.IndexOf(DnsIcons.CommandKeys, icon)
            };
            ActionsPaneItems.Add(action);
            return action;
        }

        internal void SetPageCommands(IEnumerable<Button> commands, Func<Button, string> iconFor)
        {
            var buttons = commands.ToArray();
            string signature = string.Join("\u001f", buttons.Select(button => button.Text + "\u001e" + button.Enabled));
            if (signature == pageSignature) return;
            foreach (var action in pageCommands)
                ActionsPaneItems.Remove(action);
            pageCommands.Clear();
            foreach (var button in buttons)
                pageCommands.Add(AddCommand(button.Text, iconFor(button), () =>
                {
                    if (Navigation.IsCurrent(this) && button.Enabled && button.Visible) button.PerformClick();
                }, button.Enabled));
            pageSignature = signature;
        }
    }

    internal sealed class DnsNavigation : IDisposable
    {
        internal readonly DnsScopeNode Root;
        private readonly DnsScopeNode saved;
        private readonly SplitDnsSnapIn owner;
        private DnsBrowser browser;
        private DnsFormView activeView;
        private TreeNode pendingSelection;
        private bool selectionRequested;
        private bool disposed;

        internal DnsNavigation(SplitDnsSnapIn owner)
        {
            this.owner = owner;
            Root = new DnsScopeNode(this, "SplitDns", "Split DNS", "split", true);
            saved = new DnsScopeNode(this, "Connections", DnsText.Get("Saved connections"), "folder", true);
            Root.Children.Add(saved);
            Root.AddCommand("Connect", "server", () => browser.ConnectNative());
            Root.AddCommand("Add...", "add", () => browser.EditNativeProfile(null));
            saved.AddCommand("Add...", "add", () => browser.EditNativeProfile(null));
            try { SetProfiles(ConnectionProfiles.Read()); }
            catch (System.Security.SecurityException) { }
            catch (UnauthorizedAccessException) { }
            catch (IOException) { }
        }

        internal void Show(DnsFormView view, DnsViewHost host, DnsScopeNode node)
        {
            if (disposed || host == null || host.IsDisposed) return;
            activeView = view;
            if (browser == null)
                browser = new DnsBrowser { Dock = DockStyle.Fill };
            if (browser.Parent != host)
                host.Controls.Add(browser);
            browser.AttachNative(this, view);
            browser.RequestNativePage(node);
            if (selectionRequested) Dispatch(SelectPendingNode);
        }

        internal void Hide(DnsFormView view)
        {
            if (activeView == view) activeView = null;
        }

        // Help topic for the page of this instance; null before the first view is shown or after it is disposed.
        internal string HelpTopic()
        {
            if (disposed || browser == null || browser.IsDisposed) return null;
            try { return browser.HelpTopic(); }
            catch (ObjectDisposedException) { return null; }
        }

        internal bool IsActive(DnsFormView view)
        {
            return activeView == view;
        }

        internal bool IsCurrent(DnsScopeNode node)
        {
            return activeView != null && activeView.ScopeNode == node;
        }

        internal void Dispatch(System.Action command)
        {
            if (!disposed && browser != null && !browser.IsDisposed)
                owner.BeginInvoke(new MethodInvoker(() =>
                {
                    if (!disposed && !browser.IsDisposed) command();
                }));
        }

        internal Task Expand(TreeNode node)
        {
            return browser == null || disposed ? Task.FromResult(0) : browser.ExpandNativeNode(node);
        }

        internal void SetProfiles(IList<ConnectionProfile> profiles)
        {
            foreach (DnsScopeNode node in saved.Children.ToArray().Cast<DnsScopeNode>())
                if (!profiles.Any(profile => profile.Id == node.Key))
                    saved.Children.Remove(node);
            foreach (var profile in profiles)
            {
                var node = saved.Children.Cast<DnsScopeNode>().FirstOrDefault(child => child.Key == profile.Id);
                string title = profile.Server + (profile.CurrentUser ? "" : " · " + profile.UserName);
                if (node == null)
                {
                    node = new DnsScopeNode(this, profile.Id, title, "server", false);
                    var profileNode = node;
                    node.AddCommand("Open", "server", () => browser.OpenNativeProfile(profileNode.Profile));
                    node.AddCommand("Edit...", "edit", () => browser.EditNativeProfile(profileNode.Profile));
                    node.AddCommand("Delete...", "remove", () => browser.DeleteNativeProfile(profileNode.Profile));
                    saved.Children.Add(node);
                }
                node.Profile = profile;
                if (node.DisplayName != title) node.DisplayName = title;
            }
        }

        internal void Sync(TreeNodeCollection nodes)
        {
            if (!disposed) SyncChildren(Root, nodes, saved);
        }

        // MMC expands a scope node once. Nodes reused after a reconnect would keep that state and never
        // ask for their children again, so a new connection starts from fresh server nodes.
        internal void ResetServerNodes()
        {
            if (disposed) return;
            foreach (DnsScopeNode node in Root.Children.ToArray().Cast<DnsScopeNode>())
                if (node != saved) Root.Children.Remove(node);
        }

        private void SyncChildren(DnsScopeNode parent, TreeNodeCollection nodes, DnsScopeNode keep = null)
        {
            var existing = parent.Children.Cast<DnsScopeNode>().Where(node => node != keep)
                .ToDictionary(node => node.Key, StringComparer.OrdinalIgnoreCase);
            var retained = new HashSet<DnsScopeNode>();
            foreach (TreeNode model in nodes)
            {
                string key = DnsBrowser.NativeNodeKey(model);
                DnsScopeNode node;
                if (!existing.TryGetValue(key, out node))
                {
                    node = new DnsScopeNode(this, key, model.Text, model.ImageKey, DnsBrowser.NativeNodeExpands(model));
                    node.AddCommand("Refresh", "refresh", () =>
                    {
                        if (IsCurrent(node)) browser.RequestNativePage(node, true);
                        else Select(node.Model);
                    });
                    node.Model = model;
                    SyncChildren(node, model.Nodes);
                    parent.Children.Add(node);
                }
                else
                {
                    node.Model = model;
                    if (node.DisplayName != model.Text) node.DisplayName = model.Text;
                    int icon = Array.IndexOf(DnsIcons.CommandKeys, model.ImageKey);
                    if (node.ImageIndex != icon) node.ImageIndex = node.SelectedImageIndex = icon;
                    SyncChildren(node, model.Nodes);
                }
                retained.Add(node);
            }
            foreach (DnsScopeNode node in existing.Values)
                if (!retained.Contains(node)) parent.Children.Remove(node);
        }

        internal void Select(TreeNode model)
        {
            pendingSelection = model;
            selectionRequested = true;
            Dispatch(SelectPendingNode);
        }

        private void SelectPendingNode()
        {
            if (!selectionRequested || activeView == null) return;
            var target = pendingSelection == null ? Root : Find(Root, pendingSelection);
            selectionRequested = false;
            pendingSelection = null;
            if (target != null) activeView.SelectNativeNode(target);
        }

        private static DnsScopeNode Find(DnsScopeNode parent, TreeNode model)
        {
            foreach (DnsScopeNode child in parent.Children)
            {
                if (child.Model == model) return child;
                var found = Find(child, model);
                if (found != null) return found;
            }
            return null;
        }

        public void Dispose()
        {
            disposed = true;
            activeView = null;
            if (browser != null) browser.Dispose();
        }
    }

    public sealed class DnsFormView : FormView
    {
        private string commandSignature;

        internal void PublishCommands(IEnumerable<Button> commands, Func<Button, string> iconFor)
        {
            var available = commands.ToList();
            string signature = string.Join("\u001f", available.Select(button =>
                (button.AccessibleName ?? button.Text) + "\u001e" + iconFor(button) + "\u001e" + button.Enabled));
            if (signature == commandSignature)
                return;
            ActionsPaneItems.Clear();
            foreach (Button button in available)
            {
                string title = button.AccessibleName ?? button.Text;
                ActionsPaneItems.Add(new MmcAction
                {
                    DisplayName = title, Description = button.Tag as string ?? title, Tag = button, Enabled = button.Enabled,
                    ImageIndex = Array.IndexOf(DnsIcons.CommandKeys, iconFor(button))
                });
            }
            commandSignature = signature;
        }

        protected override void OnAction(MmcAction action, AsyncStatus status)
        {
            var button = action.Tag as Button;
            var node = ScopeNode as DnsScopeNode;
            if (button != null && node != null)
                node.Navigation.Dispatch(() =>
                {
                    if (node.Navigation.IsActive(this) && button.Enabled && button.Visible)
                        button.PerformClick();
                });
        }

        protected override void OnShow()
        {
            base.OnShow();
            var node = ScopeNode as DnsScopeNode;
            if (node != null) node.Navigation.Show(this, Control as DnsViewHost, node);
        }

        protected override void OnHide()
        {
            var node = ScopeNode as DnsScopeNode;
            if (node != null)
            {
                // Scope node actions are shared by all console windows: clear them only when this window
                // owned the page, otherwise another window showing the same node loses its commands.
                bool owned = node.Navigation.IsActive(this);
                node.Navigation.Hide(this);
                if (owned) node.SetPageCommands(new Button[0], button => "");
            }
            base.OnHide();
        }

        internal void SelectNativeNode(DnsScopeNode node)
        {
            if (ScopeNode != node) SelectScopeNode(node);
            else if (Control != null)
                foreach (var browser in Control.Controls.OfType<DnsBrowser>())
                    browser.RequestNativePage(node);
        }

        internal bool PublishScopeCommands(TreeNode model, IEnumerable<Button> commands, Func<Button, string> iconFor)
        {
            var node = ScopeNode as DnsScopeNode;
            if (node == null || node.Model == null || node.Model != model || !node.Navigation.IsActive(this))
                return false;
            node.SetPageCommands(commands, iconFor);
            return true;
        }
    }

    internal sealed class ConnectionProfile
    {
        public readonly string Id;
        public readonly string Server;
        public readonly string UserName;
        public readonly bool CurrentUser;

        public ConnectionProfile(string id, string server, string userName, bool currentUser)
        {
            Id = id;
            Server = server;
            UserName = userName;
            CurrentUser = currentUser;
        }

        public static bool IsUpn(string value)
        {
            return Regex.IsMatch(value, @"\A[^@\\\s]+@[^@\\\s]+\z");
        }
    }

    internal static class ConnectionProfiles
    {
        private const string SettingsKey = @"Software\SplitDns\Connection";
        private const string ProfilesKey = SettingsKey + @"\Profiles";
        private const string LegacyId = "legacy";

        public static IList<ConnectionProfile> Read()
        {
            var result = new List<ConnectionProfile>();
            using (RegistryKey key = Registry.CurrentUser.OpenSubKey(ProfilesKey))
            {
                if (key != null)
                    foreach (string id in key.GetValueNames())
                    {
                        var fields = key.GetValue(id) as string[];
                        if (fields != null && fields.Length == 3 && Uri.CheckHostName(fields[0]) == UriHostNameType.Dns &&
                            (fields[2] == "Current" || (fields[2] == "Explicit" && ConnectionProfile.IsUpn(fields[1]))))
                            result.Add(new ConnectionProfile(id, fields[0], fields[1], fields[2] == "Current"));
                    }
            }
            using (RegistryKey legacy = Registry.CurrentUser.OpenSubKey(SettingsKey))
            {
                if (legacy != null && !result.Any(profile => profile.Id == LegacyId) && !Equals(legacy.GetValue("ProfilesMigrated"), 1))
                {
                    string server = legacy.GetValue("Server") as string ?? "";
                    string user = legacy.GetValue("UserName") as string ?? "";
                    if (Uri.CheckHostName(server) == UriHostNameType.Dns)
                        result.Add(new ConnectionProfile(LegacyId, server, ConnectionProfile.IsUpn(user) ? user : "", true));
                }
            }
            return result.OrderBy(profile => profile.Server, StringComparer.OrdinalIgnoreCase)
                .ThenBy(profile => profile.UserName, StringComparer.OrdinalIgnoreCase).ToList();
        }

        public static void Save(ConnectionProfile profile, bool rejectDuplicate)
        {
            var duplicate = Read().FirstOrDefault(item => item.Id != profile.Id &&
                string.Equals(item.Server, profile.Server, StringComparison.OrdinalIgnoreCase) &&
                item.CurrentUser == profile.CurrentUser && (profile.CurrentUser ||
                    string.Equals(item.UserName, profile.UserName, StringComparison.OrdinalIgnoreCase)));
            if (duplicate != null && rejectDuplicate)
                throw new InvalidOperationException("A profile for this server and account already exists.");
            string id = profile.Id ?? (duplicate == null ? Guid.NewGuid().ToString("N") : duplicate.Id);
            using (RegistryKey key = Registry.CurrentUser.CreateSubKey(ProfilesKey))
                key.SetValue(id, new[] { profile.Server, profile.UserName, profile.CurrentUser ? "Current" : "Explicit" }, RegistryValueKind.MultiString);
            if (id == LegacyId)
                MarkMigrated();
        }

        public static void Delete(ConnectionProfile profile)
        {
            if (profile.Id == LegacyId)
                MarkMigrated();
            using (RegistryKey key = Registry.CurrentUser.OpenSubKey(ProfilesKey, true))
                if (key != null)
                    key.DeleteValue(profile.Id, false);
        }

        private static void MarkMigrated()
        {
            using (RegistryKey key = Registry.CurrentUser.CreateSubKey(SettingsKey))
                key.SetValue("ProfilesMigrated", 1, RegistryValueKind.DWord);
        }
    }

    internal sealed class ConnectionDialog : Form
    {
        private readonly RadioButton local = new RadioButton { Text = DnsText.Get("Local DNS server"), Checked = true, AutoSize = true };
        private readonly RadioButton remote = new RadioButton { Text = DnsText.Get("Remote DNS server (Kerberos)"), AutoSize = true };
        private readonly TextBox host = new TextBox();
        private readonly CheckBox current = new CheckBox { Text = DnsText.Get("Use current Windows user"), Checked = true, AutoSize = true };
        private readonly TextBox user = new TextBox();
        private readonly TextBox password = new TextBox { UseSystemPasswordChar = true, ShortcutsEnabled = false };
        private readonly CheckBox remember = new CheckBox { Text = DnsText.Get("Save in connection list"), AutoSize = true };
        private readonly ConnectionProfile saved;
        private readonly bool editingProfile;
        private Label passwordLabel;

        public string RemoteServer { get { return remote.Checked ? host.Text.Trim() : null; } }
        public bool Remember { get { return saved == null && !editingProfile && remember.Checked && remote.Checked; } }
        public ConnectionProfile Profile
        {
            get { return new ConnectionProfile(saved == null ? null : saved.Id, RemoteServer, user.Text.Trim(), current.Checked); }
        }

        public ConnectionDialog(ConnectionProfile saved = null, bool editingProfile = false)
        {
            this.saved = saved;
            this.editingProfile = editingProfile;
            Text = DnsText.Get(editingProfile ? saved == null ? "Add DNS connection" : "Edit DNS connection" : "Connect to DNS");
            ClientSize = new Size(520, 257);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterParent;
            MaximizeBox = MinimizeBox = ShowInTaskbar = false;
            local.Location = new Point(16, 15);
            remote.Location = new Point(192, 15);
            current.Location = new Point(150, 82);
            remember.Location = new Point(150, 182);
            AddField("Server DNS name", host, 49);
            AddField("User name (UPN)", user, 113);
            passwordLabel = AddField("Password", password, 146);
            var ok = new Button { Text = DnsText.Get(editingProfile ? "Save" : "Connect"), AutoSize = true };
            var cancel = new Button { Text = DnsText.Get("Cancel"), AutoSize = true, DialogResult = DialogResult.Cancel };
            var footer = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, WrapContents = false,
                FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(12, 0, 12, 8) };
            footer.Controls.AddRange(new Control[] { cancel, ok });
            Controls.AddRange(new Control[] { local, remote, current, remember, footer });
            AcceptButton = ok;
            CancelButton = cancel;
            local.CheckedChanged += (sender, args) => UpdateFields();
            remote.CheckedChanged += (sender, args) => UpdateFields();
            current.CheckedChanged += (sender, args) => UpdateFields();
            ok.Click += (sender, args) => Confirm();
            if (saved != null || editingProfile)
                remote.Checked = true;
            if (saved != null)
            {
                host.Text = saved.Server;
                current.Checked = saved.CurrentUser;
                user.Text = saved.UserName;
            }
            if (editingProfile || saved != null)
                local.Visible = remote.Visible = remember.Visible = false;
            if (editingProfile)
                passwordLabel.Visible = password.Visible = false;
            if (!editingProfile && saved != null)
                host.ReadOnly = user.ReadOnly = true;
            Shown += (sender, args) =>
            {
                if (!editingProfile && saved != null && !saved.CurrentUser) password.Focus();
                else if (editingProfile) host.Focus();
            };
            UpdateFields();
            DnsTheme.Dialog(this, ok, "server");
        }

        private Label AddField(string title, TextBox input, int y)
        {
            var label = new Label { Text = DnsText.Get(title), Bounds = new Rectangle(16, y + 3, 130, 22) };
            Controls.Add(label);
            input.Bounds = new Rectangle(150, y, 350, 24);
            Controls.Add(input);
            return label;
        }

        private void UpdateFields()
        {
            host.Enabled = remember.Enabled = remote.Checked;
            current.Enabled = remote.Checked && (editingProfile || saved == null);
            user.Enabled = remote.Checked && !current.Checked;
            password.Enabled = user.Enabled && !editingProfile;
            if (!password.Enabled)
                password.Clear();
        }

        private void Confirm()
        {
            if (remote.Checked && Uri.CheckHostName(RemoteServer) != UriHostNameType.Dns)
            {
                DnsText.Message(this, "Enter the server DNS name, for example dc01.example.com.", Text);
                host.Focus();
                return;
            }
            if (remote.Checked && !current.Checked &&
                (!ConnectionProfile.IsUpn(user.Text.Trim()) || (!editingProfile && password.TextLength == 0)))
            {
                DnsText.Message(this, editingProfile ? "Enter the account UPN, for example dnsadmin@example.com."
                    : "Enter the account UPN and password.", Text);
                return;
            }
            DialogResult = DialogResult.OK;
        }

        public PSCredential TakeCredential()
        {
            if (!remote.Checked || current.Checked)
                return null;
            var secret = new SecureString();
            foreach (char character in password.Text)
                secret.AppendChar(character);
            password.Clear();
            secret.MakeReadOnly();
            return new PSCredential(user.Text.Trim(), secret);
        }
    }

    public sealed class DnsBrowser : UserControl, IFormViewControl
    {
        private enum Page
        {
            Server, ForwardZones, ReverseZones, ConditionalForwarders, DnsMaintenance, ScopeDirectory, PolicyDirectory, Zone, Scopes, ScopedNames, ScopedNameDetails, Records, Policies, Replication, ClientSubnets,
            RecursionScopes, ServerInterfaces, QueryTypes, ReplicationDetails, ReplicationNetworks, ZoneNetworks, NetworkPolicies,
            PolicyDeployment, NetworkDeployment, DeploymentProbe, ScopeDeployment, RecordRepair, Backup, SplitSetup, ZoneProperties, DnsMoveCheck, DnsAudit, DnsSec, TransferPolicies, Journal, ReplaceWizard
        }

        private static readonly string[] RecordTypes = { "A", "AAAA", "CNAME", "DNAME", "PTR", "TXT", "MX", "SRV", "NAPTR" };

        private sealed class DnsPage
        {
            public readonly Page Page;
            public readonly string Zone;
            public readonly string Scope;
            public bool ScopedNamesLoaded;
            public bool SplitConfigured;
            public bool NavigationLoaded;

            public DnsPage(Page page, string zone = null, string scope = null)
            {
                Page = page;
                Zone = zone;
                Scope = scope;
            }
        }

        private readonly Button connect = new Button { Text = DnsText.Get("Connect  ▾"), AccessibleName = DnsText.Get("Connect"), AutoSize = true };
        private readonly ContextMenuStrip connectionMenu = new ContextMenuStrip();
        private readonly Button disconnect = new Button { Text = DnsText.Get("Disconnect"), AutoSize = true, Enabled = false };
        private readonly Button refresh = new Button { Text = DnsText.Get("Refresh"), AutoSize = true, Enabled = false };
        private readonly Button add = new Button { Text = DnsText.Get("Add"), AutoSize = true };
        private readonly Button edit = new Button { Text = DnsText.Get("Edit"), AutoSize = true };
        private readonly Button remove = new Button { Text = DnsText.Get("Remove"), AutoSize = true };
        private readonly Button toggle = new Button { Text = DnsText.Get("Enable / Disable"), AutoSize = true };
        private readonly Button compare = new Button { Text = DnsText.Get("Compare records..."), AutoSize = true, Visible = false };
        private readonly Button compareNetworks = new Button { Text = DnsText.Get("Check client networks..."), Visible = false };
        private readonly Button statusGuide = new Button
        {
            Text = DnsText.Get("Status guide..."), Visible = false,
            Tag = DnsText.Get("Configured: scope and enabled policy. Scopes only: no enabled matching rule. Not verified: check failed.")
        };
        private readonly Button sync = new Button { Text = DnsText.Get("Update replica..."), AutoSize = true, Visible = false };
        private readonly Button syncAdBatch = new Button { Text = DnsText.Get("Replicate AD to selected NS..."), AutoSize = true, Visible = false };
        private readonly Button copyPolicy = new Button { Text = DnsText.Get("Copy to NS..."), AutoSize = true, Visible = false };
        private readonly Button copyMissingNetworks = new Button { Text = DnsText.Get("Copy all missing networks to NS..."), Visible = false };
        private readonly Button copyZonePolicies = new Button { Text = DnsText.Get("Copy all zone policies to NS..."), Visible = false };
        private readonly Button renameScope = new Button { Text = DnsText.Get("Rename scope..."), Visible = false };
        private readonly Button splitSetup = new Button { Text = DnsText.Get("Split DNS setup wizard"), Visible = false };
        private readonly Button newZone = new Button { Text = DnsText.Get("Add DNS zone..."), Visible = false };
        private readonly Button deleteZone = new Button { Text = DnsText.Get("Delete DNS zone..."), Visible = false };
        private readonly Button zoneProperties = new Button { Text = DnsText.Get("Zone properties..."), Visible = false };
        private readonly Button dnsAudit = new Button { Text = DnsText.Get("DNS server audit..."), Visible = false };
        // The last audit report of this connection: a double-click on a finding hides it, this command shows it again as it was.
        private readonly Button auditReportButton = new Button { Text = DnsText.Get("Back to the audit report"), Visible = false };
        private DnsAuditDialog auditReport;
        private string auditReportServer;
        private readonly Button dnsSec = new Button { Text = DnsText.Get("DNSSEC..."), Visible = false };
        private readonly Button transferPolicies = new Button { Text = DnsText.Get("Zone transfer policies..."), Visible = false };
        private readonly Button changeJournal = new Button { Text = DnsText.Get("Change journal..."), Visible = false };
        private readonly Button replaceWizard = new Button { Text = DnsText.Get("Replace address or name..."), Visible = false };
        private readonly Button testForwarders = new Button { Text = DnsText.Get("Check forwarding from DCs..."), Visible = false };
        private readonly Button forwarderScope = new Button { Text = DnsText.Get("Change AD replication scope..."), Visible = false };
        private readonly Button serverOverview = new Button { Text = DnsText.Get("DNS server overview..."), Visible = false };
        private readonly Button responseTable = new Button { Text = DnsText.Get("DNS response table..."), Visible = false };
        private readonly Button simulatePolicy = new Button { Text = DnsText.Get("Simulate DNS policy..."), Visible = false };
        private readonly Button searchReferences = new Button { Text = DnsText.Get("Search all zones..."), Visible = false };
        private readonly Button controllerReferences = new Button { Text = DnsText.Get("Retired DC cleanup..."), Visible = false };
        private readonly Button adLeftovers = new Button { Text = DnsText.Get("AD leftovers cleanup..."), Visible = false };
        private readonly Button cacheEntry = new Button { Text = DnsText.Get("Find DNS cache name..."), Visible = false };
        private readonly Button dnsEvents = new Button { Text = DnsText.Get("DNS event logs..."), Visible = false };
        private readonly Button scavenge = new Button { Text = DnsText.Get("Preview scavenging..."), Visible = false };
        private readonly Button delegateZone = new Button { Text = DnsText.Get("Add DNS delegation..."), Visible = false };
        private readonly Button recordSecurity = new Button { Text = DnsText.Get("AD record permissions..."), Visible = false };
        private readonly Button exportRecordsCsv = new Button { Text = DnsText.Get("Export records CSV..."), Visible = false };
        private readonly Button importRecordsCsv = new Button { Text = DnsText.Get("Import records CSV..."), Visible = false };
        private readonly Button recordProperties = new Button { Text = DnsText.Get("Record properties..."), Visible = false };
        private readonly Button policyProperties = new Button { Text = DnsText.Get("Policy properties..."), Visible = false };
        private readonly Button verifySplit = new Button { Text = DnsText.Get("Check Split DNS on NS..."), Visible = false };
        private readonly Button back = new Button { Text = DnsText.Get("←"), AccessibleName = DnsText.Get("Back"), Width = 42, Height = 32, Enabled = false };
        private readonly Button forward = new Button { Text = DnsText.Get("→"), AccessibleName = DnsText.Get("Forward"), Width = 42, Height = 32, Enabled = false };
        private readonly Button export = new Button { Text = DnsText.Get("Back up..."), AutoSize = true, Enabled = false };
        private readonly Button restore = new Button { Text = DnsText.Get("Load backup..."), AutoSize = true, Enabled = false };
        private readonly Button viewNetworkPolicies = new Button { Text = DnsText.Get("View policies"), AutoSize = true, Visible = false };
        private readonly Button actionsButton = new Button { Text = DnsText.Get("Actions  ▾"), AutoSize = true, AccessibleName = DnsText.Get("Open action menu") };
        private DnsFormView mmcView;
        private readonly FlowLayoutPanel filterBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Visible = false };
        private readonly TextBox filterText = new TextBox { Width = 220, AccessibleName = DnsText.Get("Search current list") };
        private readonly CheckBox showZonesWithoutPolicies = new CheckBox
        {
            Text = DnsText.Get("Show zones without policies"), AutoSize = true, Visible = false, Margin = new Padding(10, 7, 0, 0)
        };
        private readonly CheckBox showDefaultScopes = new CheckBox
        {
            Text = DnsText.Get("Show default scopes"), AutoSize = true, Visible = false, Margin = new Padding(10, 7, 0, 0)
        };
        private readonly ComboBox searchField = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 105, AccessibleName = DnsText.Get("Search field") };
        private readonly ComboBox typeFilter = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 122, AccessibleName = DnsText.Get("Type or action filter") };
        private readonly ComboBox stateFilter = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 115, AccessibleName = DnsText.Get("State or storage filter") };
        private IList<PSObject> filterRows;
        private DnsPage filterLocation;
        private bool configuringFilters;
        private readonly List<DnsPage> history = new List<DnsPage>();
        private int historyIndex = -1;
        private bool navigating;
        private readonly ContextMenuStrip actions = new ContextMenuStrip();
        private readonly Dictionary<Button, string> commandIcons;
        private Task treeLoad = Task.FromResult(0);
        private readonly TreeView tree = new TreeView { Dock = DockStyle.Fill, HideSelection = false };
        private readonly ImageList navigationIcons = DnsIcons.CreateNavigationList();
        private readonly HashSet<TreeNode> loadingScopedNames = new HashSet<TreeNode>();
        private readonly DataGridView grid = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            MultiSelect = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.DisplayedCells
        };
        private readonly Label status = new Label { Dock = DockStyle.Fill, AutoEllipsis = true, TextAlign = ContentAlignment.MiddleLeft };
        private readonly Label connection = new Label { Dock = DockStyle.Fill, AutoEllipsis = true, TextAlign = ContentAlignment.MiddleRight };
        private readonly Label viewTitle = new Label { Dock = DockStyle.Fill, AutoEllipsis = true, TextAlign = ContentAlignment.MiddleLeft };
        private readonly Label viewContext = new Label { Dock = DockStyle.Bottom, Height = 25, AutoEllipsis = true };
        private readonly Label empty = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleCenter, Padding = new Padding(20) };
        private readonly Panel savedPanel = new Panel { Dock = DockStyle.Fill };
        private readonly DataGridView savedGrid = new DataGridView
        {
            Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false,
            RowHeadersVisible = false, MultiSelect = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect
        };
        private readonly Label savedHint = new Label { Dock = DockStyle.Bottom, Height = 30, TextAlign = ContentAlignment.MiddleLeft };
        private readonly Button openProfile = new Button { Text = DnsText.Get("Open"), AutoSize = true, Enabled = false };
        private readonly Button addProfile = new Button { Text = DnsText.Get("Add..."), AutoSize = true };
        private readonly Button editProfile = new Button { Text = DnsText.Get("Edit..."), AutoSize = true, Enabled = false };
        private readonly Button deleteProfile = new Button { Text = DnsText.Get("Delete..."), AutoSize = true, Enabled = false };
        private string remoteServer;
        private PSCredential credential;
        private bool loading;
        private bool connected;
        private bool connectionVerified;
        private readonly SplitContainer split;
        private DnsNavigation nativeNavigation;
        private DnsScopeNode requestedNativePage;
        private bool requestedNativeRefresh;
        private bool processingNativePage;
        private readonly Dictionary<TreeNode, Task> nativeExpansions = new Dictionary<TreeNode, Task>();
        private int connectionGeneration;
        private readonly HashSet<string> deniedDnsCommands = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // Places where the server refused access since the connection was made: key -> what was refused (yellow banner chip).
        private readonly Dictionary<string, string> limitedAccess = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Label rights = new Label
        {
            AutoSize = true, Visible = false, Anchor = AnchorStyles.Right, Padding = new Padding(8, 3, 8, 3), Margin = new Padding(12, 0, 0, 0),
            BackColor = Color.FromArgb(255, 214, 102), ForeColor = Color.FromArgb(77, 56, 0), Cursor = Cursors.Help
        };
        private readonly ToolTip rightsTip = new ToolTip { AutoPopDelay = 30000, InitialDelay = 200 };
        private readonly HashSet<string> readOnlyRecordZones = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<Button> blockedButtons = new HashSet<Button>();

        private string ConnectedServer
        {
            get { return remoteServer ?? Environment.MachineName + " (local)"; }
        }

        // Help topic (Help/toc.json id) for the page shown now.
        internal string HelpTopic()
        {
            var page = tree.SelectedNode == null ? null : tree.SelectedNode.Tag as DnsPage;
            if (page == null)
                return "connect";
            switch (page.Page)
            {
                case Page.ForwardZones: case Page.ReverseZones: case Page.Zone: return "zone-lists";
                case Page.ConditionalForwarders: return "forwarders";
                case Page.DnsMaintenance: return "maintenance";
                case Page.ScopeDirectory: case Page.Scopes: case Page.ScopedNames: case Page.ScopedNameDetails: return "zone-scopes";
                case Page.PolicyDirectory: case Page.Policies: case Page.ServerInterfaces: case Page.QueryTypes:
                case Page.TransferPolicies: return "policies";
                case Page.Records: return "records";
                case Page.Replication: case Page.ReplicationDetails: case Page.ReplicationNetworks: return "zone-on-ns";
                case Page.ClientSubnets: case Page.ZoneNetworks: case Page.NetworkPolicies: return "client-networks";
                case Page.RecursionScopes: return "root-hints-recursion";
                case Page.PolicyDeployment: case Page.NetworkDeployment: case Page.DeploymentProbe: case Page.ScopeDeployment:
                case Page.RecordRepair: return "ns-sync";
                case Page.Backup: return "backup";
                case Page.SplitSetup: return "split-wizard";
                case Page.ZoneProperties: return "zone-properties";
                case Page.DnsMoveCheck: return "zone-move";
                case Page.DnsAudit: return "audit-run";
                case Page.Journal: return "event-logs";
                default: return "ui-overview";
            }
        }

        public DnsBrowser()
        {
            commandIcons = new Dictionary<Button, string>
            {
                { back, "back" }, { forward, "forward" }, { connect, "server" }, { disconnect, "disconnect" },
                { refresh, "refresh" }, { add, "add" }, { edit, "edit" }, { remove, "remove" }, { toggle, "toggle" },
                { compare, "diagnostics" }, { compareNetworks, "networks" }, { statusGuide, "diagnostics" },
                { sync, "refresh" }, { syncAdBatch, "refresh" }, { copyPolicy, "copy" }, { copyZonePolicies, "copy" },
                { copyMissingNetworks, "copy" }, { renameScope, "edit" }, { splitSetup, "split" }, { newZone, "add" },
                { deleteZone, "remove" }, { zoneProperties, "zone" }, { recordProperties, "records" },
                { policyProperties, "policies" }, { verifySplit, "diagnostics" }, { dnsAudit, "diagnostics" }, { auditReportButton, "diagnostics" },
                { export, "backup" }, { restore, "restore" }, { viewNetworkPolicies, "policies" }
            };
            commandIcons.Add(testForwarders, "diagnostics");
            commandIcons.Add(forwarderScope, "scopes");
            commandIcons.Add(serverOverview, "server");
            commandIcons.Add(responseTable, "diagnostics");
            commandIcons.Add(dnsSec, "zone");
            commandIcons.Add(transferPolicies, "policies");
            commandIcons.Add(changeJournal, "diagnostics");
            commandIcons.Add(replaceWizard, "records");
            commandIcons.Add(simulatePolicy, "policies");
            commandIcons.Add(searchReferences, "diagnostics");
            commandIcons.Add(controllerReferences, "diagnostics");
            commandIcons.Add(adLeftovers, "diagnostics");
            commandIcons.Add(cacheEntry, "records");
            commandIcons.Add(dnsEvents, "records");
            commandIcons.Add(scavenge, "diagnostics");
            commandIcons.Add(delegateZone, "zone");
            commandIcons.Add(recordSecurity, "records");
            commandIcons.Add(exportRecordsCsv, "backup");
            commandIcons.Add(importRecordsCsv, "restore");
            Dock = DockStyle.Fill;
            Font = DnsTheme.Body;
            BackColor = DnsTheme.Canvas;
            ForeColor = DnsTheme.Ink;

            var toolbar = new FlowLayoutPanel
            {
                Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(11, 7, 11, 7), BackColor = DnsTheme.Surface
            };
            toolbar.Controls.AddRange(new Control[] { back, forward, connect, disconnect, refresh, actionsButton });
            foreach (Button button in toolbar.Controls.OfType<Button>())
            {
                button.AutoSizeMode = AutoSizeMode.GrowAndShrink;
                DnsTheme.Button(button, button == connect, button == remove);
            }
            actionsButton.Click += (sender, args) => ShowActionMenu(actionsButton, new Point(0, actionsButton.Height), false);
            var banner = new TableLayoutPanel
            {
                Dock = DockStyle.Top, Height = 61, ColumnCount = 4, RowCount = 1,
                BackColor = DnsTheme.Header, Padding = new Padding(18, 0, 18, 0)
            };
            banner.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 37));
            banner.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 34));
            banner.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 66));
            banner.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            banner.Controls.Add(new PictureBox
            {
                Dock = DockStyle.Fill, SizeMode = PictureBoxSizeMode.CenterImage, Image = DnsIcons.SplitLarge,
                Margin = Padding.Empty
            }, 0, 0);
            banner.Controls.Add(new Label
            {
                Text = DnsText.Get("Split DNS"), Dock = DockStyle.Fill, AutoEllipsis = true,
                TextAlign = ContentAlignment.MiddleLeft, Font = DnsTheme.Product, ForeColor = DnsTheme.HeaderText
            }, 1, 0);
            connection.ForeColor = DnsTheme.HeaderMuted;
            connection.Font = DnsTheme.Emphasis;
            banner.Controls.Add(connection, 2, 0);
            rights.Font = DnsTheme.Emphasis;
            rights.Text = DnsText.Get("Limited rights");
            banner.Controls.Add(rights, 3, 0);

            split = new SplitContainer
            {
                Dock = DockStyle.Fill, Size = new Size(800, 400), SplitterDistance = 238, SplitterWidth = 6,
                BackColor = DnsTheme.Line, FixedPanel = FixedPanel.Panel1
            };
            split.Panel1.BackColor = DnsTheme.Surface;
            split.Panel2.BackColor = DnsTheme.Surface;
            tree.BorderStyle = BorderStyle.None;
            tree.BackColor = DnsTheme.Surface;
            tree.ForeColor = DnsTheme.Ink;
            tree.FullRowSelect = true;
            tree.ShowLines = false;
            tree.ItemHeight = 25;
            tree.Indent = 19;
            tree.ImageList = navigationIcons;
            split.Panel1.Controls.Add(tree);
            split.Panel1.Controls.Add(new Label
            {
                Text = DnsText.Get("DNS navigation"), Dock = DockStyle.Top, Height = 44, Padding = new Padding(14, 0, 8, 0),
                TextAlign = ContentAlignment.MiddleLeft, ForeColor = DnsTheme.Muted, Font = DnsTheme.Emphasis,
                BackColor = DnsTheme.Canvas
            });

            var heading = new Panel { Dock = DockStyle.Top, Height = 75, Padding = new Padding(17, 10, 17, 3) };
            viewTitle.Font = DnsTheme.Heading;
            viewContext.ForeColor = DnsTheme.Muted;
            heading.Controls.Add(viewTitle);
            heading.Controls.Add(viewContext);
            var body = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16, 0, 16, 10) };
            body.Controls.Add(grid);
            empty.BackColor = DnsTheme.Surface;
            empty.ForeColor = DnsTheme.Muted;
            empty.Font = DnsTheme.Heading;
            body.Controls.Add(empty);
            empty.BringToFront();
            filterBar.Padding = new Padding(0, 0, 0, 7);
            filterBar.Controls.Add(new Label
            {
                Text = DnsText.Get("Search"), Font = DnsTheme.Emphasis, AutoSize = true, Margin = new Padding(0, 9, 9, 0)
            });
            filterText.Margin = new Padding(0, 5, 6, 0);
            filterText.BorderStyle = BorderStyle.FixedSingle;
            filterBar.Controls.Add(filterText);
            foreach (ComboBox filter in new[] { searchField, typeFilter, stateFilter })
            {
                filter.Margin = new Padding(0, 5, 6, 0);
                filter.FlatStyle = FlatStyle.Flat;
                filter.FormattingEnabled = true;
                filter.Format += (sender, args) => args.Value = DnsText.Get(Convert.ToString(args.ListItem));
                filterBar.Controls.Add(filter);
                filter.SelectedIndexChanged += (sender, args) => OnFilterChanged();
            }
            var clearFilter = new Button { Text = DnsText.Get("Clear"), Width = 65, Height = 27 };
            DnsTheme.Button(clearFilter);
            filterBar.Controls.Add(clearFilter);
            filterBar.Controls.Add(showZonesWithoutPolicies);
            filterBar.Controls.Add(showDefaultScopes);
            showZonesWithoutPolicies.CheckedChanged += (sender, args) => OnVisibilityFilterChanged(Page.PolicyDirectory);
            showDefaultScopes.CheckedChanged += (sender, args) =>
            {
                if (nativeNavigation == null && !showDefaultScopes.Checked)
                    HideDefaultScopeNodes(tree.Nodes);
                OnVisibilityFilterChanged(Page.ScopeDirectory, Page.Scopes);
            };
            body.Controls.Add(filterBar);
            filterBar.BringToFront();
            var savedButtons = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(0, 0, 0, 6) };
            savedButtons.Controls.AddRange(new Control[] { openProfile, addProfile, editProfile, deleteProfile });
            foreach (Button button in savedButtons.Controls.OfType<Button>())
            {
                button.AutoSizeMode = AutoSizeMode.GrowAndShrink;
                DnsTheme.Button(button, button == openProfile, button == deleteProfile);
            }
            savedGrid.Columns.Add("Server", "Server");
            savedGrid.Columns.Add("Authentication", "Authentication");
            savedGrid.Columns.Add("User", "User name");
            DnsTheme.Grid(savedGrid);
            savedHint.ForeColor = DnsTheme.Muted;
            savedPanel.Controls.Add(savedGrid);
            savedPanel.Controls.Add(savedHint);
            savedPanel.Controls.Add(savedButtons);
            body.Controls.Add(savedPanel);
            savedPanel.BringToFront();
            savedGrid.SelectionChanged += (sender, args) => UpdateSavedButtons();
            savedGrid.CellDoubleClick += (sender, args) =>
            {
                if (args.RowIndex >= 0) OpenSavedProfile();
            };
            openProfile.Click += (sender, args) => OpenSavedProfile();
            addProfile.Click += (sender, args) => EditSavedProfile(null);
            editProfile.Click += (sender, args) => EditSavedProfile(SelectedProfile);
            deleteProfile.Click += (sender, args) => DeleteSavedProfile();
            clearFilter.Click += (sender, args) =>
            {
                ClearFilters();
                filterText.Focus();
            };
            filterText.TextChanged += (sender, args) => OnFilterChanged();
            split.Panel2.Controls.Add(body);
            split.Panel2.Controls.Add(heading);

            var footer = new Panel { Dock = DockStyle.Bottom, Height = 30, Padding = new Padding(14, 0, 14, 0), BackColor = DnsTheme.Canvas };
            status.ForeColor = DnsTheme.Muted;
            footer.Controls.Add(status);
            DnsTheme.Grid(grid);
            grid.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
            Controls.Add(split);
            Controls.Add(footer);
            Controls.Add(toolbar);
            Controls.Add(banner);
            ShowDisconnected();

            connect.Click += (sender, args) => OpenConnectionMenu();
            disconnect.Click += (sender, args) => Disconnect();
            refresh.Click += async (sender, args) => await LoadPage(tree.SelectedNode);
            tree.AfterSelect += (sender, args) =>
            {
                if (nativeNavigation != null)
                    return;
                if (!navigating && args.Node.Tag is DnsPage)
                    RememberPage((DnsPage)args.Node.Tag);
                treeLoad = LoadPage(args.Node);
            };
            tree.AfterExpand += async (sender, args) =>
            {
                if (nativeNavigation == null) await LoadScopedNameNodes(args.Node);
            };
            tree.NodeMouseDoubleClick += (sender, args) =>
            {
                if (loading || args.Button != MouseButtons.Left)
                    return;
                var overview = args.Node.Nodes.Cast<TreeNode>().FirstOrDefault(child =>
                    ((DnsPage)child.Tag).Page == Page.ScopedNameDetails && ((DnsPage)child.Tag).Scope == null);
                if (overview != null)
                    tree.SelectedNode = overview;
            };
            back.Click += async (sender, args) => await StepHistory(-1);
            forward.Click += async (sender, args) => await StepHistory(1);
            export.Click += async (sender, args) => await ExportBackup();
            restore.Click += async (sender, args) => await RestoreBackup();
            tree.NodeMouseClick += async (sender, args) =>
            {
                if (args.Button != MouseButtons.Right || loading)
                    return;
                tree.SelectedNode = args.Node;
                await treeLoad;
                if (!IsDisposed && !loading && tree.SelectedNode == args.Node)
                    ShowActionMenu(tree, args.Location, false);
            };
            grid.CellMouseDown += (sender, args) =>
            {
                if (args.Button == MouseButtons.Right && args.RowIndex >= 0 && args.ColumnIndex >= 0 && !loading)
                    SelectContextRow(args.RowIndex, args.ColumnIndex);
            };
            grid.MouseUp += (sender, args) =>
            {
                if (args.Button == MouseButtons.Right && !loading)
                {
                    var hit = grid.HitTest(args.X, args.Y);
                    if (hit.Type == DataGridViewHitTestType.None)
                        grid.ClearSelection();
                    ShowActionMenu(grid, args.Location, hit.Type == DataGridViewHitTestType.Cell);
                }
            };
            tree.KeyDown += (sender, args) => OpenKeyboardMenu(tree, args);
            grid.KeyDown += (sender, args) => OpenKeyboardMenu(grid, args);
            actions.ForeColor = DnsTheme.Ink;
            actions.BackColor = DnsTheme.Surface;
            grid.SelectionChanged += (sender, args) => UpdateActions();
            grid.CellFormatting += (sender, args) =>
            {
                if (args.ColumnIndex < 0 || args.ColumnIndex >= grid.Columns.Count)
                    return;
                string column = grid.Columns[args.ColumnIndex].Name;
                if (column == "Records" || column == "Policies" || column == "Split DNS" || column == "Client networks")
                    DnsTheme.StatusColor(args.CellStyle, Convert.ToString(args.Value));
                if (column == "Records" || column == "Policies" || column == "Split DNS" ||
                    column == "Client networks" || column == "Status" || column == "Item" || column == "Zone type")
                    DnsText.FormatStatus(args);
                else if ((column == "Enabled" || column == "Action") && tree.SelectedNode != null &&
                    ((DnsPage)tree.SelectedNode.Tag).Page == Page.NetworkPolicies)
                    args.Value = DnsText.Get(Convert.ToString(args.Value));
                else if (column == "Details" && args.Value is string)
                    args.Value = DnsText.Report((string)args.Value);
            };
            add.Click += async (sender, args) => await Change("Add");
            edit.Click += async (sender, args) => await Change("Edit");
            renameScope.Click += async (sender, args) => await OpenScopeRename();
            splitSetup.Click += async (sender, args) => await OpenSplitSetup();
            newZone.Click += async (sender, args) => await OpenSplitSetup(create: true);
            deleteZone.Click += async (sender, args) => await DeleteDnsZone();
            zoneProperties.Click += async (sender, args) => await OpenZoneProperties();
            dnsAudit.Click += async (sender, args) => await OpenDnsAudit();
            auditReportButton.Click += async (sender, args) => await OpenDnsAudit();
            dnsSec.Click += async (sender, args) => await OpenDnsSec();
            transferPolicies.Click += (sender, args) => OpenTransferPolicies();
            changeJournal.Click += async (sender, args) => await OpenJournal();
            replaceWizard.Click += async (sender, args) => await OpenReplaceWizard();
            testForwarders.Click += async (sender, args) => await CheckForwarders();
            forwarderScope.Click += async (sender, args) => await ChangeForwarderScope();
            serverOverview.Click += async (sender, args) => await OpenServerOverview();
            responseTable.Click += async (sender, args) => await OpenResponseTable();
            simulatePolicy.Click += async (sender, args) => await OpenPolicySimulation();
            searchReferences.Click += async (sender, args) => await OpenReferenceSearch();
            controllerReferences.Click += (sender, args) => OpenControllerCleanup();
            adLeftovers.Click += (sender, args) => OpenControllerCleanup(true);
            cacheEntry.Click += async (sender, args) => await OpenCacheEntry();
            dnsEvents.Click += async (sender, args) => await ShowOperationalReport("DNS event logs...", ConnectedServer,
                () => ReadMaintenance("Read", "EventLog"));
            scavenge.Click += async (sender, args) => await OpenScavengingPreview();
            delegateZone.Click += async (sender, args) => await OpenDelegationWizard();
            recordSecurity.Click += async (sender, args) => await OpenRecordSecurity();
            exportRecordsCsv.Click += async (sender, args) => await ExportRecordsCsv();
            importRecordsCsv.Click += async (sender, args) => await ImportRecordsCsv();
            recordProperties.Click += async (sender, args) =>
            {
                var node = tree.SelectedNode;
                if (node != null)
                    await ShowRecordProperties(node, (DnsPage)node.Tag, Selection);
            };
            policyProperties.Click += async (sender, args) => await OpenSelectedPolicyProperties(tree.SelectedNode, Selection);
            verifySplit.Click += async (sender, args) =>
            {
                string zone = SelectedDnsZone();
                if (zone.Length > 0)
                    await Navigate(new DnsPage(Page.Replication, zone));
            };
            grid.CellDoubleClick += async (sender, args) =>
            {
                var node = tree.SelectedNode;
                if (!loading && args.RowIndex >= 0 && node != null && ((DnsPage)node.Tag).Page == Page.Scopes)
                    OpenScopeRecords(node, grid.Rows[args.RowIndex].Tag as PSObject);
                if (!loading && args.RowIndex >= 0 && node != null && ((DnsPage)node.Tag).Page == Page.Replication)
                {
                    var target = grid.Rows[args.RowIndex].Tag as PSObject;
                    if (args.ColumnIndex >= 0 && grid.Columns[args.ColumnIndex].Name == "Policies" &&
                        Value(target, "Policies") == "Different" && Value(target, "_Peer") == "True")
                    {
                        ReviewPolicyRepair(((DnsPage)node.Tag).Zone, Value(target, "Server"));
                        if (!IsDisposed && !Disposing && tree.SelectedNode == node)
                            await LoadPage(node);
                        return;
                    }
                    if (args.ColumnIndex >= 0 && grid.Columns[args.ColumnIndex].Name == "Records" &&
                        (Value(target, "Records") == "Different" || Value(target, "Records") == "NS replicating") &&
                        Value(target, "_Peer") == "True")
                    {
                        OpenReplicationDetails(selectedPeer: target);
                        if (!IsDisposed && !Disposing && tree.SelectedNode == node)
                            await LoadPage(node);
                        return;
                    }
                    OpenReplicationDetails();
                }
                if (!loading && args.RowIndex >= 0 && node != null)
                {
                    var page = (DnsPage)node.Tag;
                    var row = grid.Rows[args.RowIndex].Tag as PSObject;
                    if (IsNetworkList(page.Page))
                        await OpenNetworkPolicies(page, row);
                    else if (page.Page == Page.NetworkPolicies)
                        await OpenReferencedPolicy(row);
                    else if (page.Page == Page.ScopeDirectory && Value(row, "Scope").Length > 0)
                        await Navigate(new DnsPage(Page.Records, Value(row, "Zone"),
                            Value(row, "Default") == "True" ? null : Value(row, "Scope")));
                    else if (page.Page == Page.PolicyDirectory)
                    {
                        if (Value(row, "Policy").Length > 0)
                            await OpenSelectedPolicyProperties(node, row);
                        else
                            await Navigate(new DnsPage(Page.Policies, Value(row, "Zone")));
                    }
                    else if (IsFolderPage(page.Page))
                    {
                        if (IsSelectedRecord(page, row))
                            await ShowRecordProperties(node, page, row);
                        else if (Value(row, "Item") == "Policy")
                            await OpenSelectedPolicyProperties(node, row);
                    }
                    else if (page.Page == Page.Records)
                        await ShowRecordProperties(node, page, row);
                    else if (page.Page == Page.Policies)
                        await OpenSelectedPolicyProperties(node, row);
                    else if (page.Page == Page.ScopedNames)
                        await OpenScopedName(page.Zone, row);
                    else if ((page.Page == Page.ForwardZones || page.Page == Page.ReverseZones) && Value(row, "Authoritative") == "True")
                        await Navigate(new DnsPage(Page.Zone, Value(row, "Zone")));
                }
            };
            remove.Click += async (sender, args) => await Change("Remove");
            toggle.Click += async (sender, args) => await Change("Toggle");
            compare.Click += (sender, args) => OpenReplicationDetails();
            compareNetworks.Click += (sender, args) => OpenReplicationDetails(true);
            statusGuide.Click += (sender, args) => ShowStatusGuide();
            sync.Click += async (sender, args) => await SyncReplica();
            syncAdBatch.Click += async (sender, args) => await SyncAdBatch();
            copyPolicy.Click += async (sender, args) => await OpenPolicyDeployment();
            copyMissingNetworks.Click += async (sender, args) => await OpenPolicyDeployment(true);
            copyZonePolicies.Click += async (sender, args) => await OpenPolicyDeployment(bulkPolicies: true);
            viewNetworkPolicies.Click += async (sender, args) =>
            {
                if (tree.SelectedNode != null)
                    await OpenNetworkPolicies((DnsPage)tree.SelectedNode.Tag, Selection);
            };
            UpdateActions();
        }

        public void Initialize(FormView view)
        {
            // MMC attaches the control to its results pane before initialization.
            if (Parent != null)
                Size = Parent.ClientSize;
            mmcView = view as DnsFormView;
            actionsButton.Visible = mmcView == null;
            UpdateActions();
        }

        internal void AttachNative(DnsNavigation navigation, DnsFormView view)
        {
            nativeNavigation = navigation;
            mmcView = view;
            split.Panel1Collapsed = true;
            connect.Parent.Visible = false;
            openProfile.Parent.Visible = false;
            UpdateActions();
        }

        internal void ConnectNative()
        {
            if (!loading && !navigating) Connect();
        }

        internal void OpenNativeProfile(ConnectionProfile profile)
        {
            if (!loading && !navigating) OpenSavedProfile(profile);
        }

        internal void EditNativeProfile(ConnectionProfile profile)
        {
            if (!loading && !navigating) EditSavedProfile(profile);
        }

        internal void DeleteNativeProfile(ConnectionProfile profile)
        {
            if (!loading && !navigating) DeleteSavedProfile(profile, this);
        }

        internal void DisconnectNative()
        {
            if (!loading && !navigating) Disconnect();
        }

        internal void RequestNativePage(DnsScopeNode node, bool refresh = false)
        {
            // Keep a refresh already queued for the same node: a later plain request must not cancel it.
            requestedNativeRefresh = refresh || (requestedNativeRefresh && requestedNativePage == node);
            requestedNativePage = node;
            ProcessNativePage();
        }

        private async void ProcessNativePage()
        {
            if (loading || navigating || processingNativePage || requestedNativePage == null || IsDisposed || Disposing)
                return;
            processingNativePage = true;
            try
            {
                while (requestedNativePage != null && !IsDisposed && !Disposing)
                {
                    var scope = requestedNativePage;
                    bool refreshPage = requestedNativeRefresh;
                    requestedNativePage = null;
                    requestedNativeRefresh = false;
                    // A failed page must not drop requests queued while it was loading: report and go on.
                    try
                    {
                        if (scope.Model == null)
                        {
                            tree.SelectedNode = null;
                            ShowDisconnected();
                            if (scope.Profile != null)
                                foreach (DataGridViewRow row in savedGrid.Rows)
                                {
                                    var profile = row.Tag as ConnectionProfile;
                                    if (profile != null && profile.Id == scope.Profile.Id)
                                    {
                                        savedGrid.CurrentCell = row.Cells[0];
                                        row.Selected = true;
                                        break;
                                    }
                                }
                            UpdateActions();
                        }
                        else if (scope.Model.TreeView == tree)
                        {
                            if (scope.Model != tree.SelectedNode || refreshPage)
                                await SelectOrLoad(scope.Model);
                            else
                                UpdateActions();
                        }
                    }
                    catch (Exception error)
                    {
                        if (!IsDisposed && !Disposing)
                            status.Text = DnsText.Get(error.Message);
                    }
                }
            }
            finally { processingNativePage = false; }
        }

        internal static string NativeNodeKey(TreeNode node)
        {
            var page = (DnsPage)node.Tag;
            return Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(
                string.Join("\u001f", page.Page.ToString(), page.Zone ?? "", page.Scope ?? "").ToUpperInvariant()));
        }

        internal static bool NativeNodeExpands(TreeNode node)
        {
            var page = (DnsPage)node.Tag;
            return node.Nodes.Count != 0 || IsZoneList(page.Page) || IsZoneDirectory(page.Page) ||
                page.Page == Page.Scopes || IsNetworkList(page.Page);
        }

        internal async Task ExpandNativeNode(TreeNode node)
        {
            Task pending;
            if (nativeExpansions.TryGetValue(node, out pending))
            {
                await pending;
                return;
            }
            pending = ReadNativeChildren(node);
            nativeExpansions.Add(node, pending);
            try { await pending; }
            finally { nativeExpansions.Remove(node); }
        }

        private async Task ReadNativeChildren(TreeNode node)
        {
            if (!connected || node.TreeView != tree)
                return;
            var location = (DnsPage)node.Tag;
            if (location.Page == Page.Zone)
            {
                await LoadScopedNameNodes(node);
                nativeNavigation.Sync(tree.Nodes);
                return;
            }
            if (location.NavigationLoaded || !(IsZoneList(location.Page) || IsZoneDirectory(location.Page) ||
                location.Page == Page.Scopes || IsNetworkList(location.Page)))
                return;
            if (loading && tree.SelectedNode == node)
            {
                await treeLoad;
                return;
            }
            var rows = await RunQuery(location);
            if (!IsDisposed && !Disposing && node.TreeView == tree)
                PopulateNavigation(node, location, rows);
        }

        private void OpenConnectionMenu()
        {
            foreach (ToolStripItem item in connectionMenu.Items.Cast<ToolStripItem>().ToArray()) item.Dispose();
            connectionMenu.Items.Clear();
            connectionMenu.Items.Add("New connection...", DnsIcons.CommandImage("server"), (sender, args) => Connect());
            connectionMenu.Items.Add("Manage connections...", DnsIcons.CommandImage("server"), (sender, args) => ManageConnections());
            try
            {
                var saved = ConnectionProfiles.Read();
                if (saved.Count > 0) connectionMenu.Items.Add(new ToolStripSeparator());
                foreach (var profile in saved)
                {
                    ConnectionProfile item = profile;
                    connectionMenu.Items.Add(ProfileLabel(item), DnsIcons.CommandImage("server"), (sender, args) => OpenSavedProfile(item));
                }
            }
            catch (Exception error)
            {
                status.Text = DnsText.Get("Could not read saved connections. ") + error.Message;
            }
            DnsText.TranslateMenu(connectionMenu);
            connectionMenu.Show(connect, new Point(0, connect.Height));
        }

        private static string ProfileLabel(ConnectionProfile profile)
        {
            return profile.Server + "  |  " + (profile.CurrentUser ? "Current Windows user" : profile.UserName);
        }

        private void Connect()
        {
            if (loading)
                return;
            using (var dialog = new ConnectionDialog())
            {
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                if (dialog.Remember)
                {
                    try { ConnectionProfiles.Save(dialog.Profile, false); }
                    catch (Exception error)
                    {
                        DnsText.Message(this, error.Message, "Could not save connection", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                }
                ConnectToServer(dialog.RemoteServer, dialog.TakeCredential());
            }
        }

        private void ConnectToServer(string server, PSCredential authentication)
        {
            Disconnect(false);
            remoteServer = server;
            credential = authentication;
            connected = true;
            split.Panel1Collapsed = nativeNavigation != null;
            savedPanel.Visible = false;
            UpdateConnectionLabel();
            disconnect.Enabled = true;
            TreeNode serverNode = AddNode(tree.Nodes, ConnectedServer, new DnsPage(Page.Server));
            AddNode(serverNode.Nodes, DnsText.Get("Client networks"), new DnsPage(Page.ClientSubnets));
            AddNode(serverNode.Nodes, DnsText.Get("Zone Scopes"), new DnsPage(Page.ScopeDirectory));
            AddNode(serverNode.Nodes, DnsText.Get("Zone policies"), new DnsPage(Page.PolicyDirectory));
            TreeNode zones = AddNode(serverNode.Nodes, DnsText.Get("Forward Lookup Zones"), new DnsPage(Page.ForwardZones));
            AddNode(serverNode.Nodes, DnsText.Get("Reverse Lookup Zones"), new DnsPage(Page.ReverseZones));
            AddNode(serverNode.Nodes, DnsText.Get("Conditional forwarders"), new DnsPage(Page.ConditionalForwarders));
            AddNode(serverNode.Nodes, DnsText.Get("DNS server settings"), new DnsPage(Page.DnsMaintenance));
            AddNode(serverNode.Nodes, DnsText.Get("Server query policies"), new DnsPage(Page.Policies));
            serverNode.Expand();
            if (nativeNavigation == null)
                tree.SelectedNode = zones;
            else
            {
                nativeNavigation.ResetServerNodes();
                nativeNavigation.Sync(tree.Nodes);
                nativeNavigation.Select(zones);
            }
        }

        private ConnectionProfile SelectedProfile
        {
            get { return savedGrid.SelectedRows.Count == 1 ? savedGrid.SelectedRows[0].Tag as ConnectionProfile : null; }
        }

        private void UpdateSavedButtons()
        {
            openProfile.Enabled = editProfile.Enabled = deleteProfile.Enabled = SelectedProfile != null;
        }

        private void ReadSavedProfiles()
        {
            savedGrid.Rows.Clear();
            try
            {
                var profiles = ConnectionProfiles.Read();
                if (nativeNavigation != null) nativeNavigation.SetProfiles(profiles);
                foreach (ConnectionProfile profile in profiles)
                    savedGrid.Rows[savedGrid.Rows.Add(profile.Server, DnsText.Get(profile.CurrentUser ? "Current Windows user" : "Kerberos (UPN)"),
                        profile.CurrentUser ? "" : profile.UserName)].Tag = profile;
                savedHint.Text = DnsText.Get(profiles.Count == 0 ? "Choose Add to save a server, or Connect for a one-time connection."
                    : "Double-click a saved connection to open it.");
            }
            catch (Exception error)
            {
                savedHint.Text = DnsText.Get("Could not read saved connections. ") + error.Message;
            }
            UpdateSavedButtons();
        }

        private void OpenSavedProfile()
        {
            OpenSavedProfile(SelectedProfile);
        }

        private void OpenSavedProfile(ConnectionProfile profile)
        {
            if (profile == null || loading)
                return;
            if (profile.CurrentUser)
                ConnectToServer(profile.Server, null);
            else
                using (var dialog = new ConnectionDialog(profile))
                    if (dialog.ShowDialog(this) == DialogResult.OK)
                        ConnectToServer(profile.Server, dialog.TakeCredential());
        }

        private void EditSavedProfile(ConnectionProfile profile, IWin32Window owner = null)
        {
            using (var dialog = new ConnectionDialog(profile, true))
            {
                if (dialog.ShowDialog(owner ?? this) != DialogResult.OK)
                    return;
                try
                {
                    ConnectionProfiles.Save(dialog.Profile, true);
                    ReadSavedProfiles();
                }
                catch (Exception error)
                {
                    DnsText.Message(owner ?? this, error.Message, "Could not save connection", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private void DeleteSavedProfile()
        {
            DeleteSavedProfile(SelectedProfile, this);
        }

        private void DeleteSavedProfile(ConnectionProfile profile, IWin32Window owner)
        {
            if (profile == null || DnsText.Message(owner, DnsText.Format("Remove the saved connection to {0}?", profile.Server),
                "Delete DNS connection", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            try
            {
                ConnectionProfiles.Delete(profile);
                ReadSavedProfiles();
            }
            catch (Exception error)
            {
                DnsText.Message(owner, error.Message, "Could not delete connection", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void ManageConnections()
        {
            using (var dialog = new Form
            {
                Text = DnsText.Get("Saved DNS connections"), StartPosition = FormStartPosition.CenterParent, ShowInTaskbar = false,
                ClientSize = new Size(600, 360), MinimumSize = new Size(480, 270), Padding = new Padding(12)
            })
            {
                var list = new ListBox { Dock = DockStyle.Fill, BorderStyle = BorderStyle.FixedSingle };
                var profiles = new List<ConnectionProfile>();
                var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 44, Padding = new Padding(0, 5, 0, 0) };
                var add = new Button { Text = DnsText.Get("Add..."), AutoSize = true };
                var edit = new Button { Text = DnsText.Get("Edit..."), AutoSize = true, Enabled = false };
                var remove = new Button { Text = DnsText.Get("Delete..."), AutoSize = true, Enabled = false };
                var close = new Button { Text = DnsText.Get("Close"), AutoSize = true, DialogResult = DialogResult.Cancel };
                buttons.Controls.AddRange(new Control[] { add, edit, remove, close });
                dialog.Controls.Add(list);
                dialog.Controls.Add(buttons);
                dialog.CancelButton = close;
                System.Action reload = () =>
                {
                    try
                    {
                        profiles = ConnectionProfiles.Read().ToList();
                        list.Items.Clear();
                        list.Items.AddRange(profiles.Select(ProfileLabel).ToArray());
                        edit.Enabled = remove.Enabled = false;
                    }
                    catch (Exception error) { DnsText.Message(dialog, error.Message, dialog.Text); }
                };
                list.SelectedIndexChanged += (sender, args) => edit.Enabled = remove.Enabled = list.SelectedIndex >= 0;
                add.Click += (sender, args) => { EditSavedProfile(null, dialog); reload(); };
                edit.Click += (sender, args) =>
                {
                    if (list.SelectedIndex < 0) return;
                    EditSavedProfile(profiles[list.SelectedIndex], dialog);
                    reload();
                };
                remove.Click += (sender, args) =>
                {
                    if (list.SelectedIndex < 0) return;
                    DeleteSavedProfile(profiles[list.SelectedIndex], dialog);
                    reload();
                };
                list.DoubleClick += (sender, args) => edit.PerformClick();
                DnsTheme.Dialog(dialog, add, "server");
                list.BackColor = DnsTheme.Surface;
                reload();
                dialog.ShowDialog(this);
            }
        }

        private void Disconnect(bool selectHome = true)
        {
            connectionGeneration++;
            DropAuditReport();
            deniedDnsCommands.Clear();
            readOnlyRecordZones.Clear();
            limitedAccess.Clear();
            blockedButtons.Clear();
            ReleaseCredential();
            remoteServer = null;
            connected = connectionVerified = false;
            history.Clear();
            historyIndex = -1;
            tree.Nodes.Clear();
            grid.Columns.Clear();
            filterRows = null;
            filterLocation = null;
            showZonesWithoutPolicies.Checked = false;
            showDefaultScopes.Checked = false;
            filterText.Clear();
            refresh.Enabled = disconnect.Enabled = false;
            ShowDisconnected();
            UpdateActions();
            if (nativeNavigation != null && selectHome)
            {
                nativeNavigation.Sync(tree.Nodes);
                nativeNavigation.Select(null);
            }
        }

        private void ShowDisconnected()
        {
            split.Panel1Collapsed = true;
            UpdateConnectionLabel();
            viewTitle.Text = DnsText.Get("Saved connections");
            viewContext.Text = DnsText.Get("Kerberos profiles saved for this Windows user");
            filterBar.Visible = false;
            empty.Visible = grid.Visible = false;
            savedPanel.Visible = true;
            ReadSavedProfiles();
            status.Text = DnsText.Get("");
        }

        private void UpdateConnectionLabel()
        {
            if (!connected)
            {
                connection.Text = DnsText.Get("Not connected");
                UpdateRightsChip();
                return;
            }
            string mode = remoteServer == null ? "" : "   |   Kerberos";
            connection.Text = ConnectedServer + mode + "   |   " + ConnectionUser() +
                (connectionVerified ? "" : "   |   " + DnsText.Get("Unverified"));
            UpdateRightsChip();
        }

        // The account the DNS queries run as: the saved credential, or the Windows user of the console.
        private string ConnectionUser()
        {
            if (credential != null)
                return credential.UserName;
            try
            {
                using (var identity = System.Security.Principal.WindowsIdentity.GetCurrent())
                    return identity.Name;
            }
            catch (System.Security.SecurityException)
            {
                return Environment.UserDomainName + "\\" + Environment.UserName;
            }
        }

        private void UpdateRightsChip()
        {
            bool show = connected && limitedAccess.Count > 0;
            rights.Visible = show;
            if (!show)
            {
                rightsTip.SetToolTip(rights, null);
                return;
            }
            var places = limitedAccess.Values.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(place => place, StringComparer.CurrentCulture).Take(15).ToList();
            rightsTip.SetToolTip(rights, DnsText.Format("The server refused access for {0}:", ConnectionUser()) + Environment.NewLine +
                string.Join(Environment.NewLine, places.Select(place => "• " + place)) +
                (limitedAccess.Count > places.Count ? Environment.NewLine + "…" : "") + Environment.NewLine + Environment.NewLine +
                DnsText.Get("Data on these pages may be incomplete, and changes there will fail. Connect with an account that has DNS rights on the server."));
        }

        // Remembers (or forgets) a refusal for one page and operation; also when only part of the rows could not be read.
        private void NoteAccess(DnsPage location, string operation, string key, bool denied)
        {
            if (denied)
            {
                string place = AccessPlace(location.Page);
                if (!string.IsNullOrEmpty(location.Zone))
                    place += " · " + location.Zone;
                // the operation name only where the dictionary has it (Prepare, Verify, RestartDns stay out of a Russian UI)
                string action = operation == "Read" ? "" : DnsText.Get(operation);
                if (action.Length > 0 && (action != operation || System.Threading.Thread.CurrentThread.CurrentUICulture.TwoLetterISOLanguageName != "ru"))
                    place += " · " + action;
                limitedAccess[key] = place;
            }
            else
                limitedAccess.Remove(key);
            if (!IsDisposed && !Disposing)
                UpdateRightsChip();
        }

        private static string AccessPlace(Page page)
        {
            switch (page)
            {
                case Page.ClientSubnets: case Page.ZoneNetworks: case Page.NetworkPolicies: case Page.NetworkDeployment: return DnsText.Get("Client networks");
                case Page.ScopeDirectory: case Page.Scopes: case Page.ScopeDeployment: return DnsText.Get("Zone Scopes");
                case Page.PolicyDirectory: return DnsText.Get("Zone policies");
                case Page.Policies: case Page.PolicyDeployment: return DnsText.Get("Zone query policies");
                case Page.ForwardZones: return DnsText.Get("Forward Lookup Zones");
                case Page.ReverseZones: return DnsText.Get("Reverse Lookup Zones");
                case Page.ConditionalForwarders: return DnsText.Get("Conditional forwarders");
                case Page.DnsMaintenance: return DnsText.Get("DNS server settings");
                case Page.Replication: case Page.ReplicationDetails: case Page.ReplicationNetworks: return DnsText.Get("Check zone on NS servers");
                case Page.ScopedNames: return DnsText.Get("Names in custom scopes");
                case Page.ScopedNameDetails: return DnsText.Get("Records and policies");
                case Page.Records: case Page.RecordRepair: return DnsText.Get("Records");
                case Page.ZoneProperties: return DnsText.Get("Zone properties...").TrimEnd('.');
                case Page.DnsAudit: return DnsText.Get("DNS server audit...").TrimEnd('.');
                case Page.DnsSec: return "DNSSEC";
                case Page.TransferPolicies: return DnsText.Get("Zone transfer policies");
                case Page.Journal: return DnsText.Get("Change journal...").TrimEnd('.');
                default: return page.ToString();
            }
        }

        // A page that loaded but says it could not read part of the data because access was refused (peers, AD, logs).
        private static bool RowsMentionAccessDenied(IList<PSObject> rows)
        {
            foreach (PSObject row in rows)
                foreach (PSPropertyInfo property in row.Properties)
                {
                    string text = property.Value as string;
                    if (text != null && text.Length > 0 && IsAccessDeniedText(text))
                        return true;
                }
            return false;
        }

        private static bool IsAccessDeniedText(string text)
        {
            return text.IndexOf("Access is denied", StringComparison.OrdinalIgnoreCase) >= 0 ||
                text.IndexOf("Access denied", StringComparison.OrdinalIgnoreCase) >= 0 ||
                text.IndexOf("Отказано в доступе", StringComparison.OrdinalIgnoreCase) >= 0 ||
                text.IndexOf("Replication access was denied", StringComparison.OrdinalIgnoreCase) >= 0 ||
                text.IndexOf("unauthorized operation", StringComparison.OrdinalIgnoreCase) >= 0 ||
                text.IndexOf("WIN32 5,", StringComparison.OrdinalIgnoreCase) >= 0 ||
                text.IndexOf("Permissions in Active Directory", StringComparison.Ordinal) >= 0;
        }

        private void ShowEmpty(string message)
        {
            empty.Text = DnsText.Get(message);
            empty.Visible = message.Length > 0;
            grid.Visible = message.Length == 0;
        }

        private void ReleaseCredential()
        {
            if (credential == null)
                return;
            credential.Password.Dispose();
            credential = null;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                ReleaseCredential();
                actions.Dispose();
                connectionMenu.Dispose();
                foreach (Button command in PageCommands().Concat(new[] { export, restore }))
                    command.Dispose();
                tree.ImageList = null;
                navigationIcons.Dispose();
            }
            base.Dispose(disposing);
        }

        private static TreeNode AddNode(TreeNodeCollection nodes, string name, DnsPage location)
        {
            string icon;
            switch (location.Page)
            {
                case Page.Server: icon = "server"; break;
                case Page.Zone: icon = "zone"; break;
                case Page.ScopeDirectory:
                case Page.Scopes: icon = "scopes"; break;
                case Page.Records:
                case Page.ScopedNames: icon = "records"; break;
                case Page.ScopedNameDetails: icon = "split"; break;
                case Page.PolicyDirectory:
                case Page.Policies: icon = "policies"; break;
                case Page.ClientSubnets:
                case Page.ZoneNetworks:
                case Page.NetworkPolicies: icon = "networks"; break;
                case Page.Replication: icon = "diagnostics"; break;
                default: icon = "folder"; break;
            }
            var node = new TreeNode(name) { Tag = location, ImageKey = icon, SelectedImageKey = icon };
            nodes.Add(node);
            return node;
        }

        private async Task LoadPage(TreeNode node)
        {
            if (loading || node == null)
                return;
            var location = (DnsPage)node.Tag;
            savedPanel.Visible = false;
            filterBar.Visible = IsFilterable(location.Page);
            viewTitle.Text = location.Page == Page.Records ? DnsText.Get("Records") + " · " + node.Text : node.Text;
            if (location.Page == Page.ScopedNameDetails)
                viewTitle.Text = location.Scope ?? location.Zone;
            viewContext.Text = location.Page == Page.NetworkPolicies ? DnsText.Get("Policy references · EQ includes the network, NE excludes it")
                : location.Page == Page.Zone ? DnsText.Get("DNS zone") : location.Zone ?? DnsText.Get("DNS server");
            if (location.Page == Page.Server)
            {
                filterRows = null;
                filterLocation = null;
                ShowEmpty("Select a section to manage this DNS server.");
                grid.Columns.Clear();
                node.Expand();
                status.Text = DnsText.Get("");
                UpdateActions();
                return;
            }
            if (location.Page == Page.Zone)
                node.Expand();
            SetBusy(true);
            status.Text = DnsText.Format("Reading {0} from {1}...", node.Text, ConnectedServer);
            ShowEmpty("Loading...");
            filterRows = null;
            grid.Columns.Clear();
            try
            {
                var rows = location.Page == Page.Zone || location.Page == Page.ScopedNameDetails
                    ? await RunQuery(new DnsPage(Page.ScopedNameDetails, location.Zone, location.Scope),
                        new Dictionary<string, string> { { "ListFolderContents", "True" } })
                    : await RunQuery(location);
                if (IsDisposed || Disposing)
                    return;
                if (IsZoneList(location.Page))
                    rows = rows.OrderByDescending(row => Value(row, "Split DNS") == "Configured")
                        .ThenBy(row => Value(row, "Zone"), StringComparer.OrdinalIgnoreCase).ToList();
                if (IsZoneList(location.Page) || IsZoneDirectory(location.Page) ||
                    location.Page == Page.Scopes || IsNetworkList(location.Page))
                    PopulateNavigation(node, location, rows);
                if (IsFilterable(location.Page))
                {
                    ConfigureFilters(location, rows);
                    ShowFilteredRows();
                }
                else
                {
                    ShowRows(rows);
                    ShowEmpty(rows.Count == 0
                    ? location.Page == Page.NetworkPolicies ? "No policies explicitly reference this network." : "No results to show."
                    : "");
                }
                if (location.Page == Page.Replication)
                {
                    viewContext.Text = location.Zone + " · " + DnsText.Format("NS queries via Kerberos: {0}",
                        credential == null ? DnsText.Get("Current Windows user") : credential.UserName);
                    var peers = rows.Where(row => Value(row, "Records") != "Source").ToList();
                    int nsReplicating = peers.Count(row => Value(row, "Records") == "NS replicating");
                    status.Text = peers.Count == 0 ? DnsText.Get("No peer NS found.") :
                        DnsText.Format("{0} NS · {1} match · {2} differ · {3} unverified", peers.Count,
                            peers.Count(row => Value(row, "Records") == "Match"), peers.Count(row => Value(row, "Records") == "Different"),
                            peers.Count(row => Value(row, "Records") == "Not verified")) +
                        (nsReplicating > 0 ? " · " + DnsText.Format("{0} NS replicating", nsReplicating) : "");
                }
                else if (!IsFilterable(location.Page))
                    status.Text = DnsText.Format("Items: {0}", rows.Count);
                connectionVerified = true;
                UpdateConnectionLabel();
            }
            catch (Exception error)
            {
                if (!IsDisposed && !Disposing)
                {
                    if (!connectionVerified && IsInvalidCredential(error))
                    {
                        Disconnect();
                        DnsText.Message(this, "Incorrect user name or password.", "Split DNS",
                            MessageBoxButtons.OK, MessageBoxIcon.Error);
                        return;
                    }
                    status.Text = DnsText.Get("Query failed on ") + ConnectedServer;
                    ShowEmpty("The data could not be loaded. Select Refresh to retry.");
                    DnsText.Message(this, error.Message, "Split DNS", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
            finally
            {
                if (!IsDisposed && !Disposing)
                    SetBusy(false);
            }
        }

        private void SetBusy(bool busy)
        {
            loading = busy;
            tree.Enabled = connect.Enabled = !busy;
            refresh.Enabled = disconnect.Enabled = connected && !busy;
            filterBar.Enabled = !busy;
            UpdateActions();
            if (!busy) ProcessNativePage();
        }

        private PSObject Selection
        {
            get { return grid.SelectedRows.Count == 1 ? grid.SelectedRows[0].Tag as PSObject : null; }
        }

        private static string Value(PSObject row, string property)
        {
            return row == null || row.Properties[property] == null
                ? "" : Convert.ToString(row.Properties[property].Value);
        }

        private void UpdateActions()
        {
            blockedButtons.Clear();
            var page = tree.SelectedNode == null ? null : (DnsPage)tree.SelectedNode.Tag;
            bool scoped = page != null && page.Page == Page.Scopes;
            bool replication = page != null && page.Page == Page.Replication;
            bool networks = page != null && page.Page == Page.ClientSubnets;
            bool forwarding = page != null && page.Page == Page.ConditionalForwarders;
            bool serverSettings = page != null && page.Page == Page.DnsMaintenance;
            bool serverTools = connected && (serverSettings || page != null && page.Page == Page.Server);
            bool networkPolicies = page != null && page.Page == Page.NetworkPolicies;
            bool zonedPolicy = page != null && page.Page == Page.Policies && page.Zone != null;
            PSObject row = Selection;
            bool configured = page != null && (page.Page == Page.Zone && page.SplitConfigured ||
                IsZoneList(page.Page) && Value(row, "Split DNS") == "Configured");
            bool zoneList = page != null && IsZoneList(page.Page);
            bool trustStore = page != null && IsTrustStore(page.Zone);
            bool selectedTrustStore = IsTrustStore(SelectedDnsZone());
            splitSetup.Visible = connected && !configured && page != null &&
                !selectedTrustStore && (page.Page == Page.Server || page.Page == Page.ForwardZones || page.Page == Page.Zone);
            splitSetup.Enabled = splitSetup.Visible && !loading && !navigating;
            newZone.Visible = connected && page != null && (page.Page == Page.Server || page.Page == Page.ForwardZones);
            deleteZone.Visible = connected && !selectedTrustStore && (zoneList || page != null && page.Page == Page.Zone);
            verifySplit.Visible = connected && configured;
            newZone.Enabled = newZone.Visible && !loading && !navigating;
            deleteZone.Enabled = deleteZone.Visible && !loading && !navigating && SelectedDnsZone().Length > 0;
            zoneProperties.Visible = deleteZone.Visible;
            zoneProperties.Enabled = deleteZone.Enabled;
            dnsAudit.Visible = connected && page != null && (page.Page == Page.Server || zoneList || page.Page == Page.Zone);
            dnsAudit.Enabled = dnsAudit.Visible && !loading && !navigating;
            auditReportButton.Visible = connected && auditReport != null && !auditReport.IsDisposed &&
                string.Equals(auditReportServer, ConnectedServer, StringComparison.OrdinalIgnoreCase);
            auditReportButton.Enabled = auditReportButton.Visible && !loading && !navigating;
            dnsSec.Visible = dnsAudit.Visible;
            dnsSec.Enabled = dnsAudit.Enabled;
            transferPolicies.Visible = dnsAudit.Visible;
            transferPolicies.Enabled = dnsAudit.Enabled;
            changeJournal.Visible = dnsAudit.Visible;
            changeJournal.Enabled = dnsAudit.Enabled;
            replaceWizard.Visible = dnsAudit.Visible;
            replaceWizard.Enabled = dnsAudit.Enabled;
            delegateZone.Visible = connected && !selectedTrustStore && page != null && (zoneList || page.Page == Page.Zone);
            delegateZone.Enabled = delegateZone.Visible && !loading && !navigating && SelectedDnsZone().Length > 0;
            testForwarders.Visible = forwarderScope.Visible = connected && forwarding;
            testForwarders.Enabled = forwarderScope.Enabled = connected && forwarding && row != null && !loading && !navigating;
            serverOverview.Visible = responseTable.Visible = searchReferences.Visible = cacheEntry.Visible = dnsEvents.Visible = scavenge.Visible = serverTools;
            controllerReferences.Visible = adLeftovers.Visible = serverTools;
            controllerReferences.Enabled = adLeftovers.Enabled = serverTools && !loading && !navigating;
            simulatePolicy.Visible = serverTools || connected && page != null && page.Page == Page.Policies;
            simulatePolicy.Enabled = simulatePolicy.Visible && !loading && !navigating;
            serverOverview.Enabled = responseTable.Enabled = searchReferences.Enabled = cacheEntry.Enabled = dnsEvents.Enabled = scavenge.Enabled =
                serverTools && !loading && !navigating;
            recordProperties.Visible = IsSelectedRecord(page, row);
            string selectedScope = page != null && page.Page == Page.Records ? page.Scope : Value(row, "_Scope");
            recordSecurity.Visible = recordProperties.Visible && page != null && page.Zone != null &&
                (string.IsNullOrEmpty(selectedScope) || string.Equals(selectedScope, page.Zone, StringComparison.OrdinalIgnoreCase));
            recordSecurity.Enabled = recordSecurity.Visible && !loading && !navigating;
            exportRecordsCsv.Visible = importRecordsCsv.Visible = connected && page != null && page.Page == Page.Records;
            exportRecordsCsv.Enabled = importRecordsCsv.Enabled = exportRecordsCsv.Visible && !loading && !navigating;
            policyProperties.Visible = IsSelectedPolicy(page, row);
            recordProperties.Enabled = recordProperties.Visible && !loading && !navigating;
            policyProperties.Enabled = policyProperties.Visible && !loading && !navigating;
            verifySplit.Enabled = verifySplit.Visible && !loading && !navigating;
            add.Text = DnsText.Get(scoped ? "Add scope..." : networks ? "Add network..." : "Add");
            edit.Text = DnsText.Get(scoped ? "Edit scope records" : networks ? "Edit network..." : "Edit");
            remove.Text = DnsText.Get(scoped ? "Delete scope..." : networks ? "Delete network..." : "Remove");
            renameScope.Visible = scoped || replication;
            renameScope.Text = DnsText.Get("Rename scope on servers...");
            compare.Visible = sync.Visible = compareNetworks.Visible = statusGuide.Visible = replication;
            add.Visible = remove.Visible = edit.Visible = !replication && !networkPolicies && !trustStore;
            toggle.Visible = page != null && page.Page == Page.Policies;
            viewNetworkPolicies.Visible = page != null && IsNetworkList(page.Page);
            viewNetworkPolicies.Enabled = viewNetworkPolicies.Visible && !loading && row != null;
            copyPolicy.Visible = zonedPolicy || networks;
            copyPolicy.Enabled = (zonedPolicy || networks) && !loading && row != null;
            copyMissingNetworks.Visible = networks || replication;
            copyMissingNetworks.Enabled = (networks || replication) && !loading;
            copyZonePolicies.Visible = zonedPolicy || replication;
            copyZonePolicies.Enabled = (zonedPolicy || replication) && !loading;
            copyZonePolicies.Text = DnsText.Get(replication ? "Repair Split DNS on NS..." : "Copy all zone policies to NS...");
            back.Enabled = !loading && !navigating && historyIndex > 0;
            forward.Enabled = !loading && !navigating && historyIndex >= 0 && historyIndex < history.Count - 1;
            string backupKind = GetBackupKind(page);
            export.Text = DnsText.Get(backupKind == "Networks" ? "Back up networks..."
                : backupKind == "Policies" ? "Back up zone policies..." : "Back up zone...");
            restore.Enabled = connected && !loading && !navigating;
            export.Enabled = restore.Enabled && backupKind != null && !selectedTrustStore &&
                (!IsZoneDirectory(page.Page) || GetBackupZone(page, row).Length > 0);
            string kind = Value(row, "_Sync");
            compare.Enabled = replication && !loading && Value(row, "_Peer") == "True";
            compareNetworks.Enabled = compare.Enabled;
            statusGuide.Enabled = replication && !loading;
            sync.Enabled = replication && !loading && kind.Length > 0;
            syncAdBatch.Visible = replication;
            syncAdBatch.Enabled = replication && !loading && grid.Rows.Cast<DataGridViewRow>()
                .Any(entry => Value(entry.Tag as PSObject, "_Sync") == "AD");
            sync.Text = DnsText.Get(kind == "AD" ? "Replicate AD partition..." : kind == "Transfer" ? "Start full transfer..." : "Update replica...");
            if (loading || page == null)
            {
                add.Enabled = edit.Enabled = remove.Enabled = toggle.Enabled = renameScope.Enabled = false;
                PublishActions();
                return;
            }
            bool records = page.Page == Page.Records;
            bool folder = IsFolderPage(page.Page) && !trustStore;
            bool policies = page.Page == Page.Policies;
            string type = Value(row, "Type");
            add.Enabled = scoped || records || folder || policies || networks || forwarding;
            edit.Enabled = row != null && ((records && (EditableRecordType(type) || type == "SOA")) ||
                (folder && (EditableFolderRecord(row) || Value(row, "Item") == "Record" && type == "SOA")) ||
                policies || scoped || networks || forwarding || (serverSettings && Value(row, "_Setting").Length > 0));
            remove.Enabled = row != null && ((records && type != "SOA") || (folder && EditableFolderRecord(row) && type != "NS") ||
                policies || networks || forwarding || (scoped && Value(row, "Default") == "False"));
            renameScope.Enabled = replication || (scoped && row != null && Value(row, "Default") == "False");
            toggle.Enabled = row != null && policies;
            UpdatePermissionButtons(page, row);
            PublishActions();
        }

        private static string PermissionKey(DnsPage page, string operation, string name = null)
        {
            if (page.Page == Page.Zone)
                page = new DnsPage(Page.ScopedNameDetails, page.Zone, page.Scope);
            if (operation == "Enable" || operation == "Disable")
                operation = "Toggle";
            if (operation == "Rename" && page.Page == Page.ClientSubnets)
                operation = "Edit";
            if (operation == "Add")
                name = null;
            string scope = string.Equals(page.Scope, page.Zone, StringComparison.OrdinalIgnoreCase) ? null : page.Scope;
            return string.Join("\u001f", page.Page.ToString(), page.Zone, scope, operation, name);
        }

        private bool DnsCommandDenied(DnsPage page, string operation, string name = null)
        {
            return (page.Page == Page.Records && operation != "Read" && readOnlyRecordZones.Contains(page.Zone ?? "")) ||
                deniedDnsCommands.Contains(PermissionKey(page, operation, name));
        }

        private void BlockButton(Button button, bool blocked)
        {
            if (blocked && button.Enabled)
            {
                button.Enabled = false;
                blockedButtons.Add(button);
            }
        }

        private void UpdatePermissionButtons(DnsPage page, PSObject row)
        {
            // The audit report is already loaded: showing it again asks the DNS server nothing, so the rights of the
            // current page do not apply to it.
            if (DnsCommandDenied(page, "Read"))
                foreach (Button button in PageCommands().Concat(new[] { export }).Where(button => button != auditReportButton))
                    BlockButton(button, true);

            bool folder = IsFolderPage(page.Page);
            var selectedRecord = folder && IsSelectedRecord(page, row);
            var target = selectedRecord ? new DnsPage(Page.Records, page.Zone, Value(row, "_Scope")) : page;
            var record = selectedRecord && row.Properties["_Record"] != null ? row.Properties["_Record"].Value as PSObject : row;
            string name = Value(record, page.Page == Page.Scopes ? "Scope" : "Name");
            var addTarget = folder ? new DnsPage(Page.Records, page.Zone) : page;
            BlockButton(add, DnsCommandDenied(addTarget, "Add") || (folder && DnsCommandDenied(new DnsPage(Page.Scopes, page.Zone), "Read")));
            BlockButton(edit, page.Page != Page.Scopes && DnsCommandDenied(target, "Edit", name));
            if (page.Page == Page.DnsMaintenance)
                BlockButton(edit, DnsCommandDenied(page, "Apply", Value(row, "_Setting")));
            BlockButton(remove, DnsCommandDenied(target, "Remove", name));
            BlockButton(toggle, DnsCommandDenied(target, "Toggle", name));
            if (IsSelectedPolicy(page, row))
            {
                string zone = folder && Value(row, "Scope / policy") == "Server" ? null :
                    page.Page == Page.PolicyDirectory ? Value(row, "Zone") : page.Zone;
                string policy = Value(row, page.Page == Page.PolicyDirectory ? "Policy" : "Name");
                var policyPage = new DnsPage(Page.Policies, zone);
                BlockButton(policyProperties, DnsCommandDenied(policyPage, "Edit", policy) || DnsCommandDenied(policyPage, "Read"));
            }
            string selectedZone = SelectedDnsZone();
            if (selectedZone.Length > 0)
            {
                BlockButton(zoneProperties, DnsCommandDenied(new DnsPage(Page.ZoneProperties, selectedZone), "Read"));
                BlockButton(deleteZone, DnsCommandDenied(new DnsPage(Page.SplitSetup, selectedZone), "Remove", selectedZone));
            }
        }

        private IEnumerable<Button> PageCommands()
        {
            return new[] { add, edit, renameScope, remove, toggle, compare, compareNetworks, sync, statusGuide, copyPolicy,
                copyZonePolicies, copyMissingNetworks, viewNetworkPolicies, splitSetup, newZone, deleteZone, zoneProperties,
                recordProperties, policyProperties, verifySplit, syncAdBatch, dnsAudit, auditReportButton, dnsSec, transferPolicies, changeJournal, replaceWizard, testForwarders, forwarderScope,
                serverOverview, responseTable, simulatePolicy, searchReferences, controllerReferences, adLeftovers, cacheEntry, dnsEvents, scavenge, delegateZone, recordSecurity,
                exportRecordsCsv, importRecordsCsv };
        }

        private bool publishActionsPending;

        private void PublishActions()
        {
            var contextual = PageCommands().Concat(new[] { export, restore })
                .Where(command => (command.Enabled || blockedButtons.Contains(command)) && command.Visible && VisibleForTarget(command, true)).ToArray();
            actionsButton.Enabled = contextual.Length > 0;
            if (mmcView == null || publishActionsPending || !IsHandleCreated || IsDisposed || Disposing)
                return;
            publishActionsPending = true;
            // MMC updates its native Actions pane synchronously. Let tree and grid notifications unwind first.
            BeginInvoke(new MethodInvoker(() =>
            {
                if (mmcView == null || IsDisposed || Disposing)
                {
                    publishActionsPending = false;
                    return;
                }
                try
                {
                    // In the MMC tree, back/forward, Connect and Refresh come from MMC and the scope nodes:
                    // publishing the page buttons too would show each of them twice.
                    var navigationCommands = nativeNavigation != null
                        ? new[] { disconnect }
                        : new[] { back, forward, connect, disconnect, refresh };
                    var available = navigationCommands
                        .Concat(PageCommands()).Concat(new[] { export, restore })
                        .Where(command => (command.Enabled || blockedButtons.Contains(command)) && command.Visible)
                        .ToArray();
                    var commands = available.Where(command => VisibleForTarget(command, true));
                    if (nativeNavigation != null)
                    {
                        var scopeCommands = new[] { add, splitSetup, newZone, deleteZone, zoneProperties, verifySplit, dnsAudit, dnsSec, transferPolicies, changeJournal, replaceWizard,
                            serverOverview, responseTable, controllerReferences, adLeftovers, searchReferences, delegateZone, copyZonePolicies,
                            copyMissingNetworks, export, restore };
                        if (mmcView.PublishScopeCommands(tree.SelectedNode, available.Intersect(scopeCommands), command => commandIcons[command]))
                            commands = commands.Except(scopeCommands);
                    }
                    mmcView.PublishCommands(commands, command => commandIcons[command]);
                }
                catch (InvalidOperationException error)
                {
                    System.Diagnostics.Trace.TraceWarning("Could not update MMC actions: {0}", error);
                }
                finally { publishActionsPending = false; }
            }));
        }

        private void ShowActionMenu(Control owner, Point location, bool cell)
        {
            UpdateActions();
            foreach (ToolStripItem item in actions.Items.Cast<ToolStripItem>().ToArray())
                item.Dispose();
            actions.Items.Clear();
            var node = tree.SelectedNode;
            var selectedPage = node == null ? null : node.Tag as DnsPage;
            PSObject selectedRecord = Selection;
            bool dataContext = owner == actionsButton || cell && owner == grid;
            bool recordContext = dataContext && IsSelectedRecord(selectedPage, selectedRecord);
            bool policyContext = dataContext && IsSelectedPolicy(selectedPage, selectedRecord);
            if (!loading && node != null && IsZoneDirectory(((DnsPage)node.Tag).Page))
            {
                bool scopes = ((DnsPage)node.Tag).Page == Page.ScopeDirectory;
                var selected = Selection;
                var directoryTarget = new DnsPage(scopes ? Page.Scopes : Page.Policies, Value(selected, "Zone"));
                actions.Items.Add(scopes ? "Add scope..." : "Add policy...", DnsIcons.CommandImage("add"), async (sender, args) =>
                    await ChangeFromDirectory(node, selected, "Add")).Enabled = !DnsCommandDenied(directoryTarget, "Add");
                if (scopes && Value(selected, "Default") == "False" && Value(selected, "Scope").Length > 0)
                {
                    actions.Items.Add("Rename scope...", DnsIcons.CommandImage("edit"), async (sender, args) => await OpenScopeRename(selected));
                    actions.Items.Add("Delete scope...", DnsIcons.CommandImage("remove"), async (sender, args) => await ChangeFromDirectory(node, selected, "Remove"))
                        .Enabled = !DnsCommandDenied(directoryTarget, "Remove", Value(selected, "Scope"));
                }
                if (!scopes && Value(selected, "Policy").Length > 0)
                {
                    actions.Items.Add("Delete policy...", DnsIcons.CommandImage("remove"), async (sender, args) => await ChangeFromDirectory(node, selected, "Remove"))
                        .Enabled = !DnsCommandDenied(directoryTarget, "Read") && !DnsCommandDenied(directoryTarget, "Remove", Value(selected, "Policy"));
                }
            }
            if (nativeNavigation == null && !recordContext && !policyContext && node != null &&
                (((DnsPage)node.Tag).Page == Page.Zone || ((DnsPage)node.Tag).Page == Page.Server))
                foreach (TreeNode child in node.Nodes)
                {
                    TreeNode item = child;
                    actions.Items.Add(item.Text, DnsIcons.CommandImage(item.ImageKey), (sender, args) => tree.SelectedNode = item);
                }
            if (node != null && Selection != null)
            {
                var page = (DnsPage)node.Tag;
                var row = Selection;
                if (page.Page == Page.NetworkPolicies && !Value(row, "Policy").StartsWith("(", StringComparison.Ordinal))
                {
                    actions.Items.Add("Open policy", DnsIcons.CommandImage("policies"), async (sender, args) => await OpenReferencedPolicy(row));
                    string zone = Value(row, "Zone");
                    if (!zone.StartsWith("(", StringComparison.Ordinal))
                    {
                        actions.Items.Add("Open zone", DnsIcons.CommandImage("zone"), async (sender, args) => await Navigate(new DnsPage(Page.Zone, zone)));
                        foreach (string scope in PolicyValuePicker.ReadWeights(Value(row, "Zone / recursion scopes")).Keys)
                        {
                            string scopeName = scope;
                            actions.Items.Add(DnsText.Format("Open scope {0}", scopeName), DnsIcons.CommandImage("scopes"), async (sender, args) => await Navigate(
                                new DnsPage(Page.Records, zone, string.Equals(scopeName, zone, StringComparison.OrdinalIgnoreCase) ? null : scopeName)));
                        }
                    }
                }
                else if ((page.Page == Page.ForwardZones || page.Page == Page.ReverseZones) && Value(row, "Authoritative") == "True")
                    actions.Items.Add("Open zone", DnsIcons.CommandImage("zone"), async (sender, args) => await Navigate(new DnsPage(Page.Zone, Value(row, "Zone"))));
                else if (page.Page == Page.ScopedNames)
                    actions.Items.Add("Open records in scope", DnsIcons.CommandImage("records"), async (sender, args) => await OpenScopedName(page.Zone, row));
                else if (IsFolderPage(page.Page) && recordContext)
                    actions.Items.Add("Open records in scope", DnsIcons.CommandImage("records"), async (sender, args) => await OpenScopedDetail(page.Zone, row));
                else if (page.Page == Page.Policies)
                {
                    var settings = row.Properties["_PolicySettings"] == null ? null : row.Properties["_PolicySettings"].Value as IDictionary;
                    if (settings != null)
                    {
                        var networks = PolicyEditor.SplitCriterion(Convert.ToString(settings["ClientSubnet"]))
                            .SelectMany(part => part.Split(',')).Select(name => name.Trim())
                            .Where(name => name.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase);
                        foreach (string network in networks)
                        {
                            string name = network;
                            string zone = page.Zone != null && FindPage(tree.Nodes, new DnsPage(Page.ZoneNetworks, page.Zone)) != null
                                ? page.Zone : null;
                            actions.Items.Add(DnsText.Format("Open network {0}", name), DnsIcons.CommandImage("networks"),
                                async (sender, args) => await Navigate(new DnsPage(Page.NetworkPolicies, zone, name)));
                        }
                        if (page.Zone != null)
                            foreach (string scope in PolicyValuePicker.ReadWeights(Convert.ToString(settings["PolicyScopes"])).Keys)
                            {
                                string name = scope;
                                actions.Items.Add(DnsText.Format("Open scope {0}", name), DnsIcons.CommandImage("scopes"), async (sender, args) => await Navigate(new DnsPage(Page.Records,
                                    page.Zone, string.Equals(name, page.Zone, StringComparison.OrdinalIgnoreCase) ? null : name)));
                            }
                    }
                }
            }
            var menuCommands = new[] { refresh }.Concat(PageCommands());
            if (nativeNavigation != null && node != null && !loading)
                actions.Items.Add(DnsText.Get("Refresh"), DnsIcons.CommandImage("refresh"), async (sender, args) => await LoadPage(node));
            if (owner == actionsButton || mmcView != null)
                menuCommands = menuCommands.Concat(new[] { export, restore });
            foreach (Button button in menuCommands)
                if (button.Visible && (button.Enabled || blockedButtons.Contains(button)) && VisibleForTarget(button, dataContext))
                    actions.Items.Add(button.Text, DnsIcons.CommandImage(commandIcons[button]), (sender, args) => button.PerformClick()).Enabled = button.Enabled;
            if (cell && grid.CurrentCell != null)
            {
                string value = Convert.ToString(grid.CurrentCell.Value);
                if (value.Length > 0)
                    actions.Items.Add("Copy value", DnsIcons.CommandImage("copy"), (sender, args) => Clipboard.SetText(value));
            }
            if (actions.Items.Count > 0)
            {
                DnsText.TranslateMenu(actions);
                actions.Show(owner, location);
            }
        }

        private bool VisibleForTarget(Button button, bool dataContext)
        {
            if (!dataContext)
                return button != recordProperties && button != policyProperties && button != recordSecurity;
            bool folder = tree.SelectedNode != null && IsFolderPage(((DnsPage)tree.SelectedNode.Tag).Page);
            if (!recordProperties.Visible && !(policyProperties.Visible && folder))
                return true;
            if (policyProperties.Visible && folder &&
                (button == add || button == edit || button == remove))
                return false;
            return button != zoneProperties && button != deleteZone && button != splitSetup && button != verifySplit && button != export && button != dnsAudit && button != dnsSec && button != transferPolicies && button != changeJournal && button != replaceWizard;
        }

        private static bool IsSelectedRecord(DnsPage page, PSObject row)
        {
            return page != null && !IsTrustStore(page.Zone) && row != null && (page.Page == Page.Records ||
                IsFolderPage(page.Page) && Value(row, "Item") == "Record");
        }

        private static bool IsSelectedPolicy(DnsPage page, PSObject row)
        {
            return page != null && row != null && (page.Page == Page.Policies ||
                page.Page == Page.PolicyDirectory && Value(row, "Policy").Length > 0 ||
                IsFolderPage(page.Page) && Value(row, "Item") == "Policy");
        }

        private void SelectContextRow(int row, int column)
        {
            grid.CurrentCell = grid.Rows[row].Cells[column];
            grid.Rows[row].Selected = true;
        }

        private async Task OpenScopedName(string zone, PSObject row)
        {
            if (row == null)
                return;
            string scope = Value(row, "Scope");
            if (scope.Length == 0)
            {
                await Navigate(new DnsPage(Page.Zone, zone));
            }
            else if (await Navigate(new DnsPage(Page.Records, zone, scope)))
            {
                searchField.SelectedIndex = 1;
                filterText.Text = Value(row, "_Owner");
            }
        }

        private async Task OpenScopedDetail(string zone, PSObject row)
        {
            if (row == null)
                return;
            if (Value(row, "Item") == "Policy")
                await Navigate(new DnsPage(Page.Policies, Value(row, "Scope / policy") == "Server" ? null : zone), Value(row, "Name"));
            else if (await Navigate(new DnsPage(Page.Records, zone, Value(row, "_Scope").Length == 0 ? null : Value(row, "_Scope"))))
            {
                searchField.SelectedIndex = 1;
                filterText.Text = Value(row, "_Owner");
            }
        }

        private async Task OpenSelectedPolicyProperties(TreeNode node, PSObject row)
        {
            if (loading || node == null || row == null || node != tree.SelectedNode)
                return;
            var page = (DnsPage)node.Tag;
            if (page.Page == Page.Policies)
                await Change("Edit", node, page, row);
            else if (page.Page == Page.PolicyDirectory)
                await ChangeNamedPolicy(node, Value(row, "Zone"), Value(row, "Policy"), "Edit");
            else if (IsFolderPage(page.Page) && Value(row, "Item") == "Policy")
                await ChangeNamedPolicy(node, Value(row, "Scope / policy") == "Server" ? null : page.Zone, Value(row, "Name"), "Edit");
        }

        private async Task LoadScopedNameNodes(TreeNode zoneNode)
        {
            var zonePage = (DnsPage)zoneNode.Tag;
            if (zonePage.Page != Page.Zone || IsTrustStore(zonePage.Zone) || zonePage.ScopedNamesLoaded || !loadingScopedNames.Add(zoneNode))
                return;
            try
            {
                var rows = await RunQuery(new DnsPage(Page.ScopedNames, zonePage.Zone),
                    new Dictionary<string, string> { { "IncludeDefaultNames", "True" } });
                if (IsDisposed || Disposing || zoneNode.TreeView != tree)
                    return;
                var hosted = new HashSet<string>(zoneNode.Nodes.Cast<TreeNode>().Select(child => ((DnsPage)child.Tag))
                    .Where(page => page.Page == Page.Zone).Select(page => page.Zone), StringComparer.OrdinalIgnoreCase);
                foreach (var name in rows.Select(row => Value(row, "Name")).Distinct(StringComparer.OrdinalIgnoreCase)
                    .Where(name => !hosted.Any(child => name.Equals(child, StringComparison.OrdinalIgnoreCase) ||
                        name.EndsWith("." + child, StringComparison.OrdinalIgnoreCase)))
                    .OrderBy(name => name, StringComparer.OrdinalIgnoreCase))
                {
                    string suffix = "." + zonePage.Zone;
                    string label = name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)
                        ? name.Substring(0, name.Length - suffix.Length) : name;
                    AddDnsNamePath(zoneNode, zonePage.Zone, label);
                }
                zonePage.ScopedNamesLoaded = true;
            }
            catch (Exception error)
            {
                if (!IsDisposed && !Disposing && zoneNode.TreeView == tree && tree.SelectedNode == zoneNode)
                    status.Text = DnsText.Get("Could not list names in custom scopes: ") + DnsText.Report(error.Message);
            }
            finally { loadingScopedNames.Remove(zoneNode); }
        }

        private static void AddDnsNamePath(TreeNode parent, string zone, string relativeName)
        {
            string[] labels = relativeName.Split('.');
            string fqdn = zone;
            for (int index = labels.Length - 1; index > 0; index--)
            {
                fqdn = labels[index] + "." + fqdn;
                var page = new DnsPage(Page.ScopedNameDetails, zone, fqdn);
                var child = parent.Nodes.Cast<TreeNode>().FirstOrDefault(node => SamePage((DnsPage)node.Tag, page));
                if (child == null)
                    child = AddNode(parent.Nodes, labels[index], page);
                child.ImageKey = child.SelectedImageKey = "folder";
                parent = child;
            }
        }

        private static bool SamePage(DnsPage left, DnsPage right)
        {
            return left.Page == right.Page && string.Equals(left.Zone, right.Zone, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(left.Scope, right.Scope, StringComparison.OrdinalIgnoreCase);
        }

        private void RememberPage(DnsPage page)
        {
            if (historyIndex >= 0 && SamePage(history[historyIndex], page))
                return;
            if (historyIndex + 1 < history.Count)
                history.RemoveRange(historyIndex + 1, history.Count - historyIndex - 1);
            history.Add(page);
            historyIndex = history.Count - 1;
        }

        private async Task StepHistory(int delta)
        {
            int next = historyIndex + delta;
            if (next >= 0 && next < history.Count && await Navigate(history[next], remember: false))
                historyIndex = next;
            UpdateActions();
        }

        private async Task OpenReferencedPolicy(PSObject row)
        {
            string policy = Value(row, "Policy");
            if (policy.Length == 0 || policy.StartsWith("(", StringComparison.Ordinal))
                return;
            string zone = Value(row, "Zone");
            await Navigate(new DnsPage(Page.Policies, zone == "(Server-wide)" ? null : zone), policy);
        }

        private static TreeNode FindPage(TreeNodeCollection nodes, DnsPage location)
        {
            foreach (TreeNode node in nodes)
            {
                if (node.Tag is DnsPage && SamePage((DnsPage)node.Tag, location))
                    return node;
                TreeNode child = FindPage(node.Nodes, location);
                if (child != null)
                    return child;
            }
            return null;
        }

        private async Task SelectOrLoad(TreeNode node)
        {
            if (nativeNavigation != null)
            {
                tree.SelectedNode = node;
                treeLoad = LoadPage(node);
                await treeLoad;
                return;
            }
            if (tree.SelectedNode == node)
                await LoadPage(node);
            else
            {
                tree.SelectedNode = node;
                await treeLoad;
            }
        }

        private async Task<bool> Navigate(DnsPage location, string policyName = null, bool remember = true)
        {
            if (loading || navigating)
                return false;
            navigating = true;
            UpdateActions();
            TreeNode prior = tree.SelectedNode;
            try
            {
                TreeNode destination = FindPage(tree.Nodes, location);
                if (destination == null && location.Page == Page.NetworkPolicies && location.Zone != null)
                {
                    var networks = FindPage(tree.Nodes, new DnsPage(Page.ZoneNetworks, location.Zone));
                    if (networks != null)
                    {
                        await SelectOrLoad(networks);
                        destination = FindPage(tree.Nodes, location);
                    }
                }
                if (destination == null)
                {
                    Page parent = location.Page == Page.NetworkPolicies && location.Zone == null ? Page.ClientSubnets : Page.ForwardZones;
                    if (location.Zone != null && (location.Zone.EndsWith(".in-addr.arpa", StringComparison.OrdinalIgnoreCase) ||
                        location.Zone.EndsWith(".ip6.arpa", StringComparison.OrdinalIgnoreCase)))
                        parent = Page.ReverseZones;
                    TreeNode root = FindPage(tree.Nodes, new DnsPage(parent));
                    if (root != null)
                        await SelectOrLoad(root);
                    destination = FindPage(tree.Nodes, location);
                }
                if (destination == null && location.Page == Page.Records)
                {
                    TreeNode scopes = FindPage(tree.Nodes, new DnsPage(Page.Scopes, location.Zone));
                    if (scopes != null)
                    {
                        if (location.Scope == null)
                            showDefaultScopes.Checked = true;
                        await SelectOrLoad(scopes);
                    }
                    destination = FindPage(tree.Nodes, location);
                }
                if (destination == null)
                {
                    if (prior != null && prior.TreeView == tree && tree.SelectedNode != prior)
                        await SelectOrLoad(prior);
                    status.Text = DnsText.Get("The destination was not found. Refresh or check that it still exists.");
                    return false;
                }
                if (destination != tree.SelectedNode)
                    await SelectOrLoad(destination);
                destination.EnsureVisible();
                if (policyName != null)
                {
                    if (filterRows != null && filterLocation != null && SamePage(location, filterLocation) &&
                        filterRows.Any(row => string.Equals(Value(row, "Name"), policyName, StringComparison.OrdinalIgnoreCase)) &&
                        !grid.Rows.Cast<DataGridViewRow>().Any(row =>
                            string.Equals(Value(row.Tag as PSObject, "Name"), policyName, StringComparison.OrdinalIgnoreCase)))
                        ClearFilters();
                    foreach (DataGridViewRow row in grid.Rows)
                        if (string.Equals(Value(row.Tag as PSObject, "Name"), policyName, StringComparison.OrdinalIgnoreCase))
                        {
                            grid.CurrentCell = row.Cells[0];
                            row.Selected = true;
                            break;
                        }
                }
                if (remember)
                    RememberPage(location);
                if (nativeNavigation != null)
                {
                    nativeNavigation.Sync(tree.Nodes);
                    nativeNavigation.Select(destination);
                }
                return true;
            }
            finally
            {
                navigating = false;
                UpdateActions();
                ProcessNativePage();
            }
        }

        private static string GetBackupKind(DnsPage page)
        {
            if (page == null || IsTrustStore(page.Zone) || (page.Page == Page.Policies && page.Zone == null))
                return null;
            if (page.Page == Page.ZoneNetworks || (page.Page == Page.NetworkPolicies && page.Zone != null))
                return null;
            if (page.Page == Page.ClientSubnets || page.Page == Page.NetworkPolicies)
                return "Networks";
            return page.Page == Page.PolicyDirectory || page.Page == Page.Policies ? "Policies" : "Zone";
        }

        private static string GetBackupZone(DnsPage page, PSObject row)
        {
            return IsZoneDirectory(page.Page) || IsZoneList(page.Page) ? Value(row, "Zone") : page.Zone ?? "";
        }

        private async Task ExportBackup()
        {
            if (loading || !connected)
                return;
            var location = tree.SelectedNode == null ? null : tree.SelectedNode.Tag as DnsPage;
            string kind = GetBackupKind(location);
            if (kind == null)
                return;
            bool networks = kind == "Networks";
            bool policies = kind == "Policies";
            string zone = GetBackupZone(location, Selection);
            if (IsZoneDirectory(location.Page) && zone.Length == 0)
                return;
            if (kind == "Zone" && IsZoneList(location.Page) && Value(Selection, "Type") != "Primary")
                zone = "";
            if (kind == "Zone" && zone.Length == 0)
            {
                SetBusy(true);
                status.Text = DnsText.Get("Reading zones for backup...");
                try
                {
                    var forwardRows = location.Page == Page.ReverseZones ? new PSObject[0] : await RunQuery(new DnsPage(Page.ForwardZones));
                    var reverseRows = location.Page == Page.ForwardZones ? new PSObject[0] : await RunQuery(new DnsPage(Page.ReverseZones));
                    var choices = forwardRows.Concat(reverseRows).Where(row => Value(row, "Type") == "Primary")
                        .Select(row => Value(row, "Zone")).OrderBy(name => name, StringComparer.OrdinalIgnoreCase).ToArray();
                    if (choices.Length == 0)
                    {
                        status.Text = DnsText.Get("No primary zones are available to back up.");
                        return;
                    }
                    string[] selection = Prompt("Choose a zone to back up", ConnectedServer, new[] { "Primary zone" },
                        new[] { choices[0] }, choices: choices);
                    if (selection == null)
                        return;
                    zone = selection[0];
                }
                catch (Exception error)
                {
                    DnsText.Message(this, error.Message, "Could not list primary zones", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
                finally { if (!IsDisposed && !Disposing) SetBusy(false); }
            }
            string path;
            using (var dialog = new SaveFileDialog
            {
                Title = DnsText.Get(networks ? "Back up all client networks" : "Save Split DNS zone backup"),
                Filter = "Split DNS backup (*.sdns.xml)|*.sdns.xml",
                DefaultExt = "sdns.xml",
                FileName = (networks ? "client-networks" : policies ? zone + "-policies" : zone) + ".sdns.xml", OverwritePrompt = true
            })
            {
                if (policies)
                    dialog.Title = DnsText.Format("Back up policies for {0}", zone);
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                path = dialog.FileName;
            }

            SetBusy(true);
            status.Text = networks ? DnsText.Get("Backing up all client networks...")
                : DnsText.Format(policies ? "Backing up policies for {0}..." : "Backing up {0}...", zone);
            try
            {
                await RunQuery(new DnsPage(Page.Backup, zone), new Dictionary<string, string>
                {
                    { "Operation", "Export" }, { "BackupPath", path }, { "BackupKind", kind }
                });
                status.Text = DnsText.Get("Backup saved: ") + path;
                DnsText.Message(this, DnsText.Format("Backup saved.\n{0}", path), "Split DNS", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception error)
            {
                status.Text = DnsText.Get("Backup failed.");
                DnsText.Message(this, error.Message, "Backup failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally { if (!IsDisposed && !Disposing) SetBusy(false); }
        }

        private async Task RestoreBackup()
        {
            if (loading || !connected)
                return;
            string path;
            using (var dialog = new OpenFileDialog
            {
                Title = DnsText.Get("Open Split DNS backup"), Filter = "Split DNS backup (*.sdns.xml)|*.sdns.xml", CheckFileExists = true
            })
            {
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                path = dialog.FileName;
            }
            SetBusy(true);
            status.Text = DnsText.Get("Checking the backup against ") + ConnectedServer + "...";
            bool applied = false;
            try
            {
                var page = new DnsPage(Page.Backup);
                var parameters = new Dictionary<string, string> { { "Operation", "Preview" }, { "BackupPath", path } };
                var preview = await RunQuery(page, parameters);
                var plan = preview.First();
                status.Text = DnsText.Get("Backup preview ready.");
                bool networkBackup = Value(plan, "Kind") == "Networks";
                string replacements = networkBackup ? ConfirmNetworkRestore(preview.Skip(1)) : null;
                if (networkBackup ? replacements == null : !ConfirmRestore(plan))
                    return;
                if (networkBackup)
                    parameters["RestoreNetworkReplacements"] = replacements;
                parameters["Operation"] = "Apply";
                parameters["ExpectedPlan"] = Value(plan, "_Plan");
                status.Text = DnsText.Get("Restoring ") + Value(plan, "Zone") + "...";
                var result = (await RunQuery(page, parameters)).Single();
                status.Text = DnsText.Get("Restore completed.");
                applied = true;
                string updated = networkBackup ? "\nUpdated: " + Value(result, "Updated") : "";
                DnsText.Message(this, DnsText.Report("Added: " + Value(result, "Added") + updated + "\nConflicts skipped: " + Value(result, "ConflictCount")),
                    "Restore completed", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception error)
            {
                status.Text = DnsText.Get("Restore stopped.");
                DnsText.Message(this, error.Message, "Restore stopped", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally { if (!IsDisposed && !Disposing) SetBusy(false); }
            if (applied && tree.SelectedNode != null && !IsDisposed && !Disposing)
                await LoadPage(tree.SelectedNode);
        }

        private string ConfirmNetworkRestore(IEnumerable<PSObject> preview)
        {
            using (var dialog = new Form
            {
                Text = DnsText.Get("Preview client network restore"), StartPosition = FormStartPosition.CenterParent,
                ShowInTaskbar = false, ClientSize = new Size(890, 460), MinimumSize = new Size(650, 320), Padding = new Padding(14)
            })
            {
                var table = new DataGridView
                {
                    Dock = DockStyle.Fill, AllowUserToAddRows = false, AllowUserToDeleteRows = false,
                    RowHeadersVisible = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
                    AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells, EditMode = DataGridViewEditMode.EditOnEnter
                };
                table.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
                foreach (string title in new[] { "Network", "Current CIDRs", "Backup CIDRs", "Action on restore" })
                    table.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = title, ReadOnly = true });
                foreach (var row in preview)
                {
                    string action = Value(row, "Action");
                    int index = table.Rows.Add(Value(row, "Network"), Value(row, "Current"), Value(row, "Backup"), action);
                    if (action == "Add")
                        continue;
                    var choice = new DataGridViewComboBoxCell { ReadOnly = false, FlatStyle = FlatStyle.Flat };
                    choice.Items.AddRange(DnsText.Get("Keep current"), DnsText.Get("Replace from backup"));
                    table.Rows[index].Cells[3] = choice;
                    choice.Value = DnsText.Get(action);
                }
                table.Columns[3].ReadOnly = false;
                var rows = table.Rows.Cast<DataGridViewRow>().ToArray();
                foreach (var row in rows.Where(row => !(row.Cells[3] is DataGridViewComboBoxCell)))
                    row.Cells[3].ReadOnly = true;
                var header = new Label { Dock = DockStyle.Top, Height = 46, Font = DnsTheme.Emphasis };
                var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 49, FlowDirection = FlowDirection.RightToLeft };
                var close = new Button { Text = DnsText.Get("Close"), DialogResult = DialogResult.Cancel, AutoSize = true };
                var apply = new Button { Text = DnsText.Get("Apply changes"), DialogResult = DialogResult.OK, AutoSize = true };
                int additions = rows.Count(row => string.Equals(row.Cells[3].Value, "Add"));
                Func<DataGridViewRow, bool> replacing = row => string.Equals(row.Cells[3].Value, DnsText.Get("Replace from backup"));
                System.Action update = () =>
                {
                    int updates = rows.Count(replacing);
                    header.Text = ConnectedServer + Environment.NewLine + (rows.Length == 0 ? DnsText.Get("All networks already match.")
                        : DnsText.Format("To add: {0} · To update: {1}", additions, updates));
                    apply.Enabled = additions + updates > 0;
                };
                table.CurrentCellDirtyStateChanged += (sender, args) =>
                {
                    if (table.IsCurrentCellDirty)
                        table.CommitEdit(DataGridViewDataErrorContexts.Commit);
                };
                table.CellValueChanged += (sender, args) => update();
                update();
                buttons.Controls.AddRange(new Control[] { close, apply });
                dialog.Controls.Add(table);
                dialog.Controls.Add(buttons);
                dialog.Controls.Add(header);
                dialog.CancelButton = close;
                DnsTheme.Dialog(dialog, apply, "networks");
                return dialog.ShowDialog(this) == DialogResult.OK
                    ? string.Join("\n", rows.Where(replacing).Select(row => (string)row.Cells[0].Value))
                    : null;
            }
        }

        private bool ConfirmRestore(PSObject plan)
        {
            string scopeLabel = Value(plan, "ScopeLabel");
            if (scopeLabel.Length == 0)
                scopeLabel = Value(plan, "Zone");
            using (var dialog = new Form
            {
                Text = DnsText.Get("Preview DNS restore"), StartPosition = FormStartPosition.CenterParent, ShowInTaskbar = false,
                ClientSize = new Size(780, 510), MinimumSize = new Size(550, 350), Padding = new Padding(14)
            })
            {
                var header = new Label
                {
                    Dock = DockStyle.Top, Height = 64, Font = DnsTheme.Emphasis,
                    Text = ConnectedServer + "  /  " + scopeLabel + Environment.NewLine +
                        Value(plan, "ChangeCount") + " additions  •  " + Value(plan, "ConflictCount") + " conflicts to skip"
                };
                var details = new TextBox
                {
                    Dock = DockStyle.Fill, ReadOnly = true, Multiline = true, ScrollBars = ScrollBars.Vertical,
                    Text = Value(plan, "Details")
                };
                var buttonBar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 49, FlowDirection = FlowDirection.RightToLeft };
                var cancel = new Button { Text = DnsText.Get("Close"), AutoSize = true, DialogResult = DialogResult.Cancel };
                var apply = new Button
                {
                    Text = DnsText.Get("Restore additions"), AutoSize = true, DialogResult = DialogResult.OK,
                    Enabled = Value(plan, "ChangeCount") != "0"
                };
                buttonBar.Controls.AddRange(new Control[] { cancel, apply });
                dialog.Controls.Add(details);
                dialog.Controls.Add(buttonBar);
                dialog.Controls.Add(header);
                dialog.CancelButton = cancel;
                DnsTheme.Dialog(dialog, apply, "zone");
                details.BackColor = DnsTheme.Surface;
                return dialog.ShowDialog(this) == DialogResult.OK;
            }
        }

        private void OpenKeyboardMenu(Control owner, KeyEventArgs args)
        {
            if (loading || (args.KeyCode != Keys.Apps && (args.KeyCode != Keys.F10 || !args.Shift)))
                return;
            args.Handled = args.SuppressKeyPress = true;
            bool cell = owner == grid && grid.CurrentCell != null;
            Point location = new Point(12, 14);
            if (cell)
            {
                Rectangle bounds = grid.GetCellDisplayRectangle(grid.CurrentCell.ColumnIndex, grid.CurrentCell.RowIndex, true);
                location = new Point(bounds.Left, bounds.Bottom);
            }
            else if (owner == tree && tree.SelectedNode != null)
                location = new Point(tree.SelectedNode.Bounds.Left, tree.SelectedNode.Bounds.Bottom);
            ShowActionMenu(owner, location, cell);
        }

        private void ShowStatusGuide()
        {
            DnsText.Message(this,
                "Split DNS\nConfigured — an enabled ALLOW policy uses a custom scope.\n" +
                "Scopes only — custom scopes exist without an enabled ALLOW policy using them.\n" +
                "Default only — only the default scope is in use.\nMissing policy scope — an enabled policy references an absent scope.\n\n" +
                "Comparison\nMatch — checked data agrees with the source.\nDifferent — the checked data differs.\n" +
                "NS replicating — both copies are in AD and only the NS records at the zone apex differ; AD replication brings them in line.\n" +
                "Not verified — the server or data could not be checked.\n\n" +
                "Client networks\nMissing on NS — an enabled zone policy references an undefined network.\n" +
                "NS policy only — an enabled rule on the NS references a network that the source rules do not reference.\n" +
                "None referenced — enabled zone policies do not reference any named client networks.",
                "NS status guide", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private void OpenReplicationDetails(bool networks = false, PSObject selectedPeer = null)
        {
            var node = tree.SelectedNode;
            PSObject row = selectedPeer ?? Selection;
            if (loading || node == null || ((DnsPage)node.Tag).Page != Page.Replication || Value(row, "_Peer") != "True")
                return;
            string peer = Value(row, "Server");
            string zone = ((DnsPage)node.Tag).Zone;
            string summary = networks ? DnsText.Get("Client networks referenced by enabled zone policies") :
                DnsText.Format("Records: {0} · Split DNS: {1} · Zone policies: {2}", DnsText.Get(Value(row, "Records")),
                    DnsText.Get(Value(row, "Split DNS")), DnsText.Get(Value(row, "Policies")));
            if (!networks && Value(row, "_IgnoreSoa") == "True")
                summary += " · " + DnsText.Get("SOA excluded for AD-integrated copies");
            Func<string, string, string, Task<PSObject>> networkAction = null;
            if (networks)
                networkAction = async (operation, name, token) =>
                {
                    var rows = await RunQuery(new DnsPage(Page.NetworkDeployment), new Dictionary<string, string>
                    {
                        { "Operation", operation }, { "Name", name }, { "Peer", peer }, { "ExpectedPlan", token }
                    });
                    return rows.Single();
                };
            using (var dialog = new ReplicationDetailsDialog(zone + "  |  " + ConnectedServer + " → " + peer, summary,
                () => RunQuery(new DnsPage(networks ? Page.ReplicationNetworks : Page.ReplicationDetails, zone),
                    new Dictionary<string, string> { { "Name", peer } }), networks, networkAction,
                networks ? null : (Func<IWin32Window, Task>)(owner => ReviewRecordRepair(owner, zone, new[] { peer }))))
                dialog.ShowDialog(this);
        }

        private string SelectedDnsZone()
        {
            var location = tree.SelectedNode == null ? null : tree.SelectedNode.Tag as DnsPage;
            if (location == null)
                return "";
            return location.Page == Page.Zone ? location.Zone : IsZoneList(location.Page) ? Value(Selection, "Zone") : "";
        }

        private void DropAuditReport()
        {
            if (auditReport != null)
                auditReport.Dispose();
            auditReport = null;
            auditReportServer = null;
        }

        private async Task OpenDnsAudit()
        {
            if (loading || !connected)
                return;
            // The report of this server is kept: results, filters and the selected row come back.
            if (auditReport != null && !auditReport.IsDisposed &&
                string.Equals(auditReportServer, ConnectedServer, StringComparison.OrdinalIgnoreCase))
            {
                await ShowAuditReport();
                return;
            }
            DropAuditReport();
            string selected = SelectedDnsZone();
            AuditZone[] zones;
            SetBusy(true);
            try
            {
                zones = (await RunQuery(new DnsPage(Page.DnsAudit)))
                    .Select(row => new AuditZone(Value(row, "Zone"), Value(row, "Direction"), Value(row, "Storage"))).ToArray();
            }
            catch (Exception error)
            {
                if (!IsDisposed && !Disposing)
                    DnsText.Message(this, error.Message, "DNS server audit...", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            finally { if (!IsDisposed && !Disposing) SetBusy(false); }
            if (IsDisposed || Disposing)
                return;
            auditReportServer = ConnectedServer;
            auditReport = new DnsAuditDialog(ConnectedServer, zones, selected,
                (zone, options) => RunQuery(new DnsPage(Page.DnsAudit, zone), options), async record =>
                {
                    await RunQuery(new DnsPage(Page.DnsAudit, Value(record, "Zone"), Value(record, "RecordScope")),
                        new Dictionary<string, string>
                        {
                            { "Operation", "Remove" }, { "Name", Value(record, "RecordName") },
                            { "RecordType", Value(record, "RecordType") }, { "OriginalData", Value(record, "RecordData") },
                            { "OriginalTtlSeconds", Value(record, "RecordTtl") }, { "ExpectedPlan", Value(record, "RecordTimestamp") },
                            { "AuditDirectoryServer", Value(record, "DirectoryServer") }
                        });
                });
            await ShowAuditReport();
        }

        private async Task ShowAuditReport()
        {
            var dialog = auditReport;
            dialog.PrepareShow();
            dialog.ShowDialog(this);
            if (IsDisposed || Disposing)
                return;
            UpdateActions();
            if (dialog.RecordsRemoved && tree.SelectedNode != null)
                await LoadPage(tree.SelectedNode);
            if (dialog.Destination != null)
            {
                await OpenAuditFinding(dialog.Destination);
                status.Text = (status.Text.Length > 0 ? status.Text + " " : "") + DnsText.Get("The audit report is kept: Actions > Back to the audit report.");
            }
        }

        private async Task OpenDnsSec()
        {
            if (loading || !connected)
                return;
            string selected = SelectedDnsZone();
            IList<PSObject> overview;
            SetBusy(true);
            try { overview = await RunQuery(new DnsPage(Page.DnsSec)); }
            catch (Exception error)
            {
                if (!IsDisposed && !Disposing)
                    DnsText.Message(this, error.Message, "DNSSEC", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            finally { if (!IsDisposed && !Disposing) SetBusy(false); }
            if (IsDisposed || Disposing)
                return;
            var serializer = new System.Web.Script.Serialization.JavaScriptSerializer();
            using (var dialog = new DnsSecDialog(ConnectedServer, overview, selected,
                async zone => (await RunQuery(new DnsPage(Page.DnsSec, zone))).Single(),
                async (zone, action, values) => (await RunQuery(new DnsPage(Page.DnsSec, zone), new Dictionary<string, string>
                {
                    { "Operation", "Apply" }, { "Name", action }, { "ZoneSettings", serializer.Serialize(values) }
                })).FirstOrDefault()))
            {
                dialog.ShowDialog(this);
                if (dialog.Changed && !IsDisposed && !Disposing && tree.SelectedNode != null)
                    await LoadPage(tree.SelectedNode);
            }
        }

        private async Task OpenReplaceWizard()
        {
            if (loading || !connected)
                return;
            bool changed;
            var serializer = new System.Web.Script.Serialization.JavaScriptSerializer();
            using (var dialog = new ReplaceDialog(ConnectedServer, (operation, values) => RunQuery(new DnsPage(Page.ReplaceWizard),
                new Dictionary<string, string> { { "Operation", operation }, { "ZoneSettings", serializer.Serialize(values) } })))
            {
                dialog.ShowDialog(this);
                changed = dialog.Changed;
            }
            if (changed && !IsDisposed && !Disposing && tree.SelectedNode != null)
                await LoadPage(tree.SelectedNode);
        }

        private async Task OpenJournal()
        {
            if (loading || !connected)
                return;
            bool changed;
            using (var dialog = new JournalDialog(ConnectedServer,
                () => RunQuery(new DnsPage(Page.Journal)),
                (operation, id, direction) => RunQuery(new DnsPage(Page.Journal), new Dictionary<string, string>
                {
                    { "Operation", operation }, { "Name", id }, { "RecordType", direction }
                })))
            {
                dialog.ShowDialog(this);
                changed = dialog.Changed;
            }
            if (changed && !IsDisposed && !Disposing && tree.SelectedNode != null)
                await LoadPage(tree.SelectedNode);
        }

        private void OpenTransferPolicies()
        {
            if (loading || !connected)
                return;
            string selected = SelectedDnsZone();
            var serializer = new System.Web.Script.Serialization.JavaScriptSerializer();
            using (var dialog = new TransferPolicyDialog(ConnectedServer, selected,
                () => RunQuery(new DnsPage(Page.TransferPolicies)),
                (operation, values) => RunQuery(new DnsPage(Page.TransferPolicies), new Dictionary<string, string>
                {
                    { "Operation", operation }, { "ZoneSettings", serializer.Serialize(values) }
                })))
            {
                dialog.ShowDialog(this);
            }
        }

        private async Task ChangeForwarderScope()
        {
            var node = tree.SelectedNode;
            string name = Value(Selection, "Name");
            if (loading || node == null || name.Length == 0)
                return;
            var selection = Prompt("Change AD replication scope...", name, new[] { "New zone type or AD scope" },
                new[] { "Domain" }, choices: new[] { "Domain", "Forest", "Legacy" });
            if (selection == null || DnsText.Message(this,
                DnsText.Format("Move conditional forwarder {0} to AD replication scope {1}?", name, DnsText.Get(selection[0])),
                "Conditional forwarders", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            SetBusy(true);
            try
            {
                await RunQuery(new DnsPage(Page.ConditionalForwarders), new Dictionary<string, string>
                {
                    { "Operation", "Apply" }, { "Name", name }, { "ForwarderScope", selection[0] }
                });
            }
            catch (Exception error)
            {
                DnsText.Message(this, DnsText.Get(error.Message), "Conditional forwarders", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally { if (!IsDisposed && !Disposing) SetBusy(false); }
            if (!IsDisposed && !Disposing)
                await LoadPage(node);
        }

        private Task CheckForwarders()
        {
            string name = Value(Selection, "Name");
            if (loading || name.Length == 0)
                return Task.FromResult(0);
            return ShowOperationalReport("Check forwarding from DCs...", name,
                () => RunQuery(new DnsPage(Page.ConditionalForwarders), new Dictionary<string, string>
                {
                    { "Operation", "Verify" }, { "Name", name }
                }));
        }

        private Task<IList<PSObject>> ReadMaintenance(string operation, string name, string value = "", string token = "", string peer = "")
        {
            return RunQuery(new DnsPage(Page.DnsMaintenance), new Dictionary<string, string>
            {
                { "Operation", operation }, { "Name", name }, { "MaintenanceValue", value }, { "ExpectedPlan", token }, { "Peer", peer }
            });
        }

        private Task OpenServerOverview()
        {
            var values = Prompt("DNS server overview...", ConnectedServer, new[] { "Additional DNS servers (optional)" },
                new[] { "" }, multilineField: 0);
            return values == null ? Task.FromResult(0) : ShowOperationalReport("DNS server overview...", ConnectedServer,
                () => ReadMaintenance("Read", "ServerOverview", values[0]), showFindings: true);
        }

        private Task OpenReferenceSearch()
        {
            var values = Prompt("Search all zones...", ConnectedServer, new[] { "DNS name or IP address" }, new[] { "" });
            return values == null ? Task.FromResult(0) : ShowOperationalReport("Search all zones...", values[0],
                () => ReadMaintenance("Read", "Search", values[0]));
        }

        private void OpenControllerCleanup(bool adObjects = false)
        {
            if (loading || !connected)
                return;
            using (var dialog = new DcCleanupDialog(ConnectedServer,
                (operation, request, token) => ReadMaintenance(operation, adObjects ? "AdCleanup" : "DcCleanup", request, token), adObjects))
                dialog.ShowDialog(this);
        }

        private Task OpenResponseTable()
        {
            var request = Prompt("DNS response table...", ConnectedServer, new[] { "DNS name", "Additional DNS servers (optional)" },
                new[] { "", "" }, multilineField: 1);
            if (request == null)
                return Task.FromResult(0);
            var type = Prompt("DNS response table...", request[0], new[] { "Record type" }, new[] { "A" },
                choices: RecordTypes.Concat(new[] { "NS", "SOA", "CAA" }).ToArray());
            if (type == null)
                return Task.FromResult(0);
            var serializer = new System.Web.Script.Serialization.JavaScriptSerializer();
            string parameters = serializer.Serialize(new { Name = request[0], Type = type[0], Servers = request[1] });
            return ShowOperationalReport("DNS response table...", request[0] + " · " + type[0],
                () => ReadMaintenance("Read", "ResponseTable", parameters));
        }

        private Task OpenPolicySimulation()
        {
            var request = Prompt("Simulate DNS policy...", ConnectedServer,
                new[] { "Client IP address", "DNS name", "Server-local time (HH:mm)" }, new[] { "", "", "12:00" });
            if (request == null)
                return Task.FromResult(0);
            var type = Prompt("Simulate DNS policy...", request[1], new[] { "Record type" }, new[] { "A" },
                choices: RecordTypes.Concat(new[] { "NS", "SOA" }).ToArray());
            if (type == null)
                return Task.FromResult(0);
            string payload = new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(
                new { Address = request[0], Name = request[1], Time = request[2], Type = type[0] });
            return ShowOperationalReport("Simulate DNS policy...", request[0] + " → " + request[1],
                () => ReadMaintenance("Read", "PolicySimulation", payload));
        }

        private Task OpenCacheEntry()
        {
            var values = Prompt("Find DNS cache name...", ConnectedServer, new[] { "DNS name" }, new[] { "" });
            return values == null ? Task.FromResult(0) : ShowOperationalReport("Find DNS cache name...", values[0],
                () => ReadMaintenance("Read", "Cache", values[0]), "Remove cache name and descendants...",
                () => DnsText.Format("Remove {0} and its descendants from the cache on {1}?", values[0], ConnectedServer),
                async () => { await ReadMaintenance("Remove", "Cache", values[0]); });
        }

        private Task OpenScavengingPreview(string setting = null, string value = null)
        {
            string token = "";
            bool ready = false;
            return ShowOperationalReport("Preview scavenging...", ConnectedServer, async () =>
            {
                var snapshot = await ReadMaintenance("Preview", "ScavengingPreview");
                var metadata = snapshot.FirstOrDefault();
                token = Value(metadata, "Token");
                ready = Value(metadata, "Ready") == "True" && token.Length > 0;
                return snapshot.Skip(1).ToList();
            }, setting == null ? "Start scavenging..." : "Apply scavenging setting...",
            () => DnsText.Get(setting == null ? "Start a server-wide scavenging pass? Windows DNS re-evaluates eligibility when it runs."
                : "Apply the scavenging setting? The DNS server can remove eligible records during a scheduled pass."),
            async () =>
            {
                await ReadMaintenance(setting == null ? "Sync" : "Apply", setting ?? "ScavengingPreview", value ?? "", token);
            }, () => ready);
        }

        private async Task OpenDelegationWizard()
        {
            var node = tree.SelectedNode;
            string parent = SelectedDnsZone();
            if (loading || parent.Length == 0)
                return;
            var fields = Prompt("Add DNS delegation...", parent, new[] { "Child zone", "Name server", "Glue IP addresses" },
                new[] { "", "", "" }, multilineField: 2);
            if (fields == null)
                return;
            string child = fields[0].Trim();
            if (child.Length == 0)
                return;
            if (!child.TrimEnd('.').EndsWith("." + parent, StringComparison.OrdinalIgnoreCase) && !child.EndsWith("."))
                child += "." + parent;
            string payload = new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(
                new { Parent = parent, Child = child, Server = fields[1], Glue = fields[2] });
            bool ready = false;
            bool applied = false;
            await ShowOperationalReport("Add DNS delegation...", child, async () =>
            {
                var rows = await ReadMaintenance("Preview", "Delegation", payload);
                ready = rows.Count > 0 && rows.All(row => Value(row, "_Confirmed") == "True");
                return rows;
            }, "Create delegation...",
                () => DnsText.Format("Create the delegation for {0} in {1}?", child, parent),
                async () =>
                {
                    await ReadMaintenance("Apply", "Delegation", payload);
                    applied = true;
                }, () => ready);
            if (applied && !IsDisposed && !Disposing && node == tree.SelectedNode)
                await LoadPage(node);
        }

        private Task OpenRecordSecurity()
        {
            var page = tree.SelectedNode == null ? null : tree.SelectedNode.Tag as DnsPage;
            var row = Selection;
            if (!IsSelectedRecord(page, row) || loading)
                return Task.FromResult(0);
            var property = row.Properties["_Record"];
            var record = property == null ? row : PSObject.AsPSObject(property.Value);
            string owner = Value(record, "Name");
            string payload = new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(new { Zone = page.Zone, Name = owner });
            return ShowOperationalReport("AD record permissions...", DnsText.Format("AD permissions for the DNS node {0}", owner),
                () => ReadMaintenance("Read", "RecordSecurity", payload));
        }

        private async Task ExportRecordsCsv()
        {
            var node = tree.SelectedNode;
            var page = node == null ? null : node.Tag as DnsPage;
            if (loading || page == null || page.Page != Page.Records)
                return;
            using (var file = new SaveFileDialog { Filter = DnsText.Get("CSV files") + " (*.csv)|*.csv", FileName = page.Zone + ".csv" })
            {
                if (file.ShowDialog(this) != DialogResult.OK)
                    return;
                SetBusy(true);
                try
                {
                    var records = await RunQuery(page);
                    using (var writer = new StreamWriter(file.FileName, false, new System.Text.UTF8Encoding(true)))
                    {
                        writer.WriteLine("Name,Type,Value,TTL,Preference,Priority,Weight,Port,Data,Escaped");
                        string[] keys = { "Name", "Type", "RecordValue", "TtlSeconds", "Preference", "Priority", "Weight", "Port", "Data" };
                        foreach (var record in records)
                            writer.WriteLine(string.Join(",", keys.Select(key => RecordCsvCell(Value(record, key))).Concat(new[] { "1" })));
                    }
                }
                catch (Exception error) { DnsText.Message(this, error.Message, "Export records CSV...", MessageBoxButtons.OK, MessageBoxIcon.Error); }
                finally { if (!IsDisposed && !Disposing) SetBusy(false); }
            }
        }

        private static string RecordCsvCell(string value)
        {
            string trimmed = value.TrimStart();
            if (value.Length > 0 && (value[0] == '\'' || char.IsControl(value[0]) ||
                (trimmed.Length > 0 && "=+-@".IndexOf(trimmed[0]) >= 0)))
                value = "'" + value;
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        }

        private async Task ImportRecordsCsv()
        {
            var node = tree.SelectedNode;
            var page = node == null ? null : node.Tag as DnsPage;
            if (loading || page == null || page.Page != Page.Records)
                return;
            string csv;
            using (var file = new OpenFileDialog { Filter = DnsText.Get("CSV files") + " (*.csv)|*.csv" })
            {
                if (file.ShowDialog(this) != DialogResult.OK)
                    return;
                try { csv = File.ReadAllText(file.FileName); }
                catch (Exception error)
                {
                    DnsText.Message(this, error.Message, "Import records CSV...", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
            }
            var serializer = new System.Web.Script.Serialization.JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            string payload = serializer.Serialize(new { Zone = page.Zone, Scope = page.Scope, Csv = csv });
            string token = "";
            bool ready = false;
            await ShowOperationalReport("Import records CSV...", page.Zone, async () =>
            {
                var rows = await ReadMaintenance("Preview", "RecordCsv", payload);
                token = Value(rows.FirstOrDefault(), "Token");
                ready = token.Length > 0 && Value(rows.FirstOrDefault(), "Ready") == "True";
                return rows.Skip(1).ToList();
            }, "Import new records...", () => DnsText.Format("Add the new records shown in the preview to {0}?", page.Zone),
            async () => { await ReadMaintenance("Apply", "RecordCsv", payload, token); }, () => ready);
            if (!IsDisposed && !Disposing && node == tree.SelectedNode)
                await LoadPage(node);
        }

        private async Task EditMaintenance(TreeNode node, PSObject row)
        {
            string setting = Value(row, "_Setting");
            string label = DnsText.Get(Value(row, "Name"));
            string current = Value(row, "Value");
            bool addRoot = setting == "RootHintAdd";
            string[] choices = null;
            if (setting == "Recursion" || setting == "BlockEnabled" || setting == "Scavenging" || setting == "BindSecondaries" ||
                setting == "RoundRobin" || setting == "LocalNetPriority" || setting == "EdnsReception" || setting == "EdnsProbes")
                choices = new[] { "True", "False" };
            else if (setting == "Rrl")
                choices = new[] { "Disable", "LogOnly", "Enable" };
            else if (setting == "NameCheckFlag")
                choices = new[] { "Strict RFC (ANSI)", "Non RFC (ANSI)", "Multibyte (UTF8)", "All names" };
            if (choices != null && !choices.Contains(current, StringComparer.OrdinalIgnoreCase))
                current = choices[0];
            else if (choices != null)
                current = choices.First(choice => string.Equals(choice, current, StringComparison.OrdinalIgnoreCase));
            bool list = setting == "Forwarders" || setting == "Interfaces" || setting == "BlockList" ||
                setting.StartsWith("RootHint:", StringComparison.Ordinal);
            var values = addRoot ? Prompt(label, ConnectedServer, new[] { "DNS name", "IP addresses" },
                new[] { "", "" }, multilineField: 1) : Prompt(label, ConnectedServer, new[] { label },
                new[] { list ? current.Replace(", ", Environment.NewLine) : current }, multilineField: list ? 0 : -1, choices: choices);
            if (values == null)
                return;
            if (setting == "ScavengingInterval" || setting == "Scavenging" && values[0] == "True")
            {
                await OpenScavengingPreview(setting, values[0]);
            }
            else
            {
                string question = setting == "MaximumUdpPacketSize"
                    ? DnsText.Format("Apply {0} on {1}? The value is written to the registry and the DNS Server service is restarted: the server does not answer for a few seconds.", label, ConnectedServer)
                    : DnsText.Format("Apply {0} on {1}?", label, ConnectedServer);
                if (DnsText.Message(this, question, label,
                    MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    return;
                try { await ReadMaintenance("Apply", setting, addRoot ? values[1] : values[0], peer: addRoot ? values[0] : ""); }
                catch (Exception error)
                {
                    DnsText.Message(this, error.Message, label, MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
            if (!IsDisposed && !Disposing && node == tree.SelectedNode)
                await LoadPage(node);
        }

        private Task ShowOperationalReport(string title, string context, Func<Task<IList<PSObject>>> read,
            string action = null, Func<string> confirmation = null, Func<Task> execute = null, Func<bool> ready = null,
            bool showFindings = false)
        {
            using (var dialog = new Form
            {
                Text = DnsText.Get(title), ShowInTaskbar = false, StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(1050, 540), MinimumSize = new Size(700, 420), Padding = new Padding(12)
            })
            {
                Func<DataGridView> createTable = () => new DataGridView
                {
                    Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, RowHeadersVisible = false,
                    SelectionMode = DataGridViewSelectionMode.FullRowSelect, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
                    AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.DisplayedCells
                };
                var table = createTable();
                var findingTable = showFindings ? createTable() : null;
                var header = new Label { Text = context, Height = 30, Dock = DockStyle.Top, Font = DnsTheme.Heading };
                var statusLabel = new Label { Text = DnsText.Get("Loading..."), AutoEllipsis = true, Dock = DockStyle.Bottom, Height = 34 };
                var close = new Button { Text = DnsText.Get("Close"), DialogResult = DialogResult.Cancel, AutoSize = true };
                var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 40, FlowDirection = FlowDirection.RightToLeft };
                buttons.Controls.Add(close);
                var apply = new Button { Text = DnsText.Get(action), AutoSize = true, Enabled = false };
                if (action != null)
                    buttons.Controls.Add(apply);
                if (showFindings)
                {
                    var tabs = new TabControl { Dock = DockStyle.Fill };
                    var findings = new TabPage(DnsText.Get("Audit findings"));
                    var inventory = new TabPage(DnsText.Get("Server inventory"));
                    findings.Controls.Add(findingTable);
                    inventory.Controls.Add(table);
                    tabs.TabPages.Add(findings);
                    tabs.TabPages.Add(inventory);
                    dialog.Controls.Add(tabs);
                }
                else
                    dialog.Controls.Add(table);
                dialog.Controls.Add(header);
                dialog.Controls.Add(statusLabel);
                dialog.Controls.Add(buttons);
                dialog.CancelButton = close;
                DnsTheme.Dialog(dialog, close, "diagnostics");
                table.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
                if (findingTable != null)
                    findingTable.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
                Action<DataGridView, IList<PSObject>> fillTable = (destination, entries) =>
                {
                    if (entries.Count == 0)
                        return;
                    string[] fields = entries[0].Properties.Select(field => field.Name)
                        .Where(field => !field.StartsWith("_", StringComparison.Ordinal)).ToArray();
                    foreach (string field in fields)
                        destination.Columns.Add(field, DnsText.Get(field));
                    foreach (var row in entries)
                        destination.Rows.Add(fields.Select(field =>
                        {
                            // Multi-line details are "Label: value" lines: translate them line by line
                            string text = Value(row, field);
                            return (object)(text.Contains("\n") ? DnsText.Report(text) : DnsText.Get(text));
                        }).ToArray());
                };
                bool applying = false;
                dialog.FormClosing += (sender, args) => args.Cancel = applying;
                apply.Click += async (sender, args) =>
                {
                    if (applying || DnsText.Message(dialog, confirmation(), dialog.Text, MessageBoxButtons.YesNo,
                        MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                        return;
                    applying = true;
                    close.Enabled = apply.Enabled = false;
                    try
                    {
                        await execute();
                        statusLabel.Text = DnsText.Get("Completed");
                    }
                    catch (Exception error) { statusLabel.Text = DnsText.Get(error.Message); }
                    finally { applying = false; close.Enabled = true; }
                };
                dialog.Shown += async (sender, args) =>
                {
                    try
                    {
                        var rows = await read();
                        if (dialog.IsDisposed)
                            return;
                        if (showFindings)
                        {
                            var findings = rows.Where(row => Value(row, "_Finding") == "True")
                                .OrderBy(row => Array.IndexOf(new[] { "Critical", "Warning", "Review" }, Value(row, "Severity")))
                                .ToList();
                            fillTable(findingTable, findings);
                            fillTable(table, rows.Where(row => Value(row, "_Finding") != "True").ToList());
                            statusLabel.Text = DnsText.Format("{0} findings · {1} inventory rows", findings.Count, rows.Count - findings.Count);
                        }
                        else
                        {
                            fillTable(table, rows);
                            statusLabel.Text = DnsText.Format("Items: {0}", rows.Count);
                        }
                        apply.Enabled = action != null && (ready == null || ready());
                    }
                    catch (Exception error)
                    {
                        if (!dialog.IsDisposed)
                            statusLabel.Text = DnsText.Get(error.Message);
                    }
                };
                dialog.ShowDialog(this);
            }
            return Task.FromResult(0);
        }

        private async Task OpenAuditFinding(PSObject finding)
        {
            string zone = Value(finding, "Zone");
            string name = Value(finding, "RecordName");
            if (Value(finding, "OpenPage") == "Replication" && !string.IsNullOrEmpty(zone))
            {
                // Split DNS differences between servers: the zone comparison page lists every NS with details
                await Navigate(new DnsPage(Page.Replication, zone));
                return;
            }
            // A finding about one policy or zone scope opens its list with that row selected.
            string page = Value(finding, "OpenPage");
            if ((page == "Policies" || page == "Scopes") && !string.IsNullOrEmpty(zone))
            {
                string column = page == "Policies" ? "Name" : "Scope";
                string wanted = Value(finding, page == "Policies" ? "PolicyName" : "ScopeName");
                if (!await Navigate(new DnsPage(page == "Policies" ? Page.Policies : Page.Scopes, zone)))
                {
                    await Navigate(new DnsPage(Page.Zone, zone));
                    return;
                }
                ClearFilters();
                foreach (DataGridViewRow row in grid.Rows)
                {
                    if (string.Equals(Value(row.Tag as PSObject, column), wanted, StringComparison.OrdinalIgnoreCase))
                    {
                        grid.CurrentCell = row.Cells[0];
                        row.Selected = true;
                        return;
                    }
                }
                status.Text = DnsText.Format("Not found on this server: {0}. Run the audit again.", wanted);
                return;
            }
            if (string.IsNullOrEmpty(name))
            {
                await Navigate(new DnsPage(Page.Zone, zone));
                return;
            }
            string scope = Value(finding, "RecordScope");
            var location = new DnsPage(Page.Records, zone,
                string.Equals(scope, zone, StringComparison.OrdinalIgnoreCase) ? null : scope);
            if (!await Navigate(location))
            {
                await Navigate(new DnsPage(Page.Zone, zone));
                return;
            }
            ClearFilters();
            foreach (DataGridViewRow row in grid.Rows)
            {
                var record = row.Tag as PSObject;
                if (string.Equals(Value(record, "Name"), name, StringComparison.OrdinalIgnoreCase) &&
                    Value(record, "Type") == Value(finding, "RecordType") &&
                    Value(record, "Data") == Value(finding, "RecordData") &&
                    Value(record, "TtlSeconds") == Value(finding, "RecordTtl"))
                {
                    grid.CurrentCell = row.Cells[0];
                    row.Selected = true;
                    return;
                }
            }
            status.Text = DnsText.Get("The audit record was not found. Run the audit again.");
        }

        private async Task OpenZoneProperties()
        {
            var node = tree.SelectedNode;
            string zone = SelectedDnsZone();
            if (loading || node == null || zone.Length == 0)
                return;
            var propertiesPage = new DnsPage(Page.ZoneProperties, zone);
            PSObject current;
            SetBusy(true);
            try { current = (await RunQuery(propertiesPage)).Single(); }
            catch (Exception error)
            {
                if (!IsDisposed && !Disposing)
                    DnsText.Message(this, error.Message, "Zone properties...", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            finally { if (!IsDisposed && !Disposing) SetBusy(false); }
            if (IsDisposed || Disposing)
                return;
            var serializer = new System.Web.Script.Serialization.JavaScriptSerializer();
            using (var dialog = new ZonePropertiesDialog(ConnectedServer, zone, current, async (operation, values) =>
                await RunQuery(propertiesPage, new Dictionary<string, string>
                {
                    { "Operation", "Apply" }, { "Name", operation }, { "ZoneSettings", serializer.Serialize(values) }
                }), moveCheck: options => RunQuery(new DnsPage(Page.DnsMoveCheck, zone), options),
                moveRepair: (owner, servers, partition) => ReviewRecordRepair(owner, zone, servers, partition),
                canApply: operation => !DnsCommandDenied(propertiesPage, "Apply", operation)))
            {
                dialog.ShowDialog(this);
                if (!dialog.Changed)
                    return;
            }
            if (!IsDisposed && !Disposing && node == tree.SelectedNode)
                await LoadPage(node);
        }

        private async Task DeleteDnsZone()
        {
            var node = tree.SelectedNode;
            string zone = SelectedDnsZone();
            if (loading || node == null || zone.Length == 0)
                return;
            var values = Prompt("Delete DNS zone", DnsText.Format("Type {0} to confirm deleting the zone and its contents.", zone),
                new[] { "Zone" }, new[] { "" });
            if (values == null || !string.Equals(values[0], zone, StringComparison.OrdinalIgnoreCase))
                return;
            if (DnsText.Message(this, DnsText.Format("Delete {0} from {1}? This deletes its records, scopes and policies. AD-integrated deletion may replicate.", zone, ConnectedServer),
                "Delete DNS zone", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            SetBusy(true);
            bool deleted = false;
            try
            {
                await RunQuery(new DnsPage(Page.SplitSetup, zone),
                    new Dictionary<string, string> { { "Operation", "Remove" }, { "Name", zone } });
                deleted = true;
            }
            catch (Exception error)
            {
                if (!IsDisposed && !Disposing)
                    DnsText.Message(this, error.Message, "Delete DNS zone", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally { if (!IsDisposed && !Disposing) SetBusy(false); }
            if (!deleted || IsDisposed || Disposing)
                return;
            var page = ((DnsPage)node.Tag).Page;
            if (IsZoneList(page))
                await LoadPage(node);
            else
                await Navigate(new DnsPage(zone.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase) ? Page.ReverseZones : Page.ForwardZones));
        }

        private async Task OpenSplitSetup(bool create = false)
        {
            var node = tree.SelectedNode;
            if (loading || node == null)
                return;
            var page = (DnsPage)node.Tag;
            string selectedZone = page.Zone ?? Value(Selection, "Zone");
            string[] zones;
            string[] networks;
            SetBusy(true);
            try
            {
                var zoneRows = await RunQuery(new DnsPage(Page.ForwardZones));
                zones = zoneRows.Where(row => Value(row, "Type") == "Primary" && Value(row, "Split DNS") != "Configured")
                    .Select(row => Value(row, "Zone")).ToArray();
                networks = (await ReadNetworks()).Select(network => network.Name).ToArray();
            }
            catch (Exception error)
            {
                if (!IsDisposed && !Disposing)
                    DnsText.Message(this, error.Message, "Split DNS setup wizard", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            finally { if (!IsDisposed && !Disposing) SetBusy(false); }
            if (IsDisposed || Disposing)
                return;
            using (var wizard = new SplitSetupWizard(ConnectedServer, zones, networks, selectedZone,
                async (zone, scope, parameters) => (await RunQuery(new DnsPage(Page.SplitSetup, zone, scope), parameters)).Single(),
                (owner, zone, policy) => OpenPolicyDeployment(setupZone: zone, setupPolicy: policy, dialogOwner: owner), create))
            {
                wizard.ShowDialog(this);
                if (!wizard.Applied)
                    return;
            }
            await Navigate(new DnsPage(Page.ForwardZones));
            if (page.Page == Page.ForwardZones)
                await LoadPage(tree.SelectedNode);
        }

        private async Task OpenScopeRename(PSObject directoryRow = null)
        {
            var node = tree.SelectedNode;
            if (loading || node == null)
                return;
            var location = (DnsPage)node.Tag;
            bool diagnostics = location.Page == Page.Replication;
            var selected = directoryRow ?? Selection;
            string zone = directoryRow == null ? location.Zone : Value(directoryRow, "Zone");
            string oldScope = diagnostics ? "" : Value(selected, "Scope");
            if (!diagnostics && ((location.Page != Page.Scopes && location.Page != Page.ScopeDirectory) ||
                Value(selected, "Default") != "False"))
                return;
            string[] names = diagnostics
                ? Prompt("Rename Zone Scope", zone, new[] { "Old name", "New name" }, new[] { "", "" })
                : Prompt("Rename Zone Scope", zone + " / " + oldScope, new[] { "New name" }, new[] { "" });
            if (names == null)
                return;
            if (diagnostics)
                oldScope = names[0];
            string newScope = names[names.Length - 1];
            if (oldScope.Length == 0 || newScope.Length == 0 ||
                string.Equals(oldScope, newScope, StringComparison.OrdinalIgnoreCase))
                return;
            string source = ConnectedServer;
            string initial = diagnostics && Value(Selection, "_Peer") == "True" ? Value(Selection, "Server") : source;
            var deployment = new DnsPage(Page.ScopeDeployment, zone);
            using (var dialog = new PolicyDeploymentDialog(oldScope + " → " + newScope + "  |  " + zone, false,
                async () => new[] { source }.Concat((await RunQuery(deployment)).Select(row => Value(row, "Server")))
                    .Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                async (operation, server, token, networks, scopes, createZones, resolution) =>
                    (await RunQuery(deployment, new Dictionary<string, string>
                    {
                        { "Operation", operation }, { "Peer", server == source ? "" : server },
                        { "Name", oldScope }, { "NewName", newScope }, { "ExpectedPlan", token }
                    })).Single(),
                probe: async server =>
                {
                    if (server != source)
                        await RunQuery(new DnsPage(Page.DeploymentProbe, zone),
                            new Dictionary<string, string> { { "Peer", server } });
                },
                renamingScope: true, initialTarget: initial))
                dialog.ShowDialog(this);
            if (!IsDisposed && !Disposing)
                await LoadPage(node);
        }

        private async Task OpenPolicyDeployment(bool bulkMissing = false, bool bulkPolicies = false,
            string setupZone = null, string setupPolicy = null, IWin32Window dialogOwner = null)
        {
            var node = tree.SelectedNode;
            var location = setupZone != null ? new DnsPage(Page.Policies, setupZone) : node == null ? null : (DnsPage)node.Tag;
            string policy = setupPolicy ?? Value(Selection, "Name");
            if (loading || location == null || (!bulkMissing && !bulkPolicies && policy.Length == 0))
                return;
            bool repair = bulkPolicies && location.Page == Page.Replication;
            string initial = location.Page == Page.Replication && Value(Selection, "_Peer") == "True"
                ? Value(Selection, "Server") : null;
            bool copyingPolicy = !bulkMissing && (location.Page == Page.Policies || repair) && location.Zone != null;
            if (!copyingPolicy && location.Page != Page.ClientSubnets && !(bulkMissing && location.Page == Page.Replication))
                return;
            var deployment = new DnsPage(copyingPolicy ? Page.PolicyDeployment : Page.NetworkDeployment, copyingPolicy ? location.Zone : null);
            string title = (bulkMissing ? DnsText.Get("All missing client networks") : bulkPolicies ? DnsText.Get("All zone policies") : policy) +
                (copyingPolicy ? "  |  " + location.Zone : "") + "  |  " + ConnectedServer;
            string discoveryNote = "";
            var readParameters = new Dictionary<string, string>
            {
                { "Name", policy }, { "BulkMissingNetworks", bulkMissing.ToString() }, { "BulkZonePolicies", bulkPolicies.ToString() }
            };
            Func<DnsPage, Task<IList<string>>> readZoneTargets = async page =>
            {
                var rows = await RunQuery(page, readParameters);
                var names = rows.Select(row => Value(row, "Server")).Where(server => server.Length > 0).ToArray();
                var available = await FilterUnresolvableTargets(names);
                discoveryNote = available.Count == names.Length
                    ? DnsText.Format("Zone {0} NS servers and domain controllers.", page.Zone)
                    : DnsText.Format("Zone {0} NS servers and domain controllers. Unresolvable names omitted: {1}.", page.Zone, names.Length - available.Count);
                return available;
            };
            Func<IWin32Window, Task<IList<string>>> discover = null;
            Func<IWin32Window, string> enterServer = null;
            if (!copyingPolicy)
            {
                discover = async owner =>
                {
                    string zone = location.Zone;
                    if (zone == null)
                    {
                        var forwardRows = await RunQuery(new DnsPage(Page.ForwardZones));
                        var reverseRows = await RunQuery(new DnsPage(Page.ReverseZones));
                        var names = forwardRows.Concat(reverseRows).Where(row => Value(row, "Authoritative") == "True")
                            .Select(row => Value(row, "Zone")).OrderBy(name => name, StringComparer.OrdinalIgnoreCase).ToArray();
                        if (names.Length == 0)
                            return new List<string>();
                        var chosen = Prompt("Choose one zone", ConnectedServer, new[] { "DNS zone" }, new[] { names[0] },
                            choices: names, owner: owner);
                        if (chosen == null)
                            return new List<string>();
                        zone = chosen[0];
                    }
                    return await readZoneTargets(new DnsPage(Page.NetworkDeployment, zone));
                };
            }
            if (copyingPolicy)
                discover = owner => readZoneTargets(deployment);
            // any DNS server that hosts the zone can be added by name (e.g. a non-DC secondary such as a branch server)
            {
                enterServer = owner =>
                {
                    var values = Prompt("Add target DNS server", ConnectedServer, new[] { "Server DNS name" }, new[] { "" }, owner: owner);
                    if (values == null) return null;
                    string server = values[0].TrimEnd('.');
                    if (Uri.CheckHostName(server) == UriHostNameType.Dns && IsOtherServer(server))
                        return server;
                    DnsText.Message(owner, "Enter the DNS name of a target other than the source server.", "Add target DNS server");
                    return null;
                };
            }
            using (var dialog = new PolicyDeploymentDialog(title, copyingPolicy,
                async () =>
                {
                    if (copyingPolicy && setupZone == null)
                        return await readZoneTargets(deployment);
                    if (setupZone != null)
                    {
                        var targets = await readZoneTargets(deployment);
                        return targets.Concat(ConnectionProfiles.Read().Select(profile => profile.Server.TrimEnd('.')).Where(IsOtherServer))
                            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                    }
                    discoveryNote = DnsText.Get("Saved DNS connections.");
                    return ConnectionProfiles.Read().Select(profile => profile.Server.TrimEnd('.')).Where(IsOtherServer)
                        .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                },
                async (operation, peer, token, createMissing, copyScopes, createZones, resolution) =>
                {
                    var rows = await RunQuery(deployment, new Dictionary<string, string>
                    {
                        { "Name", policy }, { "Operation", operation }, { "Peer", peer }, { "ExpectedPlan", token },
                        { "CreateMissingNetworks", createMissing.ToString() }, { "CidrResolution", resolution },
                        { "CreateMissingScopes", copyScopes.ToString() },
                        { "AllowZoneProvisioning", (setupZone != null).ToString() }, { "CreateMissingZones", createZones.ToString() },
                        { "BulkMissingNetworks", bulkMissing.ToString() }, { "BulkZonePolicies", bulkPolicies.ToString() }
                    });
                    if (rows.Count != 1)
                        throw new InvalidOperationException("The target returned no policy result.");
                    return rows[0];
                }, bulkMissing, () => discoveryNote, bulkPolicies, discover, enterServer,
                async peer =>
                {
                    await RunQuery(new DnsPage(Page.DeploymentProbe, copyingPolicy && setupZone == null ? location.Zone : null),
                        new Dictionary<string, string> { { "Peer", peer } });
                }, initialTarget: initial, repair: repair, createDependencies: setupZone != null, provisionZones: setupZone != null, repairRecords: repair || setupZone != null
                    ? (Func<IWin32Window, string[], Task>)((owner, servers) => ReviewRecordRepair(owner, location.Zone, servers))
                    : null))
                dialog.ShowDialog(dialogOwner ?? this);
            if (location.Page == Page.Replication && !IsDisposed && !Disposing)
                await LoadPage(node);
        }

        private void ReviewPolicyRepair(string zone, string server)
        {
            using (var dialog = new Form
            {
                Text = DnsText.Get("Compare zone policies"), StartPosition = FormStartPosition.CenterParent, ShowInTaskbar = false,
                ClientSize = new Size(840, 500), MinimumSize = new Size(610, 360), Padding = new Padding(12)
            })
            {
                var table = new DataGridView
                {
                    Dock = DockStyle.Fill, AllowUserToAddRows = false, AllowUserToDeleteRows = false, RowHeadersVisible = false,
                    AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, SelectionMode = DataGridViewSelectionMode.FullRowSelect,
                    MultiSelect = false
                };
                table.Columns.Add(new DataGridViewCheckBoxColumn { HeaderText = DnsText.Get("Sync"), FillWeight = 35 });
                foreach (string title in new[] { "Policy", "Comparison", "Sync status" })
                    table.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = title, ReadOnly = true });
                var details = new TextBox { Dock = DockStyle.Bottom, Height = 152, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical };
                var heading = new Label { Dock = DockStyle.Top, Height = 35, Text = zone + "  |  " + ConnectedServer + " → " + server };
                var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 45, FlowDirection = FlowDirection.RightToLeft };
                var close = new Button { Text = DnsText.Get("Close"), AutoSize = true, DialogResult = DialogResult.Cancel };
                var apply = new Button { Text = DnsText.Get("Sync selected policies"), AutoSize = true, Enabled = false };
                var cidrs = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 205, Visible = false };
                cidrs.Items.AddRange(new[] { "Choose CIDR behavior", "Keep current CIDRs", "Replace with source CIDRs" }.Select(DnsText.Get).ToArray());
                cidrs.SelectedIndex = 0;
                buttons.Controls.AddRange(new Control[] { close, apply, cidrs });
                dialog.Controls.Add(table);
                dialog.Controls.Add(details);
                dialog.Controls.Add(buttons);
                dialog.Controls.Add(heading);
                dialog.CancelButton = close;
                DnsTheme.Grid(table);
                table.CellFormatting += (sender, args) =>
                {
                    if (args.ColumnIndex == 2 || args.ColumnIndex == 3)
                        DnsText.FormatStatus(args);
                };
                DnsTheme.Dialog(dialog, apply, "policies");
                bool busy = true;
                dialog.FormClosing += (sender, args) => args.Cancel = busy;
                Func<DataGridViewRow, bool> chosen = row => !row.Cells[0].ReadOnly && Equals(row.Cells[0].Value, true);
                Func<DataGridViewRow, bool> needsCidr = row => Value(row.Tag as PSObject, "Status") == "Review CIDRs";
                System.Action update = () =>
                {
                    var selection = table.Rows.Cast<DataGridViewRow>().Where(chosen).ToArray();
                    cidrs.Visible = selection.Any(needsCidr);
                    apply.Enabled = !busy && selection.Length > 0 && (!cidrs.Visible || cidrs.SelectedIndex > 0);
                };
                table.CurrentCellDirtyStateChanged += (sender, args) =>
                {
                    if (table.IsCurrentCellDirty && table.CurrentCell is DataGridViewCheckBoxCell)
                        table.CommitEdit(DataGridViewDataErrorContexts.Commit);
                };
                table.CellValueChanged += (sender, args) => update();
                cidrs.SelectedIndexChanged += (sender, args) => update();
                table.SelectionChanged += (sender, args) =>
                {
                    var row = table.CurrentRow == null ? null : table.CurrentRow.Tag as PSObject;
                    details.Text = string.Join(Environment.NewLine, new[] { "Differences", "Missing networks", "Different networks", "Missing scopes", "Details" }
                        .Select(field => new { Field = field, Text = Value(row, field) }).Where(item => item.Text.Length > 0)
                        .Select(item => DnsText.Get(item.Field) + ":" + Environment.NewLine + DnsText.Report(item.Text)));
                };
                var page = new DnsPage(Page.PolicyDeployment, zone);
                var parameters = new Dictionary<string, string>
                {
                    { "Peer", server }, { "Operation", "Preview" }, { "BulkZonePolicies", "True" }, { "SelectZonePolicies", "True" },
                    { "CreateMissingNetworks", "True" }, { "CreateMissingScopes", "True" }
                };
                dialog.Shown += async (sender, args) =>
                {
                    details.Text = DnsText.Get("Comparing policies...");
                    try
                    {
                        var rows = await RunQuery(page, parameters);
                        foreach (var row in rows)
                        {
                            string state = Value(row, "Status");
                            var entry = table.Rows[table.Rows.Add(false, Value(row, "Policy"), Value(row, "Presence"), state)];
                            entry.Tag = row;
                            entry.Cells[0].ReadOnly = state != "Create" && state != "Update" && state != "Review CIDRs";
                        }
                        if (rows.Count == 0)
                            details.Text = DnsText.Get("The policies now match.");
                        else
                        {
                            table.ClearSelection();
                            table.CurrentCell = null;
                            details.Text = DnsText.Get("Select a row to see differences and dependencies.");
                        }
                    }
                    catch (Exception error) { details.Text = DnsText.Report(error.Message); }
                    finally { busy = false; update(); }
                };
                apply.Click += async (sender, args) =>
                {
                    if (busy || !table.EndEdit())
                        return;
                    var selected = table.Rows.Cast<DataGridViewRow>().Where(chosen).ToArray();
                    string resolution = selected.Any(needsCidr) ? cidrs.SelectedIndex == 2 ? "Replace" : "Keep" : "Undecided";
                    string message = "Sync " + selected.Length + " selected policies to " + server +
                        "?\n\nMissing networks and scopes required by these policies will be created.";
                    if (resolution == "Replace")
                        message += "\nReplacing CIDRs may affect other policies that use the same networks.";
                    if (!apply.Enabled || DnsText.Message(dialog, message, dialog.Text, MessageBoxButtons.YesNo,
                        MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                        return;
                    busy = true;
                    table.Enabled = apply.Enabled = cidrs.Enabled = false;
                    try
                    {
                        parameters["Operation"] = "Apply";
                        parameters["SelectedPolicyPlans"] = string.Join(",", selected.Select(row => Value(row.Tag as PSObject, "_Plan")));
                        parameters["CidrResolution"] = resolution;
                        var result = (await RunQuery(page, parameters)).Single();
                        DnsText.Message(dialog, DnsText.Report(Value(result, "Details")), dialog.Text, MessageBoxButtons.OK);
                    }
                    catch (Exception error) { DnsText.Message(dialog, error.Message, dialog.Text, MessageBoxButtons.OK, MessageBoxIcon.Error); }
                    finally { busy = false; dialog.Close(); }
                };
                dialog.ShowDialog(this);
            }
        }

        private Task ReviewRecordRepair(IWin32Window owner, string zone, string[] servers, string expectedPartition = null)
        {
            using (var dialog = new Form
            {
                Text = DnsText.Get("Repair DNS records · ") + zone, StartPosition = FormStartPosition.CenterParent,
                ShowInTaskbar = false, ClientSize = new Size(1040, 540), MinimumSize = new Size(740, 360),
                Padding = new Padding(12)
            })
            {
                var table = new DataGridView
                {
                    Dock = DockStyle.Fill, AllowUserToAddRows = false, AllowUserToDeleteRows = false,
                    RowHeadersVisible = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
                    AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells
                };
                table.Columns.Add(new DataGridViewCheckBoxColumn { HeaderText = DnsText.Get("Apply"), FillWeight = 38, SortMode = DataGridViewColumnSortMode.NotSortable });
                foreach (string title in new[] { "Server", "Scope", "Name", "Type", "Action", "Current data", "Source data" })
                    table.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = title, ReadOnly = true });
                DnsTheme.Grid(table);
                table.CellFormatting += (sender, args) =>
                {
                    if (args.ColumnIndex == 5)
                        DnsText.FormatStatus(args);
                };
                table.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
                var statusLabel = new Label { Dock = DockStyle.Top, Height = 42, Text = DnsText.Get("Reading records from ") + ConnectedServer + "…" };
                var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 46, FlowDirection = FlowDirection.RightToLeft };
                var close = new Button { Text = DnsText.Get("Close"), AutoSize = true, DialogResult = DialogResult.Cancel };
                var apply = new Button { Text = DnsText.Get("Apply selected records"), AutoSize = true, Enabled = false };
                buttons.Controls.AddRange(new Control[] { close, apply });
                dialog.Controls.Add(table);
                dialog.Controls.Add(buttons);
                dialog.Controls.Add(statusLabel);
                dialog.CancelButton = close;
                DnsTheme.Dialog(dialog, apply, "records");
                bool busy = true;
                dialog.FormClosing += (sender, args) => args.Cancel = busy;
                Func<DataGridViewRow, bool> chosen = row => !row.Cells[0].ReadOnly && Equals(row.Cells[0].Value, true);
                table.CurrentCellDirtyStateChanged += (sender, args) =>
                {
                    if (table.IsCurrentCellDirty && table.CurrentCell is DataGridViewCheckBoxCell)
                        table.CommitEdit(DataGridViewDataErrorContexts.Commit);
                };
                table.CellValueChanged += (sender, args) =>
                    apply.Enabled = !busy && table.Rows.Cast<DataGridViewRow>().Any(chosen);
                var page = new DnsPage(Page.RecordRepair, zone);
                dialog.Shown += async (sender, args) =>
                {
                    foreach (string server in servers)
                    {
                        statusLabel.Text = DnsText.Get("Comparing existing scopes on ") + server + "…";
                        try
                        {
                            var rows = await RunQuery(page, new Dictionary<string, string>
                            {
                                { "Operation", "Preview" }, { "Peer", server }, { "ExpectedPartition", expectedPartition ?? "" }
                            });
                            foreach (var row in rows)
                            {
                                int index = table.Rows.Add(false, server, Value(row, "Scope"), Value(row, "Name"),
                                    Value(row, "Type"), Value(row, "Action"), Value(row, "Current"), Value(row, "Proposed"));
                                table.Rows[index].Tag = row;
                                table.Rows[index].Cells[0].ReadOnly = Value(row, "Id").Length == 0;
                            }
                            if (rows.Count == 0)
                                table.Rows[table.Rows.Add(false, server, "", "", "", "No proposed changes")].Cells[0].ReadOnly = true;
                        }
                        catch (Exception error)
                        {
                            table.Rows[table.Rows.Add(false, server, "", "", "", "Not verified", DnsText.Report(error.Message))].Cells[0].ReadOnly = true;
                        }
                    }
                    busy = false;
                    statusLabel.Text = DnsText.Get("Check the individual changes to apply. Ambiguous records require manual review.");
                    apply.Enabled = table.Rows.Cast<DataGridViewRow>().Any(chosen);
                };
                apply.Click += async (sender, args) =>
                {
                    if (busy || !table.EndEdit())
                        return;
                    var selected = table.Rows.Cast<DataGridViewRow>().Where(chosen)
                        .GroupBy(row => Convert.ToString(row.Cells[1].Value)).ToArray();
                    int count = selected.Sum(group => group.Count());
                    if (count == 0 || !ConfirmRecordRepair(dialog, selected.SelectMany(group => group), count, selected.Length))
                        return;
                    busy = true;
                    table.Enabled = apply.Enabled = false;
                    var outcomes = new List<string>();
                    foreach (var group in selected)
                    {
                        statusLabel.Text = DnsText.Get("Applying selected changes on ") + group.Key + "…";
                        try
                        {
                            var result = (await RunQuery(page, new Dictionary<string, string>
                            {
                                { "Operation", "Apply" }, { "Peer", group.Key },
                                { "ExpectedPartition", expectedPartition ?? "" },
                                { "SelectedRecordChanges", string.Join(",", group.Select(row => Value(row.Tag as PSObject, "Id"))) }
                            })).Single();
                            outcomes.Add(DnsText.Format("{0} — {1} applied", group.Key, Value(result, "Applied")));
                        }
                        catch (Exception error) { outcomes.Add(group.Key + " — " + DnsText.Report(error.Message)); }
                    }
                    busy = false;
                    DnsText.Message(dialog, string.Join(Environment.NewLine, outcomes), dialog.Text, MessageBoxButtons.OK);
                    dialog.Close();
                };
                dialog.ShowDialog(owner);
            }
            return Task.FromResult(0);
        }

        private static bool ConfirmRecordRepair(IWin32Window owner, IEnumerable<DataGridViewRow> selected, int count, int serverCount)
        {
            using (var preview = new Form
            {
                Text = DnsText.Get("Confirm selected record changes"), StartPosition = FormStartPosition.CenterParent,
                ShowInTaskbar = false, ClientSize = new Size(940, 420), MinimumSize = new Size(680, 300), Padding = new Padding(12)
            })
            {
                var rows = new DataGridView
                {
                    Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, RowHeadersVisible = false,
                    AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
                    AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.DisplayedCells
                };
                foreach (string title in new[] { "Server", "Scope", "Name", "Type", "Action", "Current data", "Source data" })
                    rows.Columns.Add(title, DnsText.Get(title));
                rows.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
                foreach (var row in selected)
                    rows.Rows.Add(row.Cells.Cast<DataGridViewCell>().Skip(1).Select((cell, index) =>
                        index == 4 ? DnsText.Get(Convert.ToString(cell.Value)) : cell.Value).ToArray());
                var header = new Label { Dock = DockStyle.Top, Height = 52, Text = DnsText.Format(
                    "Apply {0} record changes across {1} NS?\nChanges to AD-integrated zones may replicate to other servers.", count, serverCount) };
                var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 42, FlowDirection = FlowDirection.RightToLeft };
                var cancel = new Button { Text = DnsText.Get("Cancel"), AutoSize = true, DialogResult = DialogResult.Cancel };
                var apply = new Button { Text = DnsText.Get("Apply selected records"), AutoSize = true, DialogResult = DialogResult.OK };
                buttons.Controls.AddRange(new Control[] { cancel, apply });
                preview.Controls.Add(rows);
                preview.Controls.Add(buttons);
                preview.Controls.Add(header);
                preview.CancelButton = cancel;
                DnsTheme.Dialog(preview, apply, "records");
                preview.ActiveControl = cancel;
                return preview.ShowDialog(owner) == DialogResult.OK;
            }
        }

        private bool IsOtherServer(string target)
        {
            string source = (remoteServer ?? Environment.MachineName).TrimEnd('.');
            target = target.TrimEnd('.');
            if (string.Equals(source, target, StringComparison.OrdinalIgnoreCase))
                return false;
            // a short name on either side matches the first label of the other (dc101 = dc101.corp.test)
            if (!source.Contains(".") || !target.Contains("."))
                return !string.Equals(source.Split('.')[0], target.Split('.')[0], StringComparison.OrdinalIgnoreCase);
            return true;
        }

        private static async Task<bool> HasDnsAddress(string server)
        {
            try { return (await Dns.GetHostAddressesAsync(server)).Length > 0; }
            catch (SocketException error)
            {
                return error.SocketErrorCode != SocketError.HostNotFound && error.SocketErrorCode != SocketError.NoData;
            }
            catch (ArgumentException) { return false; }
        }

        private static async Task<IList<string>> FilterUnresolvableTargets(string[] names)
        {
            var checks = names.Select(HasDnsAddress).ToArray();
            await Task.WhenAny(Task.WhenAll(checks), Task.Delay(900));
            return names.Where((name, index) => checks[index].Status != TaskStatus.RanToCompletion || checks[index].Result).ToList();
        }

        private async Task SyncAdBatch()
        {
            var node = tree.SelectedNode;
            if (loading || node == null || ((DnsPage)node.Tag).Page != Page.Replication)
                return;
            var peers = grid.Rows.Cast<DataGridViewRow>().Select(row => row.Tag as PSObject)
                .Where(row => Value(row, "_Sync") == "AD").ToDictionary(row => Value(row, "Server"), StringComparer.OrdinalIgnoreCase);
            var page = (DnsPage)node.Tag;
            using (var wizard = new AdBatchDialog(ConnectedServer, page.Zone, peers.Keys.ToArray(), Value(Selection, "Server"),
                async server =>
                {
                    await RunQuery(page, new Dictionary<string, string>
                    {
                        { "Operation", "Sync" }, { "SyncKind", "AD" }, { "Name", server }, { "ExpectedPartition", Value(peers[server], "_Partition") }
                    });
                }, server => RunQuery(new DnsPage(Page.ReplicationDetails, page.Zone),
                    new Dictionary<string, string> { { "Name", server } }),
                (owner, servers) => ReviewRecordRepair(owner, page.Zone, servers)))
            {
                wizard.ShowDialog(this);
                if (!wizard.Attempted)
                    return;
            }
            if (!IsDisposed && !Disposing && tree.SelectedNode == node)
                await LoadPage(node);
        }

        private async Task SyncReplica()
        {
            var node = tree.SelectedNode;
            PSObject row = Selection;
            if (loading || node == null || ((DnsPage)node.Tag).Page != Page.Replication)
                return;
            string kind = Value(row, "_Sync");
            if (kind.Length == 0)
                return;
            string server = Value(row, "Server");
            string partition = Value(row, "_Partition");
            string zone = ((DnsPage)node.Tag).Zone;
            string message = kind == "AD"
                ? DnsText.Format("Replicate the AD partition {0}\nfrom {1} to {2}?\n\nThis requests replication of the whole partition.", partition, ConnectedServer, server)
                : DnsText.Format("Start a full transfer of {0} on {1}?\n\nThe secondary server will use its configured master servers.", zone, server);
            if (DnsText.Message(this, message, "Update DNS replica", MessageBoxButtons.YesNo,
                MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            SetBusy(true);
            status.Text = DnsText.Get("Requesting an update on ") + server + "...";
            try
            {
                await RunQuery((DnsPage)node.Tag, new Dictionary<string, string>
                {
                    { "Name", server }, { "Operation", "Sync" }, { "SyncKind", kind }, { "ExpectedPartition", partition }
                });
                if (!IsDisposed && !Disposing)
                    DnsText.Message(this, "Update requested. The comparison will refresh now. It may take time for DNS to load the changes.",
                        "Update DNS replica", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception error)
            {
                if (!IsDisposed && !Disposing)
                    DnsText.Message(this, error.Message, "Update failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                if (!IsDisposed && !Disposing)
                    SetBusy(false);
            }
            if (!IsDisposed && !Disposing)
                await LoadPage(node);
        }

        private void OpenScopeRecords(TreeNode scopes, PSObject row)
        {
            if (row == null)
                return;
            string name = Value(row, "Scope");
            string scope = Value(row, "Default") == "True" ? null : name;
            foreach (TreeNode candidate in scopes.Nodes)
            {
                if (string.Equals(((DnsPage)candidate.Tag).Scope, scope, StringComparison.OrdinalIgnoreCase))
                {
                    tree.SelectedNode = candidate;
                    return;
                }
            }
        }

        private async Task OpenNetworkPolicies(DnsPage page, PSObject row)
        {
            string name = Value(row, "Name");
            if (name.Length > 0)
                await Navigate(new DnsPage(Page.NetworkPolicies, page.Zone, name));
        }

        private async Task Change(string action)
        {
            if (loading || tree.SelectedNode == null)
                return;
            TreeNode node = tree.SelectedNode;
            var page = (DnsPage)node.Tag;
            if (action == "Edit" && (IsFolderPage(page.Page) || page.Page == Page.Records) && Value(Selection, "Type") == "SOA")
                await ShowRecordProperties(node, page, Selection);
            else if (IsFolderPage(page.Page))
                await ChangeFolderRecord(node, page, Selection, action);
            else
                await Change(action, node, page, Selection);
        }

        private static bool IsTrustStore(string zone)
        {
            return string.Equals(zone, "TrustAnchors", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsFolderPage(Page page)
        {
            return page == Page.Zone || page == Page.ScopedNameDetails;
        }

        private static bool EditableFolderRecord(PSObject row)
        {
            return Value(row, "Item") == "Record" && EditableRecordType(Value(row, "Type"));
        }

        private static bool EditableRecordType(string type)
        {
            return type == "NS" || Array.IndexOf(RecordTypes, type) >= 0;
        }

        private async Task ShowRecordProperties(TreeNode node, DnsPage page, PSObject row)
        {
            if (row == null || loading || node != tree.SelectedNode)
                return;
            string type = Value(row, "Type");
            bool folder = IsFolderPage(page.Page);
            var record = folder && row.Properties["_Record"] != null ? row.Properties["_Record"].Value as PSObject : row;
            string scopeName = folder ? Value(row, "_Scope") : page.Scope;
            var records = new DnsPage(Page.Records, page.Zone, scopeName);
            bool canEdit = !DnsCommandDenied(records, "Edit", Value(record, "Name"));
            if (type == "SOA" && canEdit)
            {
                var serializer = new System.Web.Script.Serialization.JavaScriptSerializer();
                using (var editor = new ZonePropertiesDialog(ConnectedServer, page.Zone, record, async (operation, values) =>
                    await RunQuery(records, new Dictionary<string, string>
                    {
                        { "Operation", "Edit" }, { "RecordType", "SOA" }, { "Name", Value(record, "Name") },
                        { "ZoneSettings", serializer.Serialize(values) }
                    }), string.IsNullOrEmpty(scopeName) ? DnsText.Get("Default scope") : scopeName,
                    canApply: operation => !DnsCommandDenied(records, "Edit", Value(record, "Name"))))
                {
                    editor.ShowDialog(this);
                    if (!editor.Changed)
                        return;
                }
                if (!IsDisposed && !Disposing && node == tree.SelectedNode)
                    await LoadPage(node);
                return;
            }
            if (EditableRecordType(type) && canEdit)
            {
                if (IsFolderPage(page.Page))
                    await ChangeFolderRecord(node, page, row, "Edit");
                else
                    await Change("Edit", node, page, row);
                return;
            }
            string scope = IsFolderPage(page.Page) ? Value(row, "Scope / policy") : page.Scope ?? page.Zone;
            string data = IsFolderPage(page.Page) ? Value(row, "Details") : Value(row, "Data");
            using (var dialog = new Form
            {
                Text = DnsText.Get("Record properties..."), StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(590, 310), MinimumSize = new Size(430, 240), ShowInTaskbar = false, Padding = new Padding(12)
            })
            {
                var heading = new Label { Dock = DockStyle.Top, Height = 42, Text = Value(row, "Name") + " · " + type + " · " + scope, Font = DnsTheme.Emphasis };
                var content = new TextBox { Dock = DockStyle.Fill, ReadOnly = true, Multiline = true, ScrollBars = ScrollBars.Vertical, Text = data };
                var footer = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 42, FlowDirection = FlowDirection.RightToLeft };
                var close = new Button { Text = DnsText.Get("Close"), AutoSize = true, DialogResult = DialogResult.Cancel };
                footer.Controls.Add(close);
                dialog.Controls.Add(content);
                dialog.Controls.Add(heading);
                dialog.Controls.Add(footer);
                dialog.CancelButton = close;
                DnsTheme.Dialog(dialog, close, "records");
                dialog.ShowDialog(this);
            }
        }

        private async Task ChangeFolderRecord(TreeNode node, DnsPage page, PSObject selected, string action)
        {
            string scope = Value(selected, "_Scope");
            PSObject record = null;
            string folder = page.Scope == null ? null : page.Scope.Substring(0, page.Scope.Length - page.Zone.Length - 1);
            if (action == "Add")
            {
                IList<PSObject> scopes;
                SetBusy(true);
                try { scopes = await RunQuery(new DnsPage(Page.Scopes, page.Zone)); }
                catch (Exception error)
                {
                    if (!IsDisposed && !Disposing)
                        DnsText.Message(this, error.Message, "DNS change failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
                finally { if (!IsDisposed && !Disposing) SetBusy(false); }
                if (IsDisposed || Disposing || scopes.Count == 0)
                    return;
                var names = scopes.Select(row => Value(row, "Scope")).ToArray();
                var choice = Prompt("Select record scope", page.Zone, new[] { "Scope" },
                    new[] { scope.Length == 0 ? page.Zone : scope }, choices: names);
                if (choice == null)
                    return;
                scope = string.Equals(choice[0], page.Zone, StringComparison.OrdinalIgnoreCase) ? "" : choice[0];
            }
            else
            {
                if (!EditableFolderRecord(selected))
                    return;
                record = PSObject.AsPSObject(selected.Properties["_Record"].Value);
            }
            await Change(action, node, new DnsPage(Page.Records, page.Zone, scope.Length == 0 ? null : scope), record, folder);
        }

        private async Task ChangeFromDirectory(TreeNode node, PSObject selected, string action)
        {
            if (loading || tree.SelectedNode != node)
                return;
            bool scopes = ((DnsPage)node.Tag).Page == Page.ScopeDirectory;
            string zone = Value(selected, "Zone");
            if (zone.Length == 0 && action == "Add")
            {
                string[] zones = (filterRows ?? new PSObject[0]).Select(row => Value(row, "Zone"))
                    .Where(name => name.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)
                    .OrderBy(name => name, StringComparer.OrdinalIgnoreCase).ToArray();
                if (zones.Length == 0)
                    return;
                var choice = Prompt("Choose DNS zone", ConnectedServer, new[] { "Zone" }, new[] { zones[0] }, choices: zones);
                if (choice == null)
                    return;
                zone = choice[0];
            }
            if (zone.Length == 0)
                return;
            var page = new DnsPage(scopes ? Page.Scopes : Page.Policies, zone);
            if (!scopes && action != "Add")
            {
                await ChangeNamedPolicy(node, zone, Value(selected, "Policy"), action);
                return;
            }
            if (!IsDisposed && !Disposing && tree.SelectedNode == node)
                await Change(action, node, page, action == "Add" ? null : selected);
        }

        private async Task ChangeNamedPolicy(TreeNode node, string zone, string name, string action)
        {
            if (name.Length == 0)
                return;
            var page = new DnsPage(Page.Policies, zone);
            PSObject selected;
            SetBusy(true);
            try
            {
                selected = (await RunQuery(page)).SingleOrDefault(row =>
                    string.Equals(Value(row, "Name"), name, StringComparison.OrdinalIgnoreCase));
                if (selected == null)
                    throw new InvalidOperationException(DnsText.Get("The policy no longer exists. Refresh the list."));
            }
            catch (Exception error)
            {
                if (!IsDisposed && !Disposing)
                    DnsText.Message(this, error.Message, "Could not read policy", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            finally { if (!IsDisposed && !Disposing) SetBusy(false); }
            if (!IsDisposed && !Disposing && tree.SelectedNode == node)
                await Change(action, node, page, selected);
        }

        private async Task Change(string action, TreeNode node, DnsPage page, PSObject row, string folder = null)
        {
            string name = Value(row, page.Page == Page.Scopes ? "Scope" : "Name");
            if ((page.Page != Page.Scopes || action != "Edit") && DnsCommandDenied(page, action, name))
                return;
            if (action == "Edit" && page.Page == Page.DnsMaintenance)
            {
                await EditMaintenance(node, row);
                return;
            }
            if (action == "Edit" && page.Page == Page.Scopes)
            {
                OpenScopeRecords(node, row);
                return;
            }
            string type = Value(row, "Type");
            string data = Value(row, "Data");
            var parameters = new Dictionary<string, string>
            {
                { "Operation", action }, { "Name", name }, { "RecordType", type }, { "OriginalData", data }
            };
            string target = ConnectedServer + (page.Zone == null ? "" : " / " + page.Zone) +
                (page.Page == Page.Records ? " / " + (page.Scope ?? "default") : "");
            string[] values;
            if ((action == "Add" || action == "Edit") && page.Page == Page.ConditionalForwarders)
            {
                bool creating = action == "Add";
                values = Prompt(creating ? "Add conditional forwarder" : "Edit conditional forwarder", target,
                    new[] { "DNS name", "Master server IP addresses" },
                    new[] { name, Value(row, "Master server IP addresses").Replace(", ", Environment.NewLine) },
                    fixedField: creating ? -1 : 0, multilineField: 1);
                if (values == null) return;
                parameters["Name"] = values[0];
                parameters["ForwarderAddresses"] = values[1];
                if (creating)
                {
                    var scope = Prompt("Store conditional forwarder", values[0], new[] { "New zone type or AD scope" },
                        new[] { "File" }, choices: new[] { "File", "Domain", "Forest", "Legacy" });
                    if (scope == null) return;
                    parameters["ForwarderScope"] = scope[0];
                }
            }
            else if ((action == "Add" || action == "Edit") && page.Page == Page.ClientSubnets)
            {
                bool creating = action == "Add";
                values = Prompt(creating ? "Add client network" : "Edit client network", target,
                    new[] { "Name", "IPv4 prefixes (CIDR)", "IPv6 prefixes (CIDR)" },
                    creating ? new[] { "", "", "" } : new[] { name, Value(row, "IPv4"), Value(row, "IPv6") });
                if (values == null) return;
                if (!creating && !string.Equals(values[0], name, StringComparison.OrdinalIgnoreCase))
                {
                    if (DnsText.Message(this, DnsText.Format("Rename {0} to {1} on {2}?\n\nReferences in DNS query policies on this server will be updated.",
                        name, values[0], target), "Rename client network",
                        MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                        return;
                    parameters["Operation"] = "Rename";
                    parameters["NewName"] = values[0];
                }
                else
                    parameters["Name"] = creating ? values[0] : name;
                parameters["IPv4Prefixes"] = values[1];
                parameters["IPv6Prefixes"] = values[2];
            }
            else if (action == "Add" && page.Page == Page.Scopes)
            {
                values = Prompt("Add zone scope", target, new[] { "Name" }, new[] { "" },
                    option: "Copy all records from the default scope");
                if (values == null) return;
                parameters["Name"] = values[0];
                parameters["CopyDefaultRecords"] = values[1];
            }
            else if ((action == "Add" || action == "Edit") && page.Page == Page.Records)
            {
                bool creating = action == "Add";
                if (creating)
                {
                    values = Prompt("Choose record type", target, new[] { "Record type" },
                        new[] { "A" }, choices: RecordTypes);
                    if (values == null) return;
                    type = values[0];
                    row = null;
                }
                if (!PromptRecord(parameters, target, type, row, creating, folder))
                    return;
            }
            else if ((action == "Add" || action == "Edit") && page.Page == Page.Policies)
            {
                if (!PromptPolicy(parameters, target, page.Zone, row, action == "Add"))
                    return;
            }
            else if (action == "Remove" || action == "Toggle")
            {
                if (row == null) return;
                bool enabled = Value(row, "Enabled") == "True";
                string verb = action == "Remove" ? action : enabled ? "Disable" : "Enable";
                string details = page.Page == Page.Records ? "\n" + type + " " + data
                    : page.Page == Page.Scopes ? "\nAll records in this scope will be removed."
                    : page.Page == Page.ClientSubnets ? "\nIPv4: " + Value(row, "IPv4") + "\nIPv6: " + Value(row, "IPv6") : "";
                if (DnsText.Message(this, verb + " " + name + " on " + target + "?" + details,
                    "Split DNS", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    return;
                if (action == "Toggle") parameters["Operation"] = verb;
            }
            else
                return;

            SetBusy(true);
            status.Text = DnsText.Get("Applying change to ") + target + "...";
            try
            {
                var result = await RunQuery(page, parameters);
                string copyDefault;
                if (!IsDisposed && !Disposing && parameters.TryGetValue("CopyDefaultRecords", out copyDefault) &&
                    copyDefault == "True" && result.Count == 1)
                    DnsText.Message(this, "Scope " + parameters["Name"] + " created.\nCopied: " + Value(result[0], "Copied") +
                        "\nUpdated: " + Value(result[0], "Updated") + "\nAlready present: " + Value(result[0], "AlreadyPresent"),
                        "Split DNS", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception error)
            {
                if (!IsDisposed && !Disposing)
                    DnsText.Message(this, error.Message, "DNS change failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                if (!IsDisposed && !Disposing)
                    SetBusy(false);
            }
            if (!IsDisposed && !Disposing)
                await LoadPage(node);
        }

        private bool PromptPolicy(Dictionary<string, string> parameters, string target, string zone, PSObject row, bool creating)
        {
            var settings = creating ? null : row.Properties["_PolicySettings"].Value as IDictionary;
            using (var editor = new PolicyEditor(target, ConnectedServer, zone != null, creating, Value(row, "Name"), Value(row, "Action"),
                Value(row, "Applies on"), Value(row, "Order"), Value(row, "Condition"), settings, ReadNetworks, ChangeNetwork,
                kind => ReadPolicyChoices(kind, zone)))
            {
                if (editor.ShowDialog(this) != DialogResult.OK || editor.Changes.Count == 1)
                    return false;
                foreach (var change in editor.Changes)
                    parameters[change.Key] = change.Value;
                return true;
            }
        }

        private async Task<IList<string>> ReadPolicyChoices(string kind, string zone)
        {
            Page page = (Page)Enum.Parse(typeof(Page), kind);
            var rows = await RunQuery(new DnsPage(page, page == Page.Scopes ? zone : null));
            string property = page == Page.Scopes ? "Scope" : "Name";
            return rows.Select(row => Value(row, property)).Where(value => value.Length > 0).ToList();
        }

        private async Task<IList<ClientNetwork>> ReadNetworks()
        {
            var rows = await RunQuery(new DnsPage(Page.ClientSubnets));
            return rows.Select(row => new ClientNetwork(Value(row, "Name"), Value(row, "IPv4"), Value(row, "IPv6"))).ToList();
        }

        private async Task ChangeNetwork(string operation, ClientNetwork network)
        {
            await RunQuery(new DnsPage(Page.ClientSubnets), new Dictionary<string, string>
            {
                { "Operation", operation },
                { "Name", network.Name },
                { "IPv4Prefixes", network.IPv4 },
                { "IPv6Prefixes", network.IPv6 }
            });
        }

        private bool PromptRecord(Dictionary<string, string> parameters, string target, string type, PSObject row, bool creating, string folder)
        {
            var keys = new List<string> { "Name", "RecordValue" };
            var labels = new List<string> { "Name (@ for apex)" };
            var defaults = new List<string> { creating ? folder ?? "" : Value(row, "Name"), Value(row, "RecordValue") };
            switch (type)
            {
                case "NS": labels.Add("Name server"); break;
                case "A": labels.Add("IPv4 address"); break;
                case "AAAA": labels.Add("IPv6 address"); break;
                case "CNAME": labels.Add("Canonical name"); break;
                case "DNAME": labels.Add("Target domain"); break;
                case "PTR": labels.Add("Target host"); break;
                case "TXT": labels.Add("Text"); break;
                // order preference flags service regexp replacement, as dnscmd and zone files write it
                case "NAPTR": labels.Add("NAPTR: order pref. flags service regexp replacement"); if (creating) defaults[1] = "100 10 \"S\" \"SIP+D2U\" \"\" _sip._udp." + (target.Contains(" / ") ? target.Split(new[] { " / " }, StringSplitOptions.None)[1] : "example.com") + "."; break;
                case "MX":
                    labels.Add("Mail exchanger");
                    keys.Add("Preference");
                    labels.Add("Preference");
                    defaults.Add(creating ? "10" : Value(row, "Preference"));
                    break;
                case "SRV":
                    labels.Add("Target host");
                    keys.AddRange(new[] { "Priority", "Weight", "Port" });
                    labels.AddRange(new[] { "Priority", "Weight", "Port" });
                    defaults.AddRange(creating ? new[] { "0", "0", "" }
                        : new[] { Value(row, "Priority"), Value(row, "Weight"), Value(row, "Port") });
                    break;
            }
            keys.Add("TtlSeconds");
            labels.Add("Record TTL");
            defaults.Add(creating ? "3600" : Value(row, "TtlSeconds"));
            string option = creating && type == "A" ? "Create associated PTR record" : null;
            string[] values = Prompt(DnsText.Format(creating ? "Add {0} record" : "Edit {0} record", type), target,
                labels.ToArray(), defaults.ToArray(), creating ? -1 : 0, type == "TXT" ? 1 : -1,
                option: option, durationField: keys.Count - 1);
            if (values == null)
                return false;
            if (creating && folder != null && !string.Equals(values[0], folder, StringComparison.OrdinalIgnoreCase) &&
                (!values[0].EndsWith("." + folder, StringComparison.OrdinalIgnoreCase) ||
                 values[0].Substring(0, values[0].Length - folder.Length - 1).Contains(".")))
            {
                DnsText.Message(this, DnsText.Format("Use {0} or a name directly inside that DNS folder.", folder), "DNS change failed");
                return false;
            }
            parameters["RecordType"] = type;
            for (int i = 0; i < keys.Count; i++)
                parameters[keys[i]] = values[i];
            if (option != null)
                parameters["CreatePtr"] = values[keys.Count];
            return true;
        }

        private string[] Prompt(string title, string target, string[] labels, string[] defaults,
            int fixedField = -1, int multilineField = -1, string[] choices = null, string option = null, IWin32Window owner = null,
            int durationField = -1)
        {
            using (var dialog = new Form
            {
                Text = DnsText.Get(title), ClientSize = new Size(600, 85 + labels.Length * 32 +
                    (multilineField >= 0 ? 64 : 0) + (option == null ? 0 : 32)),
                FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent,
                MinimizeBox = false, MaximizeBox = false, ShowInTaskbar = false
            })
            {
                dialog.Controls.Add(new Label { Text = target, AutoEllipsis = true, Bounds = new Rectangle(12, 12, 570, 22) });
                var fields = new Control[labels.Length];
                int y = 40;
                for (int i = 0; i < labels.Length; i++)
                {
                    dialog.Controls.Add(new Label { Text = DnsText.Get(labels[i]), Bounds = new Rectangle(12, y + 3, 205, 24) });
                    if (i == durationField)
                    {
                        var duration = new DnsDurationField(labels[i], defaults[i]);
                        duration.Controls[0].Margin = new Padding(0, 0, 6, 0);
                        duration.Controls[1].Margin = Padding.Empty;
                        fields[i] = duration;
                    }
                    else if (choices != null)
                    {
                        var list = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
                        list.Items.AddRange(choices);
                        list.SelectedItem = defaults[i];
                        fields[i] = list;
                    }
                    else
                    {
                        fields[i] = new TextBox
                        {
                            Text = defaults[i], ReadOnly = i == fixedField, Multiline = i == multilineField,
                            ScrollBars = i == multilineField ? ScrollBars.Vertical : ScrollBars.None
                        };
                    }
                    int height = i == multilineField ? 88 : 24;
                    fields[i].Bounds = new Rectangle(220, y, 365, height);
                    dialog.Controls.Add(fields[i]);
                    y += height + 8;
                }
                CheckBox checkbox = null;
                if (option != null)
                {
                    checkbox = new CheckBox { Text = DnsText.Get(option), AutoSize = true, Location = new Point(220, y) };
                    dialog.Controls.Add(checkbox);
                    y += 32;
                }
                var apply = new Button { Text = DnsText.Get(choices == null ? "Apply" : "Next"), DialogResult = DialogResult.OK, Location = new Point(425, y + 2) };
                var cancel = new Button { Text = DnsText.Get("Cancel"), DialogResult = DialogResult.Cancel, Location = new Point(510, y + 2) };
                dialog.Controls.AddRange(new Control[] { apply, cancel });
                dialog.AcceptButton = apply;
                dialog.CancelButton = cancel;
                DnsTheme.Dialog(dialog, apply);
                if (dialog.ShowDialog(owner ?? this) != DialogResult.OK)
                    return null;
                string[] values = Array.ConvertAll(fields, field => field is DnsDurationField ? ((DnsDurationField)field).Seconds :
                    field is TextBox && ((TextBox)field).Multiline ? field.Text : field.Text.Trim());
                return checkbox == null ? values : values.Concat(new[] { checkbox.Checked.ToString() }).ToArray();
            }
        }

        private void PopulateNavigation(TreeNode node, DnsPage location, IList<PSObject> rows)
        {
            if (nativeNavigation == null)
            {
                PopulateTree(node, location, VisibleListRows(location.Page, rows));
                return;
            }
            var planned = new TreeNode();
            if (IsZoneList(location.Page))
                rows = rows.OrderByDescending(row => Value(row, "Split DNS") == "Configured")
                    .ThenBy(row => Value(row, "Zone"), StringComparer.OrdinalIgnoreCase).ToList();
            PopulateTree(planned, location, rows);
            UpdateNavigationModels(node.Nodes, planned.Nodes);
            location.NavigationLoaded = true;
            nativeNavigation.Sync(tree.Nodes);
        }

        private static void UpdateNavigationModels(TreeNodeCollection children, TreeNodeCollection planned)
        {
            var existing = children.Cast<TreeNode>().ToDictionary(NativeNodeKey, StringComparer.OrdinalIgnoreCase);
            var retained = new HashSet<TreeNode>();
            foreach (TreeNode item in planned.Cast<TreeNode>().ToArray())
            {
                TreeNode current;
                if (!existing.TryGetValue(NativeNodeKey(item), out current))
                {
                    item.Remove();
                    children.Add(item);
                    current = item;
                }
                else
                {
                    current.Text = item.Text;
                    current.ImageKey = item.ImageKey;
                    current.SelectedImageKey = item.SelectedImageKey;
                    ((DnsPage)current.Tag).SplitConfigured = ((DnsPage)item.Tag).SplitConfigured;
                    foreach (TreeNode folder in current.Nodes.Cast<TreeNode>().Where(child =>
                        ((DnsPage)child.Tag).Page == Page.ScopedNameDetails && ((DnsPage)child.Tag).Scope != null).ToArray())
                        item.Nodes.Add((TreeNode)folder.Clone());
                    if (((DnsPage)current.Tag).Page == Page.Zone || item.Nodes.Count > 0)
                        UpdateNavigationModels(current.Nodes, item.Nodes);
                }
                retained.Add(current);
            }
            foreach (var child in existing.Values)
                if (!retained.Contains(child)) child.Remove();
        }

        private static void PopulateTree(TreeNode node, DnsPage location, IList<PSObject> rows)
        {
            node.Nodes.Clear();
            if (IsNetworkList(location.Page))
            {
                foreach (PSObject row in rows)
                {
                    string network = Value(row, "Name");
                    AddNode(node.Nodes, network, new DnsPage(Page.NetworkPolicies, location.Zone, network));
                }
            }
            else if (IsZoneDirectory(location.Page))
            {
                bool scopes = location.Page == Page.ScopeDirectory;
                foreach (string zone in rows.Select(row => Value(row, "Zone")).Distinct(StringComparer.OrdinalIgnoreCase))
                    AddNode(node.Nodes, zone, new DnsPage(scopes ? Page.Scopes : Page.Policies, zone));
            }
            else if (IsZoneList(location.Page))
            {
                var zones = rows.Where(row => Value(row, "Authoritative") == "True").ToArray();
                var zoneNodes = new Dictionary<string, TreeNode>(StringComparer.OrdinalIgnoreCase);
                foreach (PSObject row in zones)
                {
                    string zone = Value(row, "Zone");
                    TreeNode zoneNode = AddNode(node.Nodes, zone, new DnsPage(Page.Zone, zone));
                    zoneNodes.Add(zone, zoneNode);
                    if (IsTrustStore(zone))
                        continue;
                    bool splitConfigured = Value(row, "Split DNS") == "Configured";
                    ((DnsPage)zoneNode.Tag).SplitConfigured = splitConfigured;
                    if (splitConfigured)
                    {
                        zoneNode.Text += "  [Split DNS]";
                        zoneNode.ForeColor = DnsTheme.Accent;
                        zoneNode.NodeFont = DnsTheme.Emphasis;
                        zoneNode.ImageKey = zoneNode.SelectedImageKey = "split";
                    }
                    // Reverse lookup zones cannot have zone scopes: the node would only show an error.
                    if (Value(row, "Split DNS") != "Scopes not supported")
                        AddNode(zoneNode.Nodes, DnsText.Get("Zone Scopes"), new DnsPage(Page.Scopes, zone));
                    if (splitConfigured)
                        AddNode(zoneNode.Nodes, DnsText.Get("Client networks"), new DnsPage(Page.ZoneNetworks, zone));
                    if (splitConfigured || Value(row, "Split DNS") == "Scopes only")
                        AddNode(zoneNode.Nodes, DnsText.Get("Names in custom scopes"), new DnsPage(Page.ScopedNames, zone));
                    AddNode(zoneNode.Nodes, DnsText.Get("Zone query policies"), new DnsPage(Page.Policies, zone));
                    AddNode(zoneNode.Nodes, DnsText.Get("Check zone on NS servers"), new DnsPage(Page.Replication, zone));
                }
                foreach (PSObject row in zones)
                {
                    string zone = Value(row, "Zone");
                    int separator = zone.IndexOf('.');
                    while (separator >= 0)
                    {
                        TreeNode parent;
                        if (zoneNodes.TryGetValue(zone.Substring(separator + 1), out parent))
                        {
                            TreeNode child = zoneNodes[zone];
                            child.Remove();
                            parent.Nodes.Add(child);
                            AddNode(child.Nodes, DnsText.Get("Records and policies"), new DnsPage(Page.ScopedNameDetails, zone));
                            break;
                        }
                        separator = zone.IndexOf('.', separator + 1);
                    }
                }
            }
            else
            {
                foreach (PSObject row in rows)
                {
                    string scope = Convert.ToString(row.Properties["Scope"].Value);
                    bool isDefault = (bool)row.Properties["Default"].Value;
                    AddNode(node.Nodes, scope + (isDefault ? " (default)" : ""),
                        new DnsPage(Page.Records, location.Zone, isDefault ? null : scope));
                }
            }
            node.Expand();
        }

        private void ShowRows(IList<PSObject> rows)
        {
            if (rows.Count == 0)
                return;
            foreach (PSPropertyInfo property in rows[0].Properties)
                if (!property.Name.StartsWith("_", StringComparison.Ordinal) &&
                    (property.Name == "Name" || property.Name == "Type" || property.Name == "TTL" || property.Name == "Data" ||
                    ((DnsPage)tree.SelectedNode.Tag).Page != Page.Records))
                {
                    int column = grid.Columns.Add(property.Name, DnsText.Get(property.Name));
                    grid.Columns[column].MinimumWidth = 66;
                    if (property.Name == "Zone / recursion scopes")
                        grid.Columns[column].FillWeight = 155;
                    else if (property.Name == "Data" || property.Name.StartsWith("Criteria", StringComparison.Ordinal) || property.Name == "Details")
                        grid.Columns[column].FillWeight = 240;
                    else if (property.Name == "Server")
                        grid.Columns[column].FillWeight = 130;
                    else if (property.Name == "TTL" || property.Name == "Default" || property.Name == "Order" || property.Name == "Enabled")
                        grid.Columns[column].FillWeight = 55;
                }
            foreach (PSObject row in rows)
            {
                var cells = new object[grid.Columns.Count];
                for (int i = 0; i < cells.Length; i++)
                {
                    string column = grid.Columns[i].Name;
                    cells[i] = row.Properties[column].Value;
                    if (column == "Details" && ((DnsPage)tree.SelectedNode.Tag).Page == Page.Replication)
                    {
                        var notes = new List<string>();
                        if (Value(row, "Records") == "Different")
                            notes.Add(DnsText.Format("Changed: {0} · Missing on NS: {1} · Only on NS: {2} · Scopes: {3}",
                                Value(row, "_ChangedCount"), Value(row, "_MissingCount"), Value(row, "_ExtraCount"), Value(row, "_ScopeDiffCount")));
                        string nsPending = Value(row, "_NsPendingCount");
                        if (nsPending.Length > 0 && nsPending != "0")
                            notes.Add(DnsText.Format("Apex NS records not replicated yet: {0}. Each DC adds its own NS record when it loads an AD-integrated zone, and keeps its own SOA serial; AD replication brings the NS records in line.", nsPending));
                        string details = DnsText.Report(Convert.ToString(cells[i]));
                        if (!string.IsNullOrWhiteSpace(details))
                            notes.Add(details);
                        cells[i] = string.Join(Environment.NewLine, notes);
                    }
                }
                var gridRow = grid.Rows[grid.Rows.Add(cells)];
                gridRow.Tag = row;
                if (((DnsPage)tree.SelectedNode.Tag).Page == Page.DnsMaintenance)
                    DnsSettingHelp.Apply(gridRow, row, Color.FromArgb(178, 92, 0));
            }
        }

        private static bool IsZoneList(Page page)
        {
            return page == Page.ForwardZones || page == Page.ReverseZones;
        }

        private static bool IsFilterable(Page page)
        {
            return IsZoneList(page) || IsZoneDirectory(page) || page == Page.Scopes || page == Page.ScopedNames ||
                page == Page.Records || page == Page.Policies || IsNetworkList(page);
        }

        private static bool IsNetworkList(Page page)
        {
            return page == Page.ClientSubnets || page == Page.ZoneNetworks;
        }

        private static bool IsZoneDirectory(Page page)
        {
            return page == Page.ScopeDirectory || page == Page.PolicyDirectory;
        }

        private static void FillFilter(ComboBox control, IEnumerable<string> items, string previous, bool show)
        {
            control.Visible = show;
            control.Items.Clear();
            control.Items.AddRange(items.ToArray());
            if (control.Items.Count > 0)
            {
                int position = control.Items.IndexOf(previous);
                control.SelectedIndex = Math.Max(position, 0);
            }
        }

        private void ConfigureFilters(DnsPage location, IList<PSObject> rows)
        {
            configuringFilters = true;
            try
            {
                bool keep = filterLocation != null && SamePage(location, filterLocation);
                filterLocation = location;
                filterRows = rows;
                if (!keep)
                    filterText.Clear();
                filterText.AccessibleName = DnsText.Get(location.Page == Page.ClientSubnets
                    ? "Search network name, CIDR or IP address" : "Search current list");
                FillFilter(searchField, new[] { "Name or value", "Name only", "Value only" },
                    keep ? Convert.ToString(searchField.SelectedItem) : "", location.Page == Page.Records);
                bool policies = location.Page == Page.Policies;
                bool zones = IsZoneList(location.Page);
                showZonesWithoutPolicies.Visible = location.Page == Page.PolicyDirectory;
                showDefaultScopes.Visible = location.Page == Page.ScopeDirectory || location.Page == Page.Scopes;
                string column = policies ? "Action" : "Type";
                var options = rows.Select(row => Value(row, column)).Where(value => value.Length > 0)
                    .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(value => value, StringComparer.OrdinalIgnoreCase);
                FillFilter(typeFilter, new[] { policies ? "All actions" : "All types" }.Concat(options),
                    keep ? Convert.ToString(typeFilter.SelectedItem) : "", policies || zones || location.Page == Page.Records);
                FillFilter(stateFilter, policies ? new[] { "All states", "Enabled", "Disabled" }
                    : new[] { "All storage", "AD integrated", "File-backed" }, keep ? Convert.ToString(stateFilter.SelectedItem) : "", policies || zones);
            }
            finally { configuringFilters = false; }
        }

        private void OnFilterChanged()
        {
            if (!configuringFilters && !loading && filterRows != null && tree.SelectedNode != null &&
                SamePage((DnsPage)tree.SelectedNode.Tag, filterLocation))
                ShowFilteredRows();
        }

        private void OnVisibilityFilterChanged(params Page[] pages)
        {
            var node = tree.SelectedNode;
            if (loading || node == null || filterRows == null || filterLocation == null ||
                !pages.Contains(filterLocation.Page) || !SamePage((DnsPage)node.Tag, filterLocation))
                return;
            if (nativeNavigation == null)
                PopulateTree(node, filterLocation, VisibleListRows(filterLocation.Page, filterRows));
            ShowFilteredRows();
        }

        private static void HideDefaultScopeNodes(TreeNodeCollection nodes)
        {
            for (int index = nodes.Count - 1; index >= 0; index--)
            {
                var node = nodes[index];
                var page = node.Tag as DnsPage;
                if (page != null && page.Page == Page.Records && page.Scope == null)
                    nodes.RemoveAt(index);
                else
                    HideDefaultScopeNodes(node.Nodes);
            }
        }

        private void ClearFilters()
        {
            configuringFilters = true;
            try
            {
                filterText.Clear();
                foreach (ComboBox filter in new[] { searchField, typeFilter, stateFilter })
                    if (filter.Items.Count > 0) filter.SelectedIndex = 0;
            }
            finally { configuringFilters = false; }
            OnFilterChanged();
        }

        private static bool HasText(string text, string query)
        {
            return text.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool ListMatches(Page page, PSObject row, string query, string field, string type, string state)
        {
            if (page == Page.ClientSubnets)
                return NetworkMatches(query, Value(row, "Name"), Value(row, "IPv4"), Value(row, "IPv6"));
            if (page == Page.ZoneNetworks)
                return HasText(Value(row, "Name"), query) || HasText(Value(row, "Policies"), query);
            if (type.Length > 0 && !string.Equals(type, Value(row, page == Page.Policies ? "Action" : "Type"), StringComparison.OrdinalIgnoreCase))
                return false;
            if (state.Length > 0 && (IsZoneList(page)
                ? (Value(row, "AD integrated") == "True") != (state == "AD integrated")
                : (Value(row, "Enabled") == "True") != (state == "Enabled")))
                return false;
            if (query.Length == 0)
                return true;
            if (page == Page.Records)
                return (field != "Value only" && HasText(Value(row, "Name"), query)) ||
                    (field != "Name only" && (HasText(Value(row, "Data"), query) || HasText(Value(row, "RecordValue"), query)));
            if (page == Page.Policies)
                return new[] { "Name", "Criteria", "Scopes and weights", "Action" }.Any(column => HasText(Value(row, column), query));
            if (page == Page.ScopedNames)
                return HasText(Value(row, "Name"), query) || HasText(Value(row, "Scope"), query);
            return HasText(Value(row, "Zone"), query) ||
                ((IsZoneDirectory(page) || page == Page.Scopes) &&
                    (HasText(Value(row, "Scope"), query) || HasText(Value(row, "Policy"), query)));
        }

        private void ShowFilteredRows()
        {
            string query = filterText.Text.Trim();
            PSObject selected = Selection;
            Page page = filterLocation.Page;
            string type = (IsZoneList(page) || page == Page.Records || page == Page.Policies) &&
                typeFilter.SelectedIndex > 0 ? Convert.ToString(typeFilter.SelectedItem) : "";
            string state = (IsZoneList(page) || page == Page.Policies) && stateFilter.SelectedIndex > 0
                ? Convert.ToString(stateFilter.SelectedItem) : "";
            var visible = VisibleListRows(page, filterRows);
            var filtered = visible.Where(row => ListMatches(page, row, query, Convert.ToString(searchField.SelectedItem), type, state)).ToList();
            grid.Columns.Clear();
            ShowRows(filtered);
            bool hasFilter = query.Length > 0 || type.Length > 0 || state.Length > 0;
            string emptyMessage = page == Page.ZoneNetworks ? "No zone policies reference client networks." : "No results to show.";
            if (visible.Count == 0 && filterRows.Count > 0)
                emptyMessage = page == Page.PolicyDirectory ? "No zone policies. Select Show zones without policies to see all zones."
                    : "No custom scopes. Select Show default scopes to see the default scope.";
            ShowEmpty(filtered.Count == 0 ? hasFilter ? "No entries match this search." : emptyMessage : "");
            if (selected != null)
                foreach (DataGridViewRow row in grid.Rows)
                    if (ReferenceEquals(row.Tag, selected))
                    {
                        SelectContextRow(row.Index, 0);
                        break;
                    }
            status.Text = hasFilter ? DnsText.Format("Items: {0} of {1}", filtered.Count, visible.Count) : DnsText.Format("Items: {0}", visible.Count);
            UpdateActions();
        }

        private IList<PSObject> VisibleListRows(Page page, IList<PSObject> rows)
        {
            if (page == Page.PolicyDirectory && !showZonesWithoutPolicies.Checked)
                return rows.Where(row => Value(row, "Status") != "No policies").ToList();
            if ((page == Page.ScopeDirectory || page == Page.Scopes) && !showDefaultScopes.Checked)
                return rows.Where(row => Value(row, "Default") != "True").ToList();
            return rows;
        }

        private static bool NetworkMatches(string query, string name, string ipv4, string ipv6)
        {
            if (query.Length == 0 || name.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0)
                return true;
            IPAddress address;
            bool fullAddress = query.Contains(":") || query.Count(character => character == '.') == 3;
            if (!fullAddress || !IPAddress.TryParse(query, out address))
                return ipv4.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0 ||
                    ipv6.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0;
            foreach (string prefix in (ipv4 + "," + ipv6).Split(','))
                if (ContainsAddress(prefix.Trim(), address))
                    return true;
            return false;
        }

        private static bool ContainsAddress(string prefix, IPAddress address)
        {
            string[] parts = prefix.Split('/');
            IPAddress network;
            int bits;
            if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out network) ||
                network.AddressFamily != address.AddressFamily || !int.TryParse(parts[1], out bits))
                return false;
            byte[] expected = network.GetAddressBytes();
            byte[] actual = address.GetAddressBytes();
            if (bits < 0 || bits > expected.Length * 8)
                return false;
            int fullBytes = bits / 8;
            for (int i = 0; i < fullBytes; i++)
                if (actual[i] != expected[i])
                    return false;
            int remaining = bits % 8;
            return remaining == 0 || ((actual[fullBytes] ^ expected[fullBytes]) >> (8 - remaining)) == 0;
        }

        private async Task<IList<PSObject>> RunQuery(DnsPage location, IDictionary<string, string> parameters = null)
        {
            string operation;
            if (parameters == null || !parameters.TryGetValue("Operation", out operation))
                operation = "Read";
            string name = null;
            if (parameters != null)
                parameters.TryGetValue("Name", out name);
            if (operation != "Read" && DnsCommandDenied(location, operation, name))
                throw new UnauthorizedAccessException(DnsText.Get("Access denied for this DNS command."));
            string permissionKey = PermissionKey(location, operation, name);
            int generation = connectionGeneration;
            string computer = remoteServer;
            string user = credential == null ? null : credential.UserName;
            using (SecureString password = credential == null ? null : credential.Password.Copy())
            {
                var authentication = password == null ? null : new PSCredential(user, password);
                try
                {
                    var rows = await Task.Run(() => Read(computer, authentication, location, parameters));
                    if (generation == connectionGeneration)
                    {
                        deniedDnsCommands.Remove(permissionKey);
                        NoteAccess(location, operation, permissionKey, RowsMentionAccessDenied(rows));
                        if (operation == "Read" && IsZoneList(location.Page))
                            foreach (PSObject row in rows)
                            {
                                string zone = Value(row, "Zone");
                                if (Value(row, "_RecordsWritable") == "False")
                                    readOnlyRecordZones.Add(zone);
                                else
                                    readOnlyRecordZones.Remove(zone);
                            }
                    }
                    return rows;
                }
                catch (Exception error)
                {
                    if (generation == connectionGeneration && IsDnsAccessDenied(error))
                    {
                        deniedDnsCommands.Add(permissionKey);
                        NoteAccess(location, operation, permissionKey, true);
                        if (!IsDisposed && !Disposing)
                            UpdateActions();
                    }
                    throw;
                }
            }
        }

        private static bool IsDnsAccessDenied(Exception error)
        {
            for (Exception current = error; current != null; current = current.InnerException)
            {
                var native = current as Win32Exception;
                var structured = current as IContainsErrorRecord;
                ErrorRecord record = structured == null ? null : structured.ErrorRecord;
                if (current is UnauthorizedAccessException || current.HResult == unchecked((int)0x80070005) ||
                    (native != null && native.NativeErrorCode == 5) ||
                    (record != null && (record.CategoryInfo.Category == ErrorCategory.PermissionDenied ||
                        record.FullyQualifiedErrorId.StartsWith("WIN32 5,", StringComparison.OrdinalIgnoreCase))) ||
                    current.Message.IndexOf("Access is denied", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    current.Message.IndexOf("Отказано в доступе", StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
            }
            return false;
        }

        private static IList<PSObject> Read(string computer, PSCredential authentication, DnsPage location,
            IDictionary<string, string> parameters)
        {
            using (var stream = typeof(DnsBrowser).Assembly.GetManifestResourceStream("Read-Dns.ps1"))
            using (var reader = new StreamReader(stream))
            using (var powershell = PowerShell.Create())
            {
                powershell.AddScript(reader.ReadToEnd())
                    .AddParameter("Computer", computer)
                    .AddParameter("Page", location.Page.ToString())
                    .AddParameter("Zone", location.Zone)
                    .AddParameter("Scope", location.Scope);
                if (authentication != null)
                    powershell.AddParameter("Credential", authentication);
                if (parameters != null)
                    foreach (var parameter in parameters)
                        powershell.AddParameter(parameter.Key, parameter.Value);
                try
                {
                    var rows = powershell.Invoke();
                    if (powershell.HadErrors)
                    {
                        ErrorRecord error = powershell.Streams.Error[0];
                        if (error.CategoryInfo.Category == ErrorCategory.PermissionDenied)
                            throw new UnauthorizedAccessException(error.ToString(), error.Exception);
                        throw new InvalidOperationException(error.ToString(), error.Exception);
                    }
                    return rows;
                }
                catch (Exception error)
                {
                    if (IsInvalidCredential(error))
                        throw new InvalidOperationException(DnsText.Get("Incorrect user name or password."), error);
                    throw;
                }
            }
        }

        private static bool IsInvalidCredential(Exception error)
        {
            for (Exception current = error; current != null; current = current.InnerException)
            {
                var native = current as Win32Exception;
                string message = current.Message;
                if ((native != null && native.NativeErrorCode == 1326) ||
                    current.HResult == unchecked((int)0x8007052E) ||
                    message.IndexOf("0x8007052e", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    message.IndexOf("Неверное имя пользователя или пароль", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    message.IndexOf("Incorrect user name or password", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    message.IndexOf("user name or password is incorrect", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    message.IndexOf("username or password is incorrect", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    message.IndexOf("unknown user name or bad password", StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
            }
            return false;
        }
    }
}
