using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace SplitDns
{
    // Built-in help: Help/toc.json and Help/<lang>/**/*.md are bundled into one resource (Help.bundle, see Build.ps1).
    internal static class DnsHelp
    {
        internal sealed class Topic
        {
            public string Id, Section, File, Title, Form, Text;
        }

        private static List<Topic> topics;
        private static HelpWindow window;

        internal static IList<Topic> Topics
        {
            get { if (topics == null) topics = Load(CultureInfo.CurrentUICulture.TwoLetterISOLanguageName); return topics; }
        }

        internal static List<Topic> Load(string language)
        {
            var files = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            using (var stream = typeof(DnsHelp).Assembly.GetManifestResourceStream("Help.bundle"))
            {
                if (stream == null)
                    return new List<Topic>();
                using (var reader = new StreamReader(stream, Encoding.UTF8))
                {
                    string name = null;
                    var text = new StringBuilder();
                    for (string line = reader.ReadLine(); ; line = reader.ReadLine())
                    {
                        if (line == null || line.StartsWith("@@@ ", StringComparison.Ordinal))
                        {
                            if (name != null)
                                files[name] = text.ToString();
                            if (line == null)
                                break;
                            name = line.Substring(4).Trim();
                            text.Clear();
                        }
                        else
                            text.Append(line).Append('\n');
                    }
                }
            }
            string toc;
            if (!files.TryGetValue("toc.json", out toc))
                return new List<Topic>();
            var root = (Dictionary<string, object>)new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.DeserializeObject(toc);
            var languages = ((object[])root["languages"]).Cast<string>().ToList();
            if (!languages.Contains(language))
                language = "en";
            var result = new List<Topic>();
            foreach (Dictionary<string, object> entry in (object[])root["topics"])
            {
                var titles = (Dictionary<string, object>)entry["title"];
                string file = (string)entry["file"], text;
                if (!files.TryGetValue(language + "/" + file, out text) && !files.TryGetValue("en/" + file, out text))
                    continue;
                result.Add(new Topic
                {
                    Id = (string)entry["id"], Section = (string)entry["section"], File = file,
                    Title = Convert.ToString(titles.ContainsKey(language) ? titles[language] : titles["en"]),
                    Form = entry.ContainsKey("form") ? entry["form"] as string : null, Text = text
                });
            }
            return result;
        }

        // key: a topic id or a form name from toc.json; null opens the start topic.
        internal static void Show(IWin32Window owner, string key)
        {
            var topic = Find(key) ?? Find("home") ?? Topics.FirstOrDefault();
            if (topic == null)
            {
                DnsText.Message(owner, "Help is not available in this build.", "Split DNS");
                return;
            }
            if (window == null || window.IsDisposed)
            {
                window = new HelpWindow();
                window.Show();
            }
            if (window.WindowState == FormWindowState.Minimized)
                window.WindowState = FormWindowState.Normal;
            window.Open(topic, true);
            window.Activate();
        }

        internal static Topic Find(string key)
        {
            if (string.IsNullOrEmpty(key))
                return null;
            return Topics.FirstOrDefault(t => string.Equals(t.Id, key, StringComparison.OrdinalIgnoreCase))
                ?? Topics.FirstOrDefault(t => string.Equals(t.Form, key, StringComparison.Ordinal));
        }

        // F1 in a dialog opens the topic of that dialog.
        internal static void Attach(Form form)
        {
            form.HelpRequested += (sender, args) =>
            {
                args.Handled = true;
                Show(form, Find(form.GetType().Name) != null ? form.GetType().Name : null);
            };
        }

        internal static string ResolveLink(string currentFile, string href)
        {
            string folder = currentFile.Contains('/') ? currentFile.Substring(0, currentFile.LastIndexOf('/')) : "";
            var parts = new List<string>(folder.Length == 0 ? new string[0] : folder.Split('/'));
            foreach (string part in href.Split('#')[0].Split('/'))
            {
                if (part == "..") { if (parts.Count > 0) parts.RemoveAt(parts.Count - 1); }
                else if (part.Length > 0 && part != ".") parts.Add(part);
            }
            return string.Join("/", parts);
        }

        // A small Markdown subset used by the help: headings, paragraphs, lists, tables, code, links, bold, italic.
        internal static string ToHtml(string markdown, string currentFile)
        {
            var html = new StringBuilder();
            string text = Regex.Replace(markdown.Replace("\r", ""), "<!--.*?-->", "", RegexOptions.Singleline);
            var lines = text.Split('\n');
            var paragraph = new List<string>();
            var lists = new Stack<KeyValuePair<int, string>>();
            Action flushParagraph = () =>
            {
                if (paragraph.Count == 0) return;
                html.Append("<p>").Append(Inline(string.Join("\n", paragraph), currentFile)).Append("</p>\n");
                paragraph.Clear();
            };
            Action closeLists = () =>
            {
                while (lists.Count > 0) html.Append("</li></").Append(lists.Pop().Value).Append(">\n");
            };
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i];
                if (line.TrimStart().StartsWith("```", StringComparison.Ordinal))
                {
                    flushParagraph(); closeLists();
                    var code = new StringBuilder();
                    for (i++; i < lines.Length && !lines[i].TrimStart().StartsWith("```", StringComparison.Ordinal); i++)
                        code.Append(WebUtility.HtmlEncode(lines[i])).Append('\n');
                    html.Append("<pre>").Append(code).Append("</pre>\n");
                    continue;
                }
                if (line.Trim().Length == 0)
                {
                    flushParagraph();
                    // A blank line inside a list keeps the list open when the next line continues it.
                    int next = i + 1;
                    while (next < lines.Length && lines[next].Trim().Length == 0) next++;
                    if (lists.Count > 0 && (next >= lines.Length || !Regex.IsMatch(lines[next], @"^\s+\S|^\s*([-*]|\d+\.)\s")))
                        closeLists();
                    continue;
                }
                var heading = Regex.Match(line, @"^(#{1,6})\s+(.*)$");
                if (heading.Success)
                {
                    flushParagraph(); closeLists();
                    int level = heading.Groups[1].Value.Length;
                    html.AppendFormat("<h{0}>{1}</h{0}>\n", level, Inline(heading.Groups[2].Value, currentFile));
                    continue;
                }
                if (line.TrimStart().StartsWith("|", StringComparison.Ordinal))
                {
                    flushParagraph(); closeLists();
                    var rows = new List<string>();
                    for (; i < lines.Length && lines[i].TrimStart().StartsWith("|", StringComparison.Ordinal); i++)
                        rows.Add(lines[i].Trim());
                    i--;
                    html.Append("<table>\n");
                    for (int r = 0; r < rows.Count; r++)
                    {
                        if (Regex.IsMatch(rows[r], @"^\|[\s:|-]+\|?$")) continue;
                        bool header = r == 0 && rows.Count > 1 && Regex.IsMatch(rows[1], @"^\|[\s:|-]+\|?$");
                        html.Append("<tr>");
                        foreach (string cell in SplitRow(rows[r]))
                            html.Append(header ? "<th>" : "<td>").Append(Inline(cell.Trim(), currentFile)).Append(header ? "</th>" : "</td>");
                        html.Append("</tr>\n");
                    }
                    html.Append("</table>\n");
                    continue;
                }
                if (line.StartsWith(">", StringComparison.Ordinal))
                {
                    flushParagraph(); closeLists();
                    html.Append("<blockquote>").Append(Inline(line.TrimStart('>', ' '), currentFile)).Append("</blockquote>\n");
                    continue;
                }
                var item = Regex.Match(line, @"^(\s*)([-*]|\d+\.)\s+(.*)$");
                if (item.Success)
                {
                    flushParagraph();
                    int indent = item.Groups[1].Value.Length;
                    string tag = char.IsDigit(item.Groups[2].Value[0]) ? "ol" : "ul";
                    while (lists.Count > 0 && lists.Peek().Key > indent)
                        html.Append("</li></").Append(lists.Pop().Value).Append(">\n");
                    if (lists.Count > 0 && lists.Peek().Key == indent && lists.Peek().Value != tag)
                        html.Append("</li></").Append(lists.Pop().Value).Append(">\n");
                    if (lists.Count == 0 || lists.Peek().Key < indent)
                    {
                        html.Append('<').Append(tag).Append(">\n<li>");
                        lists.Push(new KeyValuePair<int, string>(indent, tag));
                    }
                    else
                        html.Append("</li>\n<li>");
                    html.Append(Inline(item.Groups[3].Value, currentFile));
                    continue;
                }
                if (lists.Count > 0 && char.IsWhiteSpace(line[0]))
                {
                    html.Append("<br>").Append(Inline(line.Trim(), currentFile));
                    continue;
                }
                closeLists();
                paragraph.Add(line);
            }
            flushParagraph(); closeLists();
            return html.ToString();
        }

        private static IEnumerable<string> SplitRow(string row)
        {
            string body = row.Trim();
            if (body.StartsWith("|", StringComparison.Ordinal)) body = body.Substring(1);
            if (body.EndsWith("|", StringComparison.Ordinal) && !body.EndsWith("\\|", StringComparison.Ordinal)) body = body.Substring(0, body.Length - 1);
            var cells = new List<string>();
            var cell = new StringBuilder();
            bool code = false;
            for (int i = 0; i < body.Length; i++)
            {
                char c = body[i];
                if (c == '\\' && i + 1 < body.Length && body[i + 1] == '|') { cell.Append('|'); i++; continue; }
                if (c == '`') code = !code;
                if (c == '|' && !code) { cells.Add(cell.ToString()); cell.Clear(); continue; }
                cell.Append(c);
            }
            cells.Add(cell.ToString());
            return cells;
        }

        internal static string Inline(string text, string currentFile)
        {
            var result = new StringBuilder();
            // Code spans first, as placeholders, so bold and links may contain them and their text stays literal.
            var codes = new List<string>();
            string body = Regex.Replace(text, "`([^`]+)`", m =>
            {
                codes.Add("<code>" + WebUtility.HtmlEncode(m.Groups[1].Value) + "</code>");
                return "\u0001" + (codes.Count - 1).ToString(CultureInfo.InvariantCulture) + "\u0002";
            });
            string encoded = WebUtility.HtmlEncode(body);
            encoded = Regex.Replace(encoded, @"\[([^\]]+)\]\(([^)\s]+)\)", m =>
            {
                string href = WebUtility.HtmlDecode(m.Groups[2].Value);
                string target = Regex.IsMatch(href, "^[a-z]+:", RegexOptions.IgnoreCase) ? href
                    : "topic:" + ResolveLink(currentFile, href);
                return "<a href=\"" + WebUtility.HtmlEncode(target) + "\">" + m.Groups[1].Value + "</a>";
            });
            encoded = Regex.Replace(encoded, @"\*\*(.+?)\*\*", "<b>$1</b>");
            encoded = Regex.Replace(encoded, @"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", "<i>$1</i>");
            encoded = Regex.Replace(encoded, @" {2,}\n", "<br>\n");
            encoded = Regex.Replace(encoded, "\u0001(\\d+)\u0002", m => codes[int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture)]);
            result.Append(encoded);
            return result.ToString();
        }

        internal static string Page(Topic topic)
        {
            const string style = "body{font-family:'Segoe UI',Tahoma,sans-serif;font-size:10pt;color:#1b1f24;margin:14px 22px;line-height:1.45}" +
                "h1{font-size:17pt;color:#0f2742;margin:4px 0 12px}h2{font-size:13pt;color:#0f2742;margin:20px 0 8px;border-bottom:1px solid #dde3ea;padding-bottom:3px}" +
                "h3{font-size:11pt;margin:16px 0 6px}code{font-family:Consolas,monospace;background:#f1f4f7;padding:0 3px;border-radius:3px}" +
                "pre{font-family:Consolas,monospace;background:#f1f4f7;padding:8px 10px;border:1px solid #dde3ea;overflow:auto}" +
                "table{border-collapse:collapse;margin:8px 0}th,td{border:1px solid #cfd7e0;padding:4px 7px;vertical-align:top;text-align:left}" +
                "th{background:#eef2f6}blockquote{margin:8px 0;padding:6px 10px;border-left:3px solid #4a7fb5;background:#f4f8fc}" +
                "a{color:#1a5fa8}li{margin:2px 0}";
            return "<!DOCTYPE html><html><head><meta http-equiv=\"X-UA-Compatible\" content=\"IE=edge\"><meta charset=\"utf-8\"><style>" +
                style + "</style></head><body>" + ToHtml(topic.Text, topic.File) + "</body></html>";
        }

        private sealed class HelpWindow : Form
        {
            private readonly TreeView tree = new TreeView { Dock = DockStyle.Fill, HideSelection = false, BorderStyle = BorderStyle.None };
            private readonly TextBox search = new TextBox { Dock = DockStyle.Top };
            private readonly WebBrowser browser = new WebBrowser
            {
                Dock = DockStyle.Fill, AllowWebBrowserDrop = false, IsWebBrowserContextMenuEnabled = false,
                WebBrowserShortcutsEnabled = true, ScriptErrorsSuppressed = true
            };
            private readonly Button back = new Button { Text = DnsText.Get("Back"), AutoSize = true };
            private readonly Button forward = new Button { Text = DnsText.Get("Forward"), AutoSize = true };
            private readonly List<Topic> history = new List<Topic>();
            private int position = -1;
            private Topic current;
            private bool filling, ready;
            private string pending;

            public HelpWindow()
            {
                Text = DnsText.Get("Split DNS help");
                StartPosition = FormStartPosition.CenterScreen;
                Size = new Size(1100, 760);
                MinimumSize = new Size(640, 420);
                ShowInTaskbar = true;
                var split = new SplitContainer { Dock = DockStyle.Fill, FixedPanel = FixedPanel.Panel1 };
                var left = new Panel { Dock = DockStyle.Fill, Padding = new Padding(6) };
                var searchLabel = new Label { Text = DnsText.Get("Search help"), Dock = DockStyle.Top, AutoSize = false, Height = 20 };
                search.AccessibleName = DnsText.Get("Search help");
                left.Controls.Add(tree);
                left.Controls.Add(new Panel { Dock = DockStyle.Top, Height = 6 });
                left.Controls.Add(search);
                left.Controls.Add(searchLabel);
                split.Panel1.Controls.Add(left);
                split.Panel2.Controls.Add(browser);
                var bar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6, 6, 6, 2) };
                bar.Controls.Add(back);
                bar.Controls.Add(forward);
                Controls.Add(split);
                Controls.Add(bar);
                DnsTheme.Dialog(this);
                tree.Font = Font;
                Load += (sender, args) => { split.SplitterDistance = 300; };
                DnsTheme.RememberLayout(this, "Help", split);
                back.Click += (sender, args) => Step(-1);
                forward.Click += (sender, args) => Step(1);
                tree.AfterSelect += (sender, args) =>
                {
                    var topic = args.Node == null ? null : args.Node.Tag as Topic;
                    if (!filling && topic != null && topic != current) Open(topic, true);
                };
                var timer = new Timer { Interval = 300 };
                timer.Tick += (sender, args) => { timer.Stop(); Fill(); };
                search.TextChanged += (sender, args) => { timer.Stop(); timer.Start(); };
                browser.Navigating += OnNavigating;
                // A page set before the browser finished its first blank page is lost: keep it until then.
                browser.DocumentCompleted += (sender, args) =>
                {
                    if (ready) return;
                    ready = true;
                    if (pending != null) { string html = pending; pending = null; browser.DocumentText = html; }
                };
                browser.Navigate("about:blank");
                KeyPreview = true;
                KeyDown += (sender, args) =>
                {
                    if (args.Alt && args.KeyCode == Keys.Left) { Step(-1); args.Handled = true; }
                    else if (args.Alt && args.KeyCode == Keys.Right) { Step(1); args.Handled = true; }
                    else if (args.KeyCode == Keys.Escape) { Close(); args.Handled = true; }
                };
                Fill();
                UpdateButtons();
            }

            private void Fill()
            {
                string query = search.Text.Trim();
                filling = true;
                tree.BeginUpdate();
                tree.Nodes.Clear();
                if (query.Length == 0)
                {
                    foreach (var section in Topics.GroupBy(t => t.Section))
                    {
                        var index = section.FirstOrDefault(t => t.File.EndsWith("/index.md", StringComparison.OrdinalIgnoreCase)) ?? section.First();
                        var node = tree.Nodes.Add(index.Title);
                        node.Tag = index;
                        foreach (var topic in section.Where(t => t != index))
                            node.Nodes.Add(topic.Title).Tag = topic;
                    }
                }
                else
                {
                    foreach (var topic in Topics.Where(t => t.Title.IndexOf(query, StringComparison.CurrentCultureIgnoreCase) >= 0))
                        tree.Nodes.Add(topic.Title).Tag = topic;
                    foreach (var topic in Topics.Where(t => t.Title.IndexOf(query, StringComparison.CurrentCultureIgnoreCase) < 0
                        && t.Text.IndexOf(query, StringComparison.CurrentCultureIgnoreCase) >= 0))
                        tree.Nodes.Add(topic.Title).Tag = topic;
                    if (tree.Nodes.Count == 0)
                        tree.Nodes.Add(DnsText.Get("Nothing found."));
                }
                tree.EndUpdate();
                SelectTopic(current);
                filling = false;
            }

            private void SelectTopic(Topic topic)
            {
                foreach (TreeNode node in tree.Nodes)
                {
                    if (node.Tag == topic) { tree.SelectedNode = node; return; }
                    foreach (TreeNode child in node.Nodes)
                        if (child.Tag == topic) { node.Expand(); tree.SelectedNode = child; return; }
                }
            }

            internal void Open(Topic topic, bool remember)
            {
                if (topic == null) return;
                if (remember && topic != current)
                {
                    if (position < history.Count - 1) history.RemoveRange(position + 1, history.Count - position - 1);
                    history.Add(topic);
                    position = history.Count - 1;
                }
                current = topic;
                if (ready) browser.DocumentText = Page(topic);
                else pending = Page(topic);
                filling = true;
                SelectTopic(topic);
                filling = false;
                UpdateButtons();
            }

            private void Step(int direction)
            {
                int target = position + direction;
                if (target < 0 || target >= history.Count) return;
                position = target;
                Open(history[position], false);
            }

            private void UpdateButtons()
            {
                back.Enabled = position > 0;
                forward.Enabled = position < history.Count - 1;
            }

            private void OnNavigating(object sender, WebBrowserNavigatingEventArgs args)
            {
                string url = args.Url.OriginalString;
                if (url == "about:blank") return;
                args.Cancel = true;
                if (url.StartsWith("topic:", StringComparison.OrdinalIgnoreCase))
                {
                    string file = url.Substring(6);
                    var topic = Topics.FirstOrDefault(t => string.Equals(t.File, file, StringComparison.OrdinalIgnoreCase));
                    if (topic != null) BeginInvoke(new Action(() => Open(topic, true)));
                }
                else if (url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                {
                    try { System.Diagnostics.Process.Start(url); } catch { }
                }
            }
        }
    }
}
