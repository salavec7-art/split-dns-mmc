using System.Drawing;
using System.Windows.Forms;
using Microsoft.Win32;

namespace SplitDns
{
    internal static class DnsTheme
    {
        private static readonly bool HighContrast = SystemInformation.HighContrast;
        public static readonly Color Canvas = HighContrast ? SystemColors.Window : Color.FromArgb(244, 247, 251);
        public static readonly Color Surface = HighContrast ? SystemColors.Window : Color.White;
        public static readonly Color Ink = HighContrast ? SystemColors.WindowText : Color.FromArgb(27, 42, 62);
        public static readonly Color Muted = HighContrast ? SystemColors.WindowText : Color.FromArgb(75, 93, 116);
        public static readonly Color Line = HighContrast ? SystemColors.WindowText : Color.FromArgb(215, 225, 237);
        public static readonly Color Header = HighContrast ? SystemColors.Window : Color.FromArgb(17, 35, 58);
        public static readonly Color HeaderText = HighContrast ? SystemColors.WindowText : Color.White;
        public static readonly Color HeaderMuted = HighContrast ? SystemColors.WindowText : Color.FromArgb(180, 202, 226);
        public static readonly Color Accent = HighContrast ? SystemColors.Highlight : Color.FromArgb(26, 89, 181);
        private static readonly Color AccentHot = HighContrast ? SystemColors.Highlight : Color.FromArgb(20, 72, 150);
        private static readonly Color Selection = HighContrast ? SystemColors.Highlight : Color.FromArgb(218, 234, 255);
        private static readonly Color SelectionText = HighContrast ? SystemColors.HighlightText : Ink;
        private static readonly Color Danger = HighContrast ? SystemColors.WindowText : Color.FromArgb(159, 43, 47);

        public static readonly Font Body = new Font("Segoe UI", 9F, FontStyle.Regular);
        public static readonly Font Emphasis = new Font("Segoe UI", 9F, FontStyle.Bold);
        public static readonly Font Product = new Font("Segoe UI", 16F, FontStyle.Bold);
        public static readonly Font Heading = new Font("Segoe UI", 12F, FontStyle.Bold);

        public static void Button(Button button, bool primary = false, bool destructive = false)
        {
            button.UseVisualStyleBackColor = false;
            button.FlatStyle = FlatStyle.Flat;
            button.FlatAppearance.BorderSize = 1;
            button.FlatAppearance.BorderColor = primary ? Accent : Line;
            button.FlatAppearance.MouseOverBackColor = primary ? AccentHot : Canvas;
            button.FlatAppearance.MouseDownBackColor = primary ? AccentHot : Selection;
            button.BackColor = primary ? Accent : Surface;
            button.ForeColor = primary ? SystemColors.HighlightText : destructive ? Danger : Ink;
            button.Cursor = Cursors.Hand;
            if (button.AutoSize)
            {
                button.MinimumSize = new Size(0, 32);
                button.Padding = new Padding(11, 0, 11, 0);
            }
        }

        public static void Grid(DataGridView grid)
        {
            foreach (DataGridViewColumn column in grid.Columns)
                DnsText.TranslateColumn(column);
            grid.BackgroundColor = Surface;
            grid.ForeColor = Ink;
            grid.BorderStyle = BorderStyle.None;
            grid.GridColor = Line;
            grid.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
            grid.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.Single;
            grid.EnableHeadersVisualStyles = false;
            grid.ColumnHeadersHeight = 36;
            grid.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
            grid.ColumnHeadersDefaultCellStyle.BackColor = Canvas;
            grid.ColumnHeadersDefaultCellStyle.ForeColor = Muted;
            grid.ColumnHeadersDefaultCellStyle.SelectionBackColor = Canvas;
            grid.ColumnHeadersDefaultCellStyle.SelectionForeColor = Muted;
            grid.ColumnHeadersDefaultCellStyle.Font = Emphasis;
            grid.ColumnHeadersDefaultCellStyle.Padding = new Padding(9, 0, 5, 0);
            grid.DefaultCellStyle.BackColor = Surface;
            grid.DefaultCellStyle.ForeColor = Ink;
            grid.DefaultCellStyle.SelectionBackColor = Selection;
            grid.DefaultCellStyle.SelectionForeColor = SelectionText;
            grid.DefaultCellStyle.Padding = new Padding(9, 5, 5, 5);
            grid.AlternatingRowsDefaultCellStyle.BackColor = Canvas;
            grid.RowTemplate.Height = 32;
        }

        public static void StatusColor(DataGridViewCellStyle style, string value)
        {
            if (HighContrast)
                return;
            switch (value)
            {
                case "Match":
                case "Configured":
                case "Applied":
                case "Identical":
                case "Policy works":
                    style.BackColor = Color.FromArgb(224, 244, 237);
                    style.ForeColor = Color.FromArgb(22, 97, 68);
                    break;
                case "Different":
                case "Update":
                case "Blocked":
                case "Review CIDRs":
                case "Missing on NS":
                case "Missing on source":
                case "Missing scope on NS":
                case "Missing policy scope":
                case "Policy not applied":
                case "Answer differs":
                case "Partly verified":
                    style.BackColor = Color.FromArgb(255, 239, 216);
                    style.ForeColor = Color.FromArgb(123, 66, 13);
                    break;
                case "Only on NS":
                case "NS replicating":
                case "NS policy only":
                case "Create":
                case "Scope only on NS":
                case "Scopes only":
                    style.BackColor = Color.FromArgb(233, 240, 253);
                    style.ForeColor = Color.FromArgb(38, 73, 127);
                    break;
                case "Not verified":
                case "Failed":
                case "Restart failed":
                case "Server returned an error":
                    style.BackColor = Color.FromArgb(249, 231, 234);
                    style.ForeColor = Color.FromArgb(134, 37, 48);
                    break;
            }
        }

        public static void Tabs(TabControl tabs)
        {
            tabs.SizeMode = TabSizeMode.Normal;
            tabs.Padding = new Point(12, 7);
            tabs.DrawMode = TabDrawMode.OwnerDrawFixed;
            tabs.DrawItem += (sender, args) =>
            {
                bool selected = args.Index == tabs.SelectedIndex;
                var bounds = tabs.GetTabRect(args.Index);
                using (var brush = new SolidBrush(selected ? Header : Canvas))
                    args.Graphics.FillRectangle(brush, bounds);
                bounds.Inflate(-4, 0);
                TextRenderer.DrawText(args.Graphics, tabs.TabPages[args.Index].Text, selected ? Emphasis : Body,
                    bounds, selected ? HeaderText : Ink,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
            };
        }

        public static void Dialog(Form form, Button primary = null, string icon = "split")
        {
            if (form.Text.EndsWith("...", System.StringComparison.Ordinal) || form.Text.EndsWith("…", System.StringComparison.Ordinal))
                form.Text = form.Text.TrimEnd('.', '…');
            form.AutoScaleDimensions = new SizeF(96, 96);
            form.AutoScaleMode = AutoScaleMode.Dpi;
            form.Icon = DnsIcons.DialogIcon(icon);
            form.Font = Body;
            form.BackColor = Canvas;
            form.ForeColor = Ink;
            StyleFields(form, primary);
            DnsHelp.Attach(form);
        }

        public static void RememberLayout(Form form, string name, params SplitContainer[] dividers)
        {
            const string folder = @"Software\SplitDns\DialogLayout";
            form.Shown += (sender, args) =>
            {
                try
                {
                    using (var key = Registry.CurrentUser.OpenSubKey(folder))
                    {
                        var values = key == null ? null : key.GetValue(name) as string[];
                        if (values == null || values.Length != 4 + dividers.Length) return;
                        var size = new int[values.Length];
                        for (int i = 0; i < values.Length; i++)
                            if (!int.TryParse(values[i], out size[i])) return;
                        var saved = new Rectangle(size[0], size[1], size[2], size[3]);
                        var area = Screen.FromRectangle(saved).WorkingArea;
                        int width = System.Math.Min(area.Width, System.Math.Max(form.MinimumSize.Width, saved.Width));
                        int height = System.Math.Min(area.Height, System.Math.Max(form.MinimumSize.Height, saved.Height));
                        form.Bounds = new Rectangle(
                            System.Math.Max(area.Left, System.Math.Min(saved.Left, area.Right - width)),
                            System.Math.Max(area.Top, System.Math.Min(saved.Top, area.Bottom - height)), width, height);
                        for (int i = 0; i < dividers.Length; i++)
                        {
                            var splitter = dividers[i];
                            int span = splitter.Orientation == Orientation.Horizontal ? splitter.Height : splitter.Width;
                            int maximum = span - splitter.SplitterWidth - splitter.Panel2MinSize;
                            if (maximum >= splitter.Panel1MinSize)
                                splitter.SplitterDistance = System.Math.Max(splitter.Panel1MinSize, System.Math.Min(maximum, size[i + 4]));
                        }
                    }
                }
                catch (System.UnauthorizedAccessException) { }
                catch (System.Security.SecurityException) { }
                catch (System.IO.IOException) { }
            };
            form.FormClosed += (sender, args) =>
            {
                try
                {
                    var bounds = form.WindowState == FormWindowState.Normal ? form.Bounds : form.RestoreBounds;
                    var values = new string[4 + dividers.Length];
                    values[0] = bounds.X.ToString();
                    values[1] = bounds.Y.ToString();
                    values[2] = bounds.Width.ToString();
                    values[3] = bounds.Height.ToString();
                    for (int i = 0; i < dividers.Length; i++)
                        values[i + 4] = dividers[i].SplitterDistance.ToString();
                    using (var key = Registry.CurrentUser.CreateSubKey(folder))
                        if (key != null)
                            key.SetValue(name, values, RegistryValueKind.MultiString);
                }
                catch (System.UnauthorizedAccessException) { }
                catch (System.Security.SecurityException) { }
                catch (System.IO.IOException) { }
            };
        }

        private static void StyleFields(Control container, Button primary)
        {
            foreach (Control control in container.Controls)
            {
                var button = control as Button;
                var grid = control as DataGridView;
                var combo = control as ComboBox;
                var text = control as TextBox;
                var list = control as CheckedListBox;
                if (button != null)
                    Button(button, button == primary, button.Text.StartsWith("Delete", System.StringComparison.Ordinal));
                else if (grid != null)
                    Grid(grid);
                else if (combo != null)
                {
                    combo.FlatStyle = FlatStyle.Standard;
                    combo.BackColor = Surface;
                }
                else if (text != null)
                {
                    text.BorderStyle = BorderStyle.FixedSingle;
                    text.BackColor = text.ReadOnly ? Canvas : Surface;
                }
                else if (list != null)
                {
                    list.BorderStyle = BorderStyle.FixedSingle;
                    list.BackColor = Surface;
                }
                else if (control is Panel || control is GroupBox || control is TabControl || control is TabPage)
                    StyleFields(control, primary);
            }
        }
    }
}
