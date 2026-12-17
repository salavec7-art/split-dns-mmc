using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace SplitDns
{
    internal static class DnsText
    {
        // Fragments of generated report values ("NOERROR, records 1, 56 bytes"): "re:" lines of the dictionary,
        // a regular expression and its replacement, applied in order to a report value that has no exact translation.
        private static readonly List<KeyValuePair<Regex, string>> Fragments = new List<KeyValuePair<Regex, string>>();
        private static readonly IDictionary<string, string> Strings = Load(CultureInfo.CurrentUICulture);

        private static IDictionary<string, string> Load(CultureInfo culture)
        {
            var strings = new Dictionary<string, string>(StringComparer.Ordinal);
            using (var stream = typeof(DnsText).Assembly.GetManifestResourceStream("DnsText." + culture.TwoLetterISOLanguageName + ".txt"))
            {
                if (stream == null)
                    return strings;
                using (var reader = new StreamReader(stream))
                    for (string line = reader.ReadLine(); line != null; line = reader.ReadLine())
                    {
                        int separator = line.IndexOf('|');
                        if (separator > 3 && line.StartsWith("re:", StringComparison.Ordinal))
                            Fragments.Add(new KeyValuePair<Regex, string>(
                                new Regex(line.Substring(3, separator - 3), RegexOptions.CultureInvariant),
                                line.Substring(separator + 1)));
                        else if (separator > 0)
                            strings.Add(line.Substring(0, separator).Replace("\\n", "\n"),
                                line.Substring(separator + 1).Replace("\\n", "\n"));
                    }
            }
            return strings;
        }

        internal static string Get(string text)
        {
            if (string.IsNullOrEmpty(text))
                return text;
            string translated;
            string key = text.TrimEnd();
            return Strings.TryGetValue(key, out translated) ? translated + text.Substring(key.Length) : text;
        }

        internal static string Format(string format, params object[] arguments)
        {
            return string.Format(CultureInfo.CurrentCulture, Get(format), arguments);
        }

        internal static void TranslateMenu(ToolStrip menu)
        {
            foreach (ToolStripItem item in menu.Items)
                if (item.Tag == null)
                    item.Text = Get(item.Text);
        }

        internal static DialogResult Message(IWin32Window owner, string text, string caption,
            MessageBoxButtons buttons = MessageBoxButtons.OK, MessageBoxIcon icon = MessageBoxIcon.None,
            MessageBoxDefaultButton defaultButton = MessageBoxDefaultButton.Button1)
        {
            return MessageBox.Show(owner, Report(text), Get(caption), buttons, icon, defaultButton);
        }

        internal static void TranslateColumn(DataGridViewColumn column)
        {
            column.HeaderText = Get(column.HeaderText);
        }

        internal static void FormatStatus(DataGridViewCellFormattingEventArgs args)
        {
            if (args.Value is string)
                args.Value = Get((string)args.Value);
        }

        internal static string Report(string report)
        {
            if (string.IsNullOrEmpty(report))
                return report;
            // A whole text in the dictionary wins (some keys span several lines).
            string all = Get(report);
            if (!string.Equals(all, report, StringComparison.Ordinal))
                return all;
            var lines = report.Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                // Leading spaces indent nested lines: keep them and translate the rest.
                string text = lines[i].TrimStart(' ');
                string indent = lines[i].Substring(0, lines[i].Length - text.Length);
                // A whole line that is in the dictionary wins (fixed sentences may contain a colon).
                string whole = Get(text);
                if (!string.Equals(whole, text, StringComparison.Ordinal))
                {
                    lines[i] = indent + whole;
                    continue;
                }
                int colon = text.IndexOf(':');
                // A label that is not in the dictionary ("Address 10.0.0.1 (InterNetwork): ...") is generated: the fragments take the whole line.
                string generated = colon > 0 && string.Equals(Get(text.Substring(0, colon)), text.Substring(0, colon), StringComparison.Ordinal)
                    ? Fragment(text) : text;
                if (!string.Equals(generated, text, StringComparison.Ordinal))
                    lines[i] = indent + generated;
                else if (colon > 0)
                {
                    // "Label: value": the label, and the value when it is a known word (unlimited, True, Disable...).
                    string rest = text.Substring(colon + 1);
                    string value = rest.Trim();
                    if (value.Length > 0)
                    {
                        string translated = Get(value);
                        if (string.Equals(translated, value, StringComparison.Ordinal))
                            translated = Fragment(value);
                        if (!string.Equals(translated, value, StringComparison.Ordinal))
                            rest = rest.Replace(value, translated);
                    }
                    lines[i] = indent + Get(text.Substring(0, colon)) + ":" + rest;
                }
                else
                    lines[i] = indent + Fragment(text);
            }
            return string.Join("\n", lines);
        }

        internal static string Fragment(string text)
        {
            if (string.IsNullOrEmpty(text))
                return text;
            foreach (var rule in Fragments)
                text = rule.Key.Replace(text, rule.Value);
            return text;
        }
    }
}
