using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace SplitDns
{
    internal static class DnsIcons
    {
        private static readonly Color Outline = Color.FromArgb(62, 80, 97);
        private static readonly Color Blue = Color.FromArgb(38, 103, 168);
        private static readonly Color Green = Color.FromArgb(39, 125, 100);
        private static readonly Color Gold = Color.FromArgb(169, 111, 32);

        internal static readonly Bitmap SplitSmall = LoadSplitIcon("split-dns-16.png");
        internal static readonly Bitmap SplitLarge = LoadSplitIcon("split-dns-32.png");
        private static readonly IDictionary<string, Bitmap> Navigation = new Dictionary<string, Bitmap>
        {
            { "server", Draw(16, g =>
            {
                Box(g, Outline, Color.FromArgb(223, 232, 240), 4, 1, 8, 13);
                using (var pen = new Pen(Outline))
                using (var light = new SolidBrush(Green))
                {
                    g.DrawLine(pen, 6, 4, 10, 4);
                    g.DrawLine(pen, 6, 7, 10, 7);
                    g.FillRectangle(light, 6, 10, 2, 2);
                }
            }) },
            { "folder", Draw(16, g =>
            {
                Box(g, Gold, Color.FromArgb(248, 208, 126), 1, 4, 7, 9);
                Box(g, Gold, Color.FromArgb(255, 226, 157), 1, 6, 13, 8);
            }) },
            { "zone", Draw(16, g =>
            {
                Box(g, Gold, Color.FromArgb(252, 223, 151), 1, 4, 12, 10);
                Document(g, 5, 2, Outline);
            }) },
            { "scopes", Draw(16, g =>
            {
                Box(g, Blue, Color.FromArgb(224, 240, 253), 2, 2, 9, 10);
                Document(g, 5, 4, Blue);
            }) },
            { "records", Draw(16, g => Document(g, 3, 2, Outline)) },
            { "policies", Draw(16, g =>
            {
                Document(g, 2, 2, Blue);
                using (var pen = new Pen(Green, 1.6f))
                    g.DrawLines(pen, new[] { new Point(7, 11), new Point(9, 13), new Point(14, 8) });
            }) },
            { "networks", Draw(16, g =>
            {
                using (var pen = new Pen(Outline))
                {
                    g.DrawLine(pen, 8, 4, 8, 8);
                    g.DrawLine(pen, 3, 8, 13, 8);
                    g.DrawLine(pen, 3, 8, 3, 11);
                    g.DrawLine(pen, 13, 8, 13, 11);
                }
                Box(g, Blue, Color.LightBlue, 6, 1, 4, 4);
                Box(g, Outline, Color.White, 1, 10, 4, 4);
                Box(g, Outline, Color.White, 11, 10, 4, 4);
            }) },
            { "diagnostics", Draw(16, g =>
            {
                using (var lens = new SolidBrush(Color.FromArgb(221, 242, 253)))
                    g.FillEllipse(lens, 2, 2, 9, 9);
                using (var pen = new Pen(Blue, 1.4f))
                {
                    g.DrawEllipse(pen, 2, 2, 9, 9);
                    g.DrawLine(pen, 10, 10, 14, 14);
                }
            }) },
            { "split", SplitSmall }
        };

        internal static ImageList CreateNavigationList()
        {
            var list = new ImageList { ImageSize = new Size(16, 16), ColorDepth = ColorDepth.Depth32Bit };
            foreach (var pair in Navigation)
                list.Images.Add(pair.Key, pair.Value);
            return list;
        }

        private static readonly IDictionary<string, Action<Graphics>> CommandGlyphs = new Dictionary<string, Action<Graphics>>
        {
            { "back", g => Arrow(g, false) },
            { "forward", g => Arrow(g, true) },
            { "refresh", g =>
            {
                using (var pen = new Pen(Blue, 1.6f))
                {
                    g.DrawArc(pen, 3, 3, 10, 10, 45, 290);
                    g.DrawLines(pen, new[] { new Point(9, 6), new Point(13, 6), new Point(13, 2) });
                }
            } },
            { "add", g => Mark(g, Green, true) },
            { "remove", g => Mark(g, Color.Firebrick, false) },
            { "edit", g =>
            {
                using (var pen = new Pen(Blue, 3f))
                    g.DrawLine(pen, 4, 12, 12, 4);
                using (var pen = new Pen(Outline))
                    g.DrawLine(pen, 2, 14, 5, 13);
            } },
            { "toggle", g =>
            {
                Box(g, Green, Color.Honeydew, 2, 5, 11, 6);
                using (var brush = new SolidBrush(Green))
                    g.FillEllipse(brush, 8, 6, 4, 4);
            } },
            { "copy", g =>
            {
                Document(g, 2, 2, Blue);
                Document(g, 5, 4, Outline);
            } },
            { "backup", g => Archive(g, false) },
            { "restore", g => Archive(g, true) },
            { "disconnect", g =>
            {
                Box(g, Outline, Color.FromArgb(223, 232, 240), 2, 1, 7, 12);
                using (var pen = new Pen(Color.Firebrick, 1.5f))
                {
                    g.DrawLine(pen, 7, 8, 14, 14);
                    g.DrawLine(pen, 7, 14, 14, 8);
                }
            } }
        };
        internal static readonly string[] CommandKeys =
        {
            "split", "server", "folder", "zone", "scopes", "records", "policies", "networks", "diagnostics",
            "back", "forward", "refresh", "add", "remove", "edit", "toggle", "copy", "backup", "restore", "disconnect"
        };
        private static readonly IDictionary<string, Bitmap> CommandImages = CreateCommandImages();

        private static IDictionary<string, Bitmap> CreateCommandImages()
        {
            var images = new Dictionary<string, Bitmap>(Navigation);
            foreach (var pair in CommandGlyphs)
                images.Add(pair.Key, Draw(16, pair.Value));
            return images;
        }

        internal static Bitmap CommandImage(string key)
        {
            return CommandImages[key];
        }

        internal static Bitmap LargeCommandImage(string key)
        {
            if (key == "split")
                return SplitLarge;
            Action<Graphics> paint;
            return CommandGlyphs.TryGetValue(key, out paint) ? Draw(32, paint) : new Bitmap(CommandImage(key), 32, 32);
        }

        private static void Arrow(Graphics graphics, bool right)
        {
            using (var pen = new Pen(Blue, 1.6f))
            {
                int tip = right ? 13 : 3;
                graphics.DrawLine(pen, 3, 8, 13, 8);
                graphics.DrawLines(pen, new[] { new Point(8, 3), new Point(tip, 8), new Point(8, 13) });
            }
        }

        private static void Mark(Graphics graphics, Color color, bool plus)
        {
            using (var pen = new Pen(color, 1.6f))
            {
                graphics.DrawEllipse(pen, 2, 2, 12, 12);
                graphics.DrawLine(pen, 5, 8, 11, 8);
                if (plus)
                    graphics.DrawLine(pen, 8, 5, 8, 11);
            }
        }

        private static void Archive(Graphics graphics, bool restore)
        {
            Box(graphics, Outline, Color.FromArgb(223, 232, 240), 2, 10, 12, 4);
            using (var pen = new Pen(Blue, 1.5f))
            {
                int tip = restore ? 2 : 9;
                int shoulder = restore ? 5 : 6;
                graphics.DrawLine(pen, 8, 2, 8, 9);
                graphics.DrawLines(pen, new[] { new Point(5, shoulder), new Point(8, tip), new Point(11, shoulder) });
            }
        }

        private static readonly IDictionary<string, Icon> DialogIcons = CreateDialogIcons();

        internal static Icon DialogIcon(string purpose)
        {
            return DialogIcons[purpose];
        }

        private static IDictionary<string, Icon> CreateDialogIcons()
        {
            var icons = new Dictionary<string, Icon>();
            foreach (var pair in Navigation)
            {
                IntPtr handle = pair.Value.GetHicon();
                try
                {
                    using (var borrowed = Icon.FromHandle(handle))
                        icons.Add(pair.Key, (Icon)borrowed.Clone());
                }
                finally
                {
                    DestroyIcon(handle);
                }
            }
            return icons;
        }

        [DllImport("user32.dll")]
        private static extern bool DestroyIcon(IntPtr icon);

        private static Bitmap LoadSplitIcon(string name)
        {
            using (var stream = typeof(DnsIcons).Assembly.GetManifestResourceStream(name))
            using (var image = new Bitmap(stream))
                return new Bitmap(image);
        }

        private static Bitmap Draw(int size, System.Action<Graphics> paint)
        {
            var image = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
            using (var graphics = Graphics.FromImage(image))
            {
                graphics.SmoothingMode = SmoothingMode.AntiAlias;
                graphics.ScaleTransform(size / 16f, size / 16f);
                paint(graphics);
            }
            return image;
        }

        private static void Document(Graphics graphics, int x, int y, Color color)
        {
            Box(graphics, color, Color.White, x, y, 8, 10);
            using (var pen = new Pen(color))
            {
                graphics.DrawLine(pen, x + 2, y + 3, x + 6, y + 3);
                graphics.DrawLine(pen, x + 2, y + 5, x + 6, y + 5);
                graphics.DrawLine(pen, x + 2, y + 7, x + 5, y + 7);
            }
        }

        private static void Box(Graphics graphics, Color edge, Color fill, int x, int y, int width, int height)
        {
            using (var brush = new SolidBrush(fill))
            using (var pen = new Pen(edge))
            {
                graphics.FillRectangle(brush, x, y, width, height);
                graphics.DrawRectangle(pen, x, y, width, height);
            }
        }
    }
}
