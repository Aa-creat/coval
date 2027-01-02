using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Coval.App;

/// <summary>
/// PublishTrimmed-safe responsive layout helpers using only built-in WinUI 3 panels
/// (avoids custom C# Panel subclasses whose IFrameworkElementOverrides CCW gets trimmed -> 0x80004002).
/// </summary>
internal static partial class UiLayoutHelpers
{
    public static string DetectLocalPlatform()
    {
        try
        {
            if (GetSystemPowerStatus(out SYSTEM_POWER_STATUS status))
            {
                // Bit 7 (128) = No system battery; 255 = Unknown
                if (status.BatteryFlag != 255 && (status.BatteryFlag & 128) == 0) return "laptop";
            }
        }
        catch { }
        return "windows";
    }

    public static FontIcon CreateDeviceGlyphIcon(string platform) => new()
    {
        Glyph = platform.ToLowerInvariant() switch
        {
            "tablet" => "\uE70A",  // Tablet
            "laptop" => "\uE7F8",  // Laptop
            "windows" => "\uE7F4", // Desktop monitor
            _ => "\uE8EA"          // Phone
        },
        FontSize = 20
    };

    public static StackPanel BuildBackdropOpacityControls(
        float tintOpacity,
        float luminosityOpacity,
        Action<float, float> onChanged)
    {
        var panel = new StackPanel { Spacing = 8 };
        var tintSlider = new Slider
        {
            Header = $"背景着色强度：{(int)Math.Round(tintOpacity * 100)}%",
            Minimum = 0, Maximum = 100, StepFrequency = 5,
            Value = Math.Round(tintOpacity * 100)
        };
        var lumSlider = new Slider
        {
            Header = $"透光磨砂强度：{(int)Math.Round(luminosityOpacity * 100)}%",
            Minimum = 0, Maximum = 100, StepFrequency = 5,
            Value = Math.Round(luminosityOpacity * 100)
        };
        tintSlider.ValueChanged += (_, e) =>
        {
            tintSlider.Header = $"背景着色强度：{(int)Math.Round(e.NewValue)}%";
            onChanged((float)(e.NewValue / 100.0), (float)(lumSlider.Value / 100.0));
        };
        lumSlider.ValueChanged += (_, e) =>
        {
            lumSlider.Header = $"透光磨砂强度：{(int)Math.Round(e.NewValue)}%";
            onChanged((float)(tintSlider.Value / 100.0), (float)(e.NewValue / 100.0));
        };
        panel.Children.Add(tintSlider);
        panel.Children.Add(lumSlider);
        return panel;
    }

    public static Border BuildAutoStartCard()
    {
        var panel = new StackPanel { Spacing = 8 };
        panel.Children.Add(new TextBlock { Text = "后台驻留与自启动", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap });
        panel.Children.Add(new TextBlock { Text = "关闭主窗口时自动隐藏到系统托盘保持后台连接与虚拟盘在线；右键托盘图标可彻底退出。", TextWrapping = TextWrapping.Wrap, Foreground = AppLocalState.SecondaryTextBrush() });
        var toggle = new ToggleSwitch
        {
            Header = "开机 / 登录 Windows 时自动启动（最小化到托盘）",
            IsOn = WindowsTrayHost.IsAutoStartEnabled(),
            OnContent = "已开启",
            OffContent = "已关闭"
        };
        toggle.Toggled += (_, _) => WindowsTrayHost.SetAutoStartEnabled(toggle.IsOn);
        panel.Children.Add(toggle);
        return AppLocalState.WrapFluentCard(panel);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_POWER_STATUS
    {
        public byte ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag;
        public uint BatteryLifeTime, BatteryFullLifeTime;
    }

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS lpSystemPowerStatus);
    public static StackPanel CreateFlowGroup(IEnumerable<UIElement> items, int maxPerRow = 3, double spacing = 10)
    {
        var outer = new StackPanel { Spacing = spacing };
        StackPanel? currentRow = null;
        int countInRow = 0;

        foreach (UIElement item in items)
        {
            if (currentRow is null || countInRow >= maxPerRow)
            {
                currentRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = spacing };
                outer.Children.Add(currentRow);
                countInRow = 0;
            }
            currentRow.Children.Add(item);
            countInRow++;
        }
        return outer;
    }

    public static int ComputeResponsiveColumns(double availableWidth, double minItemWidth, double spacing)
    {
        if (double.IsNaN(availableWidth) || double.IsInfinity(availableWidth) || availableWidth <= 0)
            return 1;
        double safeMin = Math.Max(48, minItemWidth);
        double safeSpacing = Math.Max(0, spacing);
        return Math.Max(1, (int)Math.Floor((availableWidth + safeSpacing) / (safeMin + safeSpacing)));
    }

    public static Grid CreateResponsiveTileGrid(
        IReadOnlyList<FrameworkElement> items,
        double minItemWidth = 176,
        double spacing = 12,
        double initialWidth = 0)
    {
        var grid = new Grid
        {
            ColumnSpacing = spacing,
            RowSpacing = spacing,
            HorizontalAlignment = HorizontalAlignment.Stretch
        };
        if (items.Count == 0) return grid;

        int lastColumns = -1;
        void Reflow(double width)
        {
            int cols = ComputeResponsiveColumns(width > 0 ? width : 760, minItemWidth, spacing);
            if (cols == lastColumns) return;
            lastColumns = cols;

            grid.Children.Clear();
            grid.ColumnDefinitions.Clear();
            grid.RowDefinitions.Clear();

            for (int c = 0; c < cols; c++)
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            int rows = (items.Count + cols - 1) / cols;
            for (int r = 0; r < rows; r++)
                grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            for (int i = 0; i < items.Count; i++)
            {
                FrameworkElement el = items[i];
                el.HorizontalAlignment = HorizontalAlignment.Stretch;
                Grid.SetRow(el, i / cols);
                Grid.SetColumn(el, i % cols);
                grid.Children.Add(el);
            }
        }

        Reflow(initialWidth);
        grid.SizeChanged += (_, e) =>
        {
            if (e.NewSize.Width > 0) Reflow(e.NewSize.Width);
        };
        return grid;
    }

    public static Dictionary<string, (string Host, int Port)> LoadPeerEndpoints()
    {
        var map = new Dictionary<string, (string Host, int Port)>(StringComparer.Ordinal);
        string path = Path.Combine(AppLocalState.GetDataDir(), "peer-endpoints.txt");
        if (!File.Exists(path)) return map;
        try
        {
            foreach (string line in File.ReadAllLines(path))
            {
                string[] parts = line.Split('|');
                if (parts.Length >= 2 && parts[0].Length == 64 && !string.IsNullOrWhiteSpace(parts[1]))
                {
                    int port = parts.Length >= 3 && int.TryParse(parts[2], out int p) && p is > 0 and <= 65535 ? p : LanHubEngine.DefaultControlPort;
                    map[parts[0]] = (parts[1].Trim(), port);
                }
            }
        }
        catch { }
        return map;
    }

    public static void SavePeerEndpoints(IReadOnlyDictionary<string, (string Host, int Port)> endpoints)
    {
        try
        {
            string path = Path.Combine(AppLocalState.GetDataDir(), "peer-endpoints.txt");
            File.WriteAllLines(path, endpoints.Select(kv => $"{kv.Key}|{kv.Value.Host}|{kv.Value.Port}"));
        }
        catch { }
    }

}
