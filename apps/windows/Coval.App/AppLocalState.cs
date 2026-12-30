using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Coval.Core.Security;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Microsoft.UI.Xaml.Media.Imaging;

namespace Coval.App;

internal sealed record AppSettings(
    string BackdropMode,
    ElementTheme ThemeMode,
    int WindowX,
    int WindowY,
    int WindowWidth,
    int WindowHeight,
    bool IsPaneOpen,
    string LastPageTag,
    float TintOpacity = 0.25f,
    float LuminosityOpacity = 0.55f);

internal static class AppLocalState
{
    public static string GetDataDir()
    {
        string dir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Coval");
        Directory.CreateDirectory(dir);
        return dir;
    }

    public static AppSettings LoadSettings()
    {
        string path = Path.Combine(GetDataDir(), "settings.txt");
        string backdrop = "mica";
        ElementTheme theme = ElementTheme.Default;
        int winX = int.MinValue, winY = int.MinValue, winW = 1060, winH = 720;
        bool paneOpen = true;
        string lastPage = "devices";
        float tintOp = 0.25f, lumOp = 0.55f;
        if (!File.Exists(path))
        {
            return new AppSettings(backdrop, theme, winX, winY, winW, winH, paneOpen, lastPage, tintOp, lumOp);
        }

        foreach (string line in File.ReadAllLines(path))
        {
            int sep = line.IndexOf('=');
            if (sep <= 0) continue;
            string key = line[..sep].Trim();
            string val = line[(sep + 1)..].Trim();
            switch (key)
            {
                case "backdrop" when val is "mica" or "mica_alt" or "acrylic":
                    backdrop = val;
                    break;
                case "theme":
                    theme = val switch
                    {
                        "light" => ElementTheme.Light,
                        "dark" => ElementTheme.Dark,
                        _ => ElementTheme.Default
                    };
                    break;
                case "win_x" when int.TryParse(val, out int x): winX = x; break;
                case "win_y" when int.TryParse(val, out int y): winY = y; break;
                case "win_w" when int.TryParse(val, out int w) && w >= 640 && w <= 3840: winW = w; break;
                case "win_h" when int.TryParse(val, out int h) && h >= 480 && h <= 2160: winH = h; break;
                case "pane_open" when bool.TryParse(val, out bool po): paneOpen = po; break;
                case "last_page" when val is "devices" or "features" or "settings": lastPage = val; break;
                case "tint_opacity" when float.TryParse(val, System.Globalization.CultureInfo.InvariantCulture, out float t): tintOp = Math.Clamp(t, 0f, 1f); break;
                case "luminosity_opacity" when float.TryParse(val, System.Globalization.CultureInfo.InvariantCulture, out float l): lumOp = Math.Clamp(l, 0f, 1f); break;
            }
        }
        return new AppSettings(backdrop, theme, winX, winY, winW, winH, paneOpen, lastPage, tintOp, lumOp);
    }

    public static void SaveSettings(AppSettings s)
    {
        string path = Path.Combine(GetDataDir(), "settings.txt");
        string themeStr = s.ThemeMode switch { ElementTheme.Light => "light", ElementTheme.Dark => "dark", _ => "default" };
        List<string> lines =
        [
            $"backdrop={s.BackdropMode}", $"theme={themeStr}", $"win_w={s.WindowWidth}", $"win_h={s.WindowHeight}",
            $"pane_open={s.IsPaneOpen}", $"last_page={s.LastPageTag}",
            $"tint_opacity={s.TintOpacity.ToString("F2", System.Globalization.CultureInfo.InvariantCulture)}",
            $"luminosity_opacity={s.LuminosityOpacity.ToString("F2", System.Globalization.CultureInfo.InvariantCulture)}"
        ];
        if (s.WindowX > -10000 && s.WindowY > -10000) { lines.Add($"win_x={s.WindowX}"); lines.Add($"win_y={s.WindowY}"); }
        File.WriteAllLines(path, lines);
    }

    public static DeviceIdentity LoadOrCreatePersistentIdentity() =>
        AppIdentityStorage.LoadOrCreatePersistentIdentity(GetDataDir());

    public static TrustStore? ActiveTrustStore { get; private set; }

    public static void LoadTrustStore(TrustStore trustStore)
    {
        ActiveTrustStore = trustStore;
        AppIdentityStorage.LoadTrustStore(GetDataDir(), trustStore);
    }

    public static void SaveTrustStore(TrustStore trustStore) =>
        AppIdentityStorage.SaveTrustStore(GetDataDir(), trustStore);

    public static (string Ip, IPAddress? Broadcast) ResolvePhysicalLanIpv4()
    {
        string[] virtualHints =
        [
            "vEthernet", "WSL", "Hyper-V", "VMware", "VirtualBox",
            "Docker", "Tailscale", "ZeroTier", "TAP", "TUN", "Clash", "Mihomo", "Meta"
        ];
        string? fallbackIp = null;
        IPAddress? fallbackBcast = null;

        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up ||
                ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
            {
                continue;
            }
            string desc = $"{ni.Name} {ni.Description}";
            if (virtualHints.Any(h => desc.Contains(h, StringComparison.OrdinalIgnoreCase))) continue;

            IPInterfaceProperties props = ni.GetIPProperties();
            bool hasGateway = props.GatewayAddresses.Any(g =>
                g.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.Any.Equals(g.Address));

            foreach (UnicastIPAddressInformation ip in props.UnicastAddresses)
            {
                if (ip.Address.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(ip.Address)) continue;
                string ipStr = ip.Address.ToString();
                if (ipStr.StartsWith("169.254.", StringComparison.Ordinal)) continue;
                IPAddress? bcast = ComputeSubnetBroadcast(ip.Address, ip.IPv4Mask);
                if (hasGateway) return (ipStr, bcast);
                fallbackIp ??= ipStr;
                fallbackBcast ??= bcast;
            }
        }
        return (fallbackIp ?? "127.0.0.1", fallbackBcast);
    }

    private static IPAddress? ComputeSubnetBroadcast(IPAddress address, IPAddress? mask)
    {
        if (mask is null) return null;
        byte[] ipBytes = address.GetAddressBytes();
        byte[] maskBytes = mask.GetAddressBytes();
        if (ipBytes.Length != 4 || maskBytes.Length != 4) return null;
        byte[] bcast = new byte[4];
        for (int i = 0; i < 4; i++) bcast[i] = (byte)(ipBytes[i] | ~maskBytes[i]);
        return new IPAddress(bcast);
    }

    public static ElementTheme CurrentEffectiveTheme { get; set; } = ElementTheme.Default;

    private static bool TryFindBrushInDict(ResourceDictionary dict, string themeKey, string key, out Brush? brush)
    {
        if (dict.ThemeDictionaries.TryGetValue(themeKey, out object? tdObj) && tdObj is ResourceDictionary td && td.TryGetValue(key, out object? tv) && tv is Brush tb)
        {
            brush = tb;
            return true;
        }
        foreach (ResourceDictionary merged in dict.MergedDictionaries)
        {
            if (TryFindBrushInDict(merged, themeKey, key, out brush)) return true;
        }
        brush = null;
        return false;
    }

    private static bool IsHighContrastEnabled() { try { return new Windows.UI.ViewManagement.AccessibilitySettings().HighContrast; } catch { return false; } }

    public static Brush? TryThemeBrush(string key)
    {
        ResourceDictionary res = Application.Current.Resources;
        if (IsHighContrastEnabled() && TryFindBrushInDict(res, "HighContrast", key, out Brush? hc)) return hc;
        bool wantDark = CurrentEffectiveTheme == ElementTheme.Dark || (CurrentEffectiveTheme == ElementTheme.Default && Application.Current.RequestedTheme == ApplicationTheme.Dark);
        if (wantDark)
        {
            if (TryFindBrushInDict(res, "Dark", key, out Brush? dark)) return dark;
            if (TryFindBrushInDict(res, "Default", key, out Brush? def)) return def;
        }
        else if (TryFindBrushInDict(res, "Light", key, out Brush? light)) return light;
        bool appIsDark = Application.Current.RequestedTheme == ApplicationTheme.Dark;
        return wantDark == appIsDark && res.TryGetValue(key, out object? v) && v is Brush b ? b : null;
    }
    public static Brush? SecondaryTextBrush() => TryThemeBrush("TextFillColorSecondaryBrush");
    public static Brush? TertiaryTextBrush() => TryThemeBrush("TextFillColorTertiaryBrush") ?? SecondaryTextBrush();
    public static Brush? AccentTextBrush() => TryThemeBrush("AccentTextFillColorPrimaryBrush");
    public static Brush? CardBackgroundBrush() => TryThemeBrush("CardBackgroundFillColorDefaultBrush");
    public static Brush? CardBorderBrush() => TryThemeBrush("CardStrokeColorDefaultBrush");

    public static Button CreatePrimaryButton(string text)
    {
        var btn = new Button { Content = text };
        if (Application.Current.Resources.TryGetValue("AccentButtonStyle", out object? styleObj) && styleObj is Style style)
        {
            btn.Style = style;
        }
        return btn;
    }

    public static StackPanel CreatePageContainer(string title)
    {
        var panel = new StackPanel
        {
            Padding = new Thickness(28, 38, 28, 24),
            Spacing = 16,
            ChildrenTransitions = [new EntranceThemeTransition { FromVerticalOffset = 18 }]
        };
        panel.Children.Add(new TextBlock
        {
            Text = title,
            FontSize = 26,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap
        });
        return panel;
    }

    public static Border CreateFluentCard(string title, string subtitle)
    {
        var stack = new StackPanel { Spacing = 6 };
        stack.Children.Add(new TextBlock
        {
            Text = title,
            FontSize = 15,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap
        });
        stack.Children.Add(new TextBlock
        {
            Text = subtitle,
            TextWrapping = TextWrapping.Wrap,
            Foreground = SecondaryTextBrush()
        });
        return WrapFluentCard(stack);
    }

    public static StackPanel CreateSidebarBrandHeader()
    {
        var row = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 10,
            Padding = new Thickness(12, 10, 12, 10),
            VerticalAlignment = VerticalAlignment.Center
        };
        string pngPath = Path.Combine(AppContext.BaseDirectory, "Assets", "coval.png");
        if (File.Exists(pngPath))
        {
            row.Children.Add(new Image { Source = new BitmapImage(new Uri(pngPath)), Width = 28, Height = 28 });
        }
        var titles = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        titles.Children.Add(new TextBlock { Text = "Coval", FontSize = 15, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        titles.Children.Add(new TextBlock { Text = "多设备协同套件", FontSize = 11, Foreground = SecondaryTextBrush() });
        row.Children.Add(titles);
        return row;
    }

    public static Border CreateMetricTile(string label, string value)
    {
        var stack = new StackPanel { Spacing = 4 };
        stack.Children.Add(new TextBlock
        {
            Text = label,
            FontSize = 12,
            Foreground = SecondaryTextBrush(),
            TextWrapping = TextWrapping.Wrap
        });
        stack.Children.Add(new TextBlock
        {
            Text = value,
            FontSize = 14,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap
        });
        return new Border
        {
            CornerRadius = new CornerRadius(8),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(12, 10, 12, 10),
            MinWidth = 116,
            Background = TryThemeBrush("CardBackgroundFillColorSecondaryBrush") ?? CardBackgroundBrush(),
            BorderBrush = CardBorderBrush(),
            Child = stack
        };
    }

    public static Border WrapFluentCard(UIElement child) => new()
    {
        CornerRadius = new CornerRadius(12),
        BorderThickness = new Thickness(1),
        Padding = new Thickness(20, 18, 20, 18),
        Child = child,
        Background = CardBackgroundBrush(),
        BorderBrush = CardBorderBrush()
    };

    public static Border BuildPairedDeviceCard(TrustedPeerRecord peer, string peerPlatform, bool isConnected, string? mountPoint, Action? onOpenDrive, Action onConnect, Action onDisconnect, Action onRemove)
    {
        var cardStack = new StackPanel { Spacing = 14 };
        var header = new Grid { ColumnSpacing = 14 };
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var iconBadge = new Border
        {
            Width = 48,
            Height = 48,
            CornerRadius = new CornerRadius(12),
            VerticalAlignment = VerticalAlignment.Center,
            Background = isConnected
                ? (TryThemeBrush("SystemFillColorAttentionBackgroundBrush") ?? TryThemeBrush("ControlFillColorSecondaryBrush"))
                : TryThemeBrush("ControlFillColorSecondaryBrush"),
            Child = UiLayoutHelpers.CreateDeviceGlyphIcon(peerPlatform)
        };
        Grid.SetColumn(iconBadge, 0);
        header.Children.Add(iconBadge);

        var titleStack = new StackPanel { Spacing = 6, VerticalAlignment = VerticalAlignment.Center };
        titleStack.Children.Add(new TextBlock
        {
            Text = peer.DisplayName,
            FontSize = 18,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
            TextTrimming = TextTrimming.CharacterEllipsis,
            MaxLines = 2
        });
        string linkKind = WanAutoDialCoordinator.ResolveActiveLinkLabel(peer.DeviceId);
        string statusText = isConnected
            ? (mountPoint is not null ? $"● 已连接 · {linkKind} · {mountPoint}\\" : $"● 已连接 · {linkKind}")
            : "● 已配对";
        titleStack.Children.Add(new Border
        {
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(10, 3, 10, 3),
            HorizontalAlignment = HorizontalAlignment.Left,
            Background = isConnected
                ? (TryThemeBrush("SystemFillColorSuccessBackgroundBrush") ?? TryThemeBrush("ControlFillColorSecondaryBrush"))
                : TryThemeBrush("ControlFillColorSecondaryBrush"),
            Child = new TextBlock { Text = statusText, FontSize = 12, TextWrapping = TextWrapping.NoWrap }
        });
        Grid.SetColumn(titleStack, 1);
        header.Children.Add(titleStack);
        cardStack.Children.Add(header);

        var actions = new List<UIElement>();
        if (isConnected)
        {
            if (mountPoint is not null && onOpenDrive is not null)
            {
                Button openBtn = CreatePrimaryButton($"打开文件 ({mountPoint}\\)");
                openBtn.Click += (_, _) => onOpenDrive();
                actions.Add(openBtn);
            }
            var disconnectBtn = new Button { Content = "断开连接" };
            disconnectBtn.Click += (_, _) => onDisconnect();
            actions.Add(disconnectBtn);
        }
        else
        {
            Button connectBtn = CreatePrimaryButton("连接");
            connectBtn.Click += (_, _) => onConnect();
            actions.Add(connectBtn);
        }
        var removeBtn = new Button { Content = "取消配对" };
        removeBtn.Click += (_, _) => onRemove();
        actions.Add(removeBtn);
        cardStack.Children.Add(UiLayoutHelpers.CreateFlowGroup(actions, maxPerRow: 3));

        return WrapFluentCard(cardStack);
    }

    public static FrameworkElement BuildResponsiveTwoColumn(UIElement primary, UIElement secondary, bool singleColumn)
    {
        if (singleColumn)
        {
            var stack = new StackPanel { Spacing = 16 };
            stack.Children.Add(primary);
            stack.Children.Add(secondary);
            return stack;
        }
        var grid = new Grid { ColumnSpacing = 16, RowSpacing = 16 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.65, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 250 });
        Grid.SetColumn((FrameworkElement)primary, 0);
        Grid.SetColumn((FrameworkElement)secondary, 1);
        grid.Children.Add(primary);
        grid.Children.Add(secondary);
        return grid;
    }

    public static ScrollViewer BuildSettingsView(
        string backdropMode,
        float tintOpacity,
        float luminosityOpacity,
        ElementTheme themeMode,
        Action<string> onSelectBackdrop,
        Action<float, float> onBackdropOpacityChanged,
        Action<ElementTheme> onSelectTheme)
    {
        StackPanel root = CreatePageContainer("设置");
        root.Children.Add(UiLayoutHelpers.BuildAutoStartCard());
        var backdropPanel = new StackPanel { Spacing = 12 };
        backdropPanel.Children.Add(new TextBlock { Text = "窗口背景材质", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap });
        var backdropButtons = new List<UIElement>();
        foreach ((string key, string label) in new[] { ("mica", "云母"), ("mica_alt", "云母增强"), ("acrylic", "亚克力") })
        {
            Button btn = backdropMode == key ? CreatePrimaryButton(label) : new Button { Content = label };
            btn.Click += (_, _) => onSelectBackdrop(key);
            backdropButtons.Add(btn);
        }
        backdropPanel.Children.Add(UiLayoutHelpers.CreateFlowGroup(backdropButtons, maxPerRow: 3));
        backdropPanel.Children.Add(UiLayoutHelpers.BuildBackdropOpacityControls(tintOpacity, luminosityOpacity, onBackdropOpacityChanged));
        root.Children.Add(WrapFluentCard(backdropPanel));

        var themePanel = new StackPanel { Spacing = 12 };
        themePanel.Children.Add(new TextBlock { Text = "应用外观", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap });
        var themeButtons = new List<UIElement>();
        foreach ((ElementTheme theme, string label) in new[] { (ElementTheme.Default, "跟随系统"), (ElementTheme.Light, "浅色"), (ElementTheme.Dark, "深色") })
        {
            Button btn = themeMode == theme ? CreatePrimaryButton(label) : new Button { Content = label };
            btn.Click += (_, _) => onSelectTheme(theme);
            themeButtons.Add(btn);
        }
        themePanel.Children.Add(UiLayoutHelpers.CreateFlowGroup(themeButtons, maxPerRow: 3));
        root.Children.Add(WrapFluentCard(themePanel));
        root.Children.Add(EdgeSettingsStore.BuildEdgeSettingsCard());
        return new ScrollViewer { Content = root };
    }
}
