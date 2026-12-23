using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Platform.Windows;
using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.Graphics;

namespace Coval.App;

public sealed class MainHubWindow : Window
{
    private readonly Frame _contentFrame = new();
    private readonly NavigationView _navView;
    private readonly DeviceIdentity _identity;
    private readonly TrustStore _trustStore = new();
    private readonly PeerSessionManager _sessionMgr;
    private readonly Phase2SynergyHub _synergyHub;
    private readonly LanHubEngine _lanEngine;

    private string _backdropMode;
    private ElementTheme _themeMode;
    private string _currentPageTag;
    private bool _isInitialized;
    private bool _isNarrowLayout;
    private ContentDialog? _activeAddDeviceDialog;

    public MainHubWindow()
    {
        Title = "Coval";
        AppSettings saved = AppLocalState.LoadSettings();
        _backdropMode = saved.BackdropMode;
        _themeMode = saved.ThemeMode;
        _currentPageTag = saved.LastPageTag;
        ApplyBackdrop(_backdropMode);

        AppWindow.Resize(new SizeInt32(Math.Max(680, saved.WindowWidth), Math.Max(520, saved.WindowHeight)));
        _isNarrowLayout = Math.Max(680, saved.WindowWidth) < 920;
        if (saved.WindowX > -10000 && saved.WindowY > -10000)
        {
            AppWindow.Move(new PointInt32(saved.WindowX, saved.WindowY));
        }

        string iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "coval.ico");
        if (File.Exists(iconPath)) AppWindow.SetIcon(iconPath);
        AppWindow.TitleBar.ExtendsContentIntoTitleBar = true;
        AppWindow.TitleBar.ButtonBackgroundColor = Microsoft.UI.Colors.Transparent;
        AppWindow.TitleBar.ButtonInactiveBackgroundColor = Microsoft.UI.Colors.Transparent;

        _identity = AppLocalState.LoadOrCreatePersistentIdentity();
        AppLocalState.LoadTrustStore(_trustStore);
        _sessionMgr = new PeerSessionManager(_identity, _trustStore, Environment.MachineName, powerScore: 100);
        _synergyHub = new Phase2SynergyHub();
        _synergyHub.AttachUiDispatcher(DispatcherQueue);
        _synergyHub.StateChanged += () => DispatcherQueue.TryEnqueue(() => { if (_currentPageTag == "features") RenderFeaturesView(); });
        _lanEngine = new LanHubEngine(_identity, _trustStore, _sessionMgr, _synergyHub);
        _lanEngine.StateChanged += () => DispatcherQueue.TryEnqueue(RenderCurrentPage);
        _lanEngine.SasVerificationRequested += (peerId, peerName, sasCode) =>
            DispatcherQueue.TryEnqueue(() => ShowSasVerificationDialogAsync(peerId, peerName, sasCode));

        _navView = new NavigationView
        {
            PaneHeader = AppLocalState.CreateSidebarBrandHeader(),
            OpenPaneLength = 220,
            CompactPaneLength = 52,
            ExpandedModeThresholdWidth = 800,
            CompactModeThresholdWidth = 520,
            IsPaneOpen = saved.IsPaneOpen,
            IsPaneToggleButtonVisible = true,
            IsBackButtonVisible = NavigationViewBackButtonVisible.Collapsed,
            IsSettingsVisible = true,
            PaneDisplayMode = NavigationViewPaneDisplayMode.Auto,
            RequestedTheme = _themeMode,
            Content = _contentFrame
        };

        var devicesItem = new NavigationViewItem { Content = "我的设备", Tag = "devices", Icon = new SymbolIcon(Symbol.CellPhone) };
        var featuresItem = new NavigationViewItem { Content = "协同功能", Tag = "features", Icon = new SymbolIcon(Symbol.AllApps) };
        _navView.MenuItems.Add(devicesItem);
        _navView.MenuItems.Add(featuresItem);
        _navView.SelectedItem = _currentPageTag switch
        {
            "features" => featuresItem,
            "settings" => _navView.SettingsItem,
            _ => devicesItem
        };
        _navView.SelectionChanged += OnNavSelectionChanged;
        _navView.PaneOpened += (_, _) => PersistCurrentSettings();
        _navView.PaneClosed += (_, _) => PersistCurrentSettings();
        Content = _navView;
        ApplyTheme(_themeMode);

        AppWindow.Changed += (_, args) =>
        {
            if (args.DidSizeChange && _isInitialized)
            {
                SizeInt32 sz = AppWindow.Size;
                if (sz.Width > 0 && sz.Height > 0 && (sz.Width < 680 || sz.Height < 520))
                {
                    AppWindow.Resize(new SizeInt32(Math.Max(680, sz.Width), Math.Max(520, sz.Height)));
                    return;
                }
                bool narrowNow = sz.Width < 920;
                if (narrowNow != _isNarrowLayout)
                {
                    _isNarrowLayout = narrowNow;
                    if (_currentPageTag == "devices") DispatcherQueue.TryEnqueue(RenderDevicesView);
                }
            }
            if (args.DidPositionChange || args.DidSizeChange) PersistCurrentSettings();
        };
        AppWindow.Closing += (sender, closingArgs) =>
        {
            PersistCurrentSettings();
            closingArgs.Cancel = true;
            sender.Hide();
        };

        _lanEngine.Start();
        RenderCurrentPage();
        _isInitialized = true;
    }

    private void PersistCurrentSettings()
    {
        if (!_isInitialized) return;
        try
        {
            PointInt32 pos = AppWindow.Position;
            SizeInt32 size = AppWindow.Size;
            if (size.Width < 500 || size.Height < 400 || pos.X < -8000 || pos.Y < -8000) return;
            AppLocalState.SaveSettings(new AppSettings(
                _backdropMode,
                _themeMode,
                pos.X,
                pos.Y,
                size.Width,
                size.Height,
                _navView.IsPaneOpen,
                _currentPageTag));
        }
        catch { }
    }

    private void ApplyBackdrop(string mode) => SystemBackdrop = mode switch
    {
        "mica_alt" => new MicaBackdrop { Kind = MicaKind.BaseAlt },
        "acrylic" => new DesktopAcrylicBackdrop(),
        _ => new MicaBackdrop { Kind = MicaKind.Base }
    };

    private void ApplyTheme(ElementTheme theme)
    {
        if (_navView is not null) _navView.RequestedTheme = theme;
        AppWindow.TitleBar.ButtonForegroundColor = theme switch
        {
            ElementTheme.Light => Microsoft.UI.Colors.Black,
            ElementTheme.Dark => Microsoft.UI.Colors.White,
            _ => null
        };
    }

    private async void ShowSasVerificationDialogAsync(string peerId, string peerName, string sasCode)
    {
        try
        {
            if (_navView.XamlRoot is null) return;
            if (_activeAddDeviceDialog is not null)
            {
                _activeAddDeviceDialog.Hide();
                _activeAddDeviceDialog = null;
                await Task.Delay(80);
            }
            string formatted = sasCode.Length == 6 ? $"{sasCode[..3]} {sasCode[3..]}" : sasCode;
            var dialog = new ContentDialog
            {
                Title = "配对新设备",
                Content = $"请确认「{peerName}」上显示的 6 位安全码一致：\n\n{formatted}",
                PrimaryButtonText = "确认信任",
                CloseButtonText = "取消",
                DefaultButton = ContentDialogButton.Primary,
                XamlRoot = _navView.XamlRoot
            };
            ContentDialogResult result = await dialog.ShowAsync();
            if (result == ContentDialogResult.Primary)
            {
                _trustStore.Trust(peerId, peerName, MonotonicClock.NowMs());
                AppLocalState.SaveTrustStore(_trustStore);
                _lanEngine.MarkTrustedPeerConnected(peerId, peerName);
            }
        }
        catch { }
    }

    private void OnNavSelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        _currentPageTag = args.IsSettingsSelected
            ? "settings"
            : (args.SelectedItem as NavigationViewItem)?.Tag as string ?? "devices";
        PersistCurrentSettings();
        RenderCurrentPage();
    }

    private void RenderCurrentPage()
    {
        switch (_currentPageTag)
        {
            case "features": RenderFeaturesView(); break;
            case "settings": RenderSettingsView(); break;
            default: RenderDevicesView(); break;
        }
    }

    private void RenderDevicesView()
    {
        StackPanel root = AppLocalState.CreatePageContainer("我的设备");
        var leftCol = new StackPanel { Spacing = 16 };
        IReadOnlyList<TrustedPeerRecord> trusted = _trustStore.ListTrusted();
        if (trusted.Count > 0)
        {
            foreach (TrustedPeerRecord peer in trusted)
            {
                bool isConnected = _lanEngine.IsPeerConnected(peer.DeviceId);
                leftCol.Children.Add(AppLocalState.BuildPairedDeviceCard(peer, isConnected, () =>
                {
                    _trustStore.Unpair(peer.DeviceId);
                    AppLocalState.SaveTrustStore(_trustStore);
                    _lanEngine.OnPeerRevoked(peer.DeviceId, peer.DisplayName);
                }));
            }
        }
        else
        {
            leftCol.Children.Add(AppLocalState.CreateFluentCard("暂未配对设备", "在手机端打开 Coval 并保持同一 Wi-Fi，即可发起配对。"));
        }

        var rightCol = new StackPanel { Spacing = 16 };
        var hostPanel = new StackPanel { Spacing = 10 };
        hostPanel.Children.Add(new TextBlock { Text = "本机状态", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        hostPanel.Children.Add(new TextBlock { Text = Environment.MachineName, FontSize = 15, Opacity = 0.9 });
        hostPanel.Children.Add(new TextBlock { Text = _lanEngine.StatusBanner, TextWrapping = TextWrapping.Wrap, Opacity = 0.75 });
        var btnRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        var addDeviceBtn = AppLocalState.CreatePrimaryButton("添加设备");
        addDeviceBtn.Click += (_, _) => ShowAddDeviceDialogAsync();
        var refreshBtn = new Button { Content = "刷新地址", CornerRadius = new CornerRadius(6) };
        refreshBtn.Click += (_, _) => _lanEngine.RefreshLocalAddress();
        btnRow.Children.Add(addDeviceBtn);
        btnRow.Children.Add(refreshBtn);
        hostPanel.Children.Add(btnRow);
        rightCol.Children.Add(AppLocalState.WrapFluentCard(hostPanel));

        root.Children.Add(AppLocalState.BuildResponsiveTwoColumn(leftCol, rightCol, _isNarrowLayout));
        _contentFrame.Content = new ScrollViewer { Content = root };
    }

    private async void ShowAddDeviceDialogAsync()
    {
        if (_navView.XamlRoot is null) return;
        _lanEngine.SetStrangerDiscoveryActive(true);
        var nearbyBox = new StackPanel { Spacing = 8 };
        var manualBox = new TextBox { PlaceholderText = "或手动输入局域网地址（如 10.165.29.80）" };
        var dialog = new ContentDialog
        {
            Title = "添加设备",
            PrimaryButtonText = "手动连接",
            CloseButtonText = "关闭",
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = _navView.XamlRoot
        };

        void RefreshNearbyList()
        {
            nearbyBox.Children.Clear();
            List<LiveDiscoveredPeer> nearby = _lanEngine.SnapshotUntrustedNearby();
            if (nearby.Count == 0)
            {
                nearbyBox.Children.Add(new TextBlock { Text = "正在搜索同一 Wi-Fi 下的附近设备...", Opacity = 0.72 });
                return;
            }
            foreach (LiveDiscoveredPeer peer in nearby)
            {
                var row = new Grid { ColumnSpacing = 12 };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                var info = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center };
                info.Children.Add(new TextBlock { Text = peer.DeviceName, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
                info.Children.Add(new TextBlock
                {
                    Text = peer.Platform == "windows" ? $"Windows 电脑 · {peer.IpAddress}" : $"Android 设备 · {peer.IpAddress}",
                    FontSize = 12,
                    Opacity = 0.7
                });
                var pairBtn = AppLocalState.CreatePrimaryButton("配对");
                pairBtn.Click += (_, _) =>
                {
                    dialog.Hide();
                    _ = _lanEngine.DialPeerAsync(peer.IpAddress, peer.ControlPort);
                };
                Grid.SetColumn(info, 0);
                Grid.SetColumn(pairBtn, 1);
                row.Children.Add(info);
                row.Children.Add(pairBtn);
                nearbyBox.Children.Add(new Border
                {
                    CornerRadius = new CornerRadius(10),
                    BorderThickness = new Thickness(1),
                    BorderBrush = (Brush)Application.Current.Resources["CardStrokeColorDefaultBrush"],
                    Background = (Brush)Application.Current.Resources["CardBackgroundFillColorDefaultBrush"],
                    Padding = new Thickness(12, 10, 12, 10),
                    Child = row
                });
            }
        }

        Action onNearby = () => DispatcherQueue.TryEnqueue(RefreshNearbyList);
        _lanEngine.NearbyPeersChanged += onNearby;
        RefreshNearbyList();

        var nearbyFrame = new Border
        {
            CornerRadius = new CornerRadius(12),
            BorderThickness = new Thickness(1),
            BorderBrush = (Brush)Application.Current.Resources["ControlStrokeColorDefaultBrush"],
            Background = (Brush)Application.Current.Resources["LayerFillColorDefaultBrush"],
            Padding = new Thickness(10),
            Child = nearbyBox
        };
        var body = new StackPanel { Spacing = 14, MinWidth = 360 };
        body.Children.Add(nearbyFrame);
        body.Children.Add(manualBox);
        dialog.Content = body;

        try
        {
            _activeAddDeviceDialog = dialog;
            ContentDialogResult res = await dialog.ShowAsync();
            if (res == ContentDialogResult.Primary && !string.IsNullOrWhiteSpace(manualBox.Text))
            {
                string[] parts = manualBox.Text.Trim().Split(':');
                string host = parts[0].Trim();
                int port = parts.Length > 1 && int.TryParse(parts[1].Trim(), out int p) ? p : LanHubEngine.DefaultControlPort;
                if (!string.IsNullOrEmpty(host))
                {
                    _ = _lanEngine.DialPeerAsync(host, port);
                }
            }
        }
        catch { }
        finally
        {
            if (ReferenceEquals(_activeAddDeviceDialog, dialog)) _activeAddDeviceDialog = null;
            _lanEngine.NearbyPeersChanged -= onNearby;
            _lanEngine.SetStrangerDiscoveryActive(false);
        }
    }

    private void RenderFeaturesView()
    {
        _contentFrame.Content = _synergyHub.BuildFeaturesView(_trustStore.ListTrusted(), _lanEngine.IsPeerConnected);
    }

    private void RenderSettingsView()
    {
        _contentFrame.Content = AppLocalState.BuildSettingsView(
            _backdropMode,
            _themeMode,
            key => { _backdropMode = key; ApplyBackdrop(key); PersistCurrentSettings(); RenderSettingsView(); },
            theme => { _themeMode = theme; ApplyTheme(theme); PersistCurrentSettings(); RenderSettingsView(); });
    }
}
