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
    private readonly WindowsQuickPairRuntime _quickPairRuntime;
    private readonly WindowsTrayHost _trayHost;
    private readonly TunableBackdropHost _backdropHost;

    private string _backdropMode;
    private float _tintOpacity;
    private float _luminosityOpacity;
    private ElementTheme _themeMode;
    private string _currentPageTag;
    private bool _isInitialized;
    private bool _isNarrowLayout;
    private bool _suppressThemeRebuild;
    private bool _isWindowVisible = true;
    private bool _pendingUiRefresh;
    private ContentDialog? _activeAddDeviceDialog;
    private string _lastDevicesSignature = string.Empty;
    private string _lastFeaturesSignature = string.Empty;

    public MainHubWindow()
    {
        Title = "Coval";
        AppSettings saved = AppLocalState.LoadSettings();
        _backdropMode = saved.BackdropMode;
        _tintOpacity = saved.TintOpacity;
        _luminosityOpacity = saved.LuminosityOpacity;
        _themeMode = saved.ThemeMode;
        _currentPageTag = saved.LastPageTag;
        _backdropHost = new TunableBackdropHost(this);

        int initW = Math.Max(680, saved.WindowWidth);
        AppWindow.Resize(new SizeInt32(initW, Math.Max(520, saved.WindowHeight)));
        _isNarrowLayout = (initW - (saved.IsPaneOpen ? 220 : 52)) < 820;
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
        _sessionMgr = new PeerSessionManager(_identity, _trustStore, Environment.MachineName, powerScore: 100, platform: UiLayoutHelpers.DetectLocalPlatform());
        _synergyHub = new Phase2SynergyHub(_identity, _trustStore);
        _synergyHub.AttachUiDispatcher(DispatcherQueue);
        _synergyHub.StateChanged += () => DispatcherQueue.TryEnqueue(RefreshFeaturesIfChanged);
        _lanEngine = new LanHubEngine(_identity, _trustStore, _sessionMgr, _synergyHub);
        _lanEngine.StateChanged += () => DispatcherQueue.TryEnqueue(RefreshCurrentPageIfChanged);
        _lanEngine.SasVerificationRequested += (peerId, peerName, sasCode) =>
            DispatcherQueue.TryEnqueue(() => ShowSasVerificationDialogAsync(peerId, peerName, sasCode));
        _quickPairRuntime = new WindowsQuickPairRuntime(_identity, _trustStore, (id, name) => _ = _lanEngine.ConnectTrustedPeerAsync(id, name), (id, name) => _lanEngine.OnPeerRevoked(id, name), payload => _ = _synergyHub.BroadcastControlToOnlinePeersAsync(WindowsDeviceKeyRotator.BuildIdentityRotateEnvelope(payload)));
        _quickPairRuntime.StateChanged += () => DispatcherQueue.TryEnqueue(() => { if (_isWindowVisible && _currentPageTag == "devices" && _activeAddDeviceDialog is null && !SynergyOverlaysHelper.IsOverlayOpen) RenderDevicesView(preserveScroll: true); });
        _quickPairRuntime.IncomingConsentRequested += prompt => DispatcherQueue.TryEnqueue(() => _ = QuickPairUiHelper.TryShowIncomingConsentDialogAsync(() => _isWindowVisible, () => _navView?.XamlRoot, _quickPairRuntime, prompt, (t, m) => _trayHost?.ShowBalloonNotification(t, m)));
        _trayHost = new WindowsTrayHost(
            onShow: () => DispatcherQueue.TryEnqueue(() => { _isWindowVisible = true; _lanEngine.WakeFromUserActivity(); AppWindow.Show(); Activate(); if (_contentFrame.Content is null) { _pendingUiRefresh = false; RenderCurrentPage(); } else if (_pendingUiRefresh) { _pendingUiRefresh = false; RefreshCurrentPageIfChanged(); } _ = QuickPairUiHelper.TryFlushPendingBackgroundPromptAsync(() => _isWindowVisible, () => _navView?.XamlRoot, _quickPairRuntime); }),
            onExit: () => DispatcherQueue.TryEnqueue(() =>
            {
                PersistCurrentSettings();
                _trayHost.Dispose();
                _backdropHost.Dispose();
                _quickPairRuntime.Dispose();
                _lanEngine.Dispose();
                _synergyHub.Dispose();
                Environment.Exit(0);
            }));
        ScreenCastConsentAndIndicator.SetTrayTooltipUpdater(tip => _trayHost.UpdateTooltip(tip));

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
            Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent),
            Content = _contentFrame
        };
        _contentFrame.Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent);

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
        _navView.PaneOpened += (_, _) => { UpdateResponsiveLayout(); PersistCurrentSettings(); };
        _navView.PaneClosed += (_, _) => { UpdateResponsiveLayout(); PersistCurrentSettings(); };
        _navView.ActualThemeChanged += (_, _) => { AppLocalState.CurrentEffectiveTheme = _navView.ActualTheme; _navView.PaneHeader = AppLocalState.CreateSidebarBrandHeader(); if (_isInitialized && _isWindowVisible && !_suppressThemeRebuild) RenderCurrentPage(preserveScroll: true); };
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
                UpdateResponsiveLayout();
            }
            if (args.DidPositionChange || args.DidSizeChange) PersistCurrentSettings();
        };
        Closed += (_, _) => _backdropHost.Dispose();
        AppWindow.Closing += (sender, closingArgs) => { PersistCurrentSettings(); _isWindowVisible = false; _pendingUiRefresh = true; _contentFrame.Content = null; _lastDevicesSignature = string.Empty; _lastFeaturesSignature = string.Empty; closingArgs.Cancel = true; sender.Hide(); };

        _lanEngine.Start();
        _quickPairRuntime.Start();
        RenderCurrentPage();
        _isInitialized = true;
    }

    private void UpdateResponsiveLayout()
    {
        if (!_isInitialized) return;
        int paneWidth = _navView.IsPaneOpen && _navView.DisplayMode == NavigationViewDisplayMode.Expanded ? 220 : 52;
        bool narrowNow = (AppWindow.Size.Width - paneWidth) < 820;
        if (narrowNow != _isNarrowLayout)
        {
            _isNarrowLayout = narrowNow;
            if (_currentPageTag == "devices") DispatcherQueue.TryEnqueue(() => RenderDevicesView(preserveScroll: true));
        }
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
                _currentPageTag,
                _tintOpacity,
                _luminosityOpacity));
        }
        catch { }
    }

    private void ApplyBackdrop(string mode)
    {
        try { _backdropHost.Apply(mode, _tintOpacity, _luminosityOpacity, _themeMode); } catch { }
    }

    private void ApplyTheme(ElementTheme theme)
    {
        _suppressThemeRebuild = true;
        try
        {
            if (_navView is not null) _navView.RequestedTheme = theme;
            AppLocalState.CurrentEffectiveTheme = theme == ElementTheme.Default ? (_navView?.ActualTheme ?? ElementTheme.Default) : theme;
            if (_navView is not null) _navView.PaneHeader = AppLocalState.CreateSidebarBrandHeader();
            ApplyBackdrop(_backdropMode);
            AppWindow.TitleBar.ButtonForegroundColor = theme switch
            {
                ElementTheme.Light => Microsoft.UI.Colors.Black,
                ElementTheme.Dark => Microsoft.UI.Colors.White,
                _ => null
            };
        }
        finally { _suppressThemeRebuild = false; }
    }

    private async void ShowSasVerificationDialogAsync(string peerId, string peerName, string sasCode)
    {
        try
        {
            string formatted = sasCode.Length == 6 ? $"{sasCode[..3]} {sasCode[3..]}" : sasCode;
            if (!_isWindowVisible)
            {
                _isWindowVisible = true; AppWindow.Show(); Activate();
                _trayHost?.ShowBalloonNotification("配对新设备", $"「{peerName}」请求配对，安全码：{formatted}");
                await Task.Delay(120);
            }
            if (_navView.XamlRoot is null) return;
            if (_activeAddDeviceDialog is ContentDialog openAddDialog)
            {
                var closedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                Windows.Foundation.TypedEventHandler<ContentDialog, ContentDialogClosedEventArgs>? onClosed = null;
                onClosed = (_, _) => { openAddDialog.Closed -= onClosed; closedTcs.TrySetResult(true); };
                openAddDialog.Closed += onClosed; openAddDialog.Hide(); _activeAddDeviceDialog = null;
                await Task.WhenAny(closedTcs.Task, Task.Delay(1000));
            }
            ContentDialogResult result = ContentDialogResult.None; bool dialogShown = false;
            for (int attempt = 0; attempt < 12; attempt++)
            {
                try
                {
                    var dialog = new ContentDialog { Title = "配对新设备", Content = $"请确认「{peerName}」上显示的 6 位安全码一致：\n\n{formatted}", PrimaryButtonText = "确认信任", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Primary, XamlRoot = _navView.XamlRoot };
                    result = await dialog.ShowAsync(); dialogShown = true; break;
                }
                catch { await Task.Delay(200); }
            }
            if (dialogShown && result == ContentDialogResult.Primary) await _lanEngine.ConfirmSasPairingAsync(peerId, peerName, sasCode);
            else if (dialogShown) await _lanEngine.RejectSasPairingAsync(peerId);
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

    private void RefreshCurrentPageIfChanged()
    {
        if (!_isWindowVisible) { _pendingUiRefresh = true; return; }
        if (_activeAddDeviceDialog is not null || SynergyOverlaysHelper.IsOverlayOpen) return;
        if (_currentPageTag == "features") { RefreshFeaturesIfChanged(); return; }
        if (_currentPageTag != "devices") return;
        string sig = string.Join("|", _trustStore.ListTrusted().Select(p => $"{p.DeviceId}:{_lanEngine.IsPeerConnected(p.DeviceId)}:{_synergyHub.GetMountPoint(p.DeviceId)}"));
        if (sig == _lastDevicesSignature) return;
        _lastDevicesSignature = sig;
        RenderDevicesView(preserveScroll: true);
    }

    private void RefreshFeaturesIfChanged()
    {
        if (!_isWindowVisible) { _pendingUiRefresh = true; return; }
        if (_currentPageTag != "features" || _activeAddDeviceDialog is not null || SynergyOverlaysHelper.IsOverlayOpen) return;
        string sig = SynergyHubViewBuilder.ComputeSignature(_synergyHub, _trustStore.ListTrusted(), _lanEngine.IsPeerConnected);
        if (sig == _lastFeaturesSignature) return;
        _lastFeaturesSignature = sig;
        RenderFeaturesView(preserveScroll: true);
    }

    private void RenderCurrentPage(bool preserveScroll = false)
    {
        _lastDevicesSignature = string.Empty;
        _lastFeaturesSignature = string.Empty;
        switch (_currentPageTag)
        {
            case "features": RenderFeaturesView(preserveScroll: preserveScroll); break;
            case "settings": RenderSettingsView(preserveScroll: preserveScroll); break;
            default: RenderDevicesView(preserveScroll: preserveScroll); break;
        }
    }

    private void SetContentPreservingScroll(ScrollViewer next, bool preserveScroll) { double offset = preserveScroll && _contentFrame.Content is ScrollViewer prev ? prev.VerticalOffset : 0; _contentFrame.Content = next; if (offset > 0) { RoutedEventHandler? onLoaded = null; onLoaded = (_, _) => { next.Loaded -= onLoaded; next.ChangeView(null, offset, null, disableAnimation: true); }; next.Loaded += onLoaded; } }

    private void RenderDevicesView(bool preserveScroll = false)
    {
        StackPanel root = AppLocalState.CreatePageContainer("我的设备");
        var leftCol = new StackPanel { Spacing = 16 };
        IReadOnlyList<TrustedPeerRecord> trusted = _trustStore.ListTrusted();
        if (trusted.Count > 0)
        {
            foreach (TrustedPeerRecord peer in trusted)
            {
                bool isConnected = _lanEngine.IsPeerConnected(peer.DeviceId);
                string? drive = _synergyHub.GetMountPoint(peer.DeviceId);
                string platform = _synergyHub.GetPeerPlatform(peer.DeviceId);
                leftCol.Children.Add(AppLocalState.BuildPairedDeviceCard(
                    peer,
                    platform,
                    isConnected,
                    drive,
                    drive is not null ? () => { try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe", $"{drive}\\") { UseShellExecute = true }); } catch { } } : null,
                    () => _ = _lanEngine.ConnectTrustedPeerAsync(peer.DeviceId, peer.DisplayName),
                    () => _ = _lanEngine.DisconnectPeerAsync(peer.DeviceId, peer.DisplayName),
                    () =>
                    {
                        _trustStore.Revoke(peer.DeviceId);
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
        hostPanel.Children.Add(new TextBlock { Text = "本机状态", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap });
        hostPanel.Children.Add(new TextBlock { Text = Environment.MachineName, FontSize = 15, TextWrapping = TextWrapping.Wrap });
        hostPanel.Children.Add(new TextBlock { Text = $"本机地址：{_lanEngine.LocalLanIp}", TextWrapping = TextWrapping.Wrap, Foreground = AppLocalState.SecondaryTextBrush() });
        var addDeviceBtn = AppLocalState.CreatePrimaryButton("添加设备");
        addDeviceBtn.Click += (_, _) => ShowAddDeviceDialogAsync();
        var refreshBtn = new Button { Content = "刷新地址", CornerRadius = new CornerRadius(6) };
        refreshBtn.Click += (_, _) => _lanEngine.RefreshLocalAddress();
        hostPanel.Children.Add(UiLayoutHelpers.CreateFlowGroup([addDeviceBtn, refreshBtn], maxPerRow: 2));
        rightCol.Children.Add(AppLocalState.WrapFluentCard(hostPanel));

        root.Children.Add(AppLocalState.BuildResponsiveTwoColumn(leftCol, rightCol, _isNarrowLayout));
        SetContentPreservingScroll(new ScrollViewer { Content = root }, preserveScroll);
    }

    private async void ShowAddDeviceDialogAsync()
    {
        if (_navView.XamlRoot is null) return;
        _lanEngine.SetStrangerDiscoveryActive(true);
        var nearbyBox = new StackPanel { Spacing = 8 };
        var manualBox = new TextBox { PlaceholderText = "或手动输入局域网地址（如 192.168.1.100）" };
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
                nearbyBox.Children.Add(new TextBlock { Text = "正在搜索同一 Wi-Fi 下的附近设备...", Foreground = AppLocalState.SecondaryTextBrush() });
                return;
            }
            foreach (LiveDiscoveredPeer peer in nearby)
            {
                var row = new Grid { ColumnSpacing = 12 };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                var info = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center };
                info.Children.Add(new TextBlock
                {
                    Text = peer.DeviceName,
                    FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                    TextWrapping = TextWrapping.Wrap,
                    TextTrimming = TextTrimming.CharacterEllipsis,
                    MaxLines = 2
                });
                info.Children.Add(new TextBlock
                {
                    Text = peer.Platform == "windows" ? $"Windows 电脑 · {peer.IpAddress}" : $"Android 设备 · {peer.IpAddress}",
                    FontSize = 12,
                    Foreground = AppLocalState.SecondaryTextBrush(),
                    TextWrapping = TextWrapping.Wrap
                });
                var pairBtn = AppLocalState.CreatePrimaryButton("配对");
                pairBtn.Click += (_, _) =>
                {
                    dialog.Hide();
                    _ = _lanEngine.DialPeerAsync(peer.IpAddress, peer.ControlPort, allowRevokedForPairing: true);
                };
                Grid.SetColumn(info, 0);
                Grid.SetColumn(pairBtn, 1);
                row.Children.Add(info);
                row.Children.Add(pairBtn);
                nearbyBox.Children.Add(new Border
                {
                    CornerRadius = new CornerRadius(10),
                    BorderThickness = new Thickness(1),
                    BorderBrush = AppLocalState.CardBorderBrush(),
                    Background = AppLocalState.CardBackgroundBrush(),
                    Padding = new Thickness(12, 10, 12, 10),
                    Child = row
                });
            }
        }

        Action onNearby = () => DispatcherQueue.TryEnqueue(RefreshNearbyList);
        _lanEngine.NearbyPeersChanged += onNearby;
        RefreshNearbyList();

        var nearbyFrame = new Border { CornerRadius = new CornerRadius(12), BorderThickness = new Thickness(1), BorderBrush = AppLocalState.TryThemeBrush("ControlStrokeColorDefaultBrush"), Background = AppLocalState.TryThemeBrush("LayerFillColorDefaultBrush"), Padding = new Thickness(10), Child = nearbyBox };
        var sameAccountHost = new StackPanel { Spacing = 8 };
        void RefreshSameAccountList() { sameAccountHost.Children.Clear(); QuickPairUiHelper.AppendSameAccountDevicesSection(sameAccountHost, _quickPairRuntime, () => _navView.XamlRoot); }
        Action onQuickPairChanged = () => DispatcherQueue.TryEnqueue(RefreshSameAccountList);
        _quickPairRuntime.StateChanged += onQuickPairChanged; RefreshSameAccountList();

        var body = new StackPanel { Spacing = 14, MinWidth = 380 };
        body.Children.Add(nearbyFrame); body.Children.Add(manualBox); body.Children.Add(sameAccountHost);
        dialog.Content = new ScrollViewer { Content = body, MaxHeight = 520 };

        try
        {
            _activeAddDeviceDialog = dialog;
            ContentDialogResult res = await dialog.ShowAsync();
            if (res == ContentDialogResult.Primary && !string.IsNullOrWhiteSpace(manualBox.Text))
            {
                string[] parts = manualBox.Text.Trim().Split(':');
                string host = parts[0].Trim();
                int port = parts.Length > 1 && int.TryParse(parts[1].Trim(), out int p) ? p : LanHubEngine.DefaultControlPort;
                if (!string.IsNullOrEmpty(host)) _ = _lanEngine.DialPeerAsync(host, port, allowRevokedForPairing: true);
            }
        }
        catch { }
        finally
        {
            if (ReferenceEquals(_activeAddDeviceDialog, dialog)) _activeAddDeviceDialog = null;
            _lanEngine.NearbyPeersChanged -= onNearby; _quickPairRuntime.StateChanged -= onQuickPairChanged;
            _lanEngine.SetStrangerDiscoveryActive(false);
        }
    }

    private void RenderFeaturesView(bool preserveScroll = false) => SetContentPreservingScroll(_synergyHub.BuildFeaturesView(_trustStore.ListTrusted(), _lanEngine.IsPeerConnected), preserveScroll);

    private void RenderSettingsView(bool preserveScroll = false) => SetContentPreservingScroll(AppLocalState.BuildSettingsView(_backdropMode, _tintOpacity, _luminosityOpacity, _themeMode, key => { _backdropMode = key; ApplyBackdrop(key); PersistCurrentSettings(); RenderSettingsView(preserveScroll: true); }, (t, l) => { _tintOpacity = t; _luminosityOpacity = l; ApplyBackdrop(_backdropMode); PersistCurrentSettings(); }, theme => { _themeMode = theme; ApplyTheme(theme); PersistCurrentSettings(); RenderSettingsView(preserveScroll: true); }, _quickPairRuntime), preserveScroll);
}
