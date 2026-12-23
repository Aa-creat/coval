using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using Coval.Capabilities;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Transport;
using Coval.Platform.Windows;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.ApplicationModel.DataTransfer;

namespace Coval.App;

internal sealed record ClipboardHistoryItem(string SourceName, string Preview, string FullText, string TimeText);

internal sealed class Phase2SynergyHub
{
    private readonly ConcurrentDictionary<string, LanTlsSessionTransport> _activeTransports = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, TaskCompletionSource<VfsListResultPayload>> _pendingVfs = new(StringComparer.Ordinal);
    private readonly List<ClipboardHistoryItem> _clipHistory = [];
    private readonly object _clipLock = new();
    private DispatcherQueue? _dispatcher;
    private string _lastAppliedClipHash = string.Empty;
    private long _lastAppliedClipMonoMs;
    private string? _selectedVfsPeerId;
    private string _currentVfsPath = "/";
    private string _vfsStatus = "选择已连接设备即可实时浏览其共享目录";
    private IReadOnlyList<VfsEntryDto> _currentVfsEntries = [];
    private bool _clipboardHooked;

    public event Action? StateChanged;

    public void AttachUiDispatcher(DispatcherQueue dispatcher)
    {
        _dispatcher = dispatcher;
        if (!_clipboardHooked)
        {
            _clipboardHooked = true;
            Clipboard.ContentChanged += OnLocalClipboardChanged;
        }
        SingleSyncRootManager.EnsureRootDirectory();
    }

    public void RegisterTransport(string peerId, string peerName, LanTlsSessionTransport transport)
    {
        _activeTransports[peerId] = transport;
        SingleSyncRootManager.EnsureDeviceVirtualFolder(peerName);
    }

    public void UnregisterTransport(string peerId, LanTlsSessionTransport transport)
    {
        _activeTransports.TryRemove(new KeyValuePair<string, LanTlsSessionTransport>(peerId, transport));
    }

    public async Task HandleIncomingControlAsync(string peerId, string peerName, LanTlsSessionTransport transport, ControlEnvelope env, CancellationToken ct)
    {
        switch (env.Type)
        {
            case "clipboard_push":
                HandleIncomingClipboard(peerName, env.Payload);
                break;
            case "vfs_list":
                await HandleIncomingVfsListAsync(transport, env, ct).ConfigureAwait(false);
                break;
            case "vfs_list_result":
                if (env.ReplyTo is not null && _pendingVfs.TryRemove(env.ReplyTo, out var tcs))
                {
                    VfsListResultPayload? res = env.Payload.Deserialize(Phase2JsonContext.Default.VfsListResultPayload);
                    if (res is not null) tcs.TrySetResult(res);
                }
                break;
        }
    }

    private void HandleIncomingClipboard(string peerName, JsonElement payload)
    {
        ClipboardPushPayload? msg = payload.Deserialize(Phase2JsonContext.Default.ClipboardPushPayload);
        if (msg is null || ClipboardGuard.ShouldBlockSensitive(msg.Text, msg.IsSensitive) || !ClipboardGuard.IsWithinInlineLimit(msg.Text))
        {
            return;
        }

        string hash = ClipboardGuard.ComputeSha256Hex(msg.Text);
        lock (_clipLock)
        {
            _lastAppliedClipHash = hash;
            _lastAppliedClipMonoMs = MonotonicClock.NowMs();
            AddHistoryLocked(string.IsNullOrWhiteSpace(msg.SourceDeviceName) ? peerName : msg.SourceDeviceName, msg.Text);
        }

        _dispatcher?.TryEnqueue(() =>
        {
            try
            {
                var pkg = new DataPackage();
                pkg.SetText(msg.Text);
                Clipboard.SetContent(pkg);
            }
            catch { }
            StateChanged?.Invoke();
        });
    }

    private async void OnLocalClipboardChanged(object? sender, object e)
    {
        try
        {
            DataPackageView view = Clipboard.GetContent();
            if (!view.Contains(StandardDataFormats.Text)) return;
            string text = await view.GetTextAsync();
            if (ClipboardGuard.ShouldBlockSensitive(text, platformMarkedSensitive: false) || !ClipboardGuard.IsWithinInlineLimit(text))
            {
                return;
            }

            string hash = ClipboardGuard.ComputeSha256Hex(text);
            long now = MonotonicClock.NowMs();
            lock (_clipLock)
            {
                if (hash == _lastAppliedClipHash && now - _lastAppliedClipMonoMs < 5_000) return;
                _lastAppliedClipHash = hash;
                _lastAppliedClipMonoMs = now;
                AddHistoryLocked(Environment.MachineName, text);
            }
            StateChanged?.Invoke();
            await BroadcastClipboardAsync(text, hash).ConfigureAwait(false);
        }
        catch { }
    }

    public async Task BroadcastClipboardAsync(string text, string? precomputedHash = null)
    {
        if (_activeTransports.IsEmpty) return;
        string hash = precomputedHash ?? ClipboardGuard.ComputeSha256Hex(text);
        var payload = new ClipboardPushPayload(text, hash, Environment.MachineName, false);
        JsonElement elem = JsonSerializer.SerializeToElement(payload, Phase2JsonContext.Default.ClipboardPushPayload);
        long now = MonotonicClock.NowMs();
        var env = new ControlEnvelope(5, $"clip-{now}-{Random.Shared.Next(1000, 9999)}", null, now, "clipboard_push", elem);

        foreach (LanTlsSessionTransport transport in _activeTransports.Values)
        {
            if (!transport.IsConnected) continue;
            try { await transport.SendControlAsync(env, CancellationToken.None).ConfigureAwait(false); } catch { }
        }
    }

    private async Task HandleIncomingVfsListAsync(LanTlsSessionTransport transport, ControlEnvelope reqEnv, CancellationToken ct)
    {
        VfsListRequestPayload? req = reqEnv.Payload.Deserialize(Phase2JsonContext.Default.VfsListRequestPayload);
        string safePath = ClipboardGuard.NormalizeSafePosixPath(req?.Path);
        VfsListResultPayload result = SingleSyncRootManager.ListLocalSharedFolder(safePath);
        JsonElement elem = JsonSerializer.SerializeToElement(result, Phase2JsonContext.Default.VfsListResultPayload);
        long now = MonotonicClock.NowMs();
        var resp = new ControlEnvelope(5, $"vfs-{now}-{Random.Shared.Next(1000, 9999)}", reqEnv.Id, now, "vfs_list_result", elem);
        await transport.SendControlAsync(resp, ct).ConfigureAwait(false);
    }

    public async Task BrowseRemoteVfsAsync(string peerId, string posixPath)
    {
        _selectedVfsPeerId = peerId;
        string safePath = ClipboardGuard.NormalizeSafePosixPath(posixPath);
        _currentVfsPath = safePath;
        if (!_activeTransports.TryGetValue(peerId, out LanTlsSessionTransport? transport) || !transport.IsConnected)
        {
            _vfsStatus = "该设备当前未在线";
            _currentVfsEntries = [];
            StateChanged?.Invoke();
            return;
        }

        _vfsStatus = $"正在加载 {safePath} ...";
        StateChanged?.Invoke();

        long now = MonotonicClock.NowMs();
        string reqId = $"vfsq-{now}-{Random.Shared.Next(1000, 9999)}";
        var tcs = new TaskCompletionSource<VfsListResultPayload>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pendingVfs[reqId] = tcs;
        try
        {
            JsonElement elem = JsonSerializer.SerializeToElement(new VfsListRequestPayload(safePath), Phase2JsonContext.Default.VfsListRequestPayload);
            var env = new ControlEnvelope(5, reqId, null, now, "vfs_list", elem);
            await transport.SendControlAsync(env, CancellationToken.None).ConfigureAwait(false);

            using var cts = new CancellationTokenSource(SingleSyncRootLayout.FetchDataProgressTimeoutMs);
            await using var reg = cts.Token.Register(() => tcs.TrySetCanceled());
            VfsListResultPayload res = await tcs.Task.ConfigureAwait(false);
            _currentVfsPath = res.Path;
            _currentVfsEntries = res.Entries;
            _vfsStatus = res.Ok ? $"{res.Path}（共 {res.Entries.Count} 项）" : $"读取失败：{res.Error}";
        }
        catch
        {
            _vfsStatus = "读取远端目录超时（8 秒）";
            _currentVfsEntries = [];
        }
        finally
        {
            _pendingVfs.TryRemove(reqId, out _);
            _dispatcher?.TryEnqueue(() => StateChanged?.Invoke());
        }
    }

    public ScrollViewer BuildFeaturesView(IReadOnlyList<TrustedPeerRecord> trustedPeers, Func<string, bool> isOnline)
    {
        StackPanel root = AppLocalState.CreatePageContainer("协同功能");

        // Card 1: Multi-device Clipboard
        var clipPanel = new StackPanel { Spacing = 10 };
        clipPanel.Children.Add(new TextBlock { Text = "多端实时剪贴板", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        clipPanel.Children.Add(new TextBlock { Text = "在本机复制文本会自动同步到所有在线设备；敏感私钥与受保护内容会自动拦截。", TextWrapping = TextWrapping.Wrap, Opacity = 0.78 });
        var sendRow = new Grid { ColumnSpacing = 10 };
        sendRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        sendRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var quickBox = new TextBox { PlaceholderText = "输入要立即推送到已连设备剪贴板的文本..." };
        Button sendBtn = AppLocalState.CreatePrimaryButton("发送到设备");
        sendBtn.Click += async (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(quickBox.Text)) return;
            string txt = quickBox.Text;
            quickBox.Text = string.Empty;
            lock (_clipLock) { AddHistoryLocked(Environment.MachineName, txt); }
            StateChanged?.Invoke();
            await BroadcastClipboardAsync(txt);
        };
        Grid.SetColumn(quickBox, 0); Grid.SetColumn(sendBtn, 1);
        sendRow.Children.Add(quickBox); sendRow.Children.Add(sendBtn);
        clipPanel.Children.Add(sendRow);

        List<ClipboardHistoryItem> items;
        lock (_clipLock) { items = [.. _clipHistory]; }
        if (items.Count == 0)
        {
            clipPanel.Children.Add(new TextBlock { Text = "暂无同步记录，复制任意文本即可体验跨设备同步。", Opacity = 0.68 });
        }
        else
        {
            foreach (ClipboardHistoryItem item in items.Take(5))
            {
                clipPanel.Children.Add(AppLocalState.CreateMetricTile($"{item.SourceName} · {item.TimeText}", item.Preview));
            }
        }
        root.Children.Add(AppLocalState.WrapFluentCard(clipPanel));

        // Card 2: Single SyncRoot & Remote VFS Browser
        var vfsPanel = new StackPanel { Spacing = 10 };
        vfsPanel.Children.Add(new TextBlock { Text = "设备文件云盘", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        vfsPanel.Children.Add(new TextBlock { Text = $"统一本地目录：{SingleSyncRootLayout.GetRootPath()}", Opacity = 0.78, TextWrapping = TextWrapping.Wrap });

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        var openRootBtn = new Button { Content = "打开 Coval 云盘目录" };
        openRootBtn.Click += (_, _) =>
        {
            string dir = SingleSyncRootManager.EnsureRootDirectory();
            try { Process.Start(new ProcessStartInfo("explorer.exe", dir) { UseShellExecute = true }); } catch { }
        };
        actions.Children.Add(openRootBtn);
        foreach (TrustedPeerRecord peer in trustedPeers)
        {
            if (!isOnline(peer.DeviceId)) continue;
            Button peerBtn = _selectedVfsPeerId == peer.DeviceId ? AppLocalState.CreatePrimaryButton($"浏览 {peer.DisplayName}") : new Button { Content = $"浏览 {peer.DisplayName}" };
            peerBtn.Click += (_, _) => _ = BrowseRemoteVfsAsync(peer.DeviceId, "/");
            actions.Children.Add(peerBtn);
        }
        vfsPanel.Children.Add(actions);
        vfsPanel.Children.Add(new TextBlock { Text = _vfsStatus, FontSize = 12, Opacity = 0.75 });

        if (_selectedVfsPeerId is not null && _currentVfsPath != "/")
        {
            var upBtn = new Button { Content = "⬆ 返回上级目录" };
            upBtn.Click += (_, _) => _ = BrowseRemoteVfsAsync(_selectedVfsPeerId, ClipboardGuard.NormalizeSafePosixPath(_currentVfsPath + "/.."));
            vfsPanel.Children.Add(upBtn);
        }

        foreach (VfsEntryDto entry in _currentVfsEntries.Take(24))
        {
            string label = entry.IsDirectory ? $"📁 {entry.Name}" : $"📄 {entry.Name} ({FormatSize(entry.SizeBytes)})";
            if (entry.IsDirectory && _selectedVfsPeerId is not null)
            {
                var dirBtn = new Button { Content = label, HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Left };
                string targetPath = entry.PosixPath;
                dirBtn.Click += (_, _) => _ = BrowseRemoteVfsAsync(_selectedVfsPeerId, targetPath);
                vfsPanel.Children.Add(dirBtn);
            }
            else
            {
                vfsPanel.Children.Add(new TextBlock { Text = label, Margin = new Thickness(6, 2, 0, 2), Opacity = 0.88 });
            }
        }
        root.Children.Add(AppLocalState.WrapFluentCard(vfsPanel));
        return new ScrollViewer { Content = root };
    }

    private void AddHistoryLocked(string sourceName, string text)
    {
        string preview = text.Replace("\r", " ").Replace("\n", " ").Trim();
        if (preview.Length > 120) preview = preview[..120] + "...";
        _clipHistory.Insert(0, new ClipboardHistoryItem(sourceName, preview, text, DateTime.Now.ToString("HH:mm:ss")));
        if (_clipHistory.Count > 20) _clipHistory.RemoveAt(_clipHistory.Count - 1);
    }

    private static string FormatSize(long bytes) =>
        bytes < 1024 ? $"{bytes} B" :
        bytes < 1024 * 1024 ? $"{bytes / 1024.0:F1} KB" :
        $"{bytes / (1024.0 * 1024.0):F1} MB";
}
