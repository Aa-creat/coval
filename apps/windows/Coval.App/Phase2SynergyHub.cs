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

internal sealed record DeviceClipboardState(string DeviceKey, string DeviceName, string Preview, string FullText, string TimeText, long CreatedAtMs);

internal sealed class Phase2SynergyHub : IDisposable
{
    private readonly ConcurrentDictionary<string, LanTlsSessionTransport> _activeTransports = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, TaskCompletionSource<VfsListResultPayload>> _pendingVfsList = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, TaskCompletionSource<VfsReadResultPayload>> _pendingVfsRead = new(StringComparer.Ordinal);
    private readonly List<DeviceClipboardState> _clipItems = [];
    private readonly object _clipLock = new();
    private readonly WindowsCloudSyncProvider _cloudSync;
    private DispatcherQueue? _dispatcher;
    private string _lastAppliedClipHash = string.Empty;
    private long _lastAppliedClipMonoMs;
    private bool _clipboardHooked;

    public event Action? StateChanged;

    public Phase2SynergyHub()
    {
        _cloudSync = new WindowsCloudSyncProvider(RequestRemoteVfsListAsync, RequestRemoteVfsReadAsync);
    }

    public void AttachUiDispatcher(DispatcherQueue dispatcher)
    {
        _dispatcher = dispatcher;
        if (!_clipboardHooked)
        {
            _clipboardHooked = true;
            Clipboard.ContentChanged += OnLocalClipboardChanged;
        }
        _cloudSync.Start();
    }

    public void RegisterTransport(string peerId, string peerName, LanTlsSessionTransport transport)
    {
        _activeTransports[peerId] = transport;
        _cloudSync.MountDeviceRoot(peerId, peerName);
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
                HandleIncomingClipboard(peerId, peerName, env.Payload);
                break;
            case "vfs_list":
                await HandleIncomingVfsListAsync(transport, env, ct).ConfigureAwait(false);
                break;
            case "vfs_list_result":
                if (env.ReplyTo is not null && _pendingVfsList.TryRemove(env.ReplyTo, out var listTcs))
                {
                    VfsListResultPayload? res = env.Payload.Deserialize(Phase2JsonContext.Default.VfsListResultPayload);
                    if (res is not null) listTcs.TrySetResult(res);
                }
                break;
            case "vfs_read":
                await HandleIncomingVfsReadAsync(transport, env, ct).ConfigureAwait(false);
                break;
            case "vfs_read_result":
                if (env.ReplyTo is not null && _pendingVfsRead.TryRemove(env.ReplyTo, out var readTcs))
                {
                    VfsReadResultPayload? res = env.Payload.Deserialize(Phase2JsonContext.Default.VfsReadResultPayload);
                    if (res is not null) readTcs.TrySetResult(res);
                }
                break;
            case "vfs_mutate":
                await HandleIncomingVfsMutateAsync(transport, env, ct).ConfigureAwait(false);
                break;
        }
    }

    private void HandleIncomingClipboard(string peerId, string peerName, JsonElement payload)
    {
        ClipboardPushPayload? msg = payload.Deserialize(Phase2JsonContext.Default.ClipboardPushPayload);
        if (msg is null || ClipboardGuard.ShouldBlockSensitive(msg.Text, msg.IsSensitive) || !ClipboardGuard.IsWithinInlineLimit(msg.Text))
        {
            return;
        }

        string normalized = msg.Text.Replace("\r\n", "\n");
        string hash = ClipboardGuard.ComputeSha256Hex(normalized);
        long now = MonotonicClock.NowMs();
        lock (_clipLock)
        {
            UpsertDedupClipboardLocked(hash, string.IsNullOrWhiteSpace(msg.SourceDeviceName) ? peerName : msg.SourceDeviceName, msg.Text);
            if (hash == _lastAppliedClipHash && now - _lastAppliedClipMonoMs < 15_000)
            {
                _dispatcher?.TryEnqueue(() => StateChanged?.Invoke());
                return;
            }
            _lastAppliedClipHash = hash;
            _lastAppliedClipMonoMs = now;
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

            string normalized = text.Replace("\r\n", "\n");
            string hash = ClipboardGuard.ComputeSha256Hex(normalized);
            long now = MonotonicClock.NowMs();
            lock (_clipLock)
            {
                if (hash == _lastAppliedClipHash && now - _lastAppliedClipMonoMs < 15_000)
                {
                    return;
                }
                _lastAppliedClipHash = hash;
                _lastAppliedClipMonoMs = now;
                UpsertDedupClipboardLocked(hash, Environment.MachineName, text);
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
        VfsListResultPayload result = SingleSyncRootManager.ListLocalRoot(safePath);
        JsonElement elem = JsonSerializer.SerializeToElement(result, Phase2JsonContext.Default.VfsListResultPayload);
        long now = MonotonicClock.NowMs();
        var resp = new ControlEnvelope(5, $"vfs-{now}-{Random.Shared.Next(1000, 9999)}", reqEnv.Id, now, "vfs_list_result", elem);
        await transport.SendControlAsync(resp, ct).ConfigureAwait(false);
    }

    private async Task HandleIncomingVfsReadAsync(LanTlsSessionTransport transport, ControlEnvelope reqEnv, CancellationToken ct)
    {
        VfsReadRequestPayload? req = reqEnv.Payload.Deserialize(Phase2JsonContext.Default.VfsReadRequestPayload);
        string safePath = ClipboardGuard.NormalizeSafePosixPath(req?.Path);
        VfsReadResultPayload result = SingleSyncRootManager.ReadLocalFileChunk(safePath, req?.Offset ?? 0, req?.Length ?? SingleSyncRootManager.MaxReadChunkBytes);
        JsonElement elem = JsonSerializer.SerializeToElement(result, Phase2JsonContext.Default.VfsReadResultPayload);
        long now = MonotonicClock.NowMs();
        var resp = new ControlEnvelope(5, $"vfr-{now}-{Random.Shared.Next(1000, 9999)}", reqEnv.Id, now, "vfs_read_result", elem);
        await transport.SendControlAsync(resp, ct).ConfigureAwait(false);
    }

    private async Task HandleIncomingVfsMutateAsync(LanTlsSessionTransport transport, ControlEnvelope reqEnv, CancellationToken ct)
    {
        VfsMutateRequestPayload? req = reqEnv.Payload.Deserialize(Phase2JsonContext.Default.VfsMutateRequestPayload);
        VfsMutateResultPayload result = req is null
            ? new VfsMutateResultPayload(false, "无效请求")
            : SingleSyncRootManager.MutateLocalPath(req);
        JsonElement elem = JsonSerializer.SerializeToElement(result, Phase2JsonContext.Default.VfsMutateResultPayload);
        long now = MonotonicClock.NowMs();
        var resp = new ControlEnvelope(5, $"vfm-{now}-{Random.Shared.Next(1000, 9999)}", reqEnv.Id, now, "vfs_mutate_result", elem);
        await transport.SendControlAsync(resp, ct).ConfigureAwait(false);
    }

    public async Task<VfsListResultPayload?> RequestRemoteVfsListAsync(string peerId, string posixPath)
    {
        if (!_activeTransports.TryGetValue(peerId, out LanTlsSessionTransport? transport) || !transport.IsConnected) return null;
        string safePath = ClipboardGuard.NormalizeSafePosixPath(posixPath);
        long now = MonotonicClock.NowMs();
        string reqId = $"vfsq-{now}-{Random.Shared.Next(1000, 9999)}";
        var tcs = new TaskCompletionSource<VfsListResultPayload>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pendingVfsList[reqId] = tcs;
        try
        {
            JsonElement elem = JsonSerializer.SerializeToElement(new VfsListRequestPayload(safePath), Phase2JsonContext.Default.VfsListRequestPayload);
            await transport.SendControlAsync(new ControlEnvelope(5, reqId, null, now, "vfs_list", elem), CancellationToken.None).ConfigureAwait(false);
            using var cts = new CancellationTokenSource(SingleSyncRootLayout.FetchDataProgressTimeoutMs);
            await using var reg = cts.Token.Register(() => tcs.TrySetCanceled());
            return await tcs.Task.ConfigureAwait(false);
        }
        catch { return null; }
        finally { _pendingVfsList.TryRemove(reqId, out _); }
    }

    public async Task<VfsReadResultPayload?> RequestRemoteVfsReadAsync(string peerId, string posixPath, long offset, int length)
    {
        if (!_activeTransports.TryGetValue(peerId, out LanTlsSessionTransport? transport) || !transport.IsConnected) return null;
        string safePath = ClipboardGuard.NormalizeSafePosixPath(posixPath);
        long now = MonotonicClock.NowMs();
        string reqId = $"vfrq-{now}-{Random.Shared.Next(1000, 9999)}";
        var tcs = new TaskCompletionSource<VfsReadResultPayload>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pendingVfsRead[reqId] = tcs;
        try
        {
            JsonElement elem = JsonSerializer.SerializeToElement(new VfsReadRequestPayload(safePath, offset, length), Phase2JsonContext.Default.VfsReadRequestPayload);
            await transport.SendControlAsync(new ControlEnvelope(5, reqId, null, now, "vfs_read", elem), CancellationToken.None).ConfigureAwait(false);
            using var cts = new CancellationTokenSource(SingleSyncRootLayout.FetchDataProgressTimeoutMs);
            await using var reg = cts.Token.Register(() => tcs.TrySetCanceled());
            return await tcs.Task.ConfigureAwait(false);
        }
        catch { return null; }
        finally { _pendingVfsRead.TryRemove(reqId, out _); }
    }

    public ScrollViewer BuildFeaturesView(IReadOnlyList<TrustedPeerRecord> trustedPeers, Func<string, bool> isOnline)
    {
        StackPanel root = AppLocalState.CreatePageContainer("协同功能");

        // Card 1: Native Windows Explorer Cloud Drive (Mount Full Device Roots)
        var vfsPanel = new StackPanel { Spacing = 10 };
        vfsPanel.Children.Add(new TextBlock { Text = "设备文件云盘（资源管理器原生挂载）", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        vfsPanel.Children.Add(new TextBlock
        {
            Text = $"{_cloudSync.StatusSummary}\n已在线设备的完整根目录会直接挂载在资源管理器中，可像本地文件夹一样直接打开、复制、剪切与粘贴。",
            TextWrapping = TextWrapping.Wrap,
            Opacity = 0.78
        });

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        Button openRootBtn = AppLocalState.CreatePrimaryButton("在资源管理器中打开 Coval");
        openRootBtn.Click += (_, _) =>
        {
            string dir = SingleSyncRootManager.EnsureRootDirectory();
            try { Process.Start(new ProcessStartInfo("explorer.exe", dir) { UseShellExecute = true }); } catch { }
        };
        actions.Children.Add(openRootBtn);

        foreach (TrustedPeerRecord peer in trustedPeers)
        {
            if (!isOnline(peer.DeviceId)) continue;
            var peerBtn = new Button { Content = $"打开「{peer.DisplayName}」根目录" };
            string peerDir = SingleSyncRootLayout.GetDeviceVirtualFolderPath(peer.DisplayName);
            peerBtn.Click += (_, _) =>
            {
                _cloudSync.MountDeviceRoot(peer.DeviceId, peer.DisplayName);
                try { Process.Start(new ProcessStartInfo("explorer.exe", peerDir) { UseShellExecute = true }); } catch { }
            };
            actions.Children.Add(peerBtn);
        }
        vfsPanel.Children.Add(actions);
        root.Children.Add(AppLocalState.WrapFluentCard(vfsPanel));

        // Card 2: Multi-device Real-time Clipboard (Unlimited count, 24h retention, deduped by normalized hash)
        var clipPanel = new StackPanel { Spacing = 10 };
        clipPanel.Children.Add(new TextBlock { Text = "多端剪贴板", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        clipPanel.Children.Add(new TextBlock { Text = "展示最近 24 小时内所有设备的全部剪贴板内容（无条数上限，相同内容自动去重）。", TextWrapping = TextWrapping.Wrap, Opacity = 0.78 });
        List<DeviceClipboardState> items;
        lock (_clipLock)
        {
            PruneExpiredClipboardsLocked();
            items = [.. _clipItems];
        }
        if (items.Count == 0)
        {
            clipPanel.Children.Add(new TextBlock { Text = "暂无同步内容，在任意设备复制文本即可查看。", Opacity = 0.68 });
        }
        else
        {
            foreach (DeviceClipboardState item in items)
            {
                clipPanel.Children.Add(AppLocalState.CreateMetricTile($"{item.DeviceName} · {item.TimeText}", item.Preview));
            }
        }
        root.Children.Add(AppLocalState.WrapFluentCard(clipPanel));
        return new ScrollViewer { Content = root };
    }

    private void UpsertDedupClipboardLocked(string contentHash, string deviceName, string text)
    {
        PruneExpiredClipboardsLocked();
        string preview = text.Replace("\r", " ").Replace("\n", " ").Trim();
        if (preview.Length > 140) preview = preview[..140] + "...";
        _clipItems.RemoveAll(x => x.DeviceKey == contentHash);
        _clipItems.Insert(0, new DeviceClipboardState(contentHash, deviceName, preview, text, DateTime.Now.ToString("HH:mm:ss"), DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()));
    }

    private void PruneExpiredClipboardsLocked()
    {
        long cutoff = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - 86_400_000L;
        _clipItems.RemoveAll(x => x.CreatedAtMs < cutoff);
    }

    public void Dispose()
    {
        if (_clipboardHooked)
        {
            Clipboard.ContentChanged -= OnLocalClipboardChanged;
            _clipboardHooked = false;
        }
        _cloudSync.Dispose();
    }
}
