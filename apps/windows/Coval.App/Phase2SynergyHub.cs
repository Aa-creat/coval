using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Security.Cryptography;
using System.Text.Json;
using Coval.Capabilities;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Transport;
using Coval.Core.Vfs;
using Coval.Platform.Windows;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage.Streams;

namespace Coval.App;

internal sealed record DeviceClipboardState(string DeviceKey, string DeviceName, string Preview, string FullText, string TimeText, long CreatedAtMs, byte[]? ImageBytes = null, long CreatedAtMonoMs = 0);

internal sealed class Phase2SynergyHub : IRemoteFsClient, IDisposable
{
    private readonly DeviceIdentity _identity;
    private readonly TrustStore _trustStore;
    private readonly ConcurrentDictionary<string, LanTlsSessionTransport> _activeTransports = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Func<ControlEnvelope, CancellationToken, Task>> _wanSenders = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, TaskCompletionSource<VfsListResultPayload>> _pendingVfsList = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, TaskCompletionSource<VfsStatResultPayload>> _pendingVfsStat = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, TaskCompletionSource<VfsReadResultPayload>> _pendingVfsRead = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, TaskCompletionSource<VfsMutateResultPayload>> _pendingVfsMutate = new(StringComparer.Ordinal);
    private readonly List<DeviceClipboardState> _clipItems = [];
    private readonly List<RemoteNotificationItem> _notifications = [];
    private readonly object _clipLock = new();
    private readonly CvdtSessionRegistry _cvdtRegistry = new();
    private readonly CvdtDataServer _cvdtServer;
    private readonly CvdtDataClientPool _cvdtPool;
    private readonly WinFspDriveHost _winFspHost;
    private readonly ConcurrentDictionary<string, string> _peerPlatforms = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _pendingUnmounts = new(StringComparer.Ordinal);
    public Coval.Core.Media.Phase3MediaSessionHub MediaHub { get; } = new();
    private readonly HashSet<string> _syncedClipHashes = new(StringComparer.Ordinal);
    private DispatcherQueue? _dispatcher;
    private string _lastAppliedClipHash = string.Empty;
    private long _suppressLocalClipEchoUntilMonoMs;
    private bool _clipboardHooked;

    public event Action? StateChanged;

    public Phase2SynergyHub(DeviceIdentity identity, TrustStore trustStore)
    {
        _identity = identity; _trustStore = trustStore;
        _cvdtServer = new CvdtDataServer(_cvdtRegistry);
        _cvdtPool = new CvdtDataClientPool(identity, trustStore, _cvdtRegistry);
        _winFspHost = new WinFspDriveHost(this);
    }

    public DeviceIdentity Identity => _identity;
    public TrustStore TrustStore => _trustStore;
    public (string Host, int Port)? GetPeerEndpoint(string peerId) =>
        _cvdtRegistry.TryGet(peerId, out var ep) && ep is not null && !string.IsNullOrWhiteSpace(ep.RemoteHost) ? (ep.RemoteHost, ep.RemotePort > 0 ? ep.RemotePort : LanHubEngine.DefaultControlPort) :
        _activeTransports.TryGetValue(peerId, out var tr) && !string.IsNullOrWhiteSpace(tr.RemoteHostAddress) ? (tr.RemoteHostAddress, LanHubEngine.DefaultControlPort) : null;

    public void AttachUiDispatcher(DispatcherQueue dispatcher)
    {
        _dispatcher = dispatcher;
        SynergyOverlaysHelper.OnBeforeLocalClipboardWrite = () => SuppressLocalClipEcho(1500);
        if (!_clipboardHooked) { _clipboardHooked = true; Clipboard.ContentChanged += OnLocalClipboardChanged; Clipboard.HistoryChanged += OnLocalClipboardHistoryChanged; }
        if (_winFspHost.IsAvailable) WinFspDriveHost.CleanupLegacyCloudSyncEntry();
        Phase3MediaUiHelper.AttachRuntime(this);
        _dispatcher.TryEnqueue(async () => { try { await LoadWindowsClipboardHistoryAsync(); await CaptureLocalClipboardAsync(targetTransport: null, broadcastAll: false); } catch { } });
    }

    public void SuppressLocalClipEcho(long durationMs = 1500) => _suppressLocalClipEchoUntilMonoMs = Environment.TickCount64 + durationMs;

    public string? GetMountPoint(string peerId) => _winFspHost.GetMountPoint(peerId);
    public string GetPeerPlatform(string peerId) => _peerPlatforms.TryGetValue(peerId, out string? p) ? p : "android";
    public DispatcherQueue? UiDispatcher => _dispatcher;
    public void TriggerUiRefresh() => _dispatcher?.TryEnqueue(() => StateChanged?.Invoke());

    public void RegisterCvdtSession(string peerId, LanTlsSessionTransport transport, string localBootId, string remoteBootId, int remotePort)
    {
        _activeTransports[peerId] = transport;
        string salt = string.CompareOrdinal(localBootId, remoteBootId) <= 0 ? $"{localBootId}:{remoteBootId}" : $"{remoteBootId}:{localBootId}";
        CvdtSessionCredentials creds = CvdtProtocol.DeriveSessionCredentials(_identity.SpkiFingerprintBytes, transport.RemoteSpkiFingerprint, salt);
        _cvdtRegistry.Register(peerId, transport.RemoteHostAddress, remotePort, creds);
    }

    public Task HandleIncomingCvdtStreamAsync(LanTlsSessionTransport transport, CancellationToken ct) =>
        _cvdtServer.HandleStreamAsync(transport.PeerDeviceId, transport.RawStream, CvdtProtocol.MagicBytes, ct);

    public void RegisterTransport(string peerId, string peerName, string peerPlatform, LanTlsSessionTransport transport)
    {
        if (_pendingUnmounts.TryRemove(peerId, out var prevUnmount)) { try { prevUnmount.Cancel(); prevUnmount.Dispose(); } catch { } }
        _activeTransports[peerId] = transport;
        if (!string.IsNullOrWhiteSpace(peerPlatform)) _peerPlatforms[peerId] = peerPlatform;
        if (_winFspHost.IsAvailable)
        {
            _winFspHost.MountDevice(peerId, peerName, peerPlatform);
            _dispatcher?.TryEnqueue(() => StateChanged?.Invoke());
        }
        _dispatcher?.TryEnqueue(async () =>
        {
            try { await LoadWindowsClipboardHistoryAsync(); await CaptureLocalClipboardAsync(null, false); List<DeviceClipboardState> snap; lock (_clipLock) { PruneExpiredClipboardsLocked(); snap = _clipItems.Take(15).Reverse().ToList(); } await ClipboardBlobHelper.SyncHistoryToPeerAsync(transport, snap, SendClipPayloadAsync); } catch { }
        });
    }

    public void ForceUnmountPeer(string peerId)
    {
        if (_pendingUnmounts.TryRemove(peerId, out var prev)) { try { prev.Cancel(); prev.Dispose(); } catch { } }
        _cvdtRegistry.Unregister(peerId); _cvdtPool.ClosePeer(peerId); _winFspHost.UnmountDevice(peerId);
        _dispatcher?.TryEnqueue(() => StateChanged?.Invoke());
    }

    public void UnregisterTransport(string peerId, LanTlsSessionTransport transport)
    {
        if (_activeTransports.TryRemove(new KeyValuePair<string, LanTlsSessionTransport>(peerId, transport)))
        {
            _cvdtRegistry.Unregister(peerId); _cvdtPool.ClosePeer(peerId);
            var cts = new CancellationTokenSource();
            if (_pendingUnmounts.TryRemove(peerId, out var old)) { try { old.Cancel(); old.Dispose(); } catch { } }
            _pendingUnmounts[peerId] = cts;
            _ = Task.Run(async () => { try { await Task.Delay(20_000, cts.Token).ConfigureAwait(false); if (!_activeTransports.ContainsKey(peerId) && _pendingUnmounts.TryRemove(new KeyValuePair<string, CancellationTokenSource>(peerId, cts))) { _winFspHost.UnmountDevice(peerId); _dispatcher?.TryEnqueue(() => StateChanged?.Invoke()); } } catch { } finally { try { cts.Dispose(); } catch { } } });
            _dispatcher?.TryEnqueue(() => StateChanged?.Invoke());
        }
    }

    public DataTransportProfile GetTransportProfile(string peerId) => _cvdtPool.GetProfile(peerId);
    public Task<VfsListResultPayload?> ListAsync(string peerId, string posixPath, CancellationToken ct = default) => RequestRemoteVfsListAsync(peerId, posixPath);
    public Task<VfsStatResultPayload?> StatAsync(string peerId, string posixPath, CancellationToken ct = default) => RequestRemoteVfsStatAsync(peerId, posixPath);
    public Task<CvdtReadResult> ReadAsync(string peerId, string posixPath, long offset, int length, long knownSize, long knownMtimeMs, ushort priority = 0, CancellationToken ct = default) => _cvdtPool.ReadAsync(peerId, posixPath, offset, length, knownSize, knownMtimeMs, priority, ct);
    public Task<CovalFsError> WriteAsync(string peerId, string posixPath, long offset, ReadOnlyMemory<byte> data, CvdtWriteFlags flags = CvdtWriteFlags.None, CancellationToken ct = default) => _cvdtPool.WriteAsync(peerId, posixPath, offset, data, flags, ct);
    public Task<CovalFsError> TruncateAsync(string peerId, string posixPath, long newSize, CancellationToken ct = default) => _cvdtPool.TruncateAsync(peerId, posixPath, newSize, ct);
    public Task<CovalFsError> FlushCloseAsync(string peerId, string posixPath, CancellationToken ct = default) => _cvdtPool.FlushCloseAsync(peerId, posixPath, ct);
    public Task<bool> MutateAsync(string peerId, VfsMutateRequestPayload request, CancellationToken ct = default) => RequestRemoteVfsMutateAsync(peerId, request);
    public void CancelActiveReads(string peerId, string posixPath) => _cvdtPool.CancelActiveReads(peerId, posixPath);
    public void InvalidatePathCache(string peerId, string posixPath) => _cvdtPool.InvalidatePath(peerId, posixPath);

    public void RegisterWanSender(string peerId, Func<ControlEnvelope, CancellationToken, Task> sender) { _wanSenders[peerId] = sender; _dispatcher?.TryEnqueue(() => StateChanged?.Invoke()); }
    public void UnregisterWanSender(string peerId, Func<ControlEnvelope, CancellationToken, Task> sender) { if (_wanSenders.TryRemove(new KeyValuePair<string, Func<ControlEnvelope, CancellationToken, Task>>(peerId, sender))) _dispatcher?.TryEnqueue(() => StateChanged?.Invoke()); }

    public Task SendImeControlAsync(string peerId, ControlEnvelope env) => TrySendPeerControlAsync(peerId, env, CancellationToken.None);
    private async Task<bool> TrySendPeerControlAsync(string peerId, ControlEnvelope env, CancellationToken ct)
    {
        if (_activeTransports.TryGetValue(peerId, out LanTlsSessionTransport? t) && t.IsConnected) { await t.SendControlAsync(env, ct).ConfigureAwait(false); return true; }
        if (_wanSenders.TryGetValue(peerId, out var wan)) { await wan(env, ct).ConfigureAwait(false); return true; }
        return false;
    }

    public Task HandleIncomingControlAsync(string peerId, string peerName, LanTlsSessionTransport transport, ControlEnvelope env, CancellationToken ct) =>
        HandleIncomingControlAsync(peerId, peerName, (reply, token) => transport.SendControlAsync(reply, token).AsTask(), env, ct);

    public async Task HandleIncomingControlAsync(string peerId, string peerName, Func<ControlEnvelope, CancellationToken, Task> sendReply, ControlEnvelope env, CancellationToken ct)
    {
        switch (env.Type)
        {
            case "clipboard_push": HandleIncomingClipboard(peerId, peerName, env.Payload); break;
            case "notification_event": HandleIncomingNotification(peerId, peerName, env.Payload); break;
            case "rtc_signal": MediaHub.HandleIncomingSignal(peerId, env.Payload); break;
            case "input_event": MediaHub.HandleIncomingInput(peerId, env.Payload, MonotonicClock.NowMs()); break;
            case "ime_state": WinCastImeBridgeHelper.HandleIncomingImeState(peerId, env.Payload); break;
            case "ime_commit": WinCastImeBridgeHelper.HandleIncomingImeCommit(env.Payload); break;
            case "ime_key": WinCastImeBridgeHelper.HandleIncomingImeKey(env.Payload); break;
            case "clipboard_ack": WinCastImeBridgeHelper.HandleIncomingClipboardAck(peerId, env.Payload); break;
            case "vfs_list": await HandleIncomingVfsListAsync(sendReply, env, ct).ConfigureAwait(false); break;
            case "vfs_list_result":
                if (env.ReplyTo is not null && _pendingVfsList.TryRemove(env.ReplyTo, out var listTcs) && env.Payload.Deserialize(Phase2JsonContext.Default.VfsListResultPayload) is { } listRes) listTcs.TrySetResult(listRes);
                break;
            case "vfs_stat": await HandleIncomingVfsStatAsync(sendReply, env, ct).ConfigureAwait(false); break;
            case "vfs_stat_result":
                if (env.ReplyTo is not null && _pendingVfsStat.TryRemove(env.ReplyTo, out var statTcs) && env.Payload.Deserialize(Phase2JsonContext.Default.VfsStatResultPayload) is { } statRes) statTcs.TrySetResult(statRes);
                break;
            case "vfs_read": await HandleIncomingVfsReadAsync(sendReply, env, ct).ConfigureAwait(false); break;
            case "vfs_read_result":
                if (env.ReplyTo is not null && _pendingVfsRead.TryRemove(env.ReplyTo, out var readTcs) && env.Payload.Deserialize(Phase2JsonContext.Default.VfsReadResultPayload) is { } readRes) readTcs.TrySetResult(readRes);
                break;
            case "vfs_mutate": await HandleIncomingVfsMutateAsync(sendReply, env, ct).ConfigureAwait(false); break;
            case "vfs_mutate_result":
                if (env.ReplyTo is not null && _pendingVfsMutate.TryRemove(env.ReplyTo, out var mutTcs) && env.Payload.Deserialize(Phase2JsonContext.Default.VfsMutateResultPayload) is { } mutRes) mutTcs.TrySetResult(mutRes);
                break;
        }
    }

    private void HandleIncomingNotification(string peerId, string peerName, JsonElement payload)
    {
        NotificationEventPayload? ev = payload.Deserialize(Phase2JsonContext.Default.NotificationEventPayload);
        if (ev is null || string.IsNullOrWhiteSpace(ev.Key)) return;
        lock (_clipLock)
        {
            _notifications.RemoveAll(n => n.PeerId == peerId && n.Key == ev.Key);
            if (ev.Action != "removed")
            {
                _notifications.Insert(0, new RemoteNotificationItem(peerId, peerName, ev.Key, ev.AppName, ev.Title, ev.Text, ev.PostTimeMs, ev.CanReply, ev.PriorityRank, ev.IsPinned, ev.IsSilent));
                _notifications.Sort((a, b) => { int c = b.IsPinned.CompareTo(a.IsPinned); if (c != 0) return c; c = b.PriorityRank.CompareTo(a.PriorityRank); return c != 0 ? c : b.PostTimeMs.CompareTo(a.PostTimeMs); });
                if (_notifications.Count > 30) _notifications.RemoveRange(30, _notifications.Count - 30);
            }
        }
        _dispatcher?.TryEnqueue(() => StateChanged?.Invoke());
    }

    public async Task SendNotificationActionAsync(string peerId, string key, string action, string? replyText = null)
    {
        if (action == "dismiss") { lock (_clipLock) { _notifications.RemoveAll(n => n.PeerId == peerId && n.Key == key); } _dispatcher?.TryEnqueue(() => StateChanged?.Invoke()); }
        JsonElement elem = JsonSerializer.SerializeToElement(new NotificationActionPayload(key, action, replyText), Phase2JsonContext.Default.NotificationActionPayload);
        long now = MonotonicClock.NowMs();
        try { await TrySendPeerControlAsync(peerId, new ControlEnvelope(5, $"na-{now}-{Random.Shared.Next(1000, 9999)}", null, now, "notification_action", elem), CancellationToken.None).ConfigureAwait(false); } catch (Exception ex) { Debug.WriteLine($"[SynergyHub] SendNotificationAction failed: {ex.Message}"); }
    }

    private void SendClipAck(string peerId, ClipboardPushPayload msg, bool applied) { if (msg.ClipSeq > 0) _ = TrySendPeerControlAsync(peerId, WinCastImeBridgeHelper.BuildClipboardAckEnvelope(string.IsNullOrWhiteSpace(msg.SourcePeerId) ? peerId : msg.SourcePeerId, msg.ClipSeq, applied), CancellationToken.None); }

    private void HandleIncomingClipboard(string peerId, string peerName, JsonElement payload)
    {
        ClipboardPushPayload? msg = payload.Deserialize(Phase2JsonContext.Default.ClipboardPushPayload);
        if (msg is null || msg.IsSensitive) return;
        string srcName = string.IsNullOrWhiteSpace(msg.SourceDeviceName) ? peerName : msg.SourceDeviceName;

        if (!string.IsNullOrEmpty(msg.BlobPath))
        {
            _ = Task.Run(async () =>
            {
                byte[]? imgBytes = await ClipboardBlobHelper.ReadRemoteBlobAsync(this, peerId, msg.BlobPath, msg.BlobSize).ConfigureAwait(false);
                if (imgBytes is not { Length: > 0 }) { SendClipAck(peerId, msg, false); return; }
                bool isNew = RecordClipAndCheckNew(ClipboardBlobHelper.ComputeImageContentHash(imgBytes), srcName, "[图片]", imgBytes);
                _dispatcher?.TryEnqueue(async () => { bool ok = true; try { if (isNew && !msg.HistorySync) { _suppressLocalClipEchoUntilMonoMs = Environment.TickCount64 + 1500; await ClipboardBlobHelper.SetWindowsClipboardImageAsync(imgBytes); } StateChanged?.Invoke(); } catch (Exception ex) { ok = false; Debug.WriteLine($"[SynergyHub] SetClipboardImage failed: {ex.Message}"); } SendClipAck(peerId, msg, ok); });
            });
            return;
        }
        if (!string.IsNullOrEmpty(msg.ImageB64))
        {
            try
            {
                byte[] imgBytes = Convert.FromBase64String(msg.ImageB64);
                if (imgBytes.Length == 0 || imgBytes.Length > ClipboardBlobHelper.MaxOffloadImageBytes) { SendClipAck(peerId, msg, false); return; }
                bool isNew = RecordClipAndCheckNew(ClipboardBlobHelper.ComputeImageContentHash(imgBytes), srcName, "[图片]", imgBytes);
                _dispatcher?.TryEnqueue(async () => { bool ok = true; try { if (isNew && !msg.HistorySync) { _suppressLocalClipEchoUntilMonoMs = Environment.TickCount64 + 1500; await ClipboardBlobHelper.SetWindowsClipboardImageAsync(imgBytes); } StateChanged?.Invoke(); } catch (Exception ex) { ok = false; Debug.WriteLine($"[SynergyHub] SetClipboardImage failed: {ex.Message}"); } SendClipAck(peerId, msg, ok); });
            }
            catch (Exception ex) { Debug.WriteLine($"[SynergyHub] DecodeClipboardImage failed: {ex.Message}"); SendClipAck(peerId, msg, false); }
            return;
        }
        if (ClipboardGuard.ShouldBlockSensitive(msg.Text, msg.IsSensitive) || !ClipboardGuard.IsWithinInlineLimit(msg.Text)) { SendClipAck(peerId, msg, false); return; }
        bool isNewText = RecordClipAndCheckNew(ClipboardGuard.ComputeSha256Hex(msg.Text.Replace("\r\n", "\n")), srcName, msg.Text);
        _dispatcher?.TryEnqueue(() =>
        {
            bool ok = true;
            if (isNewText && !msg.HistorySync) { try { SuppressLocalClipEcho(1500); var pkg = new DataPackage(); pkg.SetText(msg.Text); Clipboard.SetContent(pkg); } catch (Exception ex) { ok = false; Debug.WriteLine($"[SynergyHub] SetClipboardText failed: {ex.Message}"); } }
            StateChanged?.Invoke();
            SendClipAck(peerId, msg, ok);
        });
    }

    private async void OnLocalClipboardChanged(object? sender, object e) { if (Environment.TickCount64 < _suppressLocalClipEchoUntilMonoMs) return; try { await CaptureLocalClipboardAsync(null, true); } catch (Exception ex) { Debug.WriteLine($"[SynergyHub] OnLocalClipboardChanged failed: {ex.Message}"); } }
    private async void OnLocalClipboardHistoryChanged(object? sender, ClipboardHistoryChangedEventArgs e) { if (Environment.TickCount64 < _suppressLocalClipEchoUntilMonoMs) return; try { await LoadWindowsClipboardHistoryAsync(); } catch (Exception ex) { Debug.WriteLine($"[SynergyHub] OnLocalClipboardHistoryChanged failed: {ex.Message}"); } }
    private async Task LoadWindowsClipboardHistoryAsync()
    {
        try
        {
            ClipboardHistoryItemsResult res = await Clipboard.GetHistoryItemsAsync();
            if (res.Status != ClipboardHistoryItemsResultStatus.Success || res.Items.Count == 0) return;
            foreach (ClipboardHistoryItem hi in res.Items.Reverse()) await RecordDataPackageViewAsync(hi.Content, Environment.MachineName, targetTransport: null, broadcastAll: false);
            StateChanged?.Invoke();
        }
        catch (Exception ex) { Debug.WriteLine($"[SynergyHub] LoadWindowsClipboardHistory failed: {ex.Message}"); }
    }
    private async Task CaptureLocalClipboardAsync(LanTlsSessionTransport? targetTransport, bool broadcastAll)
    {
        try { await RecordDataPackageViewAsync(Clipboard.GetContent(), Environment.MachineName, targetTransport, broadcastAll); StateChanged?.Invoke(); } catch (Exception ex) { Debug.WriteLine($"[SynergyHub] CaptureLocalClipboard failed: {ex.Message}"); }
    }

    private async Task RecordDataPackageViewAsync(DataPackageView view, string srcName, LanTlsSessionTransport? targetTransport, bool broadcastAll)
    {
        if (view.Contains(StandardDataFormats.Bitmap))
        {
            (byte[]? bytes, string mime) = await ClipboardBlobHelper.ReadClipboardBitmapAsync(view);
            if (bytes is { Length: > 0 })
            {
                string hash = ClipboardBlobHelper.ComputeImageContentHash(bytes);
                bool isNew = RecordClipAndCheckNew(hash, srcName, "[图片]", bytes);
                bool needSend = (targetTransport is { IsConnected: true }) || (broadcastAll && isNew);
                if (!needSend) return;
                ClipboardPushPayload imgPayload = bytes.Length > ClipboardBlobHelper.InlineImageThresholdBytes
                    ? new ClipboardPushPayload("", hash, srcName, false, null, mime, false, ClipboardBlobHelper.WriteLocalBlobPosixPath(bytes, hash, mime), bytes.Length, ClipSeq: WinCastImeBridgeHelper.NextClipSeq())
                    : new ClipboardPushPayload("", hash, srcName, false, Convert.ToBase64String(bytes), mime, ClipSeq: WinCastImeBridgeHelper.NextClipSeq());
                if (targetTransport is not null && targetTransport.IsConnected) await SendClipPayloadAsync(targetTransport, imgPayload).ConfigureAwait(false);
                else await BroadcastClipPayloadAsync(imgPayload).ConfigureAwait(false);
                return;
            }
        }
        if (!view.Contains(StandardDataFormats.Text)) return;
        string text = await view.GetTextAsync();
        if (ClipboardGuard.ShouldBlockSensitive(text, false) || !ClipboardGuard.IsWithinInlineLimit(text)) return;
        string textHash = ClipboardGuard.ComputeSha256Hex(text.Replace("\r\n", "\n"));
        bool isNewText = RecordClipAndCheckNew(textHash, srcName, text);
        var payload = new ClipboardPushPayload(text, textHash, srcName, false, ClipSeq: WinCastImeBridgeHelper.NextClipSeq());
        if (targetTransport is not null && targetTransport.IsConnected) await SendClipPayloadAsync(targetTransport, payload).ConfigureAwait(false);
        else if (broadcastAll && isNewText) await BroadcastClipPayloadAsync(payload).ConfigureAwait(false);
    }

    private bool RecordClipAndCheckNew(string hash, string srcName, string text, byte[]? imgBytes = null)
    {
        lock (_clipLock)
        {
            bool isNew = hash != _lastAppliedClipHash && !_syncedClipHashes.Contains(hash);
            UpsertDedupClipboardLocked(hash, srcName, text, imgBytes);
            if (isNew) { _lastAppliedClipHash = hash; if (_syncedClipHashes.Count > 128) _syncedClipHashes.Clear(); _syncedClipHashes.Add(hash); }
            return isNew;
        }
    }

    private static ControlEnvelope BuildClipEnvelope(ClipboardPushPayload payload)
    {
        JsonElement elem = JsonSerializer.SerializeToElement(payload, Phase2JsonContext.Default.ClipboardPushPayload);
        long now = MonotonicClock.NowMs();
        return new ControlEnvelope(5, $"clip-{now}-{Random.Shared.Next(1000, 9999)}", null, now, "clipboard_push", elem);
    }

    private static Task SendClipPayloadAsync(LanTlsSessionTransport t, ClipboardPushPayload payload) =>
        t.SendControlAsync(BuildClipEnvelope(payload), CancellationToken.None).AsTask();

    private async Task BroadcastClipPayloadAsync(ClipboardPushPayload payload)
    {
        ControlEnvelope env = BuildClipEnvelope(payload);
        foreach (var kv in _activeTransports)
            if (kv.Value.IsConnected) { try { await kv.Value.SendControlAsync(env, CancellationToken.None).ConfigureAwait(false); } catch (Exception ex) { Debug.WriteLine($"[SynergyHub] BroadcastClipPayload LAN failed: {ex.Message}"); } }
        foreach (var kv in _wanSenders)
            if (!_activeTransports.TryGetValue(kv.Key, out var t) || !t.IsConnected) { try { await kv.Value(env, CancellationToken.None).ConfigureAwait(false); } catch (Exception ex) { Debug.WriteLine($"[SynergyHub] BroadcastClipPayload WAN failed: {ex.Message}"); } }
    }

    public Task BroadcastClipboardAsync(string text, string? precomputedHash = null) =>
        BroadcastClipPayloadAsync(new ClipboardPushPayload(text, precomputedHash ?? ClipboardGuard.ComputeSha256Hex(text), Environment.MachineName, false));

    private static Task HandleIncomingVfsListAsync(Func<ControlEnvelope, CancellationToken, Task> send, ControlEnvelope e, CancellationToken ct) =>
        SendReplyAsync(send, "vfs_list_result", e.Id, JsonSerializer.SerializeToElement(SingleSyncRootManager.ListLocalRoot(ClipboardGuard.NormalizeSafePosixPath(e.Payload.Deserialize(Phase2JsonContext.Default.VfsListRequestPayload)?.Path), e.Payload.Deserialize(Phase2JsonContext.Default.VfsListRequestPayload)?.Cursor ?? 0, e.Payload.Deserialize(Phase2JsonContext.Default.VfsListRequestPayload)?.Limit ?? SingleSyncRootManager.DefaultListPageSize), Phase2JsonContext.Default.VfsListResultPayload), ct);
    private static Task HandleIncomingVfsStatAsync(Func<ControlEnvelope, CancellationToken, Task> send, ControlEnvelope e, CancellationToken ct) =>
        SendReplyAsync(send, "vfs_stat_result", e.Id, JsonSerializer.SerializeToElement(SingleSyncRootManager.StatLocalPath(ClipboardGuard.NormalizeSafePosixPath(e.Payload.Deserialize(Phase2JsonContext.Default.VfsStatRequestPayload)?.Path)), Phase2JsonContext.Default.VfsStatResultPayload), ct);
    private static Task HandleIncomingVfsReadAsync(Func<ControlEnvelope, CancellationToken, Task> send, ControlEnvelope e, CancellationToken ct)
    {
        VfsReadRequestPayload? r = e.Payload.Deserialize(Phase2JsonContext.Default.VfsReadRequestPayload);
        return SendReplyAsync(send, "vfs_read_result", e.Id, JsonSerializer.SerializeToElement(SingleSyncRootManager.ReadLocalFileChunk(ClipboardGuard.NormalizeSafePosixPath(r?.Path), r?.Offset ?? 0, r?.Length ?? SingleSyncRootManager.MaxReadChunkBytes), Phase2JsonContext.Default.VfsReadResultPayload), ct);
    }
    private static Task HandleIncomingVfsMutateAsync(Func<ControlEnvelope, CancellationToken, Task> send, ControlEnvelope e, CancellationToken ct)
    {
        VfsMutateRequestPayload? r = e.Payload.Deserialize(Phase2JsonContext.Default.VfsMutateRequestPayload);
        return SendReplyAsync(send, "vfs_mutate_result", e.Id, JsonSerializer.SerializeToElement(r is null ? new VfsMutateResultPayload(false, "无效请求") : SingleSyncRootManager.MutateLocalPath(r), Phase2JsonContext.Default.VfsMutateResultPayload), ct);
    }
    private static Task SendReplyAsync(Func<ControlEnvelope, CancellationToken, Task> send, string type, string replyTo, JsonElement payload, CancellationToken ct)
    {
        long now = MonotonicClock.NowMs();
        return send(new ControlEnvelope(5, $"vr-{now}-{Random.Shared.Next(1000, 9999)}", replyTo, now, type, payload), ct);
    }

    public async Task<VfsListResultPayload?> RequestRemoteVfsListAsync(string peerId, string posixPath)
    {
        if (!HasPeerSender(peerId)) return null;
        string safePath = ClipboardGuard.NormalizeSafePosixPath(posixPath);
        var merged = new List<VfsEntryDto>();
        int cursor = 0;
        for (int pageIdx = 0; pageIdx < 200; pageIdx++)
        {
            long now = MonotonicClock.NowMs(); string reqId = $"vfsq-{now}-{Random.Shared.Next(1000, 9999)}";
            var tcs = new TaskCompletionSource<VfsListResultPayload>(TaskCreationOptions.RunContinuationsAsynchronously);
            _pendingVfsList[reqId] = tcs;
            VfsListResultPayload? page;
            try
            {
                JsonElement elem = JsonSerializer.SerializeToElement(new VfsListRequestPayload(safePath, cursor, SingleSyncRootManager.DefaultListPageSize), Phase2JsonContext.Default.VfsListRequestPayload);
                if (!await TrySendPeerControlAsync(peerId, new ControlEnvelope(5, reqId, null, now, "vfs_list", elem), CancellationToken.None).ConfigureAwait(false)) return null;
                using var cts = new CancellationTokenSource(SingleSyncRootLayout.FetchDataProgressTimeoutMs);
                await using var reg = cts.Token.Register(() => tcs.TrySetCanceled());
                page = await tcs.Task.ConfigureAwait(false);
            }
            catch { return merged.Count > 0 ? new VfsListResultPayload(safePath, true, null, merged) : null; }
            finally { _pendingVfsList.TryRemove(reqId, out _); }
            if (page is null || !page.Ok) return merged.Count > 0 ? new VfsListResultPayload(safePath, true, null, merged) : page;
            merged.AddRange(page.Entries);
            if (!page.HasMore || page.NextCursor <= cursor || page.Entries.Count == 0) break;
            cursor = page.NextCursor;
        }
        return new VfsListResultPayload(safePath, true, null, merged);
    }

    private bool HasPeerSender(string peerId) => (_activeTransports.TryGetValue(peerId, out var t) && t.IsConnected) || _wanSenders.ContainsKey(peerId);

    private async Task<TRes?> SendVfsRpcAsync<TRes>(string peerId, string prefix, string type, JsonElement payload, ConcurrentDictionary<string, TaskCompletionSource<TRes>> pending)
    {
        if (!HasPeerSender(peerId)) return default;
        long now = MonotonicClock.NowMs(); string reqId = $"{prefix}-{now}-{Random.Shared.Next(1000, 9999)}";
        var tcs = new TaskCompletionSource<TRes>(TaskCreationOptions.RunContinuationsAsynchronously);
        pending[reqId] = tcs;
        try
        {
            if (!await TrySendPeerControlAsync(peerId, new ControlEnvelope(5, reqId, null, now, type, payload), CancellationToken.None).ConfigureAwait(false)) return default;
            using var cts = new CancellationTokenSource(SingleSyncRootLayout.FetchDataProgressTimeoutMs);
            await using var reg = cts.Token.Register(() => tcs.TrySetCanceled());
            return await tcs.Task.ConfigureAwait(false);
        }
        catch { return default; } finally { pending.TryRemove(reqId, out _); }
    }

    public Task<VfsStatResultPayload?> RequestRemoteVfsStatAsync(string peerId, string posixPath) =>
        SendVfsRpcAsync(peerId, "vstq", "vfs_stat", JsonSerializer.SerializeToElement(new VfsStatRequestPayload(ClipboardGuard.NormalizeSafePosixPath(posixPath)), Phase2JsonContext.Default.VfsStatRequestPayload), _pendingVfsStat);

    public async Task<VfsReadResultPayload?> RequestRemoteVfsReadAsync(string peerId, string posixPath, long offset, int length, bool skipCvdt = false)
    {
        if (!skipCvdt && _cvdtRegistry.TryGet(peerId, out _)) { CvdtReadResult bin = await _cvdtPool.ReadAsync(peerId, posixPath, offset, length, 0, 0).ConfigureAwait(false); if (bin.Ok) return new VfsReadResultPayload(posixPath, offset, true, bin.Eof, 0, Convert.ToBase64String(bin.Data), null); }
        return await SendVfsRpcAsync(peerId, "vfrq", "vfs_read", JsonSerializer.SerializeToElement(new VfsReadRequestPayload(ClipboardGuard.NormalizeSafePosixPath(posixPath), offset, length), Phase2JsonContext.Default.VfsReadRequestPayload), _pendingVfsRead).ConfigureAwait(false);
    }

    private async Task<bool> RequestRemoteVfsMutateAsync(string peerId, VfsMutateRequestPayload req) =>
        (await SendVfsRpcAsync(peerId, "vfmq", "vfs_mutate", JsonSerializer.SerializeToElement(req, Phase2JsonContext.Default.VfsMutateRequestPayload), _pendingVfsMutate).ConfigureAwait(false))?.Ok == true;

    public string GetSynergyFeedSignature() { lock (_clipLock) { PruneExpiredClipboardsLocked(); var c = _clipItems.Count > 0 ? _clipItems[0] : null; var n = _notifications.Count > 0 ? _notifications[0] : null; long cSum = 0; foreach (var x in _clipItems) cSum ^= x.CreatedAtMs; long nSum = 0; foreach (var x in _notifications) nSum ^= x.PostTimeMs; return $"{_clipItems.Count}:{c?.DeviceKey}:{c?.CreatedAtMs}:{cSum}|{_notifications.Count}:{n?.PeerId}:{n?.Key}:{n?.PostTimeMs}:{nSum}"; } }

    public ScrollViewer BuildFeaturesView(IReadOnlyList<TrustedPeerRecord> trustedPeers, Func<string, bool> isOnline)
    {
        List<DeviceClipboardState> items;
        List<RemoteNotificationItem> notifs;
        lock (_clipLock) { PruneExpiredClipboardsLocked(); items = [.. _clipItems]; notifs = [.. _notifications]; }
        return SynergyHubViewBuilder.Build(this, trustedPeers, isOnline, items, notifs);
    }

    private void UpsertDedupClipboardLocked(string contentHash, string deviceName, string text, byte[]? imageBytes = null)
    {
        PruneExpiredClipboardsLocked();
        string preview = text.Replace("\r", " ").Replace("\n", " ").Trim();
        if (preview.Length > 140) preview = preview[..140] + "...";
        _clipItems.RemoveAll(x => x.DeviceKey == contentHash);
        _clipItems.Insert(0, new DeviceClipboardState(contentHash, deviceName, preview, text, DateTime.Now.ToString("HH:mm:ss"), DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), imageBytes, MonotonicClock.NowMs()));
    }

    private void PruneExpiredClipboardsLocked()
    {
        long nowMono = MonotonicClock.NowMs();
        _clipItems.RemoveAll(x => x.CreatedAtMonoMs > 0 ? (nowMono - x.CreatedAtMonoMs) > 86_400_000L : x.CreatedAtMs < DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - 86_400_000L);
        if (_clipItems.Count > 50) _clipItems.RemoveRange(50, _clipItems.Count - 50);
        long imgBytes = 0;
        for (int i = 0; i < _clipItems.Count; i++) { if (_clipItems[i].ImageBytes is { Length: > 0 } b) { if (imgBytes + b.Length > 48L * 1024 * 1024) _clipItems[i] = _clipItems[i] with { ImageBytes = null }; else imgBytes += b.Length; } }
    }

    public ValueTask SendMediaSignalAsync(string peerId, RtcSignalPayload signal) =>
        new(TrySendPeerControlAsync(peerId, MediaHub.BuildSignalEnvelope(signal, MonotonicClock.NowMs()), CancellationToken.None));

    public ValueTask SendInputEventAsync(string peerId, InputEventPayload input) =>
        new(TrySendPeerControlAsync(peerId, MediaHub.BuildInputEnvelope(input, MonotonicClock.NowMs()), CancellationToken.None));

    public void Dispose() { Phase3MediaUiHelper.DetachRuntime(); foreach (var cts in _pendingUnmounts.Values) { try { cts.Cancel(); cts.Dispose(); } catch { } } _pendingUnmounts.Clear(); if (_clipboardHooked) { Clipboard.ContentChanged -= OnLocalClipboardChanged; Clipboard.HistoryChanged -= OnLocalClipboardHistoryChanged; _clipboardHooked = false; } _winFspHost.Dispose(); _cvdtPool.Dispose(); }
}
