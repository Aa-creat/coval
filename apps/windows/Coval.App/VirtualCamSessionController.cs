using Coval.Core.Media;
using Coval.Core.Protocol;
using Coval.Platform.Windows;

namespace Coval.App;

/// <summary>
/// Coordinates phone-as-virtual-camera sessions on Windows (video-only; virtual mic removed),
/// publishing incoming NV12 frames into VirtualCamHost's 3-slot shared-memory ring
/// consumed by Coval.VirtualCamSource.dll and attempting OS-level MFCreateVirtualCamera registration.
/// </summary>
internal static class VirtualCamSessionController
{
    private static readonly object Sync = new();
    private static VirtualCamHost? _host;
    private static VirtualCamRegistrar? _registrar;
    private static VirtualCamPreviewWindow? _preview;
    private static string? _activePeerId;
    private static string? _activeSessionId;
    private static long _sessionSeq;
    private static long _publishedFrames;
    private static int _lastWidth;
    private static int _lastHeight;
    private static bool _useFront; // Default to rear camera
    private static string _statusText = "虚拟摄像头未启用";

    public static bool IsActive
    {
        get { lock (Sync) { return _host is not null; } }
    }

    public static string? ActivePeerId
    {
        get { lock (Sync) { return _activePeerId; } }
    }

    public static bool UseFront
    {
        get { lock (Sync) { return _useFront; } }
    }

    public static string StatusText
    {
        get { lock (Sync) { return _statusText; } }
    }

    private static string EnsureRegistrarLocked()
    {
        if (_host is null) return "虚拟摄像头宿主未初始化";
        if (_registrar is null)
        {
            _registrar = new VirtualCamRegistrar();
            _registrar.TryCreateSessionCamera("Coval Phone Camera", _host.SessionNonce, _host.UserSid, out string msg);
            Phase3MediaUiHelper.LogDiag($"VCam registrar: {msg}");
        }
        return _registrar.StatusMessage;
    }

    public static async Task StartFromPeerAsync(Phase2SynergyHub hub, string peerId, string peerName, bool? useFrontOverride = null)
    {
        try
        {
            VirtualCamPreviewWindow? oldPreview;
            bool front;
            string sessionId = $"vcam-{Environment.TickCount64:x}-{Interlocked.Increment(ref _sessionSeq)}";
            lock (Sync)
            {
                if (useFrontOverride.HasValue) _useFront = useFrontOverride.Value;
                front = _useFront;
                oldPreview = _preview;
                _preview = null;
                _registrar?.Dispose();
                _registrar = null;
                _host?.Dispose();
                _host = new VirtualCamHost();
                _host.CreateReadyPipe();
                string regHint = EnsureRegistrarLocked();
                _activePeerId = peerId;
                _activeSessionId = sessionId;
                _publishedFrames = 0;
                _lastWidth = 0;
                _lastHeight = 0;
                _statusText = $"等待「{peerName}」确认开启{(front ? "前置" : "后置")}摄像头（{regHint}）…";
                if (hub.UiDispatcher is { } dq)
                {
                    _preview = CreatePreviewWindow(dq, hub, peerId, peerName, front);
                }
            }
            oldPreview?.Close();
            Phase3MediaUiHelper.LogDiag($"VCam StartFromPeer peer={peerName} front={front} sid={sessionId} ({peerId[..Math.Min(8, peerId.Length)]})");
            hub.TriggerUiRefresh();
            await hub.SendMediaSignalAsync(
                peerId,
                new RtcSignalPayload(
                    sessionId,
                    "vcam_start",
                    WindowId: front ? "front" : "back",
                    UseFront: front)).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Phase3MediaUiHelper.LogDiag($"VCam StartFromPeer EX: {ex.GetType().Name}: {ex.Message}");
        }
    }

    public static async Task SwitchFacingAsync(Phase2SynergyHub hub, bool useFront)
    {
        string? peerId;
        VirtualCamPreviewWindow? preview;
        lock (Sync)
        {
            _useFront = useFront;
            peerId = _activePeerId;
            preview = _preview;
            if (_host is not null)
            {
                _statusText = $"正在切换至{(useFront ? "前置" : "后置")}摄像头…";
            }
        }
        preview?.SetFacing(useFront);
        hub.TriggerUiRefresh();
        if (string.IsNullOrWhiteSpace(peerId)) return;
        try
        {
            Phase3MediaUiHelper.LogDiag($"VCam SwitchFacing peer={peerId[..Math.Min(8, peerId.Length)]} front={useFront}");
            await hub.SendMediaSignalAsync(
                peerId,
                new RtcSignalPayload(
                    $"vcam-flip-{Environment.TickCount64:x}",
                    "vcam_switch_facing",
                    WindowId: useFront ? "front" : "back",
                    UseFront: useFront)).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Phase3MediaUiHelper.LogDiag($"VCam SwitchFacing EX: {ex.GetType().Name}: {ex.Message}");
        }
    }

    public static void HandleRemoteResponse(string peerId, string? sessionId, bool? accepted, string? error, Phase2SynergyHub hub)
    {
        if (accepted == true)
        {
            bool matched;
            lock (Sync)
            {
                matched = _activePeerId == peerId &&
                    (string.IsNullOrEmpty(_activeSessionId) || string.Equals(_activeSessionId, sessionId, StringComparison.Ordinal));
                if (matched)
                {
                    _statusText = "对端已允许，正在等待摄像头画面…";
                }
            }
            Phase3MediaUiHelper.LogDiag($"VCam resp accepted by {peerId[..Math.Min(8, peerId.Length)]} sid={sessionId} matched={matched}");
            if (matched) hub.TriggerUiRefresh();
            return;
        }

        VirtualCamPreviewWindow? oldPreview = null;
        bool changed = false;
        lock (Sync)
        {
            bool matched = _activePeerId == peerId &&
                (string.IsNullOrEmpty(_activeSessionId) || string.Equals(_activeSessionId, sessionId, StringComparison.Ordinal));
            if (matched)
            {
                _activePeerId = null;
                _activeSessionId = null;
                oldPreview = _preview;
                _preview = null;
                _registrar?.Dispose();
                _registrar = null;
                _host?.Dispose();
                _host = null;
                _statusText = error switch
                {
                    "camera_permission_denied" => "对端未授予相机权限，无法开启虚拟摄像头",
                    "user_denied" => "对端已拒绝虚拟摄像头请求",
                    { Length: > 0 } e => $"对端拒绝或无法开启虚拟摄像头（{e}）",
                    _ => "对端已拒绝虚拟摄像头请求"
                };
                changed = true;
            }
        }
        oldPreview?.Close();
        Phase3MediaUiHelper.LogDiag($"VCam resp denied by {peerId[..Math.Min(8, peerId.Length)]} err={error}");
        if (changed) hub.TriggerUiRefresh();
    }

    private static VirtualCamPreviewWindow CreatePreviewWindow(
        Microsoft.UI.Dispatching.DispatcherQueue dq,
        Phase2SynergyHub hub,
        string peerId,
        string peerName,
        bool initialUseFront)
    {
        VirtualCamPreviewWindow? created = null;
        created = new VirtualCamPreviewWindow(
            dq,
            peerName,
            () => _ = StopAsync(hub, expectedPreview: created),
            useFront => _ = SwitchFacingAsync(hub, useFront),
            initialUseFront);
        return created;
    }

    public static async Task StopAsync(Phase2SynergyHub hub, VirtualCamPreviewWindow? expectedPreview = null)
    {
        try
        {
            string? peerId;
            VirtualCamPreviewWindow? oldPreview;
            lock (Sync)
            {
                if (expectedPreview is not null && !ReferenceEquals(_preview, expectedPreview)) return;
                peerId = _activePeerId;
                _activePeerId = null;
                _activeSessionId = null;
                oldPreview = _preview;
                _preview = null;
                _registrar?.Dispose();
                _registrar = null;
                _host?.Dispose();
                _host = null;
                _statusText = "虚拟摄像头已停止";
            }
            oldPreview?.Close();
            hub.TriggerUiRefresh();
            if (!string.IsNullOrWhiteSpace(peerId))
            {
                await hub.SendMediaSignalAsync(
                    peerId,
                    new RtcSignalPayload($"vcam-stop-{Environment.TickCount64:x}", "vcam_stop")).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            Phase3MediaUiHelper.LogDiag($"VCam Stop EX: {ex.GetType().Name}: {ex.Message}");
        }
    }

    public static void IngestNv12Frame(string peerId, int width, int height, long captureMonoUs, ReadOnlySpan<byte> nv12, Phase2SynergyHub hub)
    {
        if (width <= 0 || height <= 0 || (width & 1) != 0 || (height & 1) != 0) return;
        int expected = VirtualCamRingProtocol.ComputeNv12FrameBytes(width, height);
        if (nv12.Length != expected) return;

        bool shouldRefresh = false;
        VirtualCamPreviewWindow? preview;
        lock (Sync)
        {
            if (_host is null)
            {
                _host = new VirtualCamHost();
                _host.CreateReadyPipe();
                _ = EnsureRegistrarLocked();
                _activePeerId = peerId;
                _activeSessionId = null;
                shouldRefresh = true;
            }
            if (_preview is null && hub.UiDispatcher is { } dq)
            {
                string pName = hub.TrustStore.ListTrusted().FirstOrDefault(p => p.DeviceId == peerId)?.DisplayName ?? peerId[..Math.Min(8, peerId.Length)];
                _preview = CreatePreviewWindow(dq, hub, peerId, pName, _useFront);
            }
            preview = _preview;
            if (!_host.OpenOrCreateLocalRing(width, height)) return;
            if (_host.TryPublishNv12Frame(nv12, width, height, captureMonoUs))
            {
                _publishedFrames++;
                if (_lastWidth != width || _lastHeight != height || _publishedFrames == 1 || (_publishedFrames % 60) == 0)
                {
                    _lastWidth = width;
                    _lastHeight = height;
                    string modeLabel = _host.IsGlobalFrameServerAttached
                        ? "已接入系统虚拟摄像头"
                        : (_registrar?.IsSystemCameraCreated == true ? "已注册系统源（待绑定）" : "本地实时预览 + 共享环模式");
                    string lens = _useFront ? "前置" : "后置";
                    _statusText = $"虚拟摄像头运行中 · {lens} · {modeLabel} · {width}×{height}（已接收 {_publishedFrames} 帧）";
                    Phase3MediaUiHelper.LogDiag($"VCam frame #{_publishedFrames} {width}x{height} front={_useFront}");
                    shouldRefresh = true;
                }
            }
        }
        preview?.RenderNv12(nv12, width, height);
        if (shouldRefresh) hub.TriggerUiRefresh();
    }

    public static void OnPeerStreamEnded(string peerId, Phase2SynergyHub hub)
    {
        bool changed = false;
        VirtualCamPreviewWindow? oldPreview = null;
        lock (Sync)
        {
            if (_activePeerId == peerId)
            {
                _activePeerId = null;
                _activeSessionId = null;
                oldPreview = _preview;
                _preview = null;
                _registrar?.Dispose();
                _registrar = null;
                _host?.Dispose();
                _host = null;
                _statusText = "虚拟摄像头流已结束";
                changed = true;
            }
        }
        oldPreview?.Close();
        if (changed) hub.TriggerUiRefresh();
    }
}
