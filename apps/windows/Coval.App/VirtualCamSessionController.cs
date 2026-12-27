using Coval.Core.Media;
using Coval.Core.Protocol;
using Coval.Platform.Windows;

namespace Coval.App;

/// <summary>
/// Coordinates phone-as-virtual-camera and virtual-microphone sessions on Windows,
/// publishing incoming NV12 frames into VirtualCamHost's 3-slot shared-memory ring
/// consumed by Coval.VirtualCamSource.dll.
/// </summary>
internal static class VirtualCamSessionController
{
    private static readonly object Sync = new();
    private static VirtualCamHost? _host;
    private static VirtualCamPreviewWindow? _preview;
    private static string? _activePeerId;
    private static long _publishedFrames;
    private static long _publishedMicPackets;
    private static int _lastWidth;
    private static int _lastHeight;
    private static string _statusText = "虚拟摄像头未启用";

    public static bool IsActive
    {
        get { lock (Sync) { return _host is not null; } }
    }

    public static string? ActivePeerId
    {
        get { lock (Sync) { return _activePeerId; } }
    }

    public static string StatusText
    {
        get { lock (Sync) { return _statusText; } }
    }

    public static async Task StartFromPeerAsync(Phase2SynergyHub hub, string peerId, string peerName)
    {
        try
        {
            VirtualCamPreviewWindow? oldPreview;
            lock (Sync)
            {
                oldPreview = _preview;
                _preview = null;
                _host?.Dispose();
                _host = new VirtualCamHost();
                _host.CreateReadyPipe();
                _activePeerId = peerId;
                _publishedFrames = 0;
                _publishedMicPackets = 0;
                _lastWidth = 0;
                _lastHeight = 0;
                _statusText = $"已请求「{peerName}」开启手机虚拟摄像头与麦克风…";
                if (hub.UiDispatcher is { } dq)
                {
                    _preview = CreatePreviewWindow(dq, hub, peerId, peerName);
                }
            }
            oldPreview?.Close();
            Phase3MediaUiHelper.LogDiag($"VCam StartFromPeer peer={peerName} ({peerId[..Math.Min(8, peerId.Length)]})");
            hub.TriggerUiRefresh();
            await hub.SendMediaSignalAsync(
                peerId,
                new RtcSignalPayload($"vcam-{Environment.TickCount64:x}", "vcam_start", WindowId: "front")).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Phase3MediaUiHelper.LogDiag($"VCam StartFromPeer EX: {ex.GetType().Name}: {ex.Message}");
        }
    }

    private static VirtualCamPreviewWindow CreatePreviewWindow(Microsoft.UI.Dispatching.DispatcherQueue dq, Phase2SynergyHub hub, string peerId, string peerName)
    {
        VirtualCamPreviewWindow? created = null;
        created = new VirtualCamPreviewWindow(
            dq,
            peerName,
            () => _ = StopAsync(hub, expectedPreview: created),
            useFront => _ = hub.SendMediaSignalAsync(peerId, new RtcSignalPayload($"vcam-{Environment.TickCount64:x}", "vcam_start", WindowId: useFront ? "front" : "back")));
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
                oldPreview = _preview;
                _preview = null;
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
                _activePeerId = peerId;
                shouldRefresh = true;
            }
            if (_preview is null && hub.UiDispatcher is { } dq)
            {
                string pName = hub.TrustStore.ListTrusted().FirstOrDefault(p => p.DeviceId == peerId)?.DisplayName ?? peerId[..Math.Min(8, peerId.Length)];
                _preview = CreatePreviewWindow(dq, hub, peerId, pName);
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
                        ? "已接入系统虚拟摄像头（Global 环）"
                        : "本地实时预览 + 共享环模式";
                    _statusText = $"虚拟摄像头运行中 · {modeLabel} · {width}×{height}（已接收 {_publishedFrames} 帧，麦克风 {_publishedMicPackets} 包）";
                    Phase3MediaUiHelper.LogDiag($"VCam frame #{_publishedFrames} {width}x{height} mic={_publishedMicPackets}");
                    shouldRefresh = true;
                }
            }
        }
        preview?.RenderNv12(nv12, width, height);
        if (shouldRefresh) hub.TriggerUiRefresh();
    }

    public static void IngestMicPcm(string peerId, int sampleRate, int channels, ReadOnlySpan<byte> pcm16)
    {
        if (sampleRate < 8_000 || sampleRate > 192_000 || channels < 1 || channels > 2) return;
        if (pcm16.Length < 4 || (pcm16.Length & 1) != 0) return;
        lock (Sync)
        {
            if (_activePeerId is null) _activePeerId = peerId;
            _publishedMicPackets++;
        }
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
                oldPreview = _preview;
                _preview = null;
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
