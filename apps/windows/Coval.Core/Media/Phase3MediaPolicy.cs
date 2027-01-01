namespace Coval.Core.Media;

/// <summary>
/// Pure UI-free policies for Windows media/screen-cast runtime coordination.
/// </summary>
public static class Phase3MediaPolicy
{
    public const int Bitrate720pBps = 3_500_000;
    public const int Bitrate1080pBps = 7_500_000;
    public const int BitrateNativeBps = 11_000_000;

    public static bool IsInjectableRemoteInputKind(string? kind) =>
        kind is "mouse_move" or "mouse_abs" or "mouse_btn" or "mouse_wheel" or "key_down" or "key_up";

    public static bool TryParseResolutionTelemetry(string? windowId, out int maxEdge)
    {
        maxEdge = 0;
        if (string.IsNullOrEmpty(windowId) || !windowId.StartsWith("res:", StringComparison.Ordinal))
            return false;
        if (!int.TryParse(windowId.AsSpan(4), out int parsed) || parsed < 0)
            return false;
        maxEdge = parsed;
        return true;
    }

    public static int SelectInitialBitrateBps(int maxLongEdge) => maxLongEdge switch
    {
        1280 => Bitrate720pBps,
        1920 => Bitrate1080pBps,
        _ => BitrateNativeBps
    };

    public static string ResolvePeerDisplayTitle(string? displayName, string? peerId)
    {
        if (!string.IsNullOrWhiteSpace(displayName))
            return displayName;
        if (string.IsNullOrEmpty(peerId))
            return string.Empty;
        return peerId[..Math.Min(8, peerId.Length)];
    }

    public static string FormatMediaSectionStatus(bool isSendingToPeer, string? senderStatus, string peerDisplayName)
    {
        if (isSendingToPeer)
            return senderStatus ?? $"正在向「{peerDisplayName}」共享电脑屏幕";
        return !string.IsNullOrWhiteSpace(senderStatus)
            ? senderStatus
            : $"已就绪：点击下方按钮可将电脑屏幕实时共享到「{peerDisplayName}」。";
    }

    public static string FormatGlobalCastButtonLabel(bool hasActiveViewer, string peerDisplayName) =>
        hasActiveViewer ? $"打开「{peerDisplayName}」窗口" : $"查看「{peerDisplayName}」屏幕";

    public static string FormatMuteButtonLabel(bool isMuted, bool compact) => compact
        ? (isMuted ? "声音：静音" : "声音：开启")
        : (isMuted ? "投屏声音：已静音" : "投屏声音：已开启");

    public static bool ShouldRestartDecodePipeline(
        int width,
        int height,
        byte codecFlag,
        int lastWidth,
        int lastHeight,
        byte lastCodecFlag) =>
        width > 0 && height > 0 && (width != lastWidth || height != lastHeight || codecFlag != lastCodecFlag);
}
