using Coval.Core.Protocol;

namespace Coval.Core.Media;

/// <summary>
/// Pure, UI-free sizing, bitrate recommendation, codec diagnostics, monotonic PTS progression,
/// and IDR keyframe CSD prepending policies extracted from <c>WindowsScreenCastWindow</c>.
/// </summary>
public static class ScreenCastWindowPolicy
{
    public const int DefaultStreamWidth = 1080;
    public const int DefaultStreamHeight = 2400;
    public const int MinStreamDimension = 320;
    public const int MaxStreamDimension = 8192;
    public const int MinMonitorWidth = 1280;
    public const int MinMonitorHeight = 720;
    public const int MinWindowEdgePx = 360;
    public const int WindowTitleBarHeightPx = 34;
    public const double MinBitrateMbps = 1.5;
    public const double MaxBitrateMbps = 50.0;
    public const long MinPtsStepUs = 1_000L;

    public static double ComputeRecommendedBitrateMbps(int width, int height, byte codecFlag)
    {
        double mp = Math.Max(MinStreamDimension, width) * (double)Math.Max(MinStreamDimension, height) / 1_000_000.0;
        double mbpsPerMp = codecFlag switch
        {
            CvmdStreamProtocol.CodecAv1 => 2.3,
            CvmdStreamProtocol.CodecHevc => 2.9,
            _ => 3.8
        };
        double raw = Math.Clamp(mp * mbpsPerMp, MinBitrateMbps, MaxBitrateMbps);
        return Math.Clamp(Math.Round(raw * 2.0) / 2.0, MinBitrateMbps, MaxBitrateMbps);
    }

    public static (int Width, int Height) ClampStreamDimensions(int width, int height)
    {
        int w = Math.Clamp(width <= 0 ? DefaultStreamWidth : width, MinStreamDimension, MaxStreamDimension);
        int h = Math.Clamp(height <= 0 ? DefaultStreamHeight : height, MinStreamDimension, MaxStreamDimension);
        return (w, h);
    }

    public static (int Width, int Height) ComputeMonitorFittedWindowSize(
        int screenWidth,
        int screenHeight,
        int contentWidth,
        int contentHeight)
    {
        int sw = Math.Max(MinMonitorWidth, screenWidth);
        int sh = Math.Max(MinMonitorHeight, screenHeight);
        int maxW = (int)(sw * 0.90);
        int maxH = (int)(sh * 0.88);
        int targetW = Math.Max(MinWindowEdgePx, contentWidth);
        int targetH = Math.Max(MinWindowEdgePx, contentHeight);
        double scale = Math.Min(1.0, Math.Min((double)maxW / targetW, (double)maxH / targetH));
        int finalW = Math.Max(MinWindowEdgePx, (int)Math.Round(targetW * scale));
        int finalH = Math.Max(MinWindowEdgePx, (int)Math.Round(targetH * scale));
        return (finalW, finalH + WindowTitleBarHeightPx);
    }

    public static string GetCodecLabel(byte codecFlag) => codecFlag switch
    {
        CvmdStreamProtocol.CodecHevc => "HEVC",
        CvmdStreamProtocol.CodecAv1 => "AV1",
        _ => "H.264"
    };

    public static string FormatMediaFailedMessage(byte codecFlag, string? errorMessage) => codecFlag switch
    {
        CvmdStreamProtocol.CodecAv1 => "当前电脑缺少系统 AV1 解码扩展，请在微软商店安装 AV1 Video Extension 或切换编码格式",
        CvmdStreamProtocol.CodecHevc => "当前电脑缺少系统 HEVC 解码扩展，请在发送端切为 H.264 或在微软商店安装 HEVC 视频扩展",
        _ => $"画面解码失败：{errorMessage}"
    };

    public static long ComputeMonotonicPtsUs(long lastPtsUs, long elapsedUs)
    {
        long clampedElapsed = Math.Max(0L, elapsedUs);
        return lastPtsUs < 0 ? 0L : Math.Max(lastPtsUs + MinPtsStepUs, clampedElapsed);
    }

    public static byte[] PrependCsdIfKeyframe(byte flags, byte[] payload, byte[]? csd)
    {
        ArgumentNullException.ThrowIfNull(payload);
        if ((flags & MediaFragmentFlags.KeyframeIdr) != 0 && csd is { Length: > 0 })
        {
            byte[] combined = new byte[csd.Length + payload.Length];
            csd.CopyTo(combined, 0);
            payload.CopyTo(combined, csd.Length);
            return combined;
        }
        return payload;
    }
}
