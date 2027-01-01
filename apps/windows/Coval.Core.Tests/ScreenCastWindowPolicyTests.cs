using Coval.Core.Media;
using Coval.Core.Protocol;
using Xunit;

namespace Coval.Core.Tests;

public sealed class ScreenCastWindowPolicyTests
{
    [Fact]
    public void ComputeRecommendedBitrateMbps_ScalesByCodecAndClamps()
    {
        Assert.Equal(1.5, ScreenCastWindowPolicy.ComputeRecommendedBitrateMbps(100, 100, CvmdStreamProtocol.CodecAv1));
        Assert.Equal(5.0, ScreenCastWindowPolicy.ComputeRecommendedBitrateMbps(1920, 1080, CvmdStreamProtocol.CodecAv1));
        Assert.Equal(6.0, ScreenCastWindowPolicy.ComputeRecommendedBitrateMbps(1920, 1080, CvmdStreamProtocol.CodecHevc));
        Assert.Equal(8.0, ScreenCastWindowPolicy.ComputeRecommendedBitrateMbps(1920, 1080, CvmdStreamProtocol.CodecH264));
        Assert.Equal(50.0, ScreenCastWindowPolicy.ComputeRecommendedBitrateMbps(8192, 8192, CvmdStreamProtocol.CodecH264));
    }

    [Fact]
    public void ClampStreamDimensions_AppliesDefaultsAndBounds()
    {
        Assert.Equal((1080, 2400), ScreenCastWindowPolicy.ClampStreamDimensions(0, -10));
        Assert.Equal((320, 320), ScreenCastWindowPolicy.ClampStreamDimensions(100, 200));
        Assert.Equal((8192, 8192), ScreenCastWindowPolicy.ClampStreamDimensions(10000, 9000));
        Assert.Equal((1920, 1080), ScreenCastWindowPolicy.ClampStreamDimensions(1920, 1080));
    }

    [Fact]
    public void ComputeMonitorFittedWindowSize_FitsProportionallyWithTitleBar()
    {
        // 1080x2400 portrait on 1920x1080 monitor: maxH = 950 -> scale = 950/2400 -> 428x950 + 34 title bar
        (int w, int h) = ScreenCastWindowPolicy.ComputeMonitorFittedWindowSize(1920, 1080, 1080, 2400);
        Assert.Equal(428, w);
        Assert.Equal(984, h);

        // Small monitor floor (1280x720) and minimum window edge (360)
        (int minW, int minH) = ScreenCastWindowPolicy.ComputeMonitorFittedWindowSize(800, 600, 100, 100);
        Assert.Equal(360, minW);
        Assert.Equal(394, minH);
    }

    [Fact]
    public void CodecLabelAndMediaFailedMessage_CoverAllCodecs()
    {
        Assert.Equal("HEVC", ScreenCastWindowPolicy.GetCodecLabel(CvmdStreamProtocol.CodecHevc));
        Assert.Equal("AV1", ScreenCastWindowPolicy.GetCodecLabel(CvmdStreamProtocol.CodecAv1));
        Assert.Equal("H.264", ScreenCastWindowPolicy.GetCodecLabel(CvmdStreamProtocol.CodecH264));

        Assert.Contains("AV1", ScreenCastWindowPolicy.FormatMediaFailedMessage(CvmdStreamProtocol.CodecAv1, "err"));
        Assert.Contains("HEVC", ScreenCastWindowPolicy.FormatMediaFailedMessage(CvmdStreamProtocol.CodecHevc, "err"));
        Assert.Equal("画面解码失败：boom", ScreenCastWindowPolicy.FormatMediaFailedMessage(CvmdStreamProtocol.CodecH264, "boom"));
    }

    [Fact]
    public void ComputeMonotonicPtsUs_EnforcesZeroStartAndStrictMonotonicity()
    {
        Assert.Equal(0L, ScreenCastWindowPolicy.ComputeMonotonicPtsUs(-1L, 50_000L));
        Assert.Equal(1_000L, ScreenCastWindowPolicy.ComputeMonotonicPtsUs(0L, 0L));
        Assert.Equal(1_000L, ScreenCastWindowPolicy.ComputeMonotonicPtsUs(0L, -500L));
        Assert.Equal(16_667L, ScreenCastWindowPolicy.ComputeMonotonicPtsUs(0L, 16_667L));
        Assert.Equal(17_667L, ScreenCastWindowPolicy.ComputeMonotonicPtsUs(16_667L, 16_000L));
    }

    [Fact]
    public void PrependCsdIfKeyframe_PrependsOnlyOnIdrWithNonEmptyCsd()
    {
        byte[] payload = [10, 20, 30];
        byte[] csd = [1, 2];

        Assert.Same(payload, ScreenCastWindowPolicy.PrependCsdIfKeyframe(0, payload, csd));
        Assert.Same(payload, ScreenCastWindowPolicy.PrependCsdIfKeyframe(MediaFragmentFlags.KeyframeIdr, payload, null));
        Assert.Same(payload, ScreenCastWindowPolicy.PrependCsdIfKeyframe(MediaFragmentFlags.KeyframeIdr, payload, []));
        Assert.Equal(new byte[] { 1, 2, 10, 20, 30 }, ScreenCastWindowPolicy.PrependCsdIfKeyframe(MediaFragmentFlags.KeyframeIdr, payload, csd));
        Assert.Throws<ArgumentNullException>(() => ScreenCastWindowPolicy.PrependCsdIfKeyframe(0, null!, csd));
    }
}
