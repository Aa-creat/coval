using Coval.Core.Media;
using Xunit;

namespace Coval.Core.Tests;

public sealed class Phase3MediaPolicyTests
{
    [Theory]
    [InlineData("mouse_move", true)]
    [InlineData("mouse_abs", true)]
    [InlineData("mouse_btn", true)]
    [InlineData("mouse_wheel", true)]
    [InlineData("key_down", true)]
    [InlineData("key_up", true)]
    [InlineData("ime_commit", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsInjectableRemoteInputKind_MatchesExpectedKinds(string? kind, bool expected)
    {
        Assert.Equal(expected, Phase3MediaPolicy.IsInjectableRemoteInputKind(kind));
    }

    [Theory]
    [InlineData("res:0", true, 0)]
    [InlineData("res:1280", true, 1280)]
    [InlineData("res:1920", true, 1920)]
    [InlineData("res:-1", false, 0)]
    [InlineData("res:abc", false, 0)]
    [InlineData("bitrate:1000", false, 0)]
    [InlineData("", false, 0)]
    [InlineData(null, false, 0)]
    public void TryParseResolutionTelemetry_ParsesValidNonNegativeEdges(string? windowId, bool expectedOk, int expectedEdge)
    {
        bool ok = Phase3MediaPolicy.TryParseResolutionTelemetry(windowId, out int edge);
        Assert.Equal(expectedOk, ok);
        Assert.Equal(expectedEdge, edge);
    }

    [Theory]
    [InlineData(1280, Phase3MediaPolicy.Bitrate720pBps)]
    [InlineData(1920, Phase3MediaPolicy.Bitrate1080pBps)]
    [InlineData(0, Phase3MediaPolicy.BitrateNativeBps)]
    [InlineData(2560, Phase3MediaPolicy.BitrateNativeBps)]
    public void SelectInitialBitrateBps_ReturnsExpectedBitrate(int maxLongEdge, int expectedBps)
    {
        Assert.Equal(expectedBps, Phase3MediaPolicy.SelectInitialBitrateBps(maxLongEdge));
    }

    [Fact]
    public void ResolvePeerDisplayTitle_PrefersDisplayNameAndFallsBackToShortPeerId()
    {
        Assert.Equal("Pixel 9", Phase3MediaPolicy.ResolvePeerDisplayTitle("Pixel 9", "abcdef123456"));
        Assert.Equal("abcdef12", Phase3MediaPolicy.ResolvePeerDisplayTitle("   ", "abcdef123456"));
        Assert.Equal("abc", Phase3MediaPolicy.ResolvePeerDisplayTitle(null, "abc"));
        Assert.Equal(string.Empty, Phase3MediaPolicy.ResolvePeerDisplayTitle(null, null));
    }

    [Fact]
    public void FormatStatusAndButtonLabels_CoverSendingIdleAndMuteStates()
    {
        Assert.Equal("自定义状态", Phase3MediaPolicy.FormatMediaSectionStatus(true, "自定义状态", "Phone"));
        Assert.Contains("正在向「Phone」共享电脑屏幕", Phase3MediaPolicy.FormatMediaSectionStatus(true, null, "Phone"));
        Assert.Equal("已停止", Phase3MediaPolicy.FormatMediaSectionStatus(false, "已停止", "Phone"));
        Assert.Contains("已就绪", Phase3MediaPolicy.FormatMediaSectionStatus(false, "  ", "Phone"));

        Assert.Equal("打开「Phone」窗口", Phase3MediaPolicy.FormatGlobalCastButtonLabel(true, "Phone"));
        Assert.Equal("查看「Phone」屏幕", Phase3MediaPolicy.FormatGlobalCastButtonLabel(false, "Phone"));

        Assert.Equal("声音：静音", Phase3MediaPolicy.FormatMuteButtonLabel(true, compact: true));
        Assert.Equal("声音：开启", Phase3MediaPolicy.FormatMuteButtonLabel(false, compact: true));
        Assert.Equal("投屏声音：已静音", Phase3MediaPolicy.FormatMuteButtonLabel(true, compact: false));
        Assert.Equal("投屏声音：已开启", Phase3MediaPolicy.FormatMuteButtonLabel(false, compact: false));
    }

    [Fact]
    public void ShouldRestartDecodePipeline_RequiresPositiveDimensionsAndChangedFormat()
    {
        Assert.False(Phase3MediaPolicy.ShouldRestartDecodePipeline(0, 1080, 1, 0, 0, 0xFF));
        Assert.False(Phase3MediaPolicy.ShouldRestartDecodePipeline(1920, 0, 1, 0, 0, 0xFF));
        Assert.True(Phase3MediaPolicy.ShouldRestartDecodePipeline(1920, 1080, 1, 0, 0, 0xFF));
        Assert.False(Phase3MediaPolicy.ShouldRestartDecodePipeline(1920, 1080, 1, 1920, 1080, 1));
        Assert.True(Phase3MediaPolicy.ShouldRestartDecodePipeline(1280, 720, 1, 1920, 1080, 1));
        Assert.True(Phase3MediaPolicy.ShouldRestartDecodePipeline(1920, 1080, 2, 1920, 1080, 1));
    }
}
