using Coval.Platform.Windows;
using Xunit;

namespace Coval.Core.Tests;

public sealed class WindowsAudioPlaybackEngineTests
{
    [Theory]
    [InlineData(0, 2, 0)]
    [InlineData(-4, 2, 0)]
    [InlineData(3, 2, 0)]
    [InlineData(4, 2, 4)]
    [InlineData(7, 2, 4)]
    [InlineData(3, 1, 2)]
    [InlineData(10, 0, 0)]
    [InlineData(10, 3, 0)]
    public void AlignPcm16ByteLength_TruncatesToWholeFrames(int byteLength, int channels, int expected)
    {
        Assert.Equal(expected, WindowsAudioPlaybackEngine.AlignPcm16ByteLength(byteLength, channels));
    }

    [Fact]
    public void ComputeResampleBufferSamples_ScalesForLargePacketsWhenRatioBelowOne()
    {
        // 48 kHz stereo 200ms packet = 9600 frames = 19200 samples; at ratio 0.9975, output needs >= 9625 frames.
        int inputSamples = 19_200;
        int needed = WindowsAudioPlaybackEngine.ComputeResampleBufferSamples(inputSamples, 2, 0.9975);
        int minExpectedSamples = (int)Math.Ceiling(9600 / 0.9975) * 2;
        Assert.True(needed >= minExpectedSamples, $"Expected >= {minExpectedSamples}, got {needed}");
        Assert.Equal(0, needed % 2);
    }

    [Theory]
    [InlineData(0, 2, 1.0)]
    [InlineData(-8, 2, 1.0)]
    [InlineData(1, 2, 1.0)]
    [InlineData(8, 0, 1.0)]
    [InlineData(8, 3, 1.0)]
    public void ComputeResampleBufferSamples_InvalidInputsReturnZero(int inputSamples, int channels, double ratio)
    {
        Assert.Equal(0, WindowsAudioPlaybackEngine.ComputeResampleBufferSamples(inputSamples, channels, ratio));
    }

    [Fact]
    public void ComputeResampleBufferSamples_NonFiniteRatioFallsBackToUnity()
    {
        int nanSamples = WindowsAudioPlaybackEngine.ComputeResampleBufferSamples(1920, 2, double.NaN);
        int unitySamples = WindowsAudioPlaybackEngine.ComputeResampleBufferSamples(1920, 2, 1.0);
        Assert.Equal(unitySamples, nanSamples);
    }
}
