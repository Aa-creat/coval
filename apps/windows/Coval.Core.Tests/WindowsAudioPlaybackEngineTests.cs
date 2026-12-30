using Coval.Core.Media;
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

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NegativeInfinity)]
    public void ComputeResampleBufferSamples_NonFiniteRatioFallsBackToUnity(double nonFinite)
    {
        int actual = WindowsAudioPlaybackEngine.ComputeResampleBufferSamples(1920, 2, nonFinite);
        int unity = WindowsAudioPlaybackEngine.ComputeResampleBufferSamples(1920, 2, 1.0);
        Assert.Equal(unity, actual);
    }

    [Theory]
    [InlineData(0.0)]
    [InlineData(-1.0)]
    [InlineData(0.1)]
    public void ComputeResampleBufferSamples_LowExtremeRatioClampsToMinRatio(double lowRatio)
    {
        int actual = WindowsAudioPlaybackEngine.ComputeResampleBufferSamples(1920, 2, lowRatio);
        int atMin = WindowsAudioPlaybackEngine.ComputeResampleBufferSamples(1920, 2, AudioDriftResampler.MinRatio);
        Assert.Equal(atMin, actual);
    }

    [Fact]
    public void ComputeResampleBufferSamples_HighExtremeRatioClampsToMaxRatio()
    {
        int actual = WindowsAudioPlaybackEngine.ComputeResampleBufferSamples(1920, 2, 5.0);
        int atMax = WindowsAudioPlaybackEngine.ComputeResampleBufferSamples(1920, 2, AudioDriftResampler.MaxRatio);
        Assert.Equal(atMax, actual);
    }

    [Theory]
    [InlineData(int.MaxValue, 1, 0.5)]
    [InlineData(int.MaxValue, 2, 0.5)]
    [InlineData(int.MaxValue - 1, 2, 0.997)]
    public void ComputeResampleBufferSamples_OverflowReturnsZeroInsteadOfNegative(int inputSamples, int channels, double ratio)
    {
        Assert.Equal(0, WindowsAudioPlaybackEngine.ComputeResampleBufferSamples(inputSamples, channels, ratio));
    }
}
