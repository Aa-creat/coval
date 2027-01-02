using Coval.Core.Media;
using Coval.Platform.Windows;
using Xunit;

namespace Coval.Core.Tests;

public sealed class AudioClockSyncAndLoopbackTests
{
    [Fact]
    public void AudioClockDriftController_TracksSenderDriftAndClampsWithinPointThreePercent()
    {
        var ctrl = new AudioClockDriftController();

        // Anchor baseline: sender capture = 1_000_000us, local recv = 1_050_000us, queue on target (3).
        double r0 = ctrl.ComputeResampleRatio(1_000_000, 1_050_000, queuedChunks: 3);
        Assert.True(ctrl.HasBaseline);
        Assert.Equal(1.0, r0, precision: 6);

        // Sender clock runs faster -> arrival offset (local - capture) shrinks by 15ms across chunks.
        double ratioFast = 1.0;
        for (int i = 1; i <= 20; i++)
        {
            long captureUs = 1_000_000L + i * 20_000L;
            long recvUs = 1_050_000L + i * 19_000L; // arrives 1ms earlier per chunk
            ratioFast = ctrl.ComputeResampleRatio(captureUs, recvUs, queuedChunks: 4);
        }
        Assert.True(ratioFast > 1.0, $"Expected speed-up ratio > 1.0, got {ratioFast}");
        Assert.InRange(ratioFast, AudioDriftResampler.MinRatio, AudioDriftResampler.MaxRatio);

        // Sender clock runs slower & queue draining -> ratio slows down smoothly, clamped >= 0.997.
        ctrl.Reset();
        _ = ctrl.ComputeResampleRatio(2_000_000, 2_050_000, queuedChunks: 3);
        double ratioSlow = 1.0;
        for (int i = 1; i <= 20; i++)
        {
            long captureUs = 2_000_000L + i * 20_000L;
            long recvUs = 2_050_000L + i * 21_500L; // arrives 1.5ms later per chunk
            ratioSlow = ctrl.ComputeResampleRatio(captureUs, recvUs, queuedChunks: 1);
        }
        Assert.True(ratioSlow < 1.0, $"Expected slow-down ratio < 1.0, got {ratioSlow}");
        Assert.InRange(ratioSlow, AudioDriftResampler.MinRatio, AudioDriftResampler.MaxRatio);
    }

    [Fact]
    public void AudioClockDriftController_ReanchorsAfterLargePauseOrTimestampReset()
    {
        var ctrl = new AudioClockDriftController();
        _ = ctrl.ComputeResampleRatio(1_000_000, 1_020_000, queuedChunks: 3);

        // Network stall > 500ms should re-anchor baseline instead of pinning resampler forever.
        double afterStall = ctrl.ComputeResampleRatio(1_020_000, 1_900_000, queuedChunks: 3);
        Assert.Equal(0.0, ctrl.SmoothedDriftUs, precision: 6);
        Assert.Equal(1.0, afterStall, precision: 6);

        // Non-monotonic capture timestamp (sender restart) also re-anchors cleanly.
        double afterRestart = ctrl.ComputeResampleRatio(500_000, 1_920_000, queuedChunks: 3);
        Assert.Equal(0.0, ctrl.SmoothedDriftUs, precision: 6);
        Assert.Equal(1.0, afterRestart, precision: 6);
    }

    [Fact]
    public void AudioClockDriftController_LegacyZeroTimestampFallsBackToQueueDepth()
    {
        var ctrl = new AudioClockDriftController();
        double high = ctrl.ComputeResampleRatio(0, 1_000_000, queuedChunks: 6, targetQueuedChunks: 3);
        double low = ctrl.ComputeResampleRatio(0, 1_020_000, queuedChunks: 0, targetQueuedChunks: 3);
        double nominal = ctrl.ComputeResampleRatio(0, 1_040_000, queuedChunks: 3, targetQueuedChunks: 3);

        Assert.False(ctrl.HasBaseline);
        Assert.True(high > 1.0);
        Assert.True(low < 1.0);
        Assert.Equal(1.0, nominal, precision: 6);
        Assert.InRange(high, AudioDriftResampler.MinRatio, AudioDriftResampler.MaxRatio);
        Assert.InRange(low, AudioDriftResampler.MinRatio, AudioDriftResampler.MaxRatio);
    }

    [Fact]
    public void AudioDriftResampler_HandlesSingleFrameAndStandardChunksContinuously()
    {
        var resampler = new AudioDriftResampler(channels: 2);
        short[] outBuf = new short[64];
        int totalOutFrames = 0;

        // Stream 100 single-frame stereo packets (1 frame = 2 samples) without dropping phase.
        for (int i = 0; i < 100; i++)
        {
            short v = (short)(i * 100);
            short[] single = [v, (short)-v];
            int samples = resampler.Resample(single, 1.0, outBuf);
            Assert.Equal(0, samples % 2);
            totalOutFrames += samples / 2;
        }
        // First packet delays by 1 frame to bridge interpolation -> 99 frames emitted for 100 single frames.
        Assert.Equal(99, totalOutFrames);

        // Standard 20ms stereo chunk (960 frames) at +0.3% and -0.3% stays within safe buffer bounds.
        resampler.Reset();
        short[] chunk = new short[960 * 2];
        for (int i = 0; i < 960; i++)
        {
            chunk[i * 2] = (short)(Math.Sin(i * 0.05) * 10_000);
            chunk[i * 2 + 1] = chunk[i * 2];
        }
        int maxOut = WindowsAudioPlaybackEngine.ComputeResampleBufferSamples(chunk.Length, 2, AudioDriftResampler.MinRatio);
        short[] largeOut = new short[maxOut];
        int slowSamples = resampler.Resample(chunk, AudioDriftResampler.MinRatio, largeOut);
        int fastSamples = resampler.Resample(chunk, AudioDriftResampler.MaxRatio, largeOut);
        Assert.True(slowSamples > fastSamples);
        Assert.True(slowSamples <= maxOut);
    }

    [Fact]
    public void AudioDriftResampler_UndersizedOutputBufferClampsPhaseSafely()
    {
        var resampler = new AudioDriftResampler(channels: 2);
        short[] chunk = new short[64 * 2];
        for (int i = 0; i < chunk.Length; i++) chunk[i] = (short)(i * 10);
        short[] tinyOut = new short[4 * 2];

        int firstOut = resampler.Resample(chunk, 1.0, tinyOut);
        Assert.Equal(tinyOut.Length, firstOut);

        // Subsequent call must not throw IndexOutOfRangeException due to _phase < -1.0.
        short[] normalOut = new short[WindowsAudioPlaybackEngine.ComputeResampleBufferSamples(chunk.Length, 2, 1.0)];
        int secondOut = resampler.Resample(chunk, 1.0, normalOut);
        Assert.True(secondOut > 0);
    }

    [Fact]
    public void WindowsAudioLoopbackCapture_ShouldRebindEndpoint_DetectsHotSwapAndInvalidation()
    {
        const string devA = "{0.0.0.00000000}.{aaaaaaaa-1111-2222-3333-444444444444}";
        const string devB = "{0.0.0.00000000}.{bbbbbbbb-1111-2222-3333-444444444444}";

        Assert.False(WindowsAudioLoopbackCapture.ShouldRebindEndpoint(devA, devA, 0));
        Assert.False(WindowsAudioLoopbackCapture.ShouldRebindEndpoint(devA, devA.ToUpperInvariant(), 0));
        Assert.False(WindowsAudioLoopbackCapture.ShouldRebindEndpoint(devA, null, 0));
        Assert.True(WindowsAudioLoopbackCapture.ShouldRebindEndpoint(devA, devB, 0));
        Assert.True(WindowsAudioLoopbackCapture.ShouldRebindEndpoint(devA, devA, WindowsAudioLoopbackCapture.AudclntEDeviceInvalidated));
        Assert.True(WindowsAudioLoopbackCapture.ShouldRebindEndpoint(devA, devA, unchecked((int)0x80070005)));
    }
}
