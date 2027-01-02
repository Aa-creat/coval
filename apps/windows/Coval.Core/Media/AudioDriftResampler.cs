namespace Coval.Core.Media;

/// <summary>
/// Stereo/mono PCM16 micro-resampler clamped to +/-0.3% (ratio 0.997 .. 1.003) to absorb
/// 20-100 ppm crystal oscillator drift against the WASAPI hardware audio clock.
/// </summary>
public sealed class AudioDriftResampler
{
    public const double MinRatio = 0.997;
    public const double MaxRatio = 1.003;

    private readonly int _channels;
    private readonly short[] _prevFrame;
    private bool _hasPrev;
    private double _phase;

    public AudioDriftResampler(int channels = 2)
    {
        if (channels is < 1 or > 2) throw new ArgumentOutOfRangeException(nameof(channels));
        _channels = channels;
        _prevFrame = new short[channels];
    }

    /// <summary>
    /// Resamples interleaved PCM16 samples into <paramref name="outputInterleaved"/>. Callers should
    /// size the output buffer with <c>ComputeResampleBufferSamples</c> to avoid truncation; if a smaller
    /// buffer is supplied, <c>_phase</c> is clamped to at least <c>-1.0</c> so subsequent calls remain
    /// within bounds.
    /// </summary>
    public int Resample(ReadOnlySpan<short> inputInterleaved, double ratio, Span<short> outputInterleaved)
    {
        double clampedRatio = Math.Clamp(ratio, MinRatio, MaxRatio);
        int inFrames = inputInterleaved.Length / _channels;
        if (inFrames <= 0) return 0;

        int maxOutFrames = outputInterleaved.Length / _channels;
        int outFrames = 0;

        while (outFrames < maxOutFrames)
        {
            int idx0 = (int)Math.Floor(_phase);
            if (idx0 >= inFrames - 1)
            {
                break;
            }
            double frac = _phase - idx0;
            int outBase = outFrames * _channels;

            for (int c = 0; c < _channels; c++)
            {
                short s0 = idx0 < 0
                    ? (_hasPrev ? _prevFrame[c] : inputInterleaved[c])
                    : inputInterleaved[idx0 * _channels + c];
                short s1 = inputInterleaved[(idx0 + 1) * _channels + c];
                double sample = s0 + (s1 - s0) * frac;
                outputInterleaved[outBase + c] = (short)Math.Clamp((int)Math.Round(sample), short.MinValue, short.MaxValue);
            }

            outFrames++;
            _phase += clampedRatio;
        }

        for (int c = 0; c < _channels; c++)
        {
            _prevFrame[c] = inputInterleaved[(inFrames - 1) * _channels + c];
        }
        _hasPrev = true;
        _phase = Math.Max(_phase - inFrames, -1.0);
        return outFrames * _channels;
    }

    public void Reset()
    {
        _hasPrev = false;
        _phase = 0.0;
        Array.Clear(_prevFrame);
    }
}
