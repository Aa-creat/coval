namespace Coval.Core.Media;

/// <summary>
/// Estimates incoming audio stream clock drift from sender monotonic capture timestamps and
/// playback queue depth, feeding <see cref="MinRttClockSync.ComputeAudioResampleRatio"/> to
/// produce a smooth +/-0.3% micro-resampling ratio for <see cref="AudioDriftResampler"/>
/// (#115 P1-9).
/// </summary>
/// <remarks>
/// The embedded <see cref="MinRttClockSync"/> instance (<see cref="RecordRttSample"/>,
/// <see cref="EstimatedClockOffsetUs"/>, <see cref="MinRttUs"/>) is a reserved integration hook
/// for future transport-layer RTT ping/pong sampling; playback currently drives
/// <see cref="ComputeResampleRatio"/> from arrival-offset EWMA and queue-depth error.
/// </remarks>
public sealed class AudioClockDriftController
{
    public const double DefaultChunkDurationUs = 20_000.0;
    public const double ResetThresholdUs = 500_000.0;
    private const double DriftEmaAlpha = 0.10;
    private const double BufferErrorWeight = 0.50;

    private readonly object _lock = new();
    private readonly MinRttClockSync _minRttSync;

    private bool _hasBaseline;
    private long _baselineOffsetUs;
    private long _lastCaptureMonoUs;
    private double _smoothedDriftUs;
    private double _lastResampleRatio = 1.0;

    public AudioClockDriftController(long rttWindowMs = 15_000)
    {
        _minRttSync = new MinRttClockSync(rttWindowMs);
    }

    public bool HasBaseline { get { lock (_lock) return _hasBaseline; } }
    public double SmoothedDriftUs { get { lock (_lock) return _smoothedDriftUs; } }
    public double LastResampleRatio { get { lock (_lock) return _lastResampleRatio; } }

    /// <summary>Reserved RTT-sync hook: estimated clock offset from <see cref="RecordRttSample"/> feeds.</summary>
    public double EstimatedClockOffsetUs { get { lock (_lock) return _minRttSync.EstimatedOffsetUs; } }

    /// <summary>Reserved RTT-sync hook: sliding-window minimum RTT from <see cref="RecordRttSample"/> feeds.</summary>
    public double MinRttUs { get { lock (_lock) return _minRttSync.MinRttUs; } }

    /// <summary>Reserved RTT-sync hook for transport-layer ping/pong clock offset sampling.</summary>
    public void RecordRttSample(long nowMonoMs, long localSendUs, long remoteRecvUs, long localRecvUs)
    {
        lock (_lock)
        {
            _minRttSync.RecordSample(nowMonoMs, localSendUs, remoteRecvUs, localRecvUs);
        }
    }

    /// <summary>
    /// Computes the clamped [0.997, 1.003] playback resample ratio for an incoming PCM chunk.
    /// Positive drift (sender ahead / queue filling) increases ratio &gt; 1.0 to drain smoothly;
    /// negative drift (sender behind / queue draining) decreases ratio &lt; 1.0 to avoid underruns.
    /// </summary>
    public double ComputeResampleRatio(
        long captureMonoUs,
        long localRecvMonoUs,
        int queuedChunks,
        int targetQueuedChunks = 3,
        double chunkDurationUs = DefaultChunkDurationUs)
    {
        double safeChunkUs = double.IsFinite(chunkDurationUs) && chunkDurationUs >= 1_000.0
            ? chunkDurationUs
            : DefaultChunkDurationUs;
        double bufferErrorUs = (queuedChunks - targetQueuedChunks) * safeChunkUs;

        lock (_lock)
        {
            double totalDriftUs;
            if (captureMonoUs > 0 && localRecvMonoUs > 0)
            {
                long offsetUs = localRecvMonoUs - captureMonoUs;
                if (!_hasBaseline || captureMonoUs < _lastCaptureMonoUs)
                {
                    _baselineOffsetUs = offsetUs;
                    _lastCaptureMonoUs = captureMonoUs;
                    _smoothedDriftUs = 0.0;
                    _hasBaseline = true;
                }
                else
                {
                    double rawDriftUs = (double)(offsetUs - _baselineOffsetUs);
                    if (Math.Abs(rawDriftUs) > ResetThresholdUs)
                    {
                        _baselineOffsetUs = offsetUs;
                        _smoothedDriftUs = 0.0;
                    }
                    else
                    {
                        _smoothedDriftUs = _smoothedDriftUs * (1.0 - DriftEmaAlpha) + rawDriftUs * DriftEmaAlpha;
                    }
                    _lastCaptureMonoUs = captureMonoUs;
                }

                // Arrival offset decreasing (localRecv - capture shrinks) means sender clock is faster
                // than local playback clock -> negate arrival offset delta so positive drift speeds up playback.
                totalDriftUs = -_smoothedDriftUs + bufferErrorUs * BufferErrorWeight;
            }
            else
            {
                totalDriftUs = bufferErrorUs;
            }

            double ratio = MinRttClockSync.ComputeAudioResampleRatio(totalDriftUs);
            _lastResampleRatio = ratio;
            return ratio;
        }
    }

    public void Reset()
    {
        lock (_lock)
        {
            _hasBaseline = false;
            _baselineOffsetUs = 0;
            _lastCaptureMonoUs = 0;
            _smoothedDriftUs = 0.0;
            _lastResampleRatio = 1.0;
        }
    }
}
