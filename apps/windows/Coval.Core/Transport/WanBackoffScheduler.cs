namespace Coval.Core.Transport;

/// <summary>
/// Schedules WAN SCTP bulk data chunks so background file transfers yield to active media streams.
/// Enforces v5.0 spec: normal 256 KiB chunks; during active media, caps chunks to 32 KiB and pauses
/// pumping whenever bufferedAmount >= 32 KiB or SRTT > minRTT + 25 ms.
/// </summary>
public sealed class WanBackoffScheduler
{
    public const int NormalChunkBytes = 256 * 1024;
    public const int MediaActiveChunkBytes = 32 * 1024;
    public const long MediaActiveLowWatermarkBytes = 32 * 1024;
    public const double SrttBackoffDeltaMs = 25.0;

    private readonly object _gate = new();
    private bool _mediaActive;
    private double _srttMs;
    private double _minRttMs;

    public bool IsMediaActive
    {
        get { lock (_gate) return _mediaActive; }
    }

    public double CurrentSrttMs
    {
        get { lock (_gate) return _srttMs; }
    }

    public double CurrentMinRttMs
    {
        get { lock (_gate) return _minRttMs; }
    }

    public void SetMediaActive(bool active)
    {
        lock (_gate)
        {
            _mediaActive = active;
        }
    }

    public void UpdateRtt(double srttMs, double minRttMs)
    {
        lock (_gate)
        {
            _srttMs = Math.Max(0.0, srttMs);
            if (minRttMs > 0.0)
            {
                _minRttMs = _minRttMs <= 0.0 ? minRttMs : Math.Min(_minRttMs, minRttMs);
            }
        }
    }

    public void ResetRtt()
    {
        lock (_gate)
        {
            _srttMs = 0.0;
            _minRttMs = 0.0;
        }
    }

    public int GetCurrentChunkLimitBytes()
    {
        lock (_gate)
        {
            return _mediaActive ? MediaActiveChunkBytes : NormalChunkBytes;
        }
    }

    public bool ShouldPauseBulkData(long dataChannelBufferedBytes)
    {
        lock (_gate)
        {
            if (!_mediaActive) return false;
            if (dataChannelBufferedBytes >= MediaActiveLowWatermarkBytes) return true;
            if (_minRttMs > 0.0 && _srttMs > _minRttMs + SrttBackoffDeltaMs) return true;
            return false;
        }
    }

    public int ComputeNextChunkSize(int remainingBytes, long dataChannelBufferedBytes)
    {
        if (remainingBytes <= 0) return 0;
        if (ShouldPauseBulkData(dataChannelBufferedBytes)) return 0;
        return Math.Min(remainingBytes, GetCurrentChunkLimitBytes());
    }
}
