using System.Buffers.Binary;
using Coval.Core.Protocol;

namespace Coval.Core.Media;

public static class MediaFragmentFlags
{
    public const byte None = 0x00;
    public const byte KeyframeIdr = 0x01;
    public const byte CodecCsd = 0x02;
    public const byte OpusFec = 0x04;
    public const byte Eos = 0x08;
}

public static class MediaFragmenter
{
    public static List<byte[]> Fragment(
        byte streamEpoch,
        uint frameId,
        byte flags,
        long captureMonoUs,
        ReadOnlySpan<byte> payload,
        int maxPayloadBytes = MediaFragmentHeader.MaxFragmentPayloadBytes)
    {
        if (maxPayloadBytes <= 0 || maxPayloadBytes > MediaFragmentHeader.MaxFragmentPayloadBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(maxPayloadBytes));
        }

        int total = payload.Length == 0 ? 1 : (payload.Length + maxPayloadBytes - 1) / maxPayloadBytes;
        if (total > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(payload), "Frame exceeds maximum fragment count.");
        }

        var packets = new List<byte[]>(total);
        for (int i = 0; i < total; i++)
        {
            int offset = i * maxPayloadBytes;
            int chunkLen = Math.Min(maxPayloadBytes, payload.Length - offset);
            byte[] packet = new byte[MediaFragmentHeader.SizeBytes + chunkLen];
            var hdr = new MediaFragmentHeader(
                streamEpoch,
                frameId,
                (ushort)i,
                (ushort)total,
                flags,
                captureMonoUs);
            hdr.WriteTo(packet.AsSpan(0, MediaFragmentHeader.SizeBytes));
            if (chunkLen > 0)
            {
                payload.Slice(offset, chunkLen).CopyTo(packet.AsSpan(MediaFragmentHeader.SizeBytes));
            }
            packets.Add(packet);
        }
        return packets;
    }
}

public readonly record struct AssembledMediaFrame(
    byte StreamEpoch,
    uint FrameId,
    byte Flags,
    long CaptureMonoUs,
    byte[] Payload);

public readonly record struct ReassembleResult(
    AssembledMediaFrame? CompletedFrame,
    bool RequestPli);

public sealed class MediaFrameReassembler
{
    private sealed class FrameBucket
    {
        public required byte StreamEpoch { get; init; }
        public required uint FrameId { get; init; }
        public required byte Flags { get; init; }
        public required long CaptureMonoUs { get; init; }
        public required long FirstArrivalMonoMs { get; init; }
        public required byte[]?[] Fragments { get; init; }
        public int ReceivedCount;
        public int TotalBytes;
    }

    private const int MaxFragmentsPerFrame = 512;
    private const int MaxPendingFrames = 32;
    private const long MaxPendingBytes = 8L * 1024 * 1024;
    private readonly object _lock = new();
    private readonly Dictionary<uint, FrameBucket> _pending = new();
    private long _pendingTotalBytes;
    private byte _activeEpoch;
    private bool _hasEpoch;

    public byte ActiveEpoch { get { lock (_lock) return _activeEpoch; } }

    public ReassembleResult Ingest(ReadOnlySpan<byte> packet, long nowMonoMs, double srttMs)
    {
        if (packet.Length < MediaFragmentHeader.SizeBytes)
        {
            return new ReassembleResult(null, false);
        }

        MediaFragmentHeader hdr;
        try
        {
            hdr = MediaFragmentHeader.ReadFrom(packet);
        }
        catch (Exception ex) when (ex is ArgumentException or System.IO.InvalidDataException)
        {
            return new ReassembleResult(null, false);
        }
        if (hdr.FragTotal == 0 || hdr.FragTotal > MaxFragmentsPerFrame || hdr.FragIdx >= hdr.FragTotal)
        {
            return new ReassembleResult(null, false);
        }
        ReadOnlySpan<byte> payload = packet[MediaFragmentHeader.SizeBytes..];

        lock (_lock)
        {
            if (!_hasEpoch)
            {
                _activeEpoch = hdr.StreamEpoch;
                _hasEpoch = true;
            }
            else if (hdr.StreamEpoch != _activeEpoch)
            {
                byte delta = unchecked((byte)(hdr.StreamEpoch - _activeEpoch));
                if (delta < 128)
                {
                    _activeEpoch = hdr.StreamEpoch;
                    _pending.Clear();
                    _pendingTotalBytes = 0;
                }
                else
                {
                    return new ReassembleResult(null, false);
                }
            }

            if (!_pending.TryGetValue(hdr.FrameId, out FrameBucket? bucket))
            {
                if (_pending.Count >= MaxPendingFrames || _pendingTotalBytes + payload.Length > MaxPendingBytes)
                {
                    return new ReassembleResult(null, PruneExpiredAndDetectGapLocked(nowMonoMs, srttMs));
                }
                bucket = new FrameBucket
                {
                    StreamEpoch = hdr.StreamEpoch,
                    FrameId = hdr.FrameId,
                    Flags = hdr.Flags,
                    CaptureMonoUs = hdr.CaptureMonoUs,
                    FirstArrivalMonoMs = nowMonoMs,
                    Fragments = new byte[hdr.FragTotal][]
                };
                _pending[hdr.FrameId] = bucket;
            }

            if (hdr.FragIdx < bucket.Fragments.Length && bucket.Fragments[hdr.FragIdx] is null)
            {
                bucket.Fragments[hdr.FragIdx] = payload.ToArray();
                bucket.ReceivedCount++;
                bucket.TotalBytes += payload.Length;
                _pendingTotalBytes += payload.Length;
            }

            AssembledMediaFrame? completed = null;
            if (bucket.ReceivedCount == bucket.Fragments.Length)
            {
                byte[] assembled = new byte[bucket.TotalBytes];
                int cursor = 0;
                foreach (byte[]? frag in bucket.Fragments)
                {
                    if (frag is null) continue;
                    frag.CopyTo(assembled, cursor);
                    cursor += frag.Length;
                }
                _pending.Remove(hdr.FrameId);
                _pendingTotalBytes = Math.Max(0, _pendingTotalBytes - bucket.TotalBytes);
                completed = new AssembledMediaFrame(
                    bucket.StreamEpoch,
                    bucket.FrameId,
                    bucket.Flags,
                    bucket.CaptureMonoUs,
                    assembled);
            }

            bool needPli = PruneExpiredAndDetectGapLocked(nowMonoMs, srttMs);
            return new ReassembleResult(completed, needPli);
        }
    }

    public bool PruneExpiredAndDetectGap(long nowMonoMs, double srttMs) { lock (_lock) return PruneExpiredAndDetectGapLocked(nowMonoMs, srttMs); }

    private bool PruneExpiredAndDetectGapLocked(long nowMonoMs, double srttMs)
    {
        double deadlineMs = Math.Max(80.0, 2.5 * Math.Max(0.0, srttMs));
        List<uint>? expired = null;
        foreach (KeyValuePair<uint, FrameBucket> kv in _pending)
        {
            if (nowMonoMs - kv.Value.FirstArrivalMonoMs >= deadlineMs)
            {
                expired ??= [];
                expired.Add(kv.Key);
            }
        }
        if (expired is null) return false;
        foreach (uint frameId in expired)
        {
            if (_pending.Remove(frameId, out var b)) _pendingTotalBytes = Math.Max(0, _pendingTotalBytes - b.TotalBytes);
        }
        return true;
    }
}

public sealed class MediaAbrController
{
    public const int MinBitrateBps = 1_500_000;
    public const int MaxBitrateBps = 16_000_000;
    private const long MinQueueFloorBytes = 131_072;

    public int CurrentBitrateBps { get; private set; }

    public MediaAbrController(int initialBitrateBps = 8_000_000)
    {
        CurrentBitrateBps = Math.Clamp(initialBitrateBps, MinBitrateBps, MaxBitrateBps);
    }

    public long ComputeHighWatermarkBytes()
    {
        long budget = (long)(CurrentBitrateBps * 0.06 / 8.0);
        return Math.Max(MinQueueFloorBytes, budget);
    }

    public bool ShouldDropPFrame(long bufferedAmountBytes) =>
        bufferedAmountBytes > ComputeHighWatermarkBytes();

    public int UpdateBitrate(long bufferedAmountBytes, double srttMs, double minRttMs, bool pliTriggered)
    {
        long highWatermark = ComputeHighWatermarkBytes();
        bool congested = pliTriggered
            || bufferedAmountBytes > highWatermark
            || (minRttMs > 0 && srttMs > minRttMs + 25.0);

        if (congested)
        {
            double factor = pliTriggered ? 0.72 : 0.85;
            CurrentBitrateBps = Math.Clamp((int)(CurrentBitrateBps * factor), MinBitrateBps, MaxBitrateBps);
        }
        else if (bufferedAmountBytes < highWatermark / 3)
        {
            CurrentBitrateBps = Math.Clamp((int)(CurrentBitrateBps * 1.08), MinBitrateBps, MaxBitrateBps);
        }
        return CurrentBitrateBps;
    }
}

public sealed class MinRttClockSync
{
    private readonly Queue<(long SampleMonoMs, double RttUs, double OffsetUs)> _window = new();
    private readonly long _windowMs;

    public double EstimatedOffsetUs { get; private set; }
    public double MinRttUs { get; private set; } = double.PositiveInfinity;

    public MinRttClockSync(long windowMs = 15_000)
    {
        _windowMs = windowMs;
    }

    public void RecordSample(long nowMonoMs, long localSendUs, long remoteRecvUs, long localRecvUs)
    {
        double rttUs = Math.Max(0.0, localRecvUs - localSendUs);
        double offsetUs = remoteRecvUs - (localSendUs + rttUs * 0.5);
        _window.Enqueue((nowMonoMs, rttUs, offsetUs));

        while (_window.Count > 0 && nowMonoMs - _window.Peek().SampleMonoMs > _windowMs)
        {
            _window.Dequeue();
        }

        double bestRtt = double.PositiveInfinity;
        double bestOffset = offsetUs;
        foreach (var item in _window)
        {
            if (item.RttUs < bestRtt)
            {
                bestRtt = item.RttUs;
                bestOffset = item.OffsetUs;
            }
        }
        MinRttUs = bestRtt;
        EstimatedOffsetUs = _window.Count == 1
            ? bestOffset
            : (EstimatedOffsetUs * 0.85 + bestOffset * 0.15);
    }

    public static double ComputeAudioResampleRatio(double driftUs)
    {
        // Proportional micro-resampling clamped strictly to +/-0.3% (0.997 .. 1.003).
        double adjustment = Math.Clamp(driftUs / 1_000_000.0 * 0.1, -0.003, 0.003);
        return 1.0 + adjustment;
    }
}

public sealed class InputDeadmanGuard
{
    public const long HeartbeatTimeoutMs = 800;

    private readonly object _lock = new();
    private readonly HashSet<int> _pressedKeys = new();
    private readonly HashSet<int> _pressedButtons = new();
    private long _lastHeartbeatMonoMs;
    private bool _active;

    public bool IsActive { get { lock (_lock) return _active; } }
    public IReadOnlyCollection<int> PressedKeys { get { lock (_lock) return [.. _pressedKeys]; } }
    public IReadOnlyCollection<int> PressedButtons { get { lock (_lock) return [.. _pressedButtons]; } }

    public void OnHeartbeat(long nowMonoMs)
    {
        lock (_lock) { _lastHeartbeatMonoMs = nowMonoMs; _active = true; }
    }

    public bool OnKeyState(int virtualKey, bool down, long nowMonoMs)
    {
        lock (_lock)
        {
            _lastHeartbeatMonoMs = nowMonoMs;
            _active = true;
            if (down) _pressedKeys.Add(virtualKey);
            else _pressedKeys.Remove(virtualKey);

            // Ctrl (0x11) + Alt (0x12) + Esc (0x1B) emergency local release.
            if (_pressedKeys.Contains(0x11) && _pressedKeys.Contains(0x12) && _pressedKeys.Contains(0x1B))
            {
                _pressedKeys.Clear();
                _pressedButtons.Clear();
                _active = false;
                return true;
            }
            return false;
        }
    }

    public void OnMouseButton(int button, bool down, long nowMonoMs)
    {
        lock (_lock)
        {
            _lastHeartbeatMonoMs = nowMonoMs;
            _active = true;
            if (down) _pressedButtons.Add(button);
            else _pressedButtons.Remove(button);
        }
    }

    public bool CheckTimeoutAndRelease(long nowMonoMs)
    {
        lock (_lock)
        {
            if (!_active) return false;
            if (nowMonoMs - _lastHeartbeatMonoMs >= HeartbeatTimeoutMs)
            {
                _pressedKeys.Clear();
                _pressedButtons.Clear();
                _active = false;
                return true;
            }
            return false;
        }
    }

    public (int[] Keys, int[] Buttons) ReleaseAll()
    {
        lock (_lock)
        {
            int[] keys = [.. _pressedKeys];
            int[] buttons = [.. _pressedButtons];
            _pressedKeys.Clear();
            _pressedButtons.Clear();
            _active = false;
            return (keys, buttons);
        }
    }
}
