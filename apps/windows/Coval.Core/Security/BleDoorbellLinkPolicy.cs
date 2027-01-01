namespace Coval.Core.Security;

/// <summary>
/// Pure, WinRT-free BLE doorbell advertisement parsing, trusted-peer matching,
/// wake-target filtering, and exponential reconnect backoff policy for
/// <c>WindowsBleDoorbellClient</c>.
/// </summary>
public static class BleDoorbellLinkPolicy
{
    public const byte ServiceData16BitAdType = 0x16;
    public const byte ServiceUuidLowByte = 0xFA;
    public const byte ServiceUuidHighByte = 0xC0;
    public const int MinServiceDataLength = 10; // 2-byte 16-bit UUID + 8-byte peer prefix
    public const int PeerPrefixHexLength = 16;

    public const int MaxBackoffStreak = 5;
    public const long BaseBackoffDelayMs = 15_000L;
    // Upper safety cap preserved from WindowsBleDoorbellClient; with MaxBackoffStreak = 5
    // and BaseBackoffDelayMs = 15_000L, the effective streak-5 delay is 240_000L ms (15s * 2^4).
    public const long MaxBackoffDelayMs = 300_000L;

    /// <summary>
    /// Extracts the 16-character lowercase hex peer device-ID prefix from a BLE
    /// 16-bit Service Data AD section (<c>0x16</c>: <c>[0xFA, 0xC0, 8B shortTag]</c>).
    /// </summary>
    public static string? TryExtractPeerPrefix(byte dataType, ReadOnlySpan<byte> data)
    {
        if (dataType != ServiceData16BitAdType || data.Length < MinServiceDataLength) return null;
        if (data[0] != ServiceUuidLowByte || data[1] != ServiceUuidHighByte) return null;
        return Convert.ToHexStringLower(data.Slice(2, 8));
    }

    public static bool IsTrustedPrefix(string? hexPrefix16, IReadOnlyCollection<string> trustedDeviceIds)
    {
        if (string.IsNullOrWhiteSpace(hexPrefix16)) return false;
        foreach (string id in trustedDeviceIds)
        {
            if (id.StartsWith(hexPrefix16, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    public static string? ResolveTargetPeerId(
        string? explicitPeerId,
        string? matchedPeerPrefix,
        IReadOnlyCollection<string> trustedDeviceIds)
    {
        if (!string.IsNullOrWhiteSpace(explicitPeerId)) return explicitPeerId;
        if (!string.IsNullOrWhiteSpace(matchedPeerPrefix))
        {
            foreach (string id in trustedDeviceIds)
            {
                if (id.StartsWith(matchedPeerPrefix, StringComparison.OrdinalIgnoreCase)) return id;
            }
            return null;
        }
        return trustedDeviceIds.Count == 1 ? trustedDeviceIds.First() : null;
    }

    public static bool MatchesWakeTarget(string? targetDeviceId, string? matchedPeerPrefix)
    {
        if (targetDeviceId is not { Length: >= PeerPrefixHexLength } || matchedPeerPrefix is null)
            return true;
        return string.Equals(matchedPeerPrefix, targetDeviceId[..PeerPrefixHexLength], StringComparison.OrdinalIgnoreCase);
    }

    public static long ComputeBackoffDelayMs(int streak)
    {
        int clamped = Math.Clamp(streak, 1, MaxBackoffStreak);
        return Math.Min(BaseBackoffDelayMs << (clamped - 1), MaxBackoffDelayMs);
    }
}

/// <summary>
/// Thread-safe per-key exponential reconnect backoff tracker with injectable monotonic clock.
/// All state transitions and clock reads execute atomically under a single lock so
/// concurrent <see cref="RecordFailure"/>, <see cref="Reset"/>, <see cref="IsInBackoff"/>,
/// and <see cref="TryPropagateActiveBackoff"/> calls remain mutually consistent.
/// </summary>
public sealed class BleDoorbellBackoffTracker
{
    private readonly Func<long> _clockMs;
    private readonly object _sync = new();
    private readonly Dictionary<string, long> _retryAfterMs = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _failStreak = new(StringComparer.Ordinal);

    public BleDoorbellBackoffTracker(Func<long>? clockMs = null)
    {
        _clockMs = clockMs ?? (() => Environment.TickCount64);
    }

    public bool IsInBackoff(string key)
    {
        lock (_sync)
        {
            return _retryAfterMs.TryGetValue(key, out long nextAllowed) && _clockMs() < nextAllowed;
        }
    }

    public long RecordFailure(string key)
    {
        lock (_sync)
        {
            int nextStreak = _failStreak.TryGetValue(key, out int prev)
                ? Math.Min(prev + 1, BleDoorbellLinkPolicy.MaxBackoffStreak)
                : 1;
            _failStreak[key] = nextStreak;
            long retryAt = _clockMs() + BleDoorbellLinkPolicy.ComputeBackoffDelayMs(nextStreak);
            _retryAfterMs[key] = retryAt;
            return retryAt;
        }
    }

    public void Reset(string key)
    {
        lock (_sync)
        {
            _retryAfterMs.Remove(key);
            _failStreak.Remove(key);
        }
    }

    /// <summary>
    /// If <paramref name="sourceKey"/> is currently in backoff, mirrors its retry deadline
    /// onto <paramref name="targetKey"/> and returns <c>true</c>.
    /// </summary>
    public bool TryPropagateActiveBackoff(string sourceKey, string targetKey)
    {
        lock (_sync)
        {
            if (_retryAfterMs.TryGetValue(sourceKey, out long retryAt) && _clockMs() < retryAt)
            {
                _retryAfterMs[targetKey] = retryAt;
                return true;
            }
            return false;
        }
    }
}
