using System.Collections.Concurrent;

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
/// </summary>
public sealed class BleDoorbellBackoffTracker
{
    private readonly Func<long> _clockMs;
    private readonly ConcurrentDictionary<string, long> _retryAfterMs = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, int> _failStreak = new(StringComparer.Ordinal);

    public BleDoorbellBackoffTracker(Func<long>? clockMs = null)
    {
        _clockMs = clockMs ?? (() => Environment.TickCount64);
    }

    public bool IsInBackoff(string key) =>
        _retryAfterMs.TryGetValue(key, out long nextAllowed) && _clockMs() < nextAllowed;

    public long RecordFailure(string key)
    {
        int streak = _failStreak.AddOrUpdate(key, 1, (_, prev) => Math.Min(prev + 1, BleDoorbellLinkPolicy.MaxBackoffStreak));
        long delayMs = BleDoorbellLinkPolicy.ComputeBackoffDelayMs(streak);
        long retryAt = _clockMs() + delayMs;
        _retryAfterMs[key] = retryAt;
        return retryAt;
    }

    public void Reset(string key)
    {
        _retryAfterMs.TryRemove(key, out _);
        _failStreak.TryRemove(key, out _);
    }

    /// <summary>
    /// If <paramref name="sourceKey"/> is currently in backoff, mirrors its retry deadline
    /// onto <paramref name="targetKey"/> and returns <c>true</c>.
    /// </summary>
    public bool TryPropagateActiveBackoff(string sourceKey, string targetKey)
    {
        if (_retryAfterMs.TryGetValue(sourceKey, out long retryAt) && _clockMs() < retryAt)
        {
            _retryAfterMs[targetKey] = retryAt;
            return true;
        }
        return false;
    }
}
