namespace Coval.Core.Session;

/// <summary>
/// Pure, PublishTrimmed-safe power-adaptive scheduling rules for Windows background and foreground loops.
/// Eliminates idle timer wakeups, redundant UDP/BLE polling, hidden-window XAML rebuilds, and static-frame spin,
/// and enters zero-scan deep standby after 30 minutes with no connected peers (doorbell-first wake, opt-in local standby).
/// </summary>
public static class PowerAdaptivePolicy
{
    public const int LanBroadcastStrangerMs = 2_500;
    public const int LanBroadcastDisconnectedMs = 10_000;
    public const int LanBroadcastAllConnectedMs = 60_000;

    public const int WanGuardDisconnectedMs = 20_000;
    public const int WanGuardIdleMs = 60_000;

    public const int BlePeriodicDiscoveryMs = 60_000;
    public const long DeepStandbyDisconnectedMs = 30L * 60_000L; // 30 minutes

    public static bool IsDeepStandby(long allDisconnectedDurationMs) =>
        allDisconnectedDurationMs >= DeepStandbyDisconnectedMs;

    public static int LanBroadcastDelayMs(bool strangerDiscoveryActive, bool hasDisconnectedTrustedPeer, bool isDeepStandby = false)
    {
        if (strangerDiscoveryActive) return LanBroadcastStrangerMs;
        if (isDeepStandby) return 0; // Pause active UDP broadcasts; doorbell or user activity wakes
        return hasDisconnectedTrustedPeer ? LanBroadcastDisconnectedMs : LanBroadcastAllConnectedMs;
    }

    public static int WanGuardIntervalMs(bool hasDisconnectedTrustedPeer, bool isDeepStandby = false) =>
        isDeepStandby ? 0 : (hasDisconnectedTrustedPeer ? WanGuardDisconnectedMs : WanGuardIdleMs);

    public static bool ShouldKeepLocalStandbyListeners(bool isDeepStandby, bool localStandbyEnabled = false) =>
        !isDeepStandby || localStandbyEnabled;

    public static bool ShouldPauseBleWatcher(int activeBleLinks, int trustedPeerCount, bool isDeepStandby = false, bool localStandbyEnabled = false) =>
        (!ShouldKeepLocalStandbyListeners(isDeepStandby, localStandbyEnabled)) || (trustedPeerCount > 0 && activeBleLinks >= trustedPeerCount);

    public static int ScreenCastNextFrameDelayMs(int baseIntervalMs, int consecutiveEmptyFrames)
    {
        int floor = Math.Max(1, baseIntervalMs);
        if (consecutiveEmptyFrames <= 2) return floor;
        if (consecutiveEmptyFrames < 15) return Math.Max(floor, 33);
        return Math.Max(floor, 50);
    }

    public static bool IsDiagLoggingEnabled(string? envValue) =>
        string.Equals(envValue, "1", StringComparison.Ordinal) ||
        string.Equals(envValue, "true", StringComparison.OrdinalIgnoreCase);
}
