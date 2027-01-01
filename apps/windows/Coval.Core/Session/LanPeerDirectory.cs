namespace Coval.Core.Session;

public sealed record LiveDiscoveredPeer(
    string DeviceId,
    string DeviceName,
    string Platform,
    string IpAddress,
    int ControlPort,
    long LastSeenMonoMs);

/// <summary>
/// Thread-safe directory for LAN-discovered peers, remembered endpoints, and auto-dial throttling.
/// </summary>
public sealed class LanPeerDirectory
{
    public const long DefaultStalePeerMs = 30_000L;
    public const long DefaultAutoDialCooldownMs = 15_000L;

    private readonly object _gate = new();
    private readonly string _localDeviceId;
    private readonly int _defaultControlPort;
    private readonly Dictionary<string, LiveDiscoveredPeer> _discoveredPeers = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (string Host, int Port)> _knownEndpoints;
    private readonly Dictionary<string, long> _lastAutoDialMonoMs = new(StringComparer.Ordinal);

    public LanPeerDirectory(
        string localDeviceId,
        IDictionary<string, (string Host, int Port)>? initialEndpoints = null,
        int defaultControlPort = 47820)
    {
        if (string.IsNullOrWhiteSpace(localDeviceId))
            throw new ArgumentException("Local device ID must not be blank.", nameof(localDeviceId));
        if (defaultControlPort is <= 0 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(defaultControlPort), "Control port must be in 1..65535.");

        _localDeviceId = localDeviceId;
        _defaultControlPort = defaultControlPort;
        _knownEndpoints = initialEndpoints is not null
            ? new Dictionary<string, (string Host, int Port)>(initialEndpoints, StringComparer.Ordinal)
            : new Dictionary<string, (string Host, int Port)>(StringComparer.Ordinal);
    }

    public bool RecordBeacon(
        string deviceId,
        string deviceName,
        string platform,
        string ipAddress,
        int controlPort,
        long nowMonoMs,
        bool isTrusted,
        bool strangerDiscoveryActive)
    {
        if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(ipAddress))
            return false;
        if (string.Equals(deviceId, _localDeviceId, StringComparison.Ordinal))
            return false;
        if (!strangerDiscoveryActive && !isTrusted)
            return false;

        int normalizedPort = controlPort is > 0 and <= 65535 ? controlPort : _defaultControlPort;
        lock (_gate)
        {
            bool changed = !_discoveredPeers.TryGetValue(deviceId, out LiveDiscoveredPeer? prev) ||
                           !string.Equals(prev.IpAddress, ipAddress, StringComparison.Ordinal) ||
                           !string.Equals(prev.DeviceName, deviceName, StringComparison.Ordinal);
            _discoveredPeers[deviceId] = new LiveDiscoveredPeer(
                deviceId, deviceName, platform, ipAddress, normalizedPort, nowMonoMs);
            return changed;
        }
    }

    public void ClearDiscovered()
    {
        lock (_gate)
        {
            _discoveredPeers.Clear();
        }
    }

    public List<LiveDiscoveredPeer> SnapshotUntrusted(
        long nowMonoMs,
        Func<string, bool> isTrusted,
        long staleAfterMs = DefaultStalePeerMs)
    {
        ArgumentNullException.ThrowIfNull(isTrusted);
        List<LiveDiscoveredPeer> candidates;
        lock (_gate)
        {
            var stale = _discoveredPeers
                .Where(kv => nowMonoMs - kv.Value.LastSeenMonoMs > staleAfterMs)
                .Select(kv => kv.Key)
                .ToList();
            foreach (string key in stale)
                _discoveredPeers.Remove(key);

            candidates = _discoveredPeers.Values.ToList();
        }

        // Invoke caller-supplied predicate outside _gate to avoid lock-ordering hazards.
        return candidates.Where(p => !isTrusted(p.DeviceId)).ToList();
    }

    public (string Host, int Port)? TryResolveConnectTarget(string deviceId)
    {
        if (string.IsNullOrWhiteSpace(deviceId)) return null;
        lock (_gate)
        {
            if (_discoveredPeers.TryGetValue(deviceId, out LiveDiscoveredPeer? live) &&
                !string.IsNullOrWhiteSpace(live.IpAddress))
            {
                return (live.IpAddress, live.ControlPort);
            }

            if (_knownEndpoints.TryGetValue(deviceId, out var cached) &&
                !string.IsNullOrWhiteSpace(cached.Host))
            {
                return cached;
            }

            return null;
        }
    }

    public (string Host, int Port)? TryGetKnownEndpoint(string deviceId)
    {
        if (string.IsNullOrWhiteSpace(deviceId)) return null;
        lock (_gate)
        {
            return _knownEndpoints.TryGetValue(deviceId, out var cached) ? cached : null;
        }
    }

    public bool TryRememberEndpoint(
        string deviceId,
        string host,
        int port,
        out Dictionary<string, (string Host, int Port)>? snapshot)
    {
        snapshot = null;
        if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(host))
            return false;
        string trimmedHost = host.Trim();
        if (trimmedHost == "127.0.0.1" || trimmedHost == "::1")
            return false;

        int normalizedPort = port is > 0 and <= 65535 ? port : _defaultControlPort;
        lock (_gate)
        {
            if (_knownEndpoints.TryGetValue(deviceId, out var prev) &&
                string.Equals(prev.Host, trimmedHost, StringComparison.Ordinal) &&
                prev.Port == normalizedPort)
            {
                return false;
            }

            _knownEndpoints[deviceId] = (trimmedHost, normalizedPort);
            snapshot = new Dictionary<string, (string Host, int Port)>(_knownEndpoints, StringComparer.Ordinal);
            return true;
        }
    }

    public bool TryClaimAutoDialSlot(
        string deviceId,
        long nowMonoMs,
        long cooldownMs = DefaultAutoDialCooldownMs)
    {
        if (string.IsNullOrWhiteSpace(deviceId)) return false;
        lock (_gate)
        {
            if (_lastAutoDialMonoMs.TryGetValue(deviceId, out long prev) && nowMonoMs - prev < cooldownMs)
                return false;
            _lastAutoDialMonoMs[deviceId] = nowMonoMs;
            return true;
        }
    }
}
