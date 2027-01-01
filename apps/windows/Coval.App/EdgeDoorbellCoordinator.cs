using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Doorbell;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Platform.Windows;

namespace Coval.App;

/// <summary>
/// Doorbell-first remote wake coordinator (PublishTrimmed-safe, zero reflection).
/// Reuses a shared EdgeDoorbellClient, enforces per-peer cooldown/in-flight dedup,
/// and supports DPAPI-protected wake ticket storage.
/// </summary>
internal static class EdgeDoorbellCoordinator
{
    private const long RingCooldownMs = 60_000L;
    private static readonly object ClientLock = new();
    private static readonly ConcurrentDictionary<string, long> LastRingMonoMs = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, byte> InFlightPeers = new(StringComparer.OrdinalIgnoreCase);
    private static EdgeDoorbellClient? _cachedClient;
    private static string? _cachedPfxPath;
    private static bool _cachedUsesPop;

    private static string DpapiTicketsPath => Path.Combine(AppLocalState.GetDataDir(), "wake-tickets.dpapi");
    private static string LegacyTicketsPath => Path.Combine(AppLocalState.GetDataDir(), "wake-tickets.txt");

    public static string? LoadWakeTicket(string peerDeviceId)
    {
        string? raw = TryReadTicketsText();
        if (string.IsNullOrWhiteSpace(raw)) return null;
        foreach (string line in raw.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            int sep = line.IndexOf('=');
            if (sep <= 0) continue;
            if (string.Equals(line[..sep].Trim(), peerDeviceId, StringComparison.OrdinalIgnoreCase))
            {
                string ticket = line[(sep + 1)..].Trim();
                return string.IsNullOrEmpty(ticket) ? null : ticket;
            }
        }
        return null;
    }

    private static string? TryReadTicketsText()
    {
        if (File.Exists(DpapiTicketsPath))
        {
            try
            {
                string decoded = EdgeSettingsStore.UnprotectDpapiBase64(Convert.ToBase64String(File.ReadAllBytes(DpapiTicketsPath)));
                if (!string.IsNullOrEmpty(decoded)) return decoded;
            }
            catch { }
        }
        return File.Exists(LegacyTicketsPath) ? File.ReadAllText(LegacyTicketsPath, Encoding.UTF8) : null;
    }

    private static EdgeDoorbellClient GetOrCreateClient(string? pfxPath, EdgeRequestPopSigner? popSigner)
    {
        bool usesPop = popSigner is not null;
        lock (ClientLock)
        {
            if (_cachedClient is not null &&
                _cachedUsesPop == usesPop &&
                string.Equals(_cachedPfxPath, pfxPath, StringComparison.OrdinalIgnoreCase))
                return _cachedClient;
            _cachedClient?.Dispose();
            _cachedPfxPath = pfxPath;
            _cachedUsesPop = usesPop;
            _cachedClient = EdgeDoorbellClient.CreateWithOptionalPfx(
                pfxPath,
                popSigner: popSigner,
                popCacheIdentity: WindowsQuickPairRuntime.ActiveDeviceId);
            return _cachedClient;
        }
    }

    public static async Task<bool> RingPeerIfConfiguredAsync(
        string localDeviceId,
        TrustedPeerRecord peer,
        CancellationToken ct = default)
    {
        long now = MonotonicClock.NowMs();
        if (LastRingMonoMs.TryGetValue(peer.DeviceId, out long prev) && now - prev < RingCooldownMs) return false;
        if (!InFlightPeers.TryAdd(peer.DeviceId, 0)) return false;

        try
        {
            EdgeRelaySettings settings = EdgeSettingsStore.Load();
            if (string.IsNullOrWhiteSpace(settings.BaseUrl)) return false;
            if (!Uri.TryCreate(settings.BaseUrl.Trim(), UriKind.Absolute, out Uri? baseUri) ||
                !string.Equals(baseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                return false;

            string? wakeTicket = LoadWakeTicket(peer.DeviceId);
            if (string.IsNullOrWhiteSpace(wakeTicket)) return false;

            byte[]? pairKey = WanAutoDialCoordinator.TryDerivePairKey32(localDeviceId, peer.DeviceId, AppLocalState.ActiveTrustStore);
            if (pairKey is null) return false;
            LastRingMonoMs[peer.DeviceId] = now;
            string wakeMsg = $"wake|{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}";
            string? pfxPath = EdgeDoorbellClient.ResolveClientCertPath(AppLocalState.GetDataDir());
            EdgeDoorbellClient client = GetOrCreateClient(pfxPath, WindowsQuickPairRuntime.CreateOptionalPopSigner());
            EdgeWakeResult result = await client.SendWakeAsync(
                baseUri,
                peer.DeviceId,
                localDeviceId,
                wakeTicket,
                pairKey,
                wakeMsg,
                settings.IssueToken,
                ct).ConfigureAwait(false);
            return result.Accepted;
        }
        catch
        {
            return false;
        }
        finally
        {
            InFlightPeers.TryRemove(peer.DeviceId, out _);
        }
    }
}
