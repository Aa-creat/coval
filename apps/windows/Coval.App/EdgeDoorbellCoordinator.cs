using System.Security.Cryptography;
using System.Text;
using Coval.Core.Doorbell;
using Coval.Core.Security;

namespace Coval.App;

/// <summary>
/// Doorbell-first remote wake coordinator (PublishTrimmed-safe, zero reflection).
/// Rings the configured Cloudflare Edge WakeGateDO for offline trusted peers when a wake ticket is stored.
/// </summary>
internal static class EdgeDoorbellCoordinator
{
    private static string TicketsPath => Path.Combine(AppLocalState.GetDataDir(), "wake-tickets.txt");

    public static string? LoadWakeTicket(string peerDeviceId)
    {
        if (!File.Exists(TicketsPath)) return null;
        foreach (string line in File.ReadAllLines(TicketsPath))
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

    public static async Task<bool> RingPeerIfConfiguredAsync(
        string localDeviceId,
        TrustedPeerRecord peer,
        CancellationToken ct = default)
    {
        EdgeRelaySettings settings = EdgeSettingsStore.Load();
        if (string.IsNullOrWhiteSpace(settings.BaseUrl)) return false;
        if (!Uri.TryCreate(settings.BaseUrl.Trim(), UriKind.Absolute, out Uri? baseUri) ||
            !string.Equals(baseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            return false;

        string? wakeTicket = LoadWakeTicket(peer.DeviceId);
        if (string.IsNullOrWhiteSpace(wakeTicket)) return false;

        try
        {
            byte[] pairKey = DerivePairKey32(localDeviceId, peer.DeviceId);
            string wakeMsg = $"wake|{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}";
            string? pfxPath = EdgeDoorbellClient.ResolveClientCertPath(AppLocalState.GetDataDir());
            using EdgeDoorbellClient client = EdgeDoorbellClient.CreateWithOptionalPfx(pfxPath);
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
    }

    private static byte[] DerivePairKey32(string localDeviceId, string remoteDeviceId)
    {
        (string a, string b) = string.CompareOrdinal(localDeviceId, remoteDeviceId) <= 0
            ? (localDeviceId, remoteDeviceId)
            : (remoteDeviceId, localDeviceId);
        return SHA256.HashData(Encoding.UTF8.GetBytes($"coval-pair-v5|{a}|{b}"));
    }
}
