namespace Coval.Core.Security;

/// <summary>
/// Deterministic, zero-reflection serializer and validator for Windows trust-store and revoked-store persistence.
/// </summary>
public static class TrustStoreCodec
{
    public static bool IsLowerHex64(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length != 64)
            return false;
        foreach (char c in value)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                return false;
        }
        return true;
    }

    public static string SanitizeDisplayName(string? displayName)
    {
        if (string.IsNullOrWhiteSpace(displayName))
            return "Unknown Device";
        string cleaned = displayName
            .Replace('|', ' ')
            .Replace('\r', ' ')
            .Replace('\n', ' ')
            .Trim();
        return cleaned.Length == 0 ? "Unknown Device" : cleaned;
    }

    public static string SerializeTrusted(IEnumerable<TrustedPeerRecord> trusted)
    {
        ArgumentNullException.ThrowIfNull(trusted);
        var lines = new List<string>();
        foreach (TrustedPeerRecord peer in trusted)
        {
            if (!IsLowerHex64(peer.DeviceId))
                continue;
            string safeName = SanitizeDisplayName(peer.DisplayName);
            string? secretHex = peer.PairSecretHex?.Trim();
            lines.Add(IsLowerHex64(secretHex)
                ? $"{peer.DeviceId}|{safeName}|{secretHex}"
                : $"{peer.DeviceId}|{safeName}");
        }
        return string.Join("\n", lines);
    }

    public static IReadOnlyList<TrustedPeerRecord> DeserializeTrusted(string text, long loadedAtMonoMs)
    {
        if (string.IsNullOrWhiteSpace(text))
            return Array.Empty<TrustedPeerRecord>();
        var list = new List<TrustedPeerRecord>();
        foreach (string line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            string[] parts = line.Split('|');
            if (parts.Length < 2)
                continue;
            string id = parts[0].Trim();
            string name = SanitizeDisplayName(parts[1]);
            string? secretHex = parts.Length >= 3 ? parts[2].Trim() : null;
            if (!IsLowerHex64(secretHex))
                secretHex = null;
            if (IsLowerHex64(id))
            {
                list.Add(new TrustedPeerRecord(id, name, loadedAtMonoMs, secretHex));
            }
        }
        return list;
    }

    public static string SerializeRevoked(IEnumerable<string> revokedIds)
    {
        ArgumentNullException.ThrowIfNull(revokedIds);
        return string.Join("\n", revokedIds.Where(IsLowerHex64));
    }

    public static IReadOnlyList<string> DeserializeRevoked(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return Array.Empty<string>();
        var list = new List<string>();
        foreach (string line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (IsLowerHex64(line))
                list.Add(line);
        }
        return list;
    }
}
