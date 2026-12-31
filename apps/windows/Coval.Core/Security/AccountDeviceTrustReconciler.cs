namespace Coval.Core.Security;

public enum AccountDeviceTrustState
{
    Paired,
    UnpairedSameAccount,
    RevokedRemote,
}

public sealed record AccountDirectoryDeviceSummary(
    string DeviceId,
    string Alg,
    bool IsRevoked,
    string? Label = null);

public sealed record ReconciledAccountDevice(
    string DeviceId,
    string Alg,
    AccountDeviceTrustState State,
    bool CanInitiateQuickPair,
    bool MustPurgeLocalTrust,
    string? Label = null);

public sealed record AccountTrustReconciliationResult(
    IReadOnlyList<ReconciledAccountDevice> Devices,
    IReadOnlyList<string> DeviceIdsToPurgeFromLocalTrust,
    IReadOnlyList<string> QuickPairCandidateDeviceIds);

/// <summary>
/// Reconciles remote same-account directory devices against the local TrustStore
/// (spec/protocol.md §2.3-§2.4, Issues #173 & #116):
/// - Same-account membership NEVER implies auto-pairing.
/// - Active devices missing from local TrustStore are classified as UnpairedSameAccount
///   and eligible for explicit single-step Quick Pair.
/// - Remotely revoked devices are flagged for immediate local TrustStore purge.
/// </summary>
public static class AccountDeviceTrustReconciler
{
    public static AccountTrustReconciliationResult Reconcile(
        string localDeviceId,
        IEnumerable<AccountDirectoryDeviceSummary> directoryDevices,
        IEnumerable<string> localTrustedDeviceIds)
    {
        ArgumentNullException.ThrowIfNull(directoryDevices);
        ArgumentNullException.ThrowIfNull(localTrustedDeviceIds);
        string selfId = NormalizeHex64(localDeviceId, nameof(localDeviceId));

        var trustedSet = new HashSet<string>(StringComparer.Ordinal);
        foreach (string raw in localTrustedDeviceIds)
        {
            if (TryNormalizeHex64(raw, out string norm))
            {
                trustedSet.Add(norm);
            }
        }

        // Deduplicate by normalized deviceId; fail closed if any duplicate reports revoked.
        var deduped = new Dictionary<string, AccountDirectoryDeviceSummary>(StringComparer.Ordinal);
        var order = new List<string>();
        foreach (AccountDirectoryDeviceSummary item in directoryDevices)
        {
            if (item is null || !TryNormalizeHex64(item.DeviceId, out string normId)) continue;
            if (string.Equals(normId, selfId, StringComparison.Ordinal)) continue;

            if (deduped.TryGetValue(normId, out AccountDirectoryDeviceSummary? existing))
            {
                bool revoked = existing.IsRevoked || item.IsRevoked;
                string? label = string.IsNullOrWhiteSpace(item.Label) ? existing.Label : item.Label;
                deduped[normId] = existing with { IsRevoked = revoked, Label = label };
            }
            else
            {
                deduped[normId] = item with { DeviceId = normId };
                order.Add(normId);
            }
        }

        var devices = new List<ReconciledAccountDevice>(order.Count);
        var toPurge = new List<string>();
        var quickPairCandidates = new List<string>();

        foreach (string id in order)
        {
            AccountDirectoryDeviceSummary entry = deduped[id];
            bool locallyTrusted = trustedSet.Contains(id);
            if (entry.IsRevoked)
            {
                if (locallyTrusted) toPurge.Add(id);
                devices.Add(new ReconciledAccountDevice(
                    id,
                    entry.Alg,
                    AccountDeviceTrustState.RevokedRemote,
                    CanInitiateQuickPair: false,
                    MustPurgeLocalTrust: locallyTrusted,
                    Label: entry.Label));
            }
            else if (locallyTrusted)
            {
                devices.Add(new ReconciledAccountDevice(
                    id,
                    entry.Alg,
                    AccountDeviceTrustState.Paired,
                    CanInitiateQuickPair: false,
                    MustPurgeLocalTrust: false,
                    Label: entry.Label));
            }
            else
            {
                quickPairCandidates.Add(id);
                devices.Add(new ReconciledAccountDevice(
                    id,
                    entry.Alg,
                    AccountDeviceTrustState.UnpairedSameAccount,
                    CanInitiateQuickPair: true,
                    MustPurgeLocalTrust: false,
                    Label: entry.Label));
            }
        }

        return new AccountTrustReconciliationResult(devices, toPurge, quickPairCandidates);
    }

    private static string NormalizeHex64(string value, string paramName)
    {
        if (!TryNormalizeHex64(value, out string norm))
            throw new ArgumentException("DeviceId must be 64 lowercase hex characters.", paramName);
        return norm;
    }

    private static bool TryNormalizeHex64(string? value, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(value)) return false;
        string norm = value.Trim().ToLowerInvariant();
        if (norm.Length != 64) return false;
        foreach (char c in norm)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        normalized = norm;
        return true;
    }
}
