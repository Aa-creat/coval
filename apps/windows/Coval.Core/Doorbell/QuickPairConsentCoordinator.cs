using Coval.Core.Security;

namespace Coval.Core.Doorbell;

public sealed record QuickPairDirectoryEntry(
    string DeviceId,
    string DisplayName,
    string Alg,
    AccountDeviceTrustState State,
    bool CanInitiateQuickPair,
    bool IsLocallyRevoked,
    bool RequiresRePairConfirmation);

public sealed record QuickPairIncomingPrompt(
    string RequestId,
    string CallerDeviceId,
    string CallerDisplayName,
    string Alg,
    bool IsHybridPqc,
    long RemainingMs,
    bool RequiresRePairConfirmation,
    EdgeQuickPairItem RawItem);

public sealed record QuickPairConsentSnapshot(
    IReadOnlyList<QuickPairDirectoryEntry> PairedDevices,
    IReadOnlyList<QuickPairDirectoryEntry> QuickPairCandidates,
    IReadOnlyList<QuickPairDirectoryEntry> RevokedDevices,
    IReadOnlyList<QuickPairIncomingPrompt> IncomingPrompts);

/// <summary>
/// Pure, reflection-free coordinator projecting same-account directory reconciliation and incoming
/// quick-pair requests into deterministic single-step consent UI state (#173, #133).
/// Enforces zero-auto-pair, filters expired/self/wrong-target prompts, and flags locally revoked
/// peers requiring explicit re-pair confirmation.
/// </summary>
public static class QuickPairConsentCoordinator
{
    public static QuickPairConsentSnapshot BuildSnapshot(
        string localDeviceId,
        AccountTrustReconciliationResult reconciliation,
        IEnumerable<EdgeQuickPairItem> pendingItems,
        IEnumerable<string> locallyRevokedDeviceIds,
        long nowEpochMs)
    {
        string selfId = RequireHex64(localDeviceId, nameof(localDeviceId));
        ArgumentNullException.ThrowIfNull(reconciliation);
        ArgumentNullException.ThrowIfNull(pendingItems);
        ArgumentNullException.ThrowIfNull(locallyRevokedDeviceIds);

        var localRevoked = new HashSet<string>(StringComparer.Ordinal);
        foreach (string raw in locallyRevokedDeviceIds)
        {
            string? norm = TryNormalizeHex64(raw);
            if (norm is not null)
                localRevoked.Add(norm);
        }

        var paired = new List<QuickPairDirectoryEntry>();
        var candidates = new List<QuickPairDirectoryEntry>();
        var revoked = new List<QuickPairDirectoryEntry>();

        foreach (ReconciledAccountDevice device in reconciliation.Devices)
        {
            string? normId = TryNormalizeHex64(device.DeviceId);
            if (normId is null || string.Equals(normId, selfId, StringComparison.Ordinal))
                continue;

            bool isLocallyRevoked = localRevoked.Contains(normId);
            string displayName = TrustStoreCodec.SanitizeDisplayName(
                string.IsNullOrWhiteSpace(device.Label) ? normId[..12] : device.Label);

            var entry = new QuickPairDirectoryEntry(
                DeviceId: normId,
                DisplayName: displayName,
                Alg: device.Alg,
                State: device.State,
                CanInitiateQuickPair: device.CanInitiateQuickPair && device.State == AccountDeviceTrustState.UnpairedSameAccount,
                IsLocallyRevoked: isLocallyRevoked,
                RequiresRePairConfirmation: isLocallyRevoked && device.State == AccountDeviceTrustState.UnpairedSameAccount);

            switch (device.State)
            {
                case AccountDeviceTrustState.Paired:
                    if (isLocallyRevoked)
                        revoked.Add(entry with { CanInitiateQuickPair = false });
                    else
                        paired.Add(entry);
                    break;
                case AccountDeviceTrustState.UnpairedSameAccount:
                    candidates.Add(entry);
                    break;
                case AccountDeviceTrustState.RevokedRemote:
                    revoked.Add(entry with { CanInitiateQuickPair = false });
                    break;
            }
        }

        var dedupedPrompts = new Dictionary<string, EdgeQuickPairItem>(StringComparer.Ordinal);
        foreach (EdgeQuickPairItem item in pendingItems)
        {
            if (item is null) continue;
            if (!string.Equals(item.Status?.Trim(), "pending", StringComparison.OrdinalIgnoreCase))
                continue;
            if (item.ExpiresAtMs <= nowEpochMs)
                continue;
            if (string.IsNullOrWhiteSpace(item.RequestId) || string.IsNullOrWhiteSpace(item.CallerEphemeralPubKeyB64))
                continue;

            string? callerId = TryNormalizeHex64(item.CallerDeviceId);
            string? targetId = TryNormalizeHex64(item.TargetDeviceId);
            if (callerId is null || targetId is null)
                continue;
            if (!string.Equals(targetId, selfId, StringComparison.Ordinal))
                continue;
            if (string.Equals(callerId, selfId, StringComparison.Ordinal))
                continue;

            string reqId = item.RequestId.Trim().ToLowerInvariant();
            if (!dedupedPrompts.TryGetValue(reqId, out EdgeQuickPairItem? existing) ||
                item.CreatedAtMs >= existing.CreatedAtMs)
            {
                dedupedPrompts[reqId] = item;
            }
        }

        var prompts = dedupedPrompts
            .Select(kvp =>
            {
                EdgeQuickPairItem item = kvp.Value;
                string callerId = item.CallerDeviceId.Trim().ToLowerInvariant();
                string alg = item.Alg?.Trim() ?? string.Empty;
                string callerName = TrustStoreCodec.SanitizeDisplayName(
                    string.IsNullOrWhiteSpace(item.CallerLabel) ? callerId[..12] : item.CallerLabel);
                return new QuickPairIncomingPrompt(
                    RequestId: kvp.Key,
                    CallerDeviceId: callerId,
                    CallerDisplayName: callerName,
                    Alg: alg,
                    IsHybridPqc: string.Equals(alg, QuickPairKeyDerivation.AlgX25519MlKem768, StringComparison.Ordinal),
                    RemainingMs: item.ExpiresAtMs - nowEpochMs,
                    RequiresRePairConfirmation: localRevoked.Contains(callerId),
                    RawItem: item);
            })
            .OrderBy(p => p.RemainingMs)
            .ThenBy(p => p.RequestId, StringComparer.Ordinal)
            .ToList();

        paired.Sort((a, b) => string.CompareOrdinal(a.DeviceId, b.DeviceId));
        candidates.Sort((a, b) => string.CompareOrdinal(a.DeviceId, b.DeviceId));
        revoked.Sort((a, b) => string.CompareOrdinal(a.DeviceId, b.DeviceId));

        return new QuickPairConsentSnapshot(paired, candidates, revoked, prompts);
    }

    private static string RequireHex64(string value, string paramName)
    {
        string? norm = TryNormalizeHex64(value);
        if (norm is null)
            throw new ArgumentException($"{paramName} must be 64 hex characters.", paramName);
        return norm;
    }

    private static string? TryNormalizeHex64(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        string norm = value.Trim().ToLowerInvariant();
        return TrustStoreCodec.IsLowerHex64(norm) ? norm : null;
    }
}
