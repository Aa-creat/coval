using System.Security.Cryptography;
using Coval.Core.Security;

namespace Coval.Core.Doorbell;

/// <summary>
/// Persistence callback for writing deterministically serialized trusted and revoked peer snapshots.
/// </summary>
public interface ITrustStorePersistence
{
    void SaveTrusted(string serializedTrusted);
    void SaveRevoked(string serializedRevoked);
}

/// <summary>
/// Bridges <see cref="SameAccountQuickPairService"/> with local <see cref="TrustStore"/> state
/// and <see cref="TrustStoreCodec"/> persistence (#173, #116, #133):
/// - Directory sync never auto-pairs unpaired devices, and immediately purges + persists remotely revoked peers.
/// - Explicit Quick Pair consent checks local revocation fail-closed before network traffic, stages and persists
///   snapshots before mutating in-memory trust state under a bridge-level mutation lock, and records the peer and
///   derived PairSecretHex into TrustStore.
/// - Remote revocation only purges local trust after server confirmation, persisting revoked before trusted
///   so single-write or first-write failures keep memory and disk consistent, while partial-write failures
///   remain fail-closed on disk upon reload.
/// </summary>
public sealed class QuickPairTrustStoreBridge
{
    private readonly object _mutationGate = new();
    private readonly SameAccountQuickPairService _service;
    private readonly TrustStore _trustStore;
    private readonly ITrustStorePersistence? _persistence;
    private readonly Func<long> _monoNowMs;

    public QuickPairTrustStoreBridge(
        SameAccountQuickPairService service,
        TrustStore trustStore,
        ITrustStorePersistence? persistence = null,
        Func<long>? monoNowMs = null)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        _trustStore = trustStore ?? throw new ArgumentNullException(nameof(trustStore));
        _persistence = persistence;
        _monoNowMs = monoNowMs ?? (() => Environment.TickCount64);
    }

    public async Task<SameAccountDirectorySnapshot> RefreshDirectoryAndSyncTrustAsync(
        string baseUrl,
        string localDeviceId,
        ECDsa deviceIdentityKey,
        CancellationToken ct = default)
    {
        string[] currentTrustedIds = _trustStore
            .ListTrusted()
            .Select(p => p.DeviceId)
            .ToArray();

        var toPurge = new List<string>();
        SameAccountDirectorySnapshot snapshot = await _service.RefreshDirectoryAndReconcileAsync(
            baseUrl: baseUrl,
            localDeviceId: localDeviceId,
            deviceIdentityKey: deviceIdentityKey,
            localTrustedDeviceIds: currentTrustedIds,
            onPurgeLocalTrust: revokedId => toPurge.Add(revokedId),
            ct: ct).ConfigureAwait(false);

        if (toPurge.Count > 0)
        {
            ApplyStagedMutation(revokedFirst: true, persistRevoked: true, store =>
            {
                foreach (string revokedId in toPurge)
                {
                    store.Revoke(revokedId);
                }
            });
        }

        return snapshot;
    }

    public Task<QuickPairOrchestrationResult> StartQuickPairAndPersistTrustAsync(
        string baseUrl,
        string localDeviceId,
        ECDsa deviceIdentityKey,
        string targetDeviceId,
        string? targetDisplayName = null,
        string alg = EdgeQuickPairClient.AlgX25519,
        int ttlMs = EdgeQuickPairClient.MaxTtlMs,
        TimeSpan? pollInterval = null,
        int maxPollAttempts = 90,
        string? callerLabel = null,
        bool allowRePairPreviouslyRevoked = false,
        CancellationToken ct = default)
    {
        EnsureNotBlockedByLocalRevocation(targetDeviceId, allowRePairPreviouslyRevoked);
        return _service.StartQuickPairAsync(
            baseUrl: baseUrl,
            localDeviceId: localDeviceId,
            deviceIdentityKey: deviceIdentityKey,
            targetDeviceId: targetDeviceId,
            alg: alg,
            ttlMs: ttlMs,
            pollInterval: pollInterval,
            maxPollAttempts: maxPollAttempts,
            callerLabel: callerLabel,
            onTrustEstablished: (peerId, pairSecretHex, _) =>
            {
                CommitEstablishedTrust(
                    peerId,
                    targetDisplayName,
                    pairSecretHex,
                    allowRePairPreviouslyRevoked);
            },
            ct: ct);
    }

    public Task<QuickPairOrchestrationResult> ApproveIncomingRequestAndPersistTrustAsync(
        string baseUrl,
        string localDeviceId,
        ECDsa deviceIdentityKey,
        EdgeQuickPairItem pendingItem,
        bool allowRePairPreviouslyRevoked = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(pendingItem);
        EnsureNotBlockedByLocalRevocation(pendingItem.CallerDeviceId, allowRePairPreviouslyRevoked);
        return _service.ApproveIncomingRequestAsync(
            baseUrl: baseUrl,
            localDeviceId: localDeviceId,
            deviceIdentityKey: deviceIdentityKey,
            pendingItem: pendingItem,
            onTrustEstablished: (peerId, pairSecretHex, _) =>
            {
                CommitEstablishedTrust(
                    peerId,
                    pendingItem.CallerLabel,
                    pairSecretHex,
                    allowRePairPreviouslyRevoked);
            },
            ct: ct);
    }

    public async Task<EdgeRevokeOutcome> RevokeDeviceAndPersistPurgeAsync(
        string baseUrl,
        ECDsa deviceIdentityKey,
        string targetDeviceId,
        string? reason = null,
        CancellationToken ct = default)
    {
        string? confirmedRevokedId = null;
        EdgeRevokeOutcome outcome = await _service.RevokeDeviceAndPurgeLocalTrustAsync(
            baseUrl: baseUrl,
            deviceIdentityKey: deviceIdentityKey,
            targetDeviceId: targetDeviceId,
            reason: reason,
            onPurgeLocalTrust: revokedId => confirmedRevokedId = revokedId,
            ct: ct).ConfigureAwait(false);

        if (outcome.Ok && confirmedRevokedId is not null)
        {
            ApplyStagedMutation(revokedFirst: true, persistRevoked: true, store =>
            {
                store.Revoke(confirmedRevokedId);
            });
        }

        return outcome;
    }

    private void EnsureNotBlockedByLocalRevocation(string? peerDeviceId, bool allowRePairPreviouslyRevoked)
    {
        if (allowRePairPreviouslyRevoked || string.IsNullOrWhiteSpace(peerDeviceId))
        {
            return;
        }
        string normalizedId = peerDeviceId.Trim().ToLowerInvariant();
        if (_trustStore.IsRevoked(normalizedId))
        {
            throw new InvalidOperationException(
                $"Peer {normalizedId} is locally revoked and requires explicit re-pair approval.");
        }
    }

    private void CommitEstablishedTrust(
        string peerDeviceId,
        string? displayName,
        string pairSecretHex,
        bool allowRePairPreviouslyRevoked)
    {
        string normalizedId = peerDeviceId.Trim().ToLowerInvariant();
        if (!TrustStoreCodec.IsLowerHex64(normalizedId))
            throw new ArgumentException("Peer deviceId must be 64 lowercase hex characters.", nameof(peerDeviceId));
        string normalizedSecret = pairSecretHex.Trim().ToLowerInvariant();
        if (!TrustStoreCodec.IsLowerHex64(normalizedSecret))
            throw new ArgumentException("PairSecretHex must be 64 lowercase hex characters.", nameof(pairSecretHex));

        string safeName = TrustStoreCodec.SanitizeDisplayName(displayName);
        lock (_mutationGate)
        {
            bool wasRevoked = _trustStore.IsRevoked(normalizedId);
            if (wasRevoked && !allowRePairPreviouslyRevoked)
            {
                throw new InvalidOperationException(
                    $"Peer {normalizedId} is locally revoked and requires explicit re-pair approval.");
            }

            long nowMs = _monoNowMs();
            ApplyStagedMutation(revokedFirst: false, persistRevoked: wasRevoked, store =>
            {
                if (wasRevoked)
                {
                    store.ClearRevoked(normalizedId);
                }
                store.Trust(normalizedId, safeName, nowMs, normalizedSecret);
            });
        }
    }

    private void ApplyStagedMutation(bool revokedFirst, bool persistRevoked, Action<TrustStore> mutate)
    {
        lock (_mutationGate)
        {
            var staged = new TrustStore();
            foreach (TrustedPeerRecord peer in _trustStore.ListTrusted())
            {
                staged.Trust(peer.DeviceId, peer.DisplayName, peer.PairedAtMonoMs, peer.PairSecretHex);
            }
            staged.LoadRevoked(_trustStore.ListRevoked());
            mutate(staged);

            if (_persistence is not null)
            {
                string serializedTrusted = TrustStoreCodec.SerializeTrusted(staged.ListTrusted());
                string serializedRevoked = TrustStoreCodec.SerializeRevoked(staged.ListRevoked());
                PersistSnapshots(serializedTrusted, serializedRevoked, revokedFirst, persistRevoked);
            }

            mutate(_trustStore);
        }
    }

    /// <summary>
    /// Writes snapshots in fail-closed order:
    /// - Revocation (<paramref name="revokedFirst"/> = true): SaveRevoked then SaveTrusted.
    /// - Re-pair restore (<paramref name="revokedFirst"/> = false): SaveTrusted then SaveRevoked.
    /// </summary>
    private void PersistSnapshots(
        string serializedTrusted,
        string serializedRevoked,
        bool revokedFirst,
        bool persistRevoked)
    {
        if (_persistence is null) return;
        if (revokedFirst)
        {
            if (persistRevoked)
            {
                _persistence.SaveRevoked(serializedRevoked);
            }
            _persistence.SaveTrusted(serializedTrusted);
        }
        else
        {
            _persistence.SaveTrusted(serializedTrusted);
            if (persistRevoked)
            {
                _persistence.SaveRevoked(serializedRevoked);
            }
        }
    }
}
