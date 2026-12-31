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
/// - Explicit Quick Pair consent atomically records the peer and derived PairSecretHex into TrustStore.
/// - Remote revocation only purges local trust after server confirmation.
/// </summary>
public sealed class QuickPairTrustStoreBridge
{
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

        bool purgedAny = false;
        SameAccountDirectorySnapshot snapshot = await _service.RefreshDirectoryAndReconcileAsync(
            baseUrl: baseUrl,
            localDeviceId: localDeviceId,
            deviceIdentityKey: deviceIdentityKey,
            localTrustedDeviceIds: currentTrustedIds,
            onPurgeLocalTrust: revokedId =>
            {
                _trustStore.Revoke(revokedId);
                purgedAny = true;
            },
            ct: ct).ConfigureAwait(false);

        if (purgedAny)
        {
            PersistBoth();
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
        bool purged = false;
        EdgeRevokeOutcome outcome = await _service.RevokeDeviceAndPurgeLocalTrustAsync(
            baseUrl: baseUrl,
            deviceIdentityKey: deviceIdentityKey,
            targetDeviceId: targetDeviceId,
            reason: reason,
            onPurgeLocalTrust: revokedId =>
            {
                _trustStore.Revoke(revokedId);
                purged = true;
            },
            ct: ct).ConfigureAwait(false);

        if (purged)
        {
            PersistBoth();
        }

        return outcome;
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

        bool clearedRevoked = false;
        if (_trustStore.IsRevoked(normalizedId))
        {
            if (!allowRePairPreviouslyRevoked)
            {
                throw new InvalidOperationException(
                    $"Peer {normalizedId} is locally revoked and requires explicit re-pair approval.");
            }
            _trustStore.ClearRevoked(normalizedId);
            clearedRevoked = true;
        }

        string safeName = TrustStoreCodec.SanitizeDisplayName(displayName);
        _trustStore.Trust(normalizedId, safeName, _monoNowMs(), normalizedSecret);

        if (clearedRevoked)
        {
            PersistBoth();
        }
        else
        {
            _persistence?.SaveTrusted(TrustStoreCodec.SerializeTrusted(_trustStore.ListTrusted()));
        }
    }

    private void PersistBoth()
    {
        if (_persistence is null) return;
        _persistence.SaveTrusted(TrustStoreCodec.SerializeTrusted(_trustStore.ListTrusted()));
        _persistence.SaveRevoked(TrustStoreCodec.SerializeRevoked(_trustStore.ListRevoked()));
    }
}
