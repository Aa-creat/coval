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
/// - Explicit Quick Pair consent checks local revocation fail-closed before network traffic, persists snapshots
///   before mutating in-memory trust state, and records the peer and derived PairSecretHex into TrustStore.
/// - Remote revocation only purges local trust after server confirmation, persisting revoked before trusted
///   so partial-write failures remain fail-closed.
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
            PersistBoth(revokedFirst: true);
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
            PersistBoth(revokedFirst: true);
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

        bool wasRevoked = _trustStore.IsRevoked(normalizedId);
        if (wasRevoked && !allowRePairPreviouslyRevoked)
        {
            throw new InvalidOperationException(
                $"Peer {normalizedId} is locally revoked and requires explicit re-pair approval.");
        }

        long nowMs = _monoNowMs();
        string safeName = TrustStoreCodec.SanitizeDisplayName(displayName);

        // Persist next snapshots BEFORE mutating in-memory TrustStore so persistence failures
        // never leave memory and disk diverged.
        if (_persistence is not null)
        {
            TrustedPeerRecord[] nextTrusted = _trustStore
                .ListTrusted()
                .Where(p => !string.Equals(p.DeviceId, normalizedId, StringComparison.Ordinal))
                .Append(new TrustedPeerRecord(normalizedId, safeName, nowMs, normalizedSecret))
                .ToArray();
            string serializedTrusted = TrustStoreCodec.SerializeTrusted(nextTrusted);

            if (wasRevoked)
            {
                string[] nextRevoked = _trustStore
                    .ListRevoked()
                    .Where(id => !string.Equals(id, normalizedId, StringComparison.Ordinal))
                    .ToArray();
                string serializedRevoked = TrustStoreCodec.SerializeRevoked(nextRevoked);
                // Re-pair writes trusted before clearing revoked so a partial-write failure stays fail-closed.
                PersistSnapshots(serializedTrusted, serializedRevoked, revokedFirst: false);
            }
            else
            {
                _persistence.SaveTrusted(serializedTrusted);
            }
        }

        if (wasRevoked)
        {
            _trustStore.ClearRevoked(normalizedId);
        }
        _trustStore.Trust(normalizedId, safeName, nowMs, normalizedSecret);
    }

    private void PersistBoth(bool revokedFirst)
    {
        if (_persistence is null) return;
        string serializedTrusted = TrustStoreCodec.SerializeTrusted(_trustStore.ListTrusted());
        string serializedRevoked = TrustStoreCodec.SerializeRevoked(_trustStore.ListRevoked());
        PersistSnapshots(serializedTrusted, serializedRevoked, revokedFirst);
    }

    /// <summary>
    /// Writes both snapshots in fail-closed order:
    /// - Revocation (<paramref name="revokedFirst"/> = true): SaveRevoked then SaveTrusted.
    /// - Re-pair restore (<paramref name="revokedFirst"/> = false): SaveTrusted then SaveRevoked.
    /// </summary>
    private void PersistSnapshots(string serializedTrusted, string serializedRevoked, bool revokedFirst)
    {
        if (_persistence is null) return;
        if (revokedFirst)
        {
            _persistence.SaveRevoked(serializedRevoked);
            _persistence.SaveTrusted(serializedTrusted);
        }
        else
        {
            _persistence.SaveTrusted(serializedTrusted);
            _persistence.SaveRevoked(serializedRevoked);
        }
    }
}
