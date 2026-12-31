using System.Security.Cryptography;
using Coval.Core.Security;

namespace Coval.Core.Doorbell;

public sealed record QuickPairSessionRefreshResult(
    SameAccountDirectorySnapshot Directory,
    EdgeQuickPairPendingOutcome? Pending,
    QuickPairConsentSnapshot? ConsentSnapshot);

/// <summary>
/// High-level Windows session controller composing <see cref="SameAccountQuickPairService"/>,
/// <see cref="QuickPairTrustStoreBridge"/>, <see cref="QuickPairConsentCoordinator"/>, and
/// <see cref="QuickPairAlgorithmPolicy"/> into a single UI-ready explicit-consent API (#173, #133, #116).
/// </summary>
public sealed class QuickPairConsentSession
{
    private readonly SameAccountQuickPairService _service;
    private readonly QuickPairTrustStoreBridge _trustBridge;
    private readonly TrustStore _trustStore;
    private readonly Func<long> _clockMs;

    public QuickPairConsentSession(
        SameAccountQuickPairService service,
        QuickPairTrustStoreBridge trustBridge,
        TrustStore trustStore,
        Func<long>? clockMs = null)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        _trustBridge = trustBridge ?? throw new ArgumentNullException(nameof(trustBridge));
        _trustStore = trustStore ?? throw new ArgumentNullException(nameof(trustStore));
        _clockMs = clockMs ?? (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    }

    public async Task<QuickPairSessionRefreshResult> RefreshAsync(
        string baseUrl,
        string localDeviceId,
        ECDsa deviceIdentityKey,
        long? nowEpochMs = null,
        CancellationToken ct = default)
    {
        SameAccountDirectorySnapshot directory = await _trustBridge
            .RefreshDirectoryAndSyncTrustAsync(baseUrl, localDeviceId, deviceIdentityKey, ct)
            .ConfigureAwait(false);

        if (!directory.Ok || directory.Reconciliation is null)
        {
            return new QuickPairSessionRefreshResult(directory, null, null);
        }

        EdgeQuickPairPendingOutcome pending = await _service
            .ListIncomingRequestsAsync(baseUrl, deviceIdentityKey, ct)
            .ConfigureAwait(false);

        IReadOnlyList<EdgeQuickPairItem> pendingItems = pending.Ok
            ? pending.Requests
            : Array.Empty<EdgeQuickPairItem>();

        QuickPairConsentSnapshot snapshot = QuickPairConsentCoordinator.BuildSnapshot(
            localDeviceId: localDeviceId,
            reconciliation: directory.Reconciliation,
            pendingItems: pendingItems,
            locallyRevokedDeviceIds: _trustStore.ListRevoked(),
            nowEpochMs: nowEpochMs ?? _clockMs());

        return new QuickPairSessionRefreshResult(directory, pending, snapshot);
    }

    public Task<QuickPairOrchestrationResult> InitiateQuickPairAsync(
        string baseUrl,
        string localDeviceId,
        ECDsa deviceIdentityKey,
        string targetDeviceId,
        string? targetDisplayName = null,
        bool localSupportsPqc = false,
        IEnumerable<string>? peerSupportedAlgs = null,
        bool requirePqc = false,
        int ttlMs = EdgeQuickPairClient.MaxTtlMs,
        TimeSpan? pollInterval = null,
        int maxPollAttempts = 90,
        string? callerLabel = null,
        bool allowRePairPreviouslyRevoked = false,
        CancellationToken ct = default)
    {
        IEnumerable<string> advertised = peerSupportedAlgs ?? [QuickPairKeyDerivation.AlgX25519];
        QuickPairAlgorithmSelection selection = QuickPairAlgorithmPolicy.SelectAlgorithm(
            localSupportsPqc: localSupportsPqc,
            peerSupportedAlgs: advertised,
            requirePqc: requirePqc);

        if (!selection.Ok || string.IsNullOrEmpty(selection.SelectedAlg))
        {
            throw new InvalidOperationException(
                $"Quick-pair algorithm negotiation failed: {selection.Error}");
        }

        return _trustBridge.StartQuickPairAndPersistTrustAsync(
            baseUrl: baseUrl,
            localDeviceId: localDeviceId,
            deviceIdentityKey: deviceIdentityKey,
            targetDeviceId: targetDeviceId,
            targetDisplayName: targetDisplayName,
            alg: selection.SelectedAlg,
            ttlMs: ttlMs,
            pollInterval: pollInterval,
            maxPollAttempts: maxPollAttempts,
            callerLabel: callerLabel,
            allowRePairPreviouslyRevoked: allowRePairPreviouslyRevoked,
            ct: ct);
    }

    public Task<QuickPairOrchestrationResult> ApproveIncomingAsync(
        string baseUrl,
        string localDeviceId,
        ECDsa deviceIdentityKey,
        QuickPairIncomingPrompt prompt,
        bool allowRePairPreviouslyRevoked = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(prompt);
        return _trustBridge.ApproveIncomingRequestAndPersistTrustAsync(
            baseUrl: baseUrl,
            localDeviceId: localDeviceId,
            deviceIdentityKey: deviceIdentityKey,
            pendingItem: prompt.RawItem,
            allowRePairPreviouslyRevoked: allowRePairPreviouslyRevoked,
            ct: ct);
    }

    public Task<EdgeQuickPairStatusOutcome> RejectIncomingAsync(
        string baseUrl,
        ECDsa deviceIdentityKey,
        string requestId,
        CancellationToken ct = default)
        => _service.RejectIncomingRequestAsync(baseUrl, deviceIdentityKey, requestId, ct);

    public Task<EdgeRevokeOutcome> RevokeDeviceAsync(
        string baseUrl,
        ECDsa deviceIdentityKey,
        string targetDeviceId,
        string? reason = null,
        CancellationToken ct = default)
        => _trustBridge.RevokeDeviceAndPersistPurgeAsync(
            baseUrl,
            deviceIdentityKey,
            targetDeviceId,
            reason,
            ct);
}
