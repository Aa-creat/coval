using System.Security.Cryptography;
using Coval.Core.Security;

namespace Coval.Core.Doorbell;

public sealed record SameAccountDirectorySnapshot(
    bool Ok,
    int StatusCode,
    string? Subject,
    AccountTrustReconciliationResult? Reconciliation,
    string? Error = null,
    int? RetryAfterSec = null);

/// <summary>
/// Composes <see cref="EdgeEnrollmentCoordinator"/>, <see cref="AccountDeviceTrustReconciler"/>,
/// and <see cref="QuickPairOrchestrator"/> into a single high-level Windows service for
/// same-account device directory sync, zero-auto-pair reconciliation, explicit-consent
/// quick pairing, and symmetric remote+local revocation (#173, #116, #133).
/// </summary>
public sealed class SameAccountQuickPairService
{
    private readonly EdgeEnrollmentCoordinator _enrollment;
    private readonly QuickPairOrchestrator _orchestrator;

    public SameAccountQuickPairService(
        EdgeEnrollmentCoordinator enrollment,
        QuickPairOrchestrator orchestrator)
    {
        _enrollment = enrollment ?? throw new ArgumentNullException(nameof(enrollment));
        _orchestrator = orchestrator ?? throw new ArgumentNullException(nameof(orchestrator));
    }

    /// <summary>
    /// Syncs the same-account device directory using per-device PoP authentication,
    /// reconciles against <paramref name="localTrustedDeviceIds"/> without ever auto-pairing,
    /// and invokes <paramref name="onPurgeLocalTrust"/> for any remotely revoked peer.
    /// </summary>
    public async Task<SameAccountDirectorySnapshot> RefreshDirectoryAndReconcileAsync(
        string baseUrl,
        string localDeviceId,
        ECDsa deviceIdentityKey,
        IEnumerable<string> localTrustedDeviceIds,
        Action<string>? onPurgeLocalTrust = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(deviceIdentityKey);
        ArgumentNullException.ThrowIfNull(localTrustedDeviceIds);
        ValidateHex64(localDeviceId, nameof(localDeviceId));

        EdgeDeviceListOutcome listOutcome = await _enrollment.SyncDevicesAsync(
            baseUrl,
            deviceIdentityKey,
            ct).ConfigureAwait(false);

        if (!listOutcome.Ok)
        {
            return new SameAccountDirectorySnapshot(
                Ok: false,
                StatusCode: listOutcome.StatusCode,
                Subject: listOutcome.Subject,
                Reconciliation: null,
                Error: listOutcome.Error ?? $"http_{listOutcome.StatusCode}",
                RetryAfterSec: listOutcome.RetryAfterSec);
        }

        var summaries = new List<AccountDirectoryDeviceSummary>(listOutcome.Devices.Length);
        foreach (EdgeEnrolledDeviceRecord record in listOutcome.Devices)
        {
            summaries.Add(new AccountDirectoryDeviceSummary(
                DeviceId: record.DeviceId,
                Alg: record.Alg,
                IsRevoked: record.IsRevoked,
                Label: record.Label));
        }

        AccountTrustReconciliationResult reconciled = AccountDeviceTrustReconciler.Reconcile(
            localDeviceId,
            summaries,
            localTrustedDeviceIds);

        if (onPurgeLocalTrust is not null)
        {
            foreach (string revokedId in reconciled.DeviceIdsToPurgeFromLocalTrust)
            {
                onPurgeLocalTrust(revokedId);
            }
        }

        return new SameAccountDirectorySnapshot(
            Ok: true,
            StatusCode: listOutcome.StatusCode,
            Subject: listOutcome.Subject,
            Reconciliation: reconciled);
    }

    public Task<QuickPairOrchestrationResult> StartQuickPairAsync(
        string baseUrl,
        string localDeviceId,
        ECDsa deviceIdentityKey,
        string targetDeviceId,
        string alg = EdgeQuickPairClient.AlgX25519,
        int ttlMs = EdgeQuickPairClient.MaxTtlMs,
        TimeSpan? pollInterval = null,
        int maxPollAttempts = 90,
        string? callerLabel = null,
        Action<string, string, string>? onTrustEstablished = null,
        CancellationToken ct = default)
    {
        EdgeRequestPopSigner popSigner = _enrollment.CreateEs256PopSigner(deviceIdentityKey);
        return _orchestrator.InitiateAndPollAsync(
            baseUrl: baseUrl,
            localDeviceId: localDeviceId,
            targetDeviceId: targetDeviceId,
            alg: alg,
            ttlMs: ttlMs,
            pollInterval: pollInterval,
            maxPollAttempts: maxPollAttempts,
            callerLabel: callerLabel,
            popSigner: popSigner,
            onTrustEstablished: onTrustEstablished,
            ct: ct);
    }

    public Task<EdgeQuickPairPendingOutcome> ListIncomingRequestsAsync(
        string baseUrl,
        ECDsa deviceIdentityKey,
        CancellationToken ct = default)
    {
        EdgeRequestPopSigner popSigner = _enrollment.CreateEs256PopSigner(deviceIdentityKey);
        return _orchestrator.ListPendingAsync(baseUrl, popSigner, ct);
    }

    public Task<QuickPairOrchestrationResult> ApproveIncomingRequestAsync(
        string baseUrl,
        string localDeviceId,
        ECDsa deviceIdentityKey,
        EdgeQuickPairItem pendingItem,
        Action<string, string, string>? onTrustEstablished = null,
        CancellationToken ct = default)
    {
        EdgeRequestPopSigner popSigner = _enrollment.CreateEs256PopSigner(deviceIdentityKey);
        return _orchestrator.AcceptPendingAsync(
            baseUrl,
            localDeviceId,
            pendingItem,
            popSigner,
            onTrustEstablished,
            ct);
    }

    public Task<EdgeQuickPairStatusOutcome> RejectIncomingRequestAsync(
        string baseUrl,
        ECDsa deviceIdentityKey,
        string requestId,
        CancellationToken ct = default)
    {
        EdgeRequestPopSigner popSigner = _enrollment.CreateEs256PopSigner(deviceIdentityKey);
        return _orchestrator.RejectPendingAsync(baseUrl, requestId, popSigner, ct);
    }

    public Task<EdgeRevokeOutcome> RevokeDeviceAndPurgeLocalTrustAsync(
        string baseUrl,
        ECDsa deviceIdentityKey,
        string targetDeviceId,
        string? reason = null,
        Action<string>? onPurgeLocalTrust = null,
        CancellationToken ct = default)
    {
        return _enrollment.RevokeDeviceAsync(
            baseUrl,
            deviceIdentityKey,
            targetDeviceId,
            reason,
            onPurgeLocalTrust,
            ct);
    }

    private static void ValidateHex64(string value, string paramName)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException($"{paramName} must be 64 hex characters.", paramName);
        ReadOnlySpan<char> trimmed = value.AsSpan().Trim();
        if (trimmed.Length != 64)
            throw new ArgumentException($"{paramName} must be 64 hex characters.", paramName);
        foreach (char c in trimmed)
        {
            bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!isHex)
                throw new ArgumentException($"{paramName} must be 64 hex characters.", paramName);
        }
    }
}
