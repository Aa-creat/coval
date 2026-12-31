using System.Security.Cryptography;

namespace Coval.Core.Doorbell;

/// <summary>
/// High-level zero-reflection coordinator tying <see cref="EdgeAccountDirectoryClient"/>,
/// <see cref="EdgeEnrollmentCodec"/>, and <see cref="EdgeDeviceAuthSigner"/> together for
/// Cloudflare Access one-time enrollment, PoP-authenticated device directory sync, and
/// remote device revocation (#116, #173, #133).
/// Never persists the Cloudflare Access JWT.
/// </summary>
public sealed class EdgeEnrollmentCoordinator
{
    private readonly EdgeAccountDirectoryClient _directoryClient;
    private readonly Func<long> _clockMs;

    public EdgeEnrollmentCoordinator(
        EdgeAccountDirectoryClient directoryClient,
        Func<long>? clockMs = null)
    {
        _directoryClient = directoryClient ?? throw new ArgumentNullException(nameof(directoryClient));
        _clockMs = clockMs ?? (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    }

    /// <summary>
    /// Creates an <see cref="EdgeRequestPopSigner"/> bound to an ECDSA P-256 device identity key
    /// (compatible with non-exportable CNG containers).
    /// </summary>
    public EdgeRequestPopSigner CreateEs256PopSigner(ECDsa deviceIdentityKey)
    {
        ArgumentNullException.ThrowIfNull(deviceIdentityKey);
        return (method, path, body) =>
            EdgeDeviceAuthSigner.SignEs256(deviceIdentityKey, method, path, body, _clockMs());
    }

    /// <summary>
    /// Enrolls this Windows device into AccountDirectoryDO / DeviceRegistryDO using a transient
    /// Cloudflare Access JWT and an ES256 Proof-of-Possession signature over coval-enroll-v5.
    /// </summary>
    public Task<EdgeEnrollOutcome> EnrollEs256Async(
        string baseUrl,
        string transientAccessJwt,
        ECDsa deviceIdentityKey,
        string? deviceLabel = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(deviceIdentityKey);
        EdgeEnrollmentRequest signed = EdgeEnrollmentCodec.CreateEs256EnrollRequest(
            deviceIdentityKey,
            _clockMs());

        var request = new EdgeEnrollRequest(
            DeviceId: signed.DeviceId,
            Alg: signed.Alg,
            DevicePubKeyB64: signed.DevicePubKeyB64,
            TimestampMs: signed.TimestampMs,
            NonceHex: signed.NonceHex,
            PopSignatureB64Url: signed.PopSignatureB64Url,
            Label: string.IsNullOrWhiteSpace(deviceLabel) ? null : deviceLabel.Trim());

        return _directoryClient.EnrollAsync(baseUrl, transientAccessJwt, request, ct);
    }

    /// <summary>
    /// Lists all devices enrolled under the same account using per-device PoP authentication
    /// (no Access JWT required after initial enrollment).
    /// </summary>
    public Task<EdgeDeviceListOutcome> SyncDevicesAsync(
        string baseUrl,
        ECDsa deviceIdentityKey,
        CancellationToken ct = default)
    {
        EdgeRequestPopSigner signer = CreateEs256PopSigner(deviceIdentityKey);
        return _directoryClient.ListDevicesAsync(baseUrl, accessJwt: null, popSigner: signer, ct: ct);
    }

    /// <summary>
    /// Revokes a device under the same account via per-device PoP authentication and invokes
    /// <paramref name="onLocalRevoked"/> with the normalized lowercase 64-hex device ID only when
    /// the server confirms revocation. Callers must ensure <paramref name="onLocalRevoked"/> does
    /// not throw; because remote revocation is already committed when <see cref="EdgeRevokeOutcome.Ok"/>
    /// is <see langword="true"/>, an unhandled callback exception would otherwise obscure the confirmed outcome.
    /// </summary>
    public async Task<EdgeRevokeOutcome> RevokeDeviceAsync(
        string baseUrl,
        ECDsa deviceIdentityKey,
        string targetDeviceId,
        string? reason = null,
        Action<string>? onLocalRevoked = null,
        CancellationToken ct = default)
    {
        EdgeRequestPopSigner signer = CreateEs256PopSigner(deviceIdentityKey);
        EdgeRevokeOutcome outcome = await _directoryClient.RevokeDeviceAsync(
            baseUrl,
            targetDeviceId,
            reason,
            accessJwt: null,
            popSigner: signer,
            ct: ct).ConfigureAwait(false);

        if (outcome.Ok)
        {
            string rawId = string.IsNullOrWhiteSpace(outcome.Record?.DeviceId)
                ? targetDeviceId
                : outcome.Record!.DeviceId;
            string normalizedId = rawId.Trim().ToLowerInvariant();
            onLocalRevoked?.Invoke(normalizedId);
        }

        return outcome;
    }
}
