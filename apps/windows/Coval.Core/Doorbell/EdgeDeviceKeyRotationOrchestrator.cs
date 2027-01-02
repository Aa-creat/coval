using System.Security.Cryptography;
using Coval.Core.Security;

namespace Coval.Core.Doorbell;

/// <summary>
/// Two-phase zero-downtime device key rotation orchestrator for POST /v1/devices/rotate (#133, #116):
/// stages a candidate key, signs the dual-proof rotation transcript with old + new keys,
/// submits with outer old-key PoP, commits locally only after Edge accepts, and rolls back on failure.
/// </summary>
public sealed class EdgeDeviceKeyRotationOrchestrator
{
    private readonly EdgeAccountDirectoryClient _directoryClient;
    private readonly Func<long> _clockMs;
    private int _inFlight;

    public EdgeDeviceKeyRotationOrchestrator(
        EdgeAccountDirectoryClient directoryClient,
        Func<long>? clockMs = null)
    {
        _directoryClient = directoryClient ?? throw new ArgumentNullException(nameof(directoryClient));
        _clockMs = clockMs ?? (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    }

    public async Task<EdgeRotateDeviceOutcome> RotateEs256Async(
        string baseUrl,
        ECDsa oldKey,
        Func<ECDsa> stageNewKey,
        Action commitStagedKey,
        Action rollbackStagedKey,
        string? label = null,
        string? reason = null,
        CancellationToken ct = default,
        Action<IdentityRotationPayload>? onPeerRotationSigned = null)
    {
        ArgumentNullException.ThrowIfNull(oldKey);
        ArgumentNullException.ThrowIfNull(stageNewKey);
        using var oldProvider = new EcdsaP256IdentityKeyProvider(oldKey, ownsKey: false);
        return await RotateAsync(
            baseUrl: baseUrl,
            oldKey: oldProvider,
            stageNewKey: () =>
            {
                ECDsa stagedKey = stageNewKey()
                    ?? throw new InvalidOperationException("Staged candidate key must not be null.");
                return new EcdsaP256IdentityKeyProvider(stagedKey, ownsKey: true);
            },
            commitStagedKey: commitStagedKey,
            rollbackStagedKey: rollbackStagedKey,
            label: label,
            reason: reason,
            ct: ct,
            onPeerRotationSigned: onPeerRotationSigned,
            disposeStagedKey: true).ConfigureAwait(false);
    }

    /// <summary>
    /// Executes an algorithm-agile two-phase device key rotation against POST /v1/devices/rotate.
    /// </summary>
    /// <param name="disposeStagedKey">
    /// When <see langword="true"/> (default), the <see cref="IIdentityKeyProvider"/> returned by
    /// <paramref name="stageNewKey"/> is disposed in <c>finally</c> on both success and failure.
    /// Pass <see langword="false"/> if the caller retains or caches that provider instance after
    /// <paramref name="commitStagedKey"/> succeeds.
    /// </param>
    public async Task<EdgeRotateDeviceOutcome> RotateAsync(
        string baseUrl,
        IIdentityKeyProvider oldKey,
        Func<IIdentityKeyProvider> stageNewKey,
        Action commitStagedKey,
        Action rollbackStagedKey,
        string? label = null,
        string? reason = null,
        CancellationToken ct = default,
        Action<IdentityRotationPayload>? onPeerRotationSigned = null,
        bool disposeStagedKey = true)
    {
        ArgumentNullException.ThrowIfNull(oldKey);
        ArgumentNullException.ThrowIfNull(stageNewKey);
        ArgumentNullException.ThrowIfNull(commitStagedKey);
        ArgumentNullException.ThrowIfNull(rollbackStagedKey);

        if (Interlocked.CompareExchange(ref _inFlight, 1, 0) != 0)
        {
            return new EdgeRotateDeviceOutcome(
                StatusCode: 409,
                Ok: false,
                Error: "rotation_in_progress");
        }

        bool staged = false;
        bool remoteAccepted = false;
        IIdentityKeyProvider? newKey = null;
        try
        {
            newKey = stageNewKey() ?? throw new InvalidOperationException("Staged candidate key must not be null.");
            staged = true;

            long nowMs = _clockMs();
            EdgeRotateDeviceRequest request = EdgeDeviceRotationCodec.CreateSignedRequest(
                oldKey: oldKey,
                newKey: newKey,
                timestampMs: nowMs,
                label: label,
                reason: reason);

            EdgeRequestPopSigner outerPopSigner = (method, path, body) =>
                EdgeDeviceAuthSigner.Sign(oldKey, method, path, body, _clockMs());

            EdgeRotateDeviceOutcome outcome = await _directoryClient.RotateDeviceKeyAsync(
                baseUrl: baseUrl,
                request: request,
                popSigner: outerPopSigner,
                ct: ct).ConfigureAwait(false);

            if (!outcome.Ok)
            {
                TryRollback(rollbackStagedKey);
                staged = false;
                return outcome;
            }

            remoteAccepted = true;
            IdentityRotationPayload? peerRotation = null;
            if (onPeerRotationSigned is not null)
            {
                try
                {
                    string peerNonceHex = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
                    peerRotation = IdentityRotationCoordinator.CreateSignedRotation(
                        oldProvider: oldKey,
                        newProvider: newKey,
                        issuedAtMs: _clockMs(),
                        nonceHex: peerNonceHex);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    peerRotation = null;
                }
            }

            commitStagedKey();
            staged = false;
            if (peerRotation is not null)
            {
                try
                {
                    onPeerRotationSigned?.Invoke(peerRotation);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                }
            }
            return outcome;
        }
        catch
        {
            if (staged && !remoteAccepted)
            {
                TryRollback(rollbackStagedKey);
            }
            throw;
        }
        finally
        {
            if (disposeStagedKey)
            {
                newKey?.Dispose();
            }
            Volatile.Write(ref _inFlight, 0);
        }
    }

    private static void TryRollback(Action rollbackStagedKey)
    {
        try { rollbackStagedKey(); } catch { }
    }
}
