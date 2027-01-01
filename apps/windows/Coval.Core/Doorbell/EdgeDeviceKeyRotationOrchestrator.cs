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
        ECDsa? newKey = null;
        try
        {
            newKey = stageNewKey() ?? throw new InvalidOperationException("Staged candidate key must not be null.");
            staged = true;

            long nowMs = _clockMs();
            using var oldProvider = new EcdsaP256IdentityKeyProvider(oldKey, ownsKey: false);
            using var newProvider = new EcdsaP256IdentityKeyProvider(newKey, ownsKey: false);
            EdgeRotateDeviceRequest request = EdgeDeviceRotationCodec.CreateSignedRequest(
                oldKey: oldProvider,
                newKey: newProvider,
                timestampMs: nowMs,
                label: label,
                reason: reason);

            EdgeRequestPopSigner outerPopSigner = (method, path, body) =>
                EdgeDeviceAuthSigner.SignEs256(oldKey, method, path, body, _clockMs());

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
                        oldProvider: oldProvider,
                        newProvider: newProvider,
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
            newKey?.Dispose();
            Volatile.Write(ref _inFlight, 0);
        }
    }

    private static void TryRollback(Action rollbackStagedKey)
    {
        try { rollbackStagedKey(); } catch { }
    }
}
