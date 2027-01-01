using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Coval.Core.Doorbell;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Platform.Windows;

namespace Coval.App;

/// <summary>
/// App-layer bridge executing two-phase CNG key rotation against Coval Edge POST /v1/devices/rotate
/// and atomically promoting the committed DeviceIdentity in WindowsQuickPairRuntime.
/// </summary>
internal static class WindowsDeviceKeyRotator
{
    public static ControlEnvelope BuildIdentityRotateEnvelope(IdentityRotationPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        long nowMono = MonotonicClock.NowMs();
        string suffix = Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
        JsonElement payloadEl = JsonSerializer.SerializeToElement(payload, CovalJsonContext.Default.IdentityRotationPayload);
        return new ControlEnvelope(5, $"idrot-{nowMono}-{suffix}", null, nowMono, PeerCryptoControlHandler.IdentityRotateEnvelopeType, payloadEl);
    }

    public static async Task<(EdgeRotateDeviceOutcome Outcome, DeviceIdentity? CommittedIdentity)> RotateAsync(
        EdgeDeviceKeyRotationOrchestrator orchestrator,
        DeviceIdentity currentIdentity,
        string baseUrl,
        string dataDir,
        string? reason,
        CancellationToken ct,
        Action<IdentityRotationPayload>? onPeerRotationSigned = null)
    {
        ArgumentNullException.ThrowIfNull(orchestrator);
        ArgumentNullException.ThrowIfNull(currentIdentity);

        using ECDsa oldKey = currentIdentity.Certificate.GetECDsaPrivateKey()
            ?? throw new InvalidOperationException("Current device identity does not expose an ECDSA P-256 private key.");

        WindowsCngIdentityStore.StagedCngIdentity? staged = null;
        DeviceIdentity? committed = null;
        try
        {
            EdgeRotateDeviceOutcome outcome = await orchestrator.RotateEs256Async(
                baseUrl: baseUrl,
                oldKey: oldKey,
                stageNewKey: () =>
                {
                    staged = WindowsCngIdentityStore.StageCandidateCngIdentity(dataDir, Environment.MachineName);
                    return staged.Identity.Certificate.GetECDsaPrivateKey()
                        ?? throw new InvalidOperationException("Staged candidate identity does not expose an ECDSA P-256 private key.");
                },
                commitStagedKey: () =>
                {
                    if (staged is null) throw new InvalidOperationException("No staged candidate identity to commit.");
                    committed = WindowsCngIdentityStore.CommitStagedCngIdentity(dataDir, staged);
                },
                rollbackStagedKey: () =>
                {
                    if (staged is not null)
                    {
                        WindowsCngIdentityStore.RollbackStagedCngIdentity(staged);
                        staged = null;
                    }
                },
                label: Environment.MachineName,
                reason: reason,
                ct: ct,
                onPeerRotationSigned: onPeerRotationSigned).ConfigureAwait(false);

            return (outcome, committed);
        }
        finally
        {
            staged?.Dispose();
        }
    }
}
