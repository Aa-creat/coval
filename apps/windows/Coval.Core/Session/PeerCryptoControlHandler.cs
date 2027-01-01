using System.Text.Json;
using Coval.Core.Protocol;
using Coval.Core.Security;

namespace Coval.Core.Session;

public sealed record IdentityRotateControlOutcome(
    IdentityRotationApplyResult Result,
    ControlEnvelope AckEnvelope);

/// <summary>
/// Wires <see cref="PqcRuntimeProviderRegistry"/>, <see cref="CryptoCapabilitiesCodec"/>,
/// and <see cref="IdentityRotationCoordinator"/> into live peer control-channel envelopes
/// (<c>hello</c>/<c>hello_ack</c> capability negotiation and <c>identity_rotate</c>/<c>identity_rotate_ack</c>)
/// without reflection (#133).
/// </summary>
public sealed class PeerCryptoControlHandler
{
    public const string IdentityRotateEnvelopeType = "identity_rotate";
    public const string IdentityRotateAckEnvelopeType = "identity_rotate_ack";

    private readonly PqcRuntimeProviderRegistry _providerRegistry;
    private readonly IdentityRotationCoordinator _rotationCoordinator;
    private readonly IdentitySignatureVerifier? _rotationVerifier;

    public PeerCryptoControlHandler(
        TrustStore trustStore,
        PqcRuntimeProviderRegistry? providerRegistry = null,
        IdentityRotationCoordinator? rotationCoordinator = null,
        IdentitySignatureVerifier? rotationVerifier = null)
    {
        ArgumentNullException.ThrowIfNull(trustStore);
        _providerRegistry = providerRegistry ?? PqcRuntimeProviderRegistry.Default;
        _rotationCoordinator = rotationCoordinator ?? new IdentityRotationCoordinator(trustStore);
        _rotationVerifier = rotationVerifier;
    }

    public CryptoCapabilities BuildLocalCapabilities() =>
        _providerRegistry.BuildLocalCapabilities();

    public bool TryNegotiateHelloCapabilities(
        CryptoCapabilities? remoteCapabilities,
        out NegotiatedCryptoSuite? suite,
        out string? error)
    {
        CryptoCapabilities local = _providerRegistry.BuildLocalCapabilities();
        CryptoCapabilities effectiveRemote = remoteCapabilities ?? CryptoCapabilities.LegacyDefault;
        return CryptoCapabilitiesCodec.TryNegotiate(local, effectiveRemote, out suite, out error);
    }

    public IdentityRotateControlOutcome HandleIdentityRotateEnvelope(
        ControlEnvelope envelope,
        string authenticatedPeerDeviceId,
        ReadOnlySpan<byte> peerCurrentSpkiDer,
        long nowUnixMs,
        long nowMonoMs,
        Func<string, IdentityRotateAckPayload, long, string?, ControlEnvelope> createAckEnvelope,
        Action? persistTrustStore = null)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ArgumentNullException.ThrowIfNull(createAckEnvelope);

        if (!string.Equals(envelope.Type, IdentityRotateEnvelopeType, StringComparison.Ordinal))
        {
            return BuildRejection("unexpected_envelope_type", envelope.Id, nowMonoMs, createAckEnvelope);
        }

        if (string.IsNullOrWhiteSpace(authenticatedPeerDeviceId))
        {
            return BuildRejection("missing_peer_identity", envelope.Id, nowMonoMs, createAckEnvelope);
        }

        IdentityRotationPayload? payload;
        try
        {
            payload = envelope.Payload.Deserialize(CovalJsonContext.Default.IdentityRotationPayload);
        }
        catch (JsonException)
        {
            return BuildRejection("invalid_payload", envelope.Id, nowMonoMs, createAckEnvelope);
        }
        catch (NotSupportedException)
        {
            return BuildRejection("invalid_payload", envelope.Id, nowMonoMs, createAckEnvelope);
        }

        if (payload is null)
        {
            return BuildRejection("invalid_payload", envelope.Id, nowMonoMs, createAckEnvelope);
        }

        if (!string.Equals(payload.OldDeviceId, authenticatedPeerDeviceId.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return BuildRejection("peer_identity_mismatch", envelope.Id, nowMonoMs, createAckEnvelope);
        }

        IdentityRotationApplyResult result = _rotationCoordinator.ApplyRotation(
            payload,
            peerCurrentSpkiDer,
            nowUnixMs,
            nowMonoMs,
            _rotationVerifier ?? _providerRegistry.CreateRotationVerifier(),
            persistTrustStore);

        var ackPayload = result.Applied
            ? new IdentityRotateAckPayload(
                Accepted: true,
                ErrorCode: null,
                OldDeviceId: result.OldDeviceId,
                NewDeviceId: result.NewDeviceId,
                NewAlg: result.NewAlg)
            : new IdentityRotateAckPayload(
                Accepted: false,
                ErrorCode: result.ErrorCode ?? "rotation_failed");

        ControlEnvelope ackEnvelope = createAckEnvelope(
            IdentityRotateAckEnvelopeType,
            ackPayload,
            nowMonoMs,
            envelope.Id);
        return new IdentityRotateControlOutcome(result, ackEnvelope);
    }

    private static IdentityRotateControlOutcome BuildRejection(
        string errorCode,
        string? replyTo,
        long nowMonoMs,
        Func<string, IdentityRotateAckPayload, long, string?, ControlEnvelope> createAckEnvelope)
    {
        var result = new IdentityRotationApplyResult(Applied: false, ErrorCode: errorCode);
        var ackPayload = new IdentityRotateAckPayload(Accepted: false, ErrorCode: errorCode);
        ControlEnvelope ackEnvelope = createAckEnvelope(
            IdentityRotateAckEnvelopeType,
            ackPayload,
            nowMonoMs,
            replyTo);
        return new IdentityRotateControlOutcome(result, ackEnvelope);
    }
}
