using Coval.Core.Diagnostics;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Transport;

namespace Coval.Core.Session;

public sealed class ActivePeerSession
{
    public required LanTlsSessionTransport Transport { get; init; }
    public required ConnectionDescriptor Descriptor { get; init; }
    public required int EffectiveVersion { get; init; }
    public required CapabilityManifest RemoteManifest { get; init; }
    public required bool IsTrusted { get; set; }
    public NegotiatedCryptoSuite? NegotiatedCrypto { get; init; }
}

public sealed class PeerSessionManager
{
    public const int CurrentProtocolVersion = 5;
    public const int MinSupportedProtocolVersion = 5;

    private readonly object _gate = new();
    private readonly Dictionary<string, ActivePeerSession> _sessions = new(StringComparer.OrdinalIgnoreCase);
    private readonly DeviceIdentity _identity;
    private readonly TrustStore _trustStore;
    private readonly PeerCryptoControlHandler _cryptoControl;
    private readonly BlackBoxLogger? _logger;
    private readonly FeatureFlags _localFeatures;
    private long _connSeq;
    private long _msgSeq;

    public string BootId { get; } = Guid.NewGuid().ToString("N");
    public string DeviceName { get; }
    public string Platform { get; }
    public int PowerScore { get; }

    public static FeatureFlags DefaultTier1Features { get; } = new(
        CloudFilesVfs: true,
        Thumbnails: true,
        ClipboardAutoPush: true,
        NotificationsInlineReply: true,
        SctpScreenCast: true,
        VirtualWebcam: true,
        Tier2MultiWindow: false);

    public PeerSessionManager(
        DeviceIdentity identity,
        TrustStore trustStore,
        string deviceName,
        int powerScore = 100,
        BlackBoxLogger? logger = null,
        string platform = "windows",
        FeatureFlags? localFeatures = null,
        PeerCryptoControlHandler? cryptoControlHandler = null)
    {
        _identity = identity;
        _trustStore = trustStore;
        _cryptoControl = cryptoControlHandler ?? new PeerCryptoControlHandler(trustStore);
        DeviceName = deviceName;
        Platform = string.IsNullOrWhiteSpace(platform) ? "windows" : platform;
        PowerScore = powerScore;
        _logger = logger;
        _localFeatures = localFeatures ?? DefaultTier1Features;
    }

    public CapabilityManifest CreateLocalManifest() =>
        new(
            DeviceId: _identity.DeviceId,
            DeviceName: DeviceName,
            Platform: Platform,
            ProtocolVersion: CurrentProtocolVersion,
            ActiveTier: 1,
            PowerScore: PowerScore,
            Features: _localFeatures);

    public ControlEnvelope CreateEnvelope<T>(
        string type,
        T payload,
        System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> typeInfo,
        long monoMs,
        string? replyTo = null)
    {
        long id = Interlocked.Increment(ref _msgSeq);
        return new ControlEnvelope(
            V: CurrentProtocolVersion,
            Id: $"msg-{id:D8}",
            ReplyTo: replyTo,
            MonoMs: monoMs,
            Type: type,
            Payload: QrPairUriCodec.ToJsonElement(payload, typeInfo));
    }

    public IdentityRotateControlOutcome HandleIdentityRotateEnvelope(
        ControlEnvelope envelope,
        string authenticatedPeerDeviceId,
        ReadOnlySpan<byte> peerCurrentSpkiDer,
        long nowUnixMs,
        long nowMonoMs,
        Action? persistTrustStore = null)
    {
        IdentityRotateControlOutcome outcome = _cryptoControl.HandleIdentityRotateEnvelope(
            envelope,
            authenticatedPeerDeviceId,
            peerCurrentSpkiDer,
            nowUnixMs,
            nowMonoMs,
            (type, ackPayload, monoMs, replyTo) =>
                CreateEnvelope(type, ackPayload, CovalJsonContext.Default.IdentityRotateAckPayload, monoMs, replyTo),
            persistTrustStore);

        if (outcome.Result.Applied &&
            !string.IsNullOrEmpty(outcome.Result.OldDeviceId) &&
            !string.IsNullOrEmpty(outcome.Result.NewDeviceId))
        {
            lock (_gate)
            {
                // Re-key the active session table case-insensitively under the rotated DeviceId.
                // Descriptor/RemoteManifest retain the mTLS handshake-time metadata until reconnect.
                if (_sessions.Remove(outcome.Result.OldDeviceId, out ActivePeerSession? existing))
                {
                    _sessions[outcome.Result.NewDeviceId] = existing;
                }
            }
            _logger?.Log(nowMonoMs, "info", "security", "peer_identity_rotated", outcome.Result.NewDeviceId);
        }

        return outcome;
    }

    public async Task<ActivePeerSession> HandshakeAsInitiatorAsync(
        LanTlsSessionTransport transport,
        long monoMs,
        CancellationToken cancellationToken = default)
    {
        ulong seq = (ulong)Interlocked.Increment(ref _connSeq);
        var hello = new HelloPayload(
            CurrentProtocolVersion,
            MinSupportedProtocolVersion,
            _identity.DeviceId,
            BootId,
            seq,
            PowerScore,
            CreateLocalManifest(),
            _cryptoControl.BuildLocalCapabilities());

        await transport.SendControlAsync(
            CreateEnvelope("hello", hello, CovalJsonContext.Default.HelloPayload, monoMs),
            cancellationToken).ConfigureAwait(false);

        ControlEnvelope? reply = await transport.ReceiveControlAsync(cancellationToken).ConfigureAwait(false)
            ?? throw new IOException("Peer closed connection during hello handshake.");

        if (reply.Type == "error")
        {
            ErrorPayload err = QrPairUriCodec.FromJsonElement(reply.Payload, CovalJsonContext.Default.ErrorPayload);
            throw new InvalidOperationException($"Handshake rejected: {err.Code} ({err.Message})");
        }
        if (reply.Type != "hello_ack")
        {
            throw new InvalidDataException($"Expected hello_ack, received {reply.Type}.");
        }

        HelloAckPayload ack = QrPairUriCodec.FromJsonElement(reply.Payload, CovalJsonContext.Default.HelloAckPayload);
        if (!string.Equals(ack.DeviceId, transport.RemoteDeviceId, StringComparison.Ordinal))
        {
            throw new InvalidDataException("HELLO_ACK deviceId does not match mTLS SPKI fingerprint.");
        }
        ValidateHelloAckVersion(ack);
        if (!_cryptoControl.TryNegotiateHelloCapabilities(ack.CryptoCapabilities, out NegotiatedCryptoSuite? negotiatedCrypto, out string? cryptoErr))
        {
            throw new InvalidOperationException($"Crypto capabilities negotiation failed: {cryptoErr}");
        }

        var descriptor = new ConnectionDescriptor(_identity.DeviceId, transport.RemoteDeviceId, ack.BootId, ack.ConnSeq);
        return await RegisterOrArbitrateAsync(
                transport,
                descriptor,
                ack.EffectiveVersion,
                ack.CapabilityManifest,
                negotiatedCrypto,
                monoMs,
                cancellationToken)
            .ConfigureAwait(false);
    }

    public static void ValidateHelloAckVersion(HelloAckPayload ack)
    {
        if (!SasAndQrCrypto.NegotiateVersion(
            CurrentProtocolVersion,
            MinSupportedProtocolVersion,
            ack.ProtocolVersion,
            ack.MinSupportedVersion,
            out int expectedEffective) ||
            ack.EffectiveVersion != expectedEffective)
        {
            throw new InvalidOperationException(
                $"Incompatible or mismatched HELLO_ACK protocol version (effective={ack.EffectiveVersion}, remote={ack.ProtocolVersion}..{ack.MinSupportedVersion}).");
        }
    }

    public async Task<ActivePeerSession> HandshakeAsResponderAsync(
        LanTlsSessionTransport transport,
        long monoMs,
        CancellationToken cancellationToken = default)
    {
        ControlEnvelope? first = await transport.ReceiveControlAsync(cancellationToken).ConfigureAwait(false)
            ?? throw new IOException("Peer closed connection before sending hello.");

        if (first.Type != "hello")
        {
            throw new InvalidDataException($"Expected hello, received {first.Type}.");
        }

        HelloPayload hello = QrPairUriCodec.FromJsonElement(first.Payload, CovalJsonContext.Default.HelloPayload);
        if (!string.Equals(hello.DeviceId, transport.RemoteDeviceId, StringComparison.Ordinal))
        {
            throw new InvalidDataException("HELLO deviceId does not match mTLS SPKI fingerprint.");
        }

        if (_trustStore.IsRevoked(hello.DeviceId))
        {
            await transport.SendControlAsync(
                CreateEnvelope("error", new ErrorPayload("ERR_AUTH_REVOKED", "Peer has been revoked."), CovalJsonContext.Default.ErrorPayload, monoMs, first.Id),
                cancellationToken).ConfigureAwait(false);
            throw new UnauthorizedAccessException("Peer is revoked.");
        }

        if (!SasAndQrCrypto.NegotiateVersion(
            CurrentProtocolVersion, MinSupportedProtocolVersion,
            hello.ProtocolVersion, hello.MinSupportedVersion,
            out int effectiveVersion))
        {
            await transport.SendControlAsync(
                CreateEnvelope("error", new ErrorPayload("ERR_PROTOCOL_VERSION", "Incompatible protocol version."), CovalJsonContext.Default.ErrorPayload, monoMs, first.Id),
                cancellationToken).ConfigureAwait(false);
            throw new InvalidOperationException("Incompatible protocol version.");
        }

        if (!_cryptoControl.TryNegotiateHelloCapabilities(hello.CryptoCapabilities, out NegotiatedCryptoSuite? negotiatedCrypto, out string? cryptoErr))
        {
            await transport.SendControlAsync(
                CreateEnvelope("error", new ErrorPayload("ERR_CRYPTO_CAPABILITIES", $"Incompatible crypto capabilities: {cryptoErr}"), CovalJsonContext.Default.ErrorPayload, monoMs, first.Id),
                cancellationToken).ConfigureAwait(false);
            throw new InvalidOperationException($"Crypto capabilities negotiation failed: {cryptoErr}");
        }

        ulong seq = (ulong)Interlocked.Increment(ref _connSeq);
        var ack = new HelloAckPayload(
            CurrentProtocolVersion,
            MinSupportedProtocolVersion,
            effectiveVersion,
            _identity.DeviceId,
            BootId,
            seq,
            PowerScore,
            CreateLocalManifest(),
            _cryptoControl.BuildLocalCapabilities());

        await transport.SendControlAsync(
            CreateEnvelope("hello_ack", ack, CovalJsonContext.Default.HelloAckPayload, monoMs, first.Id),
            cancellationToken).ConfigureAwait(false);

        var descriptor = new ConnectionDescriptor(transport.RemoteDeviceId, _identity.DeviceId, hello.BootId, hello.ConnSeq);
        return await RegisterOrArbitrateAsync(
                transport,
                descriptor,
                effectiveVersion,
                hello.CapabilityManifest,
                negotiatedCrypto,
                monoMs,
                cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task UnpairAsync(string targetDeviceId, string reason, long monoMs, CancellationToken cancellationToken = default)
    {
        _trustStore.Revoke(targetDeviceId);
        ActivePeerSession? active;
        lock (_gate)
        {
            _sessions.Remove(targetDeviceId, out active);
        }

        if (active is not null)
        {
            try
            {
                await active.Transport.SendControlAsync(
                    CreateEnvelope("unpair", new UnpairPayload(targetDeviceId, reason), CovalJsonContext.Default.UnpairPayload, monoMs),
                    cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                // Best effort notification before closing transport.
            }
            await active.Transport.DisposeAsync().ConfigureAwait(false);
        }

        _logger?.Log(monoMs, "info", "pairing", "peer_unpaired", targetDeviceId);
    }

    public bool TryGetSession(string peerDeviceId, out ActivePeerSession? session)
    {
        lock (_gate)
        {
            return _sessions.TryGetValue(peerDeviceId, out session);
        }
    }

    public void RemoveSession(string peerDeviceId, LanTlsSessionTransport transport)
    {
        lock (_gate)
        {
            if (_sessions.TryGetValue(peerDeviceId, out ActivePeerSession? existing) &&
                ReferenceEquals(existing.Transport, transport))
            {
                _sessions.Remove(peerDeviceId);
            }
        }
    }

    private async Task<ActivePeerSession> RegisterOrArbitrateAsync(
        LanTlsSessionTransport transport,
        ConnectionDescriptor incomingDesc,
        int effectiveVersion,
        CapabilityManifest remoteManifest,
        NegotiatedCryptoSuite? negotiatedCrypto,
        long monoMs,
        CancellationToken cancellationToken)
    {
        ActivePeerSession? toDispose = null;
        bool rejectIncoming = false;
        bool sendDuplicateCloseToIncoming = false;
        bool sendDuplicateCloseToExisting = false;

        var candidate = new ActivePeerSession
        {
            Transport = transport,
            Descriptor = incomingDesc,
            EffectiveVersion = effectiveVersion,
            RemoteManifest = remoteManifest,
            IsTrusted = _trustStore.IsTrusted(transport.RemoteDeviceId),
            NegotiatedCrypto = negotiatedCrypto
        };

        lock (_gate)
        {
            if (_sessions.TryGetValue(transport.RemoteDeviceId, out ActivePeerSession? existing) &&
                existing.Transport.IsConnected)
            {
                ArbitrationDecision decision = SessionArbitrator.Arbitrate(existing.Descriptor, incomingDesc);
                switch (decision)
                {
                    case ArbitrationDecision.ReplaceExisting:
                        _sessions[transport.RemoteDeviceId] = candidate;
                        toDispose = existing;
                        break;
                    case ArbitrationDecision.RejectIncoming:
                        rejectIncoming = true;
                        break;
                    case ArbitrationDecision.KeepIncomingCloseExistingDuplicate:
                        _sessions[transport.RemoteDeviceId] = candidate;
                        toDispose = existing;
                        sendDuplicateCloseToExisting = true;
                        break;
                    case ArbitrationDecision.KeepExistingCloseIncomingDuplicate:
                        rejectIncoming = true;
                        sendDuplicateCloseToIncoming = true;
                        break;
                }
            }
            else
            {
                _sessions[transport.RemoteDeviceId] = candidate;
            }
        }

        if (toDispose is not null)
        {
            if (sendDuplicateCloseToExisting)
            {
                try
                {
                    await toDispose.Transport.SendControlAsync(
                        CreateEnvelope("duplicate_close", new DuplicateClosePayload("tie_break_lost"), CovalJsonContext.Default.DuplicateClosePayload, monoMs),
                        cancellationToken).ConfigureAwait(false);
                }
                catch { }
            }
            await toDispose.Transport.DisposeAsync().ConfigureAwait(false);
        }

        if (rejectIncoming)
        {
            if (sendDuplicateCloseToIncoming)
            {
                try
                {
                    await transport.SendControlAsync(
                        CreateEnvelope("duplicate_close", new DuplicateClosePayload("tie_break_lost"), CovalJsonContext.Default.DuplicateClosePayload, monoMs),
                        cancellationToken).ConfigureAwait(false);
                }
                catch { }
            }
            await transport.DisposeAsync().ConfigureAwait(false);
            throw new InvalidOperationException("Incoming session rejected by orthogonal arbitration.");
        }

        _logger?.Log(monoMs, "info", "transport", "session_established", transport.RemoteDeviceId);
        return candidate;
    }
}
