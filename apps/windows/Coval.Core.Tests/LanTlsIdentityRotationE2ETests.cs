using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Core.Transport;
using Xunit;

namespace Coval.Core.Tests;

public sealed class LanTlsIdentityRotationE2ETests
{
    [Fact]
    public async Task LoopbackTls13ExposesRemoteSpkiDerAndCompletesLiveIdentityRotation()
    {
        using var clientOldId = DeviceIdentity.Generate("Client-Old");
        using var clientNewId = DeviceIdentity.Generate("Client-New");
        using var serverId = DeviceIdentity.Generate("Server-Win");

        var clientTrust = new TrustStore();
        var serverTrust = new TrustStore();
        byte[] sharedSecret = SHA256.HashData("coval-live-rotate-pair-secret"u8);
        string sharedSecretHex = Convert.ToHexStringLower(sharedSecret);
        clientTrust.Trust(serverId.DeviceId, "Server-Win", 1_000, sharedSecretHex);
        serverTrust.Trust(clientOldId.DeviceId, "Client-Old", 1_000, sharedSecretHex);

        var clientMgr = new PeerSessionManager(clientOldId, clientTrust, "Client-Old", platform: "windows");
        var serverMgr = new PeerSessionManager(serverId, serverTrust, "Server-Win", platform: "windows");

        using var listener = new LanTlsListener(IPAddress.Loopback, 0);
        listener.Start();

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Task<LanTlsSessionTransport> acceptTask = listener.AcceptSessionAsync(serverId, serverTrust, TransportLinkKind.Lan, cts.Token);
        await using LanTlsSessionTransport clientTransport = await LanTlsSessionTransport.ConnectAsync(
            IPAddress.Loopback.ToString(), listener.BoundPort, clientOldId, clientTrust, TransportLinkKind.Lan, serverId.DeviceId, cts.Token);
        await using LanTlsSessionTransport serverTransport = await acceptTask;

        // 1. Both ends expose non-empty RemoteSpkiDer whose SHA-256 matches PeerDeviceId.
        Assert.NotEmpty(clientTransport.RemoteSpkiDer);
        Assert.NotEmpty(serverTransport.RemoteSpkiDer);
        Assert.Equal(serverId.DeviceId, Convert.ToHexStringLower(SHA256.HashData(clientTransport.RemoteSpkiDer)));
        Assert.Equal(clientOldId.DeviceId, Convert.ToHexStringLower(SHA256.HashData(serverTransport.RemoteSpkiDer)));

        // 2. Live HELLO / HELLO_ACK handshake negotiates CryptoCapabilities.
        Task<ActivePeerSession> serverHsTask = serverMgr.HandshakeAsResponderAsync(serverTransport, 10_000, cts.Token);
        ActivePeerSession clientSession = await clientMgr.HandshakeAsInitiatorAsync(clientTransport, 10_000, cts.Token);
        ActivePeerSession serverSession = await serverHsTask;
        Assert.NotNull(clientSession.NegotiatedCrypto);
        Assert.NotNull(serverSession.NegotiatedCrypto);

        // 3. Client signs an identity_rotate payload (old -> new ES256 key) and sends it over TLS 1.3.
        long nowUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        using ECDsa oldKey = clientOldId.Certificate.GetECDsaPrivateKey()!;
        using ECDsa newKey = clientNewId.Certificate.GetECDsaPrivateKey()!;
        IdentityRotationPayload rotation = IdentityRotationCodec.CreateSignedEs256Rotation(
            oldKey, newKey, nowUnixMs, "0123456789abcdef0123456789abcdef");

        ControlEnvelope rotateEnv = clientMgr.CreateEnvelope(
            PeerCryptoControlHandler.IdentityRotateEnvelopeType,
            rotation,
            CovalJsonContext.Default.IdentityRotationPayload,
            monoMs: 11_000);
        await clientTransport.SendControlAsync(rotateEnv, cts.Token);

        // 4. Server receives, verifies against serverTransport.RemoteSpkiDer, migrates TrustStore, and replies with ack.
        ControlEnvelope? received = await serverTransport.ReceiveControlAsync(cts.Token);
        Assert.NotNull(received);
        Assert.Equal(PeerCryptoControlHandler.IdentityRotateEnvelopeType, received!.Type);

        IdentityRotateControlOutcome outcome = serverMgr.HandleIdentityRotateEnvelope(
            received, serverTransport.PeerDeviceId, serverTransport.RemoteSpkiDer, nowUnixMs, nowMonoMs: 11_050);
        Assert.True(outcome.Result.Applied, outcome.Result.ErrorCode);
        Assert.Equal(clientOldId.DeviceId, outcome.Result.OldDeviceId);
        Assert.Equal(clientNewId.DeviceId, outcome.Result.NewDeviceId);
        Assert.True(outcome.Result.PreservedPairSecret);

        await serverTransport.SendControlAsync(outcome.AckEnvelope, cts.Token);
        ControlEnvelope? ackEnv = await clientTransport.ReceiveControlAsync(cts.Token);
        Assert.NotNull(ackEnv);
        Assert.Equal(PeerCryptoControlHandler.IdentityRotateAckEnvelopeType, ackEnv!.Type);
        Assert.Equal(rotateEnv.Id, ackEnv.ReplyTo);
        IdentityRotateAckPayload ack = QrPairUriCodec.FromJsonElement(ackEnv.Payload, CovalJsonContext.Default.IdentityRotateAckPayload);
        Assert.True(ack.Accepted);
        Assert.Equal(clientNewId.DeviceId, ack.NewDeviceId);

        // 5. Server TrustStore migrated atomically with pairSecret preserved; replay fails closed.
        Assert.False(serverTrust.IsTrusted(clientOldId.DeviceId));
        Assert.True(serverTrust.IsTrusted(clientNewId.DeviceId));
        Assert.Equal(sharedSecretHex, serverTrust.ListTrusted().Single(p => p.DeviceId == clientNewId.DeviceId).PairSecretHex);

        IdentityRotateControlOutcome replay = serverMgr.HandleIdentityRotateEnvelope(
            received, serverTransport.PeerDeviceId, serverTransport.RemoteSpkiDer, nowUnixMs, nowMonoMs: 11_100);
        Assert.False(replay.Result.Applied);
    }

    [Fact]
    public void HandleIdentityRotateRejectsMismatchedRemoteSpkiDer()
    {
        using var peerOld = DeviceIdentity.Generate("Peer-Old");
        using var peerNew = DeviceIdentity.Generate("Peer-New");
        using var wrongKey = DeviceIdentity.Generate("Wrong-Key");
        using var serverId = DeviceIdentity.Generate("Server");

        var trust = new TrustStore();
        trust.Trust(peerOld.DeviceId, "Peer-Old", 1_000);
        var mgr = new PeerSessionManager(serverId, trust, "Server", platform: "windows");

        long nowUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        using ECDsa oldEc = peerOld.Certificate.GetECDsaPrivateKey()!;
        using ECDsa newEc = peerNew.Certificate.GetECDsaPrivateKey()!;
        IdentityRotationPayload rotation = IdentityRotationCodec.CreateSignedEs256Rotation(
            oldEc, newEc, nowUnixMs, "fedcba9876543210fedcba9876543210");
        ControlEnvelope env = mgr.CreateEnvelope(
            PeerCryptoControlHandler.IdentityRotateEnvelopeType,
            rotation,
            CovalJsonContext.Default.IdentityRotationPayload,
            monoMs: 2_000);

        byte[] wrongSpkiDer = wrongKey.Certificate.PublicKey.ExportSubjectPublicKeyInfo();
        IdentityRotateControlOutcome outcome = mgr.HandleIdentityRotateEnvelope(
            env, peerOld.DeviceId, wrongSpkiDer, nowUnixMs, nowMonoMs: 2_050);

        Assert.False(outcome.Result.Applied);
        Assert.True(trust.IsTrusted(peerOld.DeviceId));
        Assert.False(trust.IsTrusted(peerNew.DeviceId));
    }
}
