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

    [Fact]
    public void HandleIdentityRotateRollsBackTrustStoreOnPersistFailureAndSupportsChainedRotation()
    {
        using var peer1 = DeviceIdentity.Generate("Peer-1");
        using var peer2 = DeviceIdentity.Generate("Peer-2");
        using var peer3 = DeviceIdentity.Generate("Peer-3");
        using var serverId = DeviceIdentity.Generate("Server");

        var trust = new TrustStore();
        string secretHex = Convert.ToHexStringLower(SHA256.HashData("coval-rollback-secret"u8));
        trust.Trust(peer1.DeviceId, "Peer-1", 1_000, secretHex);
        var mgr = new PeerSessionManager(serverId, trust, "Server", platform: "windows");

        long nowUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        using ECDsa k1 = peer1.Certificate.GetECDsaPrivateKey()!;
        using ECDsa k2 = peer2.Certificate.GetECDsaPrivateKey()!;
        using ECDsa k3 = peer3.Certificate.GetECDsaPrivateKey()!;
        byte[] spki1 = peer1.Certificate.PublicKey.ExportSubjectPublicKeyInfo();

        IdentityRotationPayload rot1 = IdentityRotationCodec.CreateSignedEs256Rotation(
            k1, k2, nowUnixMs, "11112222333344445555666677778888");
        ControlEnvelope env1 = mgr.CreateEnvelope(
            PeerCryptoControlHandler.IdentityRotateEnvelopeType, rot1,
            CovalJsonContext.Default.IdentityRotationPayload, monoMs: 2_000);

        // 1. Persist throws -> TrustStore rolls back, ACK is rejected, nonce is not burned.
        IdentityRotateControlOutcome failed = mgr.HandleIdentityRotateEnvelope(
            env1, peer1.DeviceId, spki1, nowUnixMs, nowMonoMs: 2_050,
            persistTrustStore: () => throw new IOException("disk full"));
        Assert.False(failed.Result.Applied);
        Assert.Equal("trust_store_persist_failed", failed.Result.ErrorCode);
        IdentityRotateAckPayload failedAck = QrPairUriCodec.FromJsonElement(failed.AckEnvelope.Payload, CovalJsonContext.Default.IdentityRotateAckPayload);
        Assert.False(failedAck.Accepted);
        Assert.True(trust.IsTrusted(peer1.DeviceId));
        Assert.False(trust.IsTrusted(peer2.DeviceId));
        Assert.Equal(secretHex, trust.ListTrusted().Single(p => p.DeviceId == peer1.DeviceId).PairSecretHex);

        // 2. Retry succeeds when persist succeeds and returns NewSpkiDer for chained same-connection rotation.
        bool persisted = false;
        IdentityRotateControlOutcome ok1 = mgr.HandleIdentityRotateEnvelope(
            env1, peer1.DeviceId, spki1, nowUnixMs, nowMonoMs: 2_100,
            persistTrustStore: () => persisted = true);
        Assert.True(ok1.Result.Applied, ok1.Result.ErrorCode);
        Assert.True(persisted);
        Assert.NotNull(ok1.Result.NewSpkiDer);
        Assert.NotEmpty(ok1.Result.NewSpkiDer!);

        // 3. Second rotation on the same connection using ok1.Result.NewSpkiDer succeeds.
        IdentityRotationPayload rot2 = IdentityRotationCodec.CreateSignedEs256Rotation(
            k2, k3, nowUnixMs, "9999aaaabbbbccccddddeeeeffff0000");
        ControlEnvelope env2 = mgr.CreateEnvelope(
            PeerCryptoControlHandler.IdentityRotateEnvelopeType, rot2,
            CovalJsonContext.Default.IdentityRotationPayload, monoMs: 2_200);
        IdentityRotateControlOutcome ok2 = mgr.HandleIdentityRotateEnvelope(
            env2, peer2.DeviceId, ok1.Result.NewSpkiDer!, nowUnixMs, nowMonoMs: 2_250);
        Assert.True(ok2.Result.Applied, ok2.Result.ErrorCode);
        Assert.False(trust.IsTrusted(peer2.DeviceId));
        Assert.True(trust.IsTrusted(peer3.DeviceId));
        Assert.Equal(secretHex, trust.ListTrusted().Single(p => p.DeviceId == peer3.DeviceId).PairSecretHex);
    }
}
