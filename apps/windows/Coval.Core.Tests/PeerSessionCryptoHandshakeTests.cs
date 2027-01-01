using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Core.Transport;
using Xunit;

namespace Coval.Core.Tests;

public sealed class PeerSessionCryptoHandshakeTests
{
    private const string SamplePairSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private const string SampleNonce = "abcdef0123456789abcdef0123456789";
    private const long NowUnixMs = 1_700_000_000_000L;

    [Fact]
    public async Task Handshake_RejectsIncompatibleCryptoCapabilities_OnResponderAndInitiator()
    {
        using var serverId = DeviceIdentity.Generate("coval-win-host");
        using var clientId = DeviceIdentity.Generate("coval-android-peer");

        var serverTrust = new TrustStore();
        var clientTrust = new TrustStore();

        var serverMgr = new PeerSessionManager(serverId, serverTrust, "Win11-Host");
        var clientMgr = new PeerSessionManager(clientId, clientTrust, "Android-Peer");

        using var listener = new LanTlsListener(IPAddress.Loopback, 0);
        listener.Start();

        // Responder rejects a peer that explicitly advertises incompatible crypto capabilities.
        Task<InvalidOperationException> serverRejectTask = Task.Run(async () =>
        {
            await using LanTlsSessionTransport srvTransport = await listener.AcceptSessionAsync(serverId, serverTrust);
            return await Assert.ThrowsAsync<InvalidOperationException>(() =>
                serverMgr.HandshakeAsResponderAsync(srvTransport, 1000));
        });

        await using (LanTlsSessionTransport cliTransport = await LanTlsSessionTransport.ConnectAsync(
            "127.0.0.1", listener.BoundPort, clientId, clientTrust, expectedRemoteDeviceId: serverId.DeviceId))
        {
            var incompatibleCaps = new CryptoCapabilities(
                ProtocolVersion: CryptoCapabilitiesCodec.CurrentProtocolVersion,
                IdentityAlgs: new[] { "UNSUPPORTED-ALG" },
                KemSuites: new[] { "UNSUPPORTED-KEM" });
            var badHello = new HelloPayload(
                PeerSessionManager.CurrentProtocolVersion,
                PeerSessionManager.MinSupportedProtocolVersion,
                clientId.DeviceId,
                "boot-bad-caps",
                1,
                55,
                clientMgr.CreateLocalManifest(),
                incompatibleCaps);

            await cliTransport.SendControlAsync(
                clientMgr.CreateEnvelope("hello", badHello, CovalJsonContext.Default.HelloPayload, 1000));

            ControlEnvelope? errorEnv = await cliTransport.ReceiveControlAsync();
            Assert.NotNull(errorEnv);
            Assert.Equal("error", errorEnv.Type);
            ErrorPayload err = QrPairUriCodec.FromJsonElement(errorEnv.Payload, CovalJsonContext.Default.ErrorPayload);
            Assert.Equal("ERR_CRYPTO_CAPABILITIES", err.Code);
        }

        InvalidOperationException serverEx = await serverRejectTask;
        Assert.Contains("Crypto capabilities negotiation failed", serverEx.Message);

        // Initiator also rejects an incompatible hello_ack from a misbehaving responder.
        Task serverSendBadAckTask = Task.Run(async () =>
        {
            await using LanTlsSessionTransport srvTransport = await listener.AcceptSessionAsync(serverId, serverTrust);
            ControlEnvelope? helloEnv = await srvTransport.ReceiveControlAsync();
            Assert.NotNull(helloEnv);
            var incompatibleCaps = new CryptoCapabilities(
                ProtocolVersion: CryptoCapabilitiesCodec.CurrentProtocolVersion,
                IdentityAlgs: new[] { "UNSUPPORTED-ALG" },
                KemSuites: new[] { "UNSUPPORTED-KEM" });
            var badAck = new HelloAckPayload(
                PeerSessionManager.CurrentProtocolVersion,
                PeerSessionManager.MinSupportedProtocolVersion,
                PeerSessionManager.CurrentProtocolVersion,
                serverId.DeviceId,
                "boot-bad-ack",
                1,
                100,
                serverMgr.CreateLocalManifest(),
                incompatibleCaps);
            await srvTransport.SendControlAsync(
                serverMgr.CreateEnvelope("hello_ack", badAck, CovalJsonContext.Default.HelloAckPayload, 1001, helloEnv.Id));
        });

        await using (LanTlsSessionTransport cliTransport = await LanTlsSessionTransport.ConnectAsync(
            "127.0.0.1", listener.BoundPort, clientId, clientTrust, expectedRemoteDeviceId: serverId.DeviceId))
        {
            InvalidOperationException clientEx = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                clientMgr.HandshakeAsInitiatorAsync(cliTransport, 1000));
            Assert.Contains("Crypto capabilities negotiation failed", clientEx.Message);
        }

        await serverSendBadAckTask;
    }

    [Fact]
    public async Task HandleIdentityRotateEnvelope_ReindexesLiveSessionCaseInsensitively()
    {
        using var serverId = DeviceIdentity.Generate("coval-win-host");
        using var clientId = DeviceIdentity.Generate("coval-android-peer");
        using ECDsa clientEcdsa = clientId.Certificate.GetECDsaPrivateKey()!;
        using var oldKey = new EcdsaP256IdentityKeyProvider(clientEcdsa, ownsKey: false);
        using var newKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();

        var serverTrust = new TrustStore();
        var clientTrust = new TrustStore();
        serverTrust.Trust(clientId.DeviceId, "Android-Peer", 100L, SamplePairSecret);

        var serverMgr = new PeerSessionManager(serverId, serverTrust, "Win11-Host");
        var clientMgr = new PeerSessionManager(clientId, clientTrust, "Android-Peer");

        using var listener = new LanTlsListener(IPAddress.Loopback, 0);
        listener.Start();

        Task<ActivePeerSession> serverTask = Task.Run(async () =>
        {
            LanTlsSessionTransport srvTransport = await listener.AcceptSessionAsync(serverId, serverTrust);
            return await serverMgr.HandshakeAsResponderAsync(srvTransport, 1000);
        });

        await using LanTlsSessionTransport cliTransport = await LanTlsSessionTransport.ConnectAsync(
            "127.0.0.1", listener.BoundPort, clientId, clientTrust, expectedRemoteDeviceId: serverId.DeviceId);
        ActivePeerSession cliSession = await clientMgr.HandshakeAsInitiatorAsync(cliTransport, 1000);
        ActivePeerSession srvSession = await serverTask;

        try
        {
            Assert.True(serverMgr.TryGetSession(clientId.DeviceId.ToUpperInvariant(), out ActivePeerSession? beforeRotate));
            Assert.Same(srvSession, beforeRotate);

            IdentityRotationPayload rotation = IdentityRotationCoordinator.CreateSignedRotation(
                oldKey,
                newKey,
                NowUnixMs,
                SampleNonce);
            ControlEnvelope rotEnv = serverMgr.CreateEnvelope(
                PeerCryptoControlHandler.IdentityRotateEnvelopeType,
                rotation,
                CovalJsonContext.Default.IdentityRotationPayload,
                1100);

            IdentityRotateControlOutcome outcome = serverMgr.HandleIdentityRotateEnvelope(
                rotEnv,
                clientId.DeviceId.ToUpperInvariant(),
                oldKey.ExportSubjectPublicKeyInfo(),
                NowUnixMs + 1_000L,
                1100);

            Assert.True(outcome.Result.Applied);
            Assert.False(serverMgr.TryGetSession(clientId.DeviceId, out _));
            Assert.True(serverMgr.TryGetSession(newKey.DeviceId, out ActivePeerSession? afterRotate));
            Assert.Same(srvSession, afterRotate);
            Assert.True(serverTrust.IsTrusted(newKey.DeviceId));
        }
        finally
        {
            await srvSession.Transport.DisposeAsync();
            await cliSession.Transport.DisposeAsync();
        }
    }
}
