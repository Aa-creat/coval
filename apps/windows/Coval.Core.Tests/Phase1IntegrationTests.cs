using System.Net;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Diagnostics;
using Coval.Core.Doorbell;
using Coval.Core.Pairing;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Core.Transport;
using Xunit;

namespace Coval.Core.Tests;

public sealed class Phase1IntegrationTests
{
    [Fact]
    public async Task LoopbackMtls_HandshakeSasPairingAndRevocation_EndToEnd()
    {
        using var serverId = DeviceIdentity.Generate("coval-win-host");
        using var clientId = DeviceIdentity.Generate("coval-android-peer");

        var serverTrust = new TrustStore();
        var clientTrust = new TrustStore();

        var serverMgr = new PeerSessionManager(serverId, serverTrust, "Win11-Host", powerScore: 100);
        var clientMgr = new PeerSessionManager(clientId, clientTrust, "Android-Peer", powerScore: 55);

        using var listener = new LanTlsListener(IPAddress.Loopback, 0);
        listener.Start();

        Task<ActivePeerSession> serverTask = Task.Run(async () =>
        {
            LanTlsSessionTransport srvTransport = await listener.AcceptSessionAsync(serverId, serverTrust);
            return await serverMgr.HandshakeAsResponderAsync(srvTransport, 1000);
        });

        LanTlsSessionTransport cliTransport = await LanTlsSessionTransport.ConnectAsync(
            "127.0.0.1", listener.BoundPort, clientId, clientTrust, expectedRemoteDeviceId: serverId.DeviceId);
        ActivePeerSession cliSession = await clientMgr.HandshakeAsInitiatorAsync(cliTransport, 1000);
        ActivePeerSession srvSession = await serverTask;

        Assert.Equal(5, cliSession.EffectiveVersion);
        Assert.Equal(5, srvSession.EffectiveVersion);
        Assert.Equal(serverId.DeviceId, cliSession.Transport.RemoteDeviceId);
        Assert.Equal(clientId.DeviceId, srvSession.Transport.RemoteDeviceId);

        // Execute 4-step Commit-then-Reveal SAS pairing over live mTLS control stream
        var initiator = new SasPairingInitiator(clientId.SpkiFingerprintBytes, serverId.SpkiFingerprintBytes);
        var responder = new SasPairingResponder(clientId.SpkiFingerprintBytes, serverId.SpkiFingerprintBytes);

        await cliSession.Transport.SendControlAsync(
            clientMgr.CreateEnvelope("sas_commit", new SasCommitPayload(initiator.CommitHex), CovalJsonContext.Default.SasCommitPayload, 1100));

        ControlEnvelope? commitEnv = await srvSession.Transport.ReceiveControlAsync();
        Assert.Equal("sas_commit", commitEnv!.Type);
        SasCommitPayload commitPayload = QrPairUriCodec.FromJsonElement(commitEnv.Payload, CovalJsonContext.Default.SasCommitPayload);
        SasReplyNoncePayload replyNonce = responder.OnInitiatorCommit(commitPayload.CommitHex);

        await srvSession.Transport.SendControlAsync(
            serverMgr.CreateEnvelope("sas_reply_nonce", replyNonce, CovalJsonContext.Default.SasReplyNoncePayload, 1110, commitEnv.Id));

        ControlEnvelope? nonceEnv = await cliSession.Transport.ReceiveControlAsync();
        Assert.Equal("sas_reply_nonce", nonceEnv!.Type);
        SasReplyNoncePayload respNoncePayload = QrPairUriCodec.FromJsonElement(nonceEnv.Payload, CovalJsonContext.Default.SasReplyNoncePayload);
        SasRevealPayload reveal = initiator.OnResponderNonce(respNoncePayload.NonceResponderHex);

        await cliSession.Transport.SendControlAsync(
            clientMgr.CreateEnvelope("sas_reveal", reveal, CovalJsonContext.Default.SasRevealPayload, 1120));

        ControlEnvelope? revealEnv = await srvSession.Transport.ReceiveControlAsync();
        SasRevealPayload revealPayload = QrPairUriCodec.FromJsonElement(revealEnv!.Payload, CovalJsonContext.Default.SasRevealPayload);
        Assert.True(responder.TryVerifyRevealAndDerive(revealPayload.NonceInitiatorHex, out string? srvSas, out string? err));
        Assert.Null(err);
        Assert.Equal(initiator.DerivedSasCode, srvSas);
        Assert.Equal(6, srvSas!.Length);

        // Symmetric unpair -> revocation blocks subsequent mTLS reconnect
        await serverMgr.UnpairAsync(clientId.DeviceId, "user_removed", 2000);
        ControlEnvelope? unpairEnv = await cliSession.Transport.ReceiveControlAsync();
        Assert.Equal("unpair", unpairEnv!.Type);
        await cliSession.Transport.DisposeAsync();

        // Subsequent connection from revoked client must fail TLS validation on server,
        // and fail either during ConnectAsync or during first control frame exchange (TLS 1.3 post-handshake alert).
        Task serverRejectTask = Task.Run(async () =>
        {
            Exception ex = await Assert.ThrowsAnyAsync<Exception>(() => listener.AcceptSessionAsync(serverId, serverTrust));
            Assert.True(ex is System.Security.Authentication.AuthenticationException or IOException, $"Unexpected exception type: {ex.GetType()}");
        });
        Exception cliEx = await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using LanTlsSessionTransport retryTransport = await LanTlsSessionTransport.ConnectAsync(
                "127.0.0.1", listener.BoundPort, clientId, clientTrust);
            await clientMgr.HandshakeAsInitiatorAsync(retryTransport, 2100);
        });
        Assert.True(cliEx is System.Security.Authentication.AuthenticationException or IOException, $"Unexpected client exception type: {cliEx.GetType()}");
        await serverRejectTask;
    }

    [Fact]
    public void QrPairUriAndDirectionalHmac_PreventReflection()
    {
        byte[] kQr = RandomNumberGenerator.GetBytes(32);
        byte[] fpScanner = RandomNumberGenerator.GetBytes(32);
        byte[] fpHost = RandomNumberGenerator.GetBytes(32);
        byte[] sessionNonce = QrPairingVerifier.BuildSessionNonce(
            RandomNumberGenerator.GetBytes(16),
            RandomNumberGenerator.GetBytes(16));

        var uriPayload = new QrPairUriPayload(
            V: 5,
            FpHost: Convert.ToHexStringLower(fpHost),
            KQrHex: Convert.ToHexStringLower(kQr),
            Ips: ["192.168.1.10"],
            Port: 47820,
            ExpMs: 1_800_000_000_000);

        string uri = QrPairUriCodec.Encode(uriPayload);
        Assert.StartsWith(QrPairUriCodec.Prefix, uri);
        QrPairUriPayload decoded = QrPairUriCodec.Decode(uri);
        Assert.Equal(uriPayload.FpHost, decoded.FpHost);
        Assert.Equal(uriPayload.KQrHex, decoded.KQrHex);

        byte[] scannerTag = SasAndQrCrypto.ComputeQrScannerHmac(kQr, fpScanner, fpHost, sessionNonce);
        byte[] hostTag = SasAndQrCrypto.ComputeQrHostHmac(kQr, fpScanner, fpHost, sessionNonce);

        Assert.True(QrPairingVerifier.VerifyScannerTag(kQr, fpScanner, fpHost, sessionNonce, scannerTag));
        Assert.True(QrPairingVerifier.VerifyHostTag(kQr, fpScanner, fpHost, sessionNonce, hostTag));
        // Reflection attack: replaying scannerTag as hostTag MUST fail
        Assert.False(QrPairingVerifier.VerifyHostTag(kQr, fpScanner, fpHost, sessionNonce, scannerTag));
        Assert.False(QrPairingVerifier.VerifyScannerTag(kQr, fpScanner, fpHost, sessionNonce, hostTag));
    }

    [Fact]
    public void WeightedDialPolicy_SelectsLowerPowerOrSmallerDeviceId()
    {
        Assert.Equal(WeightedDialDecision.DialRemote, WeightedDialPolicy.Decide("ffff", 40, "0000", 80));
        Assert.Equal(WeightedDialDecision.WaitForRemote, WeightedDialPolicy.Decide("0000", 90, "ffff", 50));
        Assert.Equal(WeightedDialDecision.DialRemote, WeightedDialPolicy.Decide("0001", 60, "0002", 60));
        Assert.Equal(WeightedDialDecision.WaitForRemote, WeightedDialPolicy.Decide("0002", 60, "0001", 60));
    }

    [Fact]
    public void BlackBoxLogger_RedactsForbiddenKeysAndTruncatesPeerId()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "coval-blackbox-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var logger = new BlackBoxLogger(tempDir);
            string fullPeerId = new string('a', 64);
            DiagnosticEvent evt = logger.Log(
                monoMs: 1234,
                level: "info",
                subsystem: "pairing",
                eventName: "sas_verified",
                peerDeviceId: fullPeerId,
                details: new Dictionary<string, string>
                {
                    ["transport"] = "lan_tls",
                    ["clipboardText"] = "SECRET_PASSWORD",
                    ["fcmToken"] = "SECRET_FCM"
                });

            Assert.Equal("aaaaaaaaaaaa", evt.PeerIdPrefix);
            Assert.True(evt.Details.ContainsKey("transport"));
            Assert.False(evt.Details.ContainsKey("clipboardText"));
            Assert.False(evt.Details.ContainsKey("fcmToken"));

            string exported = logger.ExportCombinedJsonl();
            Assert.DoesNotContain("SECRET_PASSWORD", exported);
            Assert.DoesNotContain("SECRET_FCM", exported);
            Assert.Contains("sas_verified", exported);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task DoorbellCryptoAndDataChunkStream_RoundTrip()
    {
        byte[] pairKey = RandomNumberGenerator.GetBytes(32);
        byte[] aad = Encoding.UTF8.GetBytes("device-target-01");
        byte[] plain = Encoding.UTF8.GetBytes("{\"wake\":\"user_open\"}");

        byte[] blob = DoorbellCrypto.EncryptDoorbell(pairKey, plain, aad);
        byte[] decrypted = DoorbellCrypto.DecryptDoorbell(pairKey, blob, aad);
        Assert.Equal(plain, decrypted);

        string rv1 = DoorbellCrypto.DeriveRendezvousId(pairKey, 100);
        string rv2 = DoorbellCrypto.DeriveRendezvousId(pairKey, 100);
        Assert.Equal(64, rv1.Length);
        Assert.Equal(rv1, rv2);

        using var ms = new MemoryStream();
        byte[] chunkPayload = Encoding.UTF8.GetBytes("hello-chunk-data");
        var hdr = new DataChunkHeader(7, 4096, ChunkPriority.High, ChunkFlags.Fin, (uint)chunkPayload.Length);
        await DataChunkStreamCodec.WriteChunkAsync(ms, hdr, chunkPayload);
        ms.Position = 0;

        QueuedChunk? readBack = await DataChunkStreamCodec.ReadChunkAsync(ms);
        Assert.NotNull(readBack);
        Assert.Equal(hdr, readBack.Header);
        Assert.Equal(chunkPayload, readBack.Payload.ToArray());
    }
}
