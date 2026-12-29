using System.Net;
using System.Text.Json;
using Coval.Core.Pairing;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Core.Transport;
using Coval.Platform.Windows;

namespace Coval.App;

internal static class LanPeerSasHelper
{
    public static async Task SendDisconnectAndCloseAsync(
        CancellationTokenSource? cts,
        LanTlsSessionTransport? transport,
        bool sendDisconnectFrame)
    {
        if (sendDisconnectFrame && transport is not null)
        {
            try
            {
                using var sendCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                using JsonDocument doc = JsonDocument.Parse("{\"reason\":\"user_disconnect\"}");
                long now = MonotonicClock.NowMs();
                await transport.SendControlAsync(
                    new ControlEnvelope(5, $"disc-{now}", null, now, "disconnect", doc.RootElement.Clone()),
                    sendCts.Token).ConfigureAwait(false);
            }
            catch { }
        }
        if (cts is not null) { try { await cts.CancelAsync(); } catch { } }
        if (transport is not null) { try { await transport.DisposeAsync(); } catch { } }
    }

    public static async Task RunDiscoveryLoopAsync(
        string localDeviceId,
        int controlPort,
        Func<IPAddress?> getSubnetBroadcast,
        Func<int> getBroadcastDelayMs,
        Action<PeerBeaconPayload, IPEndPoint> onBeacon,
        Action onError,
        CancellationToken ct,
        SemaphoreSlim? standbyWake = null)
    {
        try
        {
            using var discovery = new LanBeaconDiscovery(LanBeaconDiscovery.DefaultBeaconPort);
            var beacon = new PeerBeaconPayload(5, localDeviceId, Environment.MachineName, "windows", controlPort, 100);
            _ = Task.Run(async () =>
            {
                while (!ct.IsCancellationRequested)
                {
                    int delayMs = getBroadcastDelayMs();
                    if (delayMs > 0)
                    {
                        try
                        {
                            IPAddress? subnetBroadcast = getSubnetBroadcast();
                            if (subnetBroadcast is not null)
                                await discovery.BroadcastToEndpointAsync(beacon, subnetBroadcast, LanBeaconDiscovery.DefaultBeaconPort, ct);
                            await discovery.BroadcastAsync(beacon, LanBeaconDiscovery.DefaultBeaconPort, ct);
                        }
                        catch { }
                    }
                    try { if (delayMs > 0) await Task.Delay(Math.Max(1000, delayMs), ct); else if (standbyWake is not null) await standbyWake.WaitAsync(ct); else await Task.Delay(30_000, ct); } catch { break; }
                }
            });
            while (!ct.IsCancellationRequested)
            {
                var item = await discovery.ReceiveOnceAsync(ct);
                if (item is not null) onBeacon(item.Value.Beacon, item.Value.RemoteEndPoint);
            }
        }
        catch { onError(); }
    }

    private static async Task<ControlEnvelope?> ReceiveExpectedTypeAsync(LanTlsSessionTransport transport, string expectedType, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 12; attempt++)
        {
            ControlEnvelope? env = await transport.ReceiveControlAsync(ct);
            if (env is null) return null;
            if (env.Type == expectedType) return env;
        }
        return null;
    }

    public static async Task<string?> HandleResponderSasAsync(
        DeviceIdentity identity,
        PeerSessionManager sessionMgr,
        LanTlsSessionTransport transport,
        ControlEnvelope commitEnv,
        CancellationToken ct)
    {
        var responder = new SasPairingResponder(transport.RemoteSpkiFingerprint, identity.SpkiFingerprintBytes);
        SasCommitPayload commit = QrPairUriCodec.FromJsonElement(commitEnv.Payload, CovalJsonContext.Default.SasCommitPayload);
        SasReplyNoncePayload replyNonce = responder.OnInitiatorCommit(commit.CommitHex);
        await transport.SendControlAsync(
            sessionMgr.CreateEnvelope("sas_reply_nonce", replyNonce, CovalJsonContext.Default.SasReplyNoncePayload, MonotonicClock.NowMs(), commitEnv.Id),
            ct);

        ControlEnvelope? revealEnv = await ReceiveExpectedTypeAsync(transport, "sas_reveal", ct);
        if (revealEnv is null) return null;
        SasRevealPayload reveal = QrPairUriCodec.FromJsonElement(revealEnv.Payload, CovalJsonContext.Default.SasRevealPayload);
        if (!responder.TryVerifyRevealAndDerive(reveal.NonceInitiatorHex, out string? sasCode, out _) || sasCode is null) return null;
        // Do NOT auto-send pairing_confirm before explicit local user confirmation (spec/protocol.md §2.1).
        return sasCode;
    }

    public static Task SendPairingConfirmAsync(PeerSessionManager sessionMgr, LanTlsSessionTransport transport, string sasCode, CancellationToken ct) =>
        transport.SendControlAsync(
            sessionMgr.CreateEnvelope("pairing_confirm", new PairingConfirmPayload(sasCode), CovalJsonContext.Default.PairingConfirmPayload, MonotonicClock.NowMs()),
            ct).AsTask();

    public static async Task SendPairingRejectAndCloseAsync(LanTlsSessionTransport transport, string reason)
    {
        try
        {
            using var sendCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            using var ms = new MemoryStream();
            using (var writer = new Utf8JsonWriter(ms))
            {
                writer.WriteStartObject();
                writer.WriteString("reason", reason ?? string.Empty);
                writer.WriteEndObject();
            }
            using JsonDocument doc = JsonDocument.Parse(ms.ToArray());
            long now = MonotonicClock.NowMs();
            await transport.SendControlAsync(new ControlEnvelope(5, $"prej-{now}", null, now, "pairing_reject", doc.RootElement.Clone()), sendCts.Token).ConfigureAwait(false);
        }
        catch { }
        try { await transport.DisposeAsync().ConfigureAwait(false); } catch { }
    }

    public static async Task<string?> PerformInitiatorSasAsync(
        DeviceIdentity identity,
        PeerSessionManager sessionMgr,
        LanTlsSessionTransport transport,
        CancellationToken ct)
    {
        var initiator = new SasPairingInitiator(identity.SpkiFingerprintBytes, transport.RemoteSpkiFingerprint);
        await transport.SendControlAsync(
            sessionMgr.CreateEnvelope("sas_commit", new SasCommitPayload(initiator.CommitHex), CovalJsonContext.Default.SasCommitPayload, MonotonicClock.NowMs()),
            ct);
        ControlEnvelope? nonceEnv = await ReceiveExpectedTypeAsync(transport, "sas_reply_nonce", ct);
        if (nonceEnv is null) return null;
        SasReplyNoncePayload replyNonce = QrPairUriCodec.FromJsonElement(nonceEnv.Payload, CovalJsonContext.Default.SasReplyNoncePayload);
        SasRevealPayload reveal = initiator.OnResponderNonce(replyNonce.NonceResponderHex);
        string sasCode = initiator.DerivedSasCode ?? "";
        await transport.SendControlAsync(
            sessionMgr.CreateEnvelope("sas_reveal", reveal, CovalJsonContext.Default.SasRevealPayload, MonotonicClock.NowMs(), nonceEnv.Id),
            ct);
        ControlEnvelope? confirmEnv = await ReceiveExpectedTypeAsync(transport, "pairing_confirm", ct);
        if (confirmEnv is null) return null;
        PairingConfirmPayload confirm = QrPairUriCodec.FromJsonElement(confirmEnv.Payload, CovalJsonContext.Default.PairingConfirmPayload);
        return string.Equals(confirm.SasCode, sasCode, StringComparison.Ordinal) ? sasCode : null;
    }
}
