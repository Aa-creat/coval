using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Coval.Core.Pairing;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Core.Transport;
using Coval.Platform.Windows;

namespace Coval.App;

internal sealed class PendingWindowsSas
{
    public required LanTlsSessionTransport Transport { get; init; }
    public required PeerSessionManager SessionMgr { get; init; }
    public required string PeerName { get; init; }
    public required string SasCode { get; init; }
    public required string PairSecretHex { get; init; }
    public bool LocalConfirmed { get; set; }
    public bool LocalConfirmSending { get; set; }
    public bool RemoteConfirmed { get; set; }
    public bool Finalized { get; set; }
    public bool Closed { get; set; }
    public Action? OnFinalized { get; set; }
}

internal static class LanPeerSasHelper
{
    private static readonly ConcurrentDictionary<string, PendingWindowsSas> PendingSas = new(StringComparer.Ordinal);

    private static void MarkClosed(PendingWindowsSas pending)
    {
        lock (pending) { pending.Closed = true; }
    }

    private static void RegisterPendingSas(string peerId, PendingWindowsSas next)
    {
        if (PendingSas.TryGetValue(peerId, out var existing) && !ReferenceEquals(existing, next))
            MarkClosed(existing);
        PendingSas[peerId] = next;
    }

    public static void ClearPendingSas(string peerId, LanTlsSessionTransport transport)
    {
        if (PendingSas.TryGetValue(peerId, out var cur) && ReferenceEquals(cur.Transport, transport))
        {
            MarkClosed(cur);
            PendingSas.TryRemove(new KeyValuePair<string, PendingWindowsSas>(peerId, cur));
        }
    }

    public static void AttachFinalizer(string peerId, LanTlsSessionTransport transport, Action onFinalized)
    {
        if (!PendingSas.TryGetValue(peerId, out var pending) || !ReferenceEquals(pending.Transport, transport)) return;
        bool alreadyFinalized;
        lock (pending)
        {
            if (pending.Closed) return;
            pending.OnFinalized = onFinalized;
            alreadyFinalized = pending.Finalized;
        }
        if (alreadyFinalized) onFinalized();
    }

    public static bool HasPendingSas(string peerId) => PendingSas.ContainsKey(peerId);

    public static async Task<bool> ConfirmLocalSasAsync(
        string peerId,
        string peerName,
        string sasCode,
        TrustStore trustStore,
        Action saveTrustStore)
    {
        if (!PendingSas.TryGetValue(peerId, out var pending) || !string.Equals(pending.SasCode, sasCode, StringComparison.Ordinal))
            return false;
        lock (pending)
        {
            if (pending.Closed || pending.Finalized || pending.LocalConfirmed || pending.LocalConfirmSending)
                return false;
            pending.LocalConfirmSending = true;
        }
        try
        {
            using var sendCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await SendPairingConfirmAsync(pending.SessionMgr, pending.Transport, sasCode, sendCts.Token).ConfigureAwait(false);
        }
        catch
        {
            MarkClosed(pending);
            PendingSas.TryRemove(new KeyValuePair<string, PendingWindowsSas>(peerId, pending));
            try { await pending.Transport.DisposeAsync().ConfigureAwait(false); } catch { }
            return false;
        }
        bool shouldFinalize = false;
        Action? onFinalized = null;
        lock (pending)
        {
            if (pending.Closed) return false;
            pending.LocalConfirmed = true;
            if (pending.RemoteConfirmed && !pending.Finalized)
            {
                pending.Finalized = true;
                shouldFinalize = true;
                onFinalized = pending.OnFinalized;
            }
        }
        if (shouldFinalize)
        {
            FinalizeMutualTrust(peerId, peerName, pending, trustStore, saveTrustStore, onFinalized);
            return true;
        }
        return false;
    }

    public static async Task RejectLocalSasAsync(string peerId, string reason = "user_rejected")
    {
        if (PendingSas.TryRemove(peerId, out var pending))
        {
            MarkClosed(pending);
            await SendPairingRejectAndCloseAsync(pending.Transport, reason).ConfigureAwait(false);
        }
    }

    public static bool TryAcceptRemotePairingConfirm(
        string peerId,
        string peerName,
        ControlEnvelope confirmEnv,
        TrustStore trustStore,
        Action saveTrustStore)
    {
        if (!PendingSas.TryGetValue(peerId, out var pending)) return false;
        PairingConfirmPayload confirm = QrPairUriCodec.FromJsonElement(confirmEnv.Payload, CovalJsonContext.Default.PairingConfirmPayload);
        if (!string.Equals(confirm.SasCode, pending.SasCode, StringComparison.Ordinal)) return false;
        bool shouldFinalize = false;
        Action? onFinalized = null;
        lock (pending)
        {
            if (pending.Closed) return false;
            pending.RemoteConfirmed = true;
            if (pending.LocalConfirmed && !pending.Finalized)
            {
                pending.Finalized = true;
                shouldFinalize = true;
                onFinalized = pending.OnFinalized;
            }
        }
        if (shouldFinalize)
            FinalizeMutualTrust(peerId, peerName, pending, trustStore, saveTrustStore, onFinalized);
        return true;
    }

    private static void FinalizeMutualTrust(
        string peerId,
        string peerName,
        PendingWindowsSas pending,
        TrustStore trustStore,
        Action saveTrustStore,
        Action? onFinalized)
    {
        trustStore.ClearRevoked(peerId);
        trustStore.Trust(peerId, string.IsNullOrWhiteSpace(peerName) ? pending.PeerName : peerName, MonotonicClock.NowMs(), pending.PairSecretHex);
        saveTrustStore();
        PendingSas.TryRemove(new KeyValuePair<string, PendingWindowsSas>(peerId, pending));
        onFinalized?.Invoke();
    }

    public static async Task SendDisconnectAndCloseAsync(
        CancellationTokenSource? cts,
        LanTlsSessionTransport? transport,
        bool sendDisconnectFrame,
        string frameType = "disconnect",
        string reason = "user_disconnect")
    {
        if (sendDisconnectFrame && transport is not null)
        {
            try
            {
                using var sendCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                using JsonDocument doc = JsonDocument.Parse($"{{\"reason\":\"{reason}\"}}");
                long now = MonotonicClock.NowMs();
                await transport.SendControlAsync(
                    new ControlEnvelope(5, $"{frameType}-{now}", null, now, frameType, doc.RootElement.Clone()),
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
        string peerName,
        Action? onFinalized,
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
        if (!responder.TryVerifyRevealAndDerive(reveal.NonceInitiatorHex, out string? sasCode, out _) || sasCode is null || responder.DerivedPairSecretHex is null) return null;
        RegisterPendingSas(transport.PeerDeviceId, new PendingWindowsSas
        {
            Transport = transport,
            SessionMgr = sessionMgr,
            PeerName = peerName,
            SasCode = sasCode,
            PairSecretHex = responder.DerivedPairSecretHex,
            OnFinalized = onFinalized
        });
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
        string peerName,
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
        string pairSecretHex = initiator.DerivedPairSecretHex ?? "";
        if (string.IsNullOrEmpty(sasCode) || string.IsNullOrEmpty(pairSecretHex)) return null;
        await transport.SendControlAsync(
            sessionMgr.CreateEnvelope("sas_reveal", reveal, CovalJsonContext.Default.SasRevealPayload, MonotonicClock.NowMs(), nonceEnv.Id),
            ct);
        RegisterPendingSas(transport.PeerDeviceId, new PendingWindowsSas
        {
            Transport = transport,
            SessionMgr = sessionMgr,
            PeerName = peerName,
            SasCode = sasCode,
            PairSecretHex = pairSecretHex
        });
        // Spec §2.1: display SAS immediately without blocking on remote pairing_confirm first.
        return sasCode;
    }
}
