using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Coval.Core.Doorbell;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Core.Transport;
using Coval.Platform.Windows;
using Coval.Transport.WebRtc;

namespace Coval.App;

internal sealed record WanIceCandidateDto(
    [property: JsonPropertyName("candidate")] string Candidate,
    [property: JsonPropertyName("mid")] string Mid);

internal sealed record WanSignalEnvelope(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("sdp")] string Sdp,
    [property: JsonPropertyName("candidates")] List<WanIceCandidateDto> Candidates);

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(WanIceCandidateDto))]
[JsonSerializable(typeof(WanSignalEnvelope))]
internal sealed partial class WanSignalJsonContext : JsonSerializerContext;

/// <summary>
/// Manages one P2P WebRTC DataChannel session (libdatachannel) signaled via E2EE RAM-only
/// SignalBoxDO with ICE/STUN/TURN credentials and WanBackoffScheduler 32 KiB backoff.
/// Returns null on TryConnectOfferAsync whenever datachannel.dll is absent or ICE fails
/// (e.g. symmetric NAT), allowing seamless fallback to WSS 443 relay.
/// </summary>
internal sealed class WanWebRtcSession : IDisposable
{
    private readonly string _peerId;
    private readonly string _peerDisplayName;
    private readonly Phase2SynergyHub _synergyHub;
    private readonly RtcPeerSession _rtc;
    private readonly WanBackoffScheduler _backoff;
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _sendGate = new(1, 1);
    private readonly Action<string> _onDisconnected;
    private readonly Func<ControlEnvelope, CancellationToken, Task> _wanSender;
    private volatile bool _registered;
    private int _disposed;

    public bool IsConnected => _rtc.IsControlOpen && Volatile.Read(ref _disposed) == 0;

    private WanWebRtcSession(
        string peerId,
        string peerDisplayName,
        Phase2SynergyHub synergyHub,
        RtcPeerSession rtc,
        WanBackoffScheduler backoff,
        Action<string> onDisconnected)
    {
        _peerId = peerId;
        _peerDisplayName = peerDisplayName;
        _synergyHub = synergyHub;
        _rtc = rtc;
        _backoff = backoff;
        _onDisconnected = onDisconnected;
        _wanSender = SendControlAsync;
        _rtc.BinaryMessageReceived += OnBinaryMessageReceived;
        _rtc.ControlChannelClosed += OnChannelClosed;
        _rtc.StateChanged += OnStateChanged;
    }

    public static async Task<WanWebRtcSession?> TryConnectOfferAsync(
        Phase2SynergyHub synergyHub,
        string peerId,
        string peerDisplayName,
        byte[] pairKey32,
        Uri baseUri,
        string issueToken,
        WindowsBleDoorbellClient bleClient,
        WanBackoffScheduler backoff,
        Action<string, string> onConnected,
        Action<string> onDisconnected,
        Action<string> log,
        CancellationToken ct)
    {
        if (!RtcPeerSession.IsNativeLibraryAvailable)
        {
            log($"P2P skipped peer={peerId[..8]}: datachannel.dll unavailable, falling back to WSS 443");
            return null;
        }

        string? pfxPath = EdgeDoorbellClient.ResolveClientCertPath(AppLocalState.GetDataDir());
        X509Certificate2? cert = null;
        HttpClient? http = null;
        RtcPeerSession? rtc = null;
        try
        {
            http = CreateHttpClientWithOptionalCert(pfxPath, out cert);
            EdgeRequestPopSigner? popSigner = WindowsQuickPairRuntime.CreateOptionalPopSigner();
            using var doorbell = new EdgeDoorbellClient(http, ownsHttp: false, popSigner: popSigner, popCacheIdentity: WindowsQuickPairRuntime.ActiveDeviceId);
            using var signalBox = new EdgeSignalBoxClient(http, ownsHttp: false, popSigner: WindowsQuickPairRuntime.CreateOptionalSignalBoxPopSigner());

            string[] iceServers = [];
            try
            {
                iceServers = await doorbell.FetchTurnIceUrlsAsync(baseUri, issueToken, ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                log($"TURN fetch skipped peer={peerId[..8]}: {ex.GetType().Name}");
            }

            rtc = new RtcPeerSession(peerId, $"wan-{MonotonicClock.NowMs()}");
            var offerReadyTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var openTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var failedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var candidates = new List<WanIceCandidateDto>();
            var candLock = new object();

            rtc.LocalDescriptionReady += (sdp, type) =>
            {
                if (string.Equals(type, "offer", StringComparison.OrdinalIgnoreCase))
                    offerReadyTcs.TrySetResult(sdp);
            };
            rtc.LocalCandidateReady += (cand, mid) =>
            {
                lock (candLock)
                {
                    if (candidates.Count < 24) candidates.Add(new WanIceCandidateDto(cand, mid));
                }
            };
            rtc.ControlChannelOpen += () => openTcs.TrySetResult(true);
            rtc.StateChanged += state =>
            {
                if (state is RtcPeerState.Failed or RtcPeerState.Closed)
                    failedTcs.TrySetResult(false);
            };

            if (!rtc.TryOpenAsOfferer(bindAddress: null, iceServers: iceServers))
            {
                log($"P2P TryOpenAsOfferer failed peer={peerId[..8]}");
                rtc.Dispose();
                return null;
            }

            using var offerTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            offerTimeout.CancelAfter(TimeSpan.FromSeconds(5));
            Task offerDone = await Task.WhenAny(offerReadyTcs.Task, Task.Delay(Timeout.Infinite, offerTimeout.Token)).ConfigureAwait(false);
            if (offerDone != offerReadyTcs.Task)
            {
                log($"P2P local offer timed out peer={peerId[..8]}");
                rtc.Dispose();
                return null;
            }
            string offerSdp = await offerReadyTcs.Task.ConfigureAwait(false);

            // Brief candidate gathering window so host/srflx/relay candidates ride inside SignalBoxDO blob.
            await Task.Delay(1_200, ct).ConfigureAwait(false);
            List<WanIceCandidateDto> snapshot;
            lock (candLock) { snapshot = [.. candidates]; }

            long nowSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            long bucket = EdgeSignalBoxClient.ComputeTimeBucket(nowSec);
            string rvId = DoorbellCrypto.DeriveRendezvousId(pairKey32, bucket);
            string prevRvId = DoorbellCrypto.DeriveRendezvousId(pairKey32, bucket - 1);

            string offerJson = JsonSerializer.Serialize(
                new WanSignalEnvelope("offer", offerSdp, snapshot),
                WanSignalJsonContext.Default.WanSignalEnvelope);

            bool posted = await signalBox.PostSignalAsync(baseUri, rvId, "offer", pairKey32, offerJson, issueToken, ct).ConfigureAwait(false);
            if (!posted)
            {
                log($"P2P SignalBox offer POST failed peer={peerId[..8]}");
                rtc.Dispose();
                return null;
            }
            _ = bleClient.SendWakePulseAsync(peerId);
            log($"P2P offer posted peer={peerId[..8]} rv={rvId[..12]} cands={snapshot.Count} iceUrls={iceServers.Length}");

            using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            _ = failedTcs.Task.ContinueWith(
                _ => { try { waitCts.Cancel(); } catch (ObjectDisposedException) { } },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
            string? answerJson = null;
            if (!failedTcs.Task.IsCompleted)
            {
                try
                {
                    answerJson = await signalBox.WaitForSignalAsync(
                        baseUri,
                        rvId,
                        "answer",
                        pairKey32,
                        TimeSpan.FromSeconds(8),
                        bearerToken: issueToken,
                        fallbackRendezvousId: prevRvId,
                        clientCert: cert,
                        cancellationToken: waitCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    answerJson = null;
                }
            }

            if (string.IsNullOrWhiteSpace(answerJson))
            {
                log($"P2P answer timeout peer={peerId[..8]}, falling back to WSS 443");
                rtc.Dispose();
                return null;
            }

            WanSignalEnvelope? answerEnv = JsonSerializer.Deserialize(answerJson, WanSignalJsonContext.Default.WanSignalEnvelope);
            if (answerEnv is null || string.IsNullOrWhiteSpace(answerEnv.Sdp) || !rtc.TryAcceptRemoteAnswer(answerEnv.Sdp))
            {
                log($"P2P invalid answer SDP peer={peerId[..8]}");
                rtc.Dispose();
                return null;
            }
            foreach (WanIceCandidateDto cand in answerEnv.Candidates)
            {
                rtc.TryAddRemoteCandidate(cand.Candidate, cand.Mid);
            }

            Task iceOutcome = await Task.WhenAny(openTcs.Task, failedTcs.Task, Task.Delay(5_000, ct)).ConfigureAwait(false);
            if (iceOutcome != openTcs.Task || !rtc.IsControlOpen)
            {
                log($"P2P ICE failed/timed out peer={peerId[..8]} (likely symmetric NAT), falling back to WSS 443");
                rtc.Dispose();
                return null;
            }

            var session = new WanWebRtcSession(peerId, peerDisplayName, synergyHub, rtc, backoff, onDisconnected);
            session.Register();
            onConnected(peerId, peerDisplayName);
            log($"P2P WebRTC CONNECTED peer={peerId[..8]}");
            return session;
        }
        catch (OperationCanceledException)
        {
            rtc?.Dispose();
            return null;
        }
        catch (Exception ex)
        {
            log($"P2P error peer={peerId[..8]}: {ex.GetType().Name}: {ex.Message}");
            rtc?.Dispose();
            return null;
        }
        finally
        {
            http?.Dispose();
            cert?.Dispose();
        }
    }

    private void Register()
    {
        if (_registered) return;
        _registered = true;
        _synergyHub.RegisterWanSender(_peerId, _wanSender);
    }

    internal async Task SendControlAsync(ControlEnvelope env, CancellationToken ct)
    {
        if (Volatile.Read(ref _disposed) != 0 || !_rtc.IsControlOpen) return;
        byte[] utf8 = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(env, CovalJsonContext.Default.ControlEnvelope));
        await _sendGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            for (int i = 0; i < 12 && _backoff.ShouldPauseBulkData(_rtc.GetControlBufferedBytes()); i++)
            {
                await Task.Delay(25, ct).ConfigureAwait(false);
            }
            // Pace during media congestion, then send atomic control frames directly so >32 KiB envelopes are never dropped.
            if (!_rtc.TrySendControl(utf8))
            {
                System.Diagnostics.Trace.TraceWarning(
                    $"[WanWebRtcSession] TrySendControl failed: peer={_peerId}, type={env.Type}, payloadBytes={utf8.Length}, ctrlOpen={_rtc.IsControlOpen}");
            }
        }
        finally
        {
            _sendGate.Release();
        }
    }

    private void OnBinaryMessageReceived(string channel, byte[] payload)
    {
        if (channel != "media-ctrl" || Volatile.Read(ref _disposed) != 0) return;
        try
        {
            ControlEnvelope? env = JsonSerializer.Deserialize(payload, CovalJsonContext.Default.ControlEnvelope);
            if (env is null) return;
            bool isTrusted = WanAutoDialCoordinator.IsPeerTrustedCheck?.Invoke(_peerId) ?? (AppLocalState.ActiveTrustStore?.IsTrusted(_peerId) ?? false);
            WanInboundControlAction action = WanSessionControlPolicy.ClassifyInboundEnvelope(env.Type, isTrusted);
            if (action == WanInboundControlAction.DropUntrusted) { NotifyClosed(); return; }
            if (action == WanInboundControlAction.HandlePing)
            {
                using JsonDocument pongDoc = JsonDocument.Parse("{\"origin\":\"windows-p2p\"}");
                long nowMs = MonotonicClock.NowMs();
                var pong = new ControlEnvelope(5, $"p2p-pong-{nowMs}", env.Id, nowMs, "pong", pongDoc.RootElement.Clone());
                _ = SendControlAsync(pong, _cts.Token);
            }
            else if (action == WanInboundControlAction.HandleRemoteUnpair)
            {
                WanAutoDialCoordinator.OnRemoteUnpairReceived?.Invoke(_peerId);
                NotifyClosed();
            }
            else if (action == WanInboundControlAction.HandleRemoteDisconnect)
            {
                NotifyClosed();
            }
            else if (action == WanInboundControlAction.ForwardToSynergy)
            {
                _ = _synergyHub.HandleIncomingControlAsync(_peerId, _peerDisplayName, _wanSender, env, _cts.Token);
            }
        }
        catch { }
    }

    private void OnChannelClosed() => NotifyClosed();

    private void OnStateChanged(int state)
    {
        if (state is RtcPeerState.Failed or RtcPeerState.Disconnected or RtcPeerState.Closed)
            NotifyClosed();
    }

    private void NotifyClosed()
    {
        if (DisposeInternal())
        {
            _onDisconnected(_peerId);
        }
    }

    public void Dispose() => _ = DisposeInternal();

    private bool DisposeInternal()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return false;
        _rtc.BinaryMessageReceived -= OnBinaryMessageReceived;
        _rtc.ControlChannelClosed -= OnChannelClosed;
        _rtc.StateChanged -= OnStateChanged;
        if (_registered) _synergyHub.UnregisterWanSender(_peerId, _wanSender);
        try { _cts.Cancel(); } catch { }
        try { _rtc.Dispose(); } catch { }
        try { _cts.Dispose(); } catch { }
        try { _sendGate.Dispose(); } catch { }
        return true;
    }

    private static HttpClient CreateHttpClientWithOptionalCert(string? pfxPath, out X509Certificate2? cert)
    {
        var handler = new HttpClientHandler { ClientCertificateOptions = ClientCertificateOption.Manual };
        cert = null;
        if (!string.IsNullOrWhiteSpace(pfxPath) && File.Exists(pfxPath))
        {
            cert = EdgeDoorbellClient.LoadClientCertificate(pfxPath);
            handler.ClientCertificates.Add(cert);
        }
        return new HttpClient(handler, disposeHandler: true) { Timeout = TimeSpan.FromSeconds(10) };
    }
}
