using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;
using Coval.Core.Pairing;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Core.Transport;
using Coval.Platform.Windows;

namespace Coval.App;

internal sealed record LiveDiscoveredPeer(
    string DeviceId,
    string DeviceName,
    string Platform,
    string IpAddress,
    int ControlPort,
    long LastSeenMonoMs);

/// <summary>
/// Manages LAN UDP discovery, mTLS listener, PC-driven 20s heartbeat pings (WoWLAN wake for sleeping Android peers),
/// and 70s silence watchdog, keeping MainHubWindow strictly UI-focused and under 450 lines.
/// </summary>
internal sealed class LanHubEngine : IDisposable
{
    public const int DefaultControlPort = 47820;
    public static readonly TimeSpan HeartbeatPingInterval = TimeSpan.FromSeconds(15);
    public static readonly TimeSpan IdleReadTimeout = TimeSpan.FromSeconds(70);

    private readonly DeviceIdentity _identity;
    private readonly TrustStore _trustStore;
    private readonly PeerSessionManager _sessionMgr;
    private readonly Phase2SynergyHub _synergyHub;
    private readonly WindowsBleDoorbellClient _bleClient;
    private readonly CancellationTokenSource _cts = new();
    private readonly Dictionary<string, LiveDiscoveredPeer> _discoveredPeers = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _activePeerConnTokens = new(StringComparer.Ordinal);
    private long _nextConnToken;

    private string _localLanIp;
    private IPAddress? _subnetBroadcastIp;
    private string _statusBanner = "正在等待附近设备连接";
    private volatile bool _strangerDiscoveryActive;

    public event Action? StateChanged;
    public event Action? NearbyPeersChanged;
    public event Action<string, string, string>? SasVerificationRequested;

    public string LocalLanIp => _localLanIp;
    public string StatusBanner => _statusBanner;

    public void SetStrangerDiscoveryActive(bool active)
    {
        _strangerDiscoveryActive = active;
        if (!active)
        {
            lock (_discoveredPeers) { _discoveredPeers.Clear(); }
        }
        NearbyPeersChanged?.Invoke();
    }

    public LanHubEngine(DeviceIdentity identity, TrustStore trustStore, PeerSessionManager sessionMgr, Phase2SynergyHub synergyHub)
    {
        _identity = identity;
        _trustStore = trustStore;
        _synergyHub = synergyHub;
        _sessionMgr = sessionMgr;
        _bleClient = new WindowsBleDoorbellClient(() => _trustStore.ListTrusted().Select(p => p.DeviceId).ToList());
        (_localLanIp, _subnetBroadcastIp) = AppLocalState.ResolvePhysicalLanIpv4();
        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
    }

    public void Start()
    {
        StartDiscoveryLoop();
        StartTlsListenerLoop();
        _bleClient.Start();
    }

    public void RefreshLocalAddress()
    {
        (_localLanIp, _subnetBroadcastIp) = AppLocalState.ResolvePhysicalLanIpv4();
        SetStatus($"已就绪 · 本机地址 {_localLanIp}");
    }

    public bool IsPeerConnected(string deviceId)
    {
        lock (_activePeerConnTokens)
        {
            return _activePeerConnTokens.ContainsKey(deviceId);
        }
    }

    public void MarkTrustedPeerConnected(string deviceId, string displayName)
    {
        lock (_activePeerConnTokens)
        {
            _activePeerConnTokens[deviceId] = Interlocked.Increment(ref _nextConnToken);
        }
        SetStatus($"已连接「{displayName}」");
    }

    public void OnPeerRevoked(string deviceId, string displayName)
    {
        lock (_activePeerConnTokens)
        {
            _activePeerConnTokens.Remove(deviceId);
        }
        SetStatus($"已取消与「{displayName}」的配对");
    }

    public List<LiveDiscoveredPeer> SnapshotUntrustedNearby()
    {
        long now = MonotonicClock.NowMs();
        lock (_discoveredPeers)
        {
            var stale = _discoveredPeers.Where(kv => now - kv.Value.LastSeenMonoMs > 30_000L).Select(kv => kv.Key).ToList();
            foreach (string key in stale) _discoveredPeers.Remove(key);
            return _discoveredPeers.Values.Where(p => !_trustStore.IsTrusted(p.DeviceId)).ToList();
        }
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e)
    {
        (_localLanIp, _subnetBroadcastIp) = AppLocalState.ResolvePhysicalLanIpv4();
        int connectedCount;
        lock (_activePeerConnTokens) { connectedCount = _activePeerConnTokens.Count; }
        if (connectedCount == 0)
        {
            SetStatus($"已就绪 · 本机地址 {_localLanIp}");
        }
    }

    private void SetStatus(string banner)
    {
        _statusBanner = banner;
        StateChanged?.Invoke();
    }

    private void StartDiscoveryLoop()
    {
        _ = Task.Run(async () =>
        {
            try
            {
                using var discovery = new LanBeaconDiscovery(LanBeaconDiscovery.DefaultBeaconPort);
                var beacon = new PeerBeaconPayload(5, _identity.DeviceId, Environment.MachineName, "windows", DefaultControlPort, 100);
                _ = Task.Run(async () =>
                {
                    while (!_cts.IsCancellationRequested)
                    {
                        try
                        {
                            IPAddress? subnetBroadcast = _subnetBroadcastIp;
                            if (subnetBroadcast is not null)
                            {
                                await discovery.BroadcastToEndpointAsync(beacon, subnetBroadcast, LanBeaconDiscovery.DefaultBeaconPort, _cts.Token);
                            }
                            await discovery.BroadcastAsync(beacon, LanBeaconDiscovery.DefaultBeaconPort, _cts.Token);
                        }
                        catch { }
                        try { await Task.Delay(2500, _cts.Token); } catch { break; }
                    }
                });

                while (!_cts.IsCancellationRequested)
                {
                    var item = await discovery.ReceiveOnceAsync(_cts.Token);
                    if (item is null) continue;
                    (PeerBeaconPayload peer, IPEndPoint ep) = item.Value;
                    if (string.Equals(peer.DeviceId, _identity.DeviceId, StringComparison.Ordinal)) continue;
                    if (!_strangerDiscoveryActive && !_trustStore.IsTrusted(peer.DeviceId)) continue;
                    bool changed;
                    lock (_discoveredPeers)
                    {
                        changed = !_discoveredPeers.TryGetValue(peer.DeviceId, out LiveDiscoveredPeer? prev) ||
                                  prev.IpAddress != ep.Address.ToString() ||
                                  prev.DeviceName != peer.DeviceName;
                        _discoveredPeers[peer.DeviceId] = new LiveDiscoveredPeer(
                            peer.DeviceId, peer.DeviceName, peer.Platform, ep.Address.ToString(), peer.ControlPort, MonotonicClock.NowMs());
                    }
                    if (changed && _strangerDiscoveryActive)
                    {
                        NearbyPeersChanged?.Invoke();
                    }
                }
            }
            catch
            {
                SetStatus($"已就绪 · 本机地址 {_localLanIp}");
            }
        });
    }

    private void StartTlsListenerLoop()
    {
        _ = Task.Run(async () =>
        {
            try
            {
                using var listener = new LanTlsListener(IPAddress.Any, DefaultControlPort);
                listener.Start();
                SetStatus($"已就绪 · 本机地址 {_localLanIp}");

                while (!_cts.IsCancellationRequested)
                {
                    try
                    {
                        LanTlsSessionTransport transport = await listener.AcceptSessionAsync(
                            _identity, _trustStore, TransportLinkKind.Lan, _cts.Token);
                        _ = HandleIncomingPeerAsync(transport);
                    }
                    catch (OperationCanceledException) { break; }
                    catch
                    {
                        SetStatus($"已就绪 · 本机地址 {_localLanIp}");
                    }
                }
            }
            catch (Exception ex)
            {
                SetStatus($"连接服务未能启动：{ex.Message}");
            }
        });
    }

    private async Task HandleIncomingPeerAsync(LanTlsSessionTransport transport)
    {
        string? connectedPeerId = null;
        string? connectedPeerName = null;
        long myToken = Interlocked.Increment(ref _nextConnToken);
        using var connCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        try
        {
            await using (transport)
            {
                ActivePeerSession session = await _sessionMgr.HandshakeAsResponderAsync(transport, MonotonicClock.NowMs(), connCts.Token);
                string peerName = session.RemoteManifest.DeviceName;
                string peerId = transport.PeerDeviceId;
                connectedPeerId = peerId;
                connectedPeerName = peerName;

                if (_trustStore.IsTrusted(peerId))
                {
                    if (_trustStore.ListTrusted().Any(p => p.DeviceId == peerId && p.DisplayName != peerName)) { _trustStore.Trust(peerId, peerName, MonotonicClock.NowMs()); AppLocalState.SaveTrustStore(_trustStore); }
                    lock (_activePeerConnTokens) { _activePeerConnTokens[peerId] = myToken; }
                    SetStatus($"已连接「{peerName}」");
                }

                Task? heartbeatTask = null;
                await RunControlLoopAsync(transport, peerId, peerName, myToken, allowSas: true, startHeartbeatImmediately: false, connCts, () => heartbeatTask ??= RunActiveHeartbeatSenderAsync(transport, connCts.Token), async () => { if (heartbeatTask is not null) { try { await heartbeatTask; } catch { } } });
            }
        }
        catch { }
        finally
        {
            if (connectedPeerId is not null) _sessionMgr.RemoveSession(connectedPeerId, transport);
            CleanupPeerToken(connectedPeerId, connectedPeerName, myToken);
        }
    }

    private async Task RunActiveHeartbeatSenderAsync(LanTlsSessionTransport transport, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(HeartbeatPingInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                using JsonDocument pingDoc = JsonDocument.Parse("{\"origin\":\"windows\"}");
                long now = MonotonicClock.NowMs();
                var env = new ControlEnvelope(5, $"pc-ping-{now}", null, now, "ping", pingDoc.RootElement.Clone());
                await transport.SendControlAsync(env, ct).ConfigureAwait(false);
            }
        }
        catch
        {
            // Connection closed or cancelled.
        }
    }

    private async Task<bool> HandleSasPairingAsync(
        LanTlsSessionTransport transport,
        ControlEnvelope commitEnv,
        string peerId,
        string peerName,
        CancellationToken ct)
    {
        var responder = new SasPairingResponder(transport.RemoteSpkiFingerprint, _identity.SpkiFingerprintBytes);
        SasCommitPayload commit = QrPairUriCodec.FromJsonElement(commitEnv.Payload, CovalJsonContext.Default.SasCommitPayload);
        SasReplyNoncePayload replyNonce = responder.OnInitiatorCommit(commit.CommitHex);
        await transport.SendControlAsync(
            _sessionMgr.CreateEnvelope("sas_reply_nonce", replyNonce, CovalJsonContext.Default.SasReplyNoncePayload, MonotonicClock.NowMs(), commitEnv.Id),
            ct);

        ControlEnvelope? revealEnv = await transport.ReceiveControlAsync(ct);
        if (revealEnv is null || revealEnv.Type != "sas_reveal") return false;
        SasRevealPayload reveal = QrPairUriCodec.FromJsonElement(revealEnv.Payload, CovalJsonContext.Default.SasRevealPayload);
        if (!responder.TryVerifyRevealAndDerive(reveal.NonceInitiatorHex, out string? sasCode, out _) || sasCode is null) return false;

        await transport.SendControlAsync(
            _sessionMgr.CreateEnvelope("pairing_confirm", new PairingConfirmPayload(sasCode), CovalJsonContext.Default.PairingConfirmPayload, MonotonicClock.NowMs(), revealEnv.Id),
            ct);

        if (!_trustStore.IsTrusted(peerId))
        {
            SasVerificationRequested?.Invoke(peerId, peerName, sasCode);
        }
        return true;
    }

    private void EnsureTrustedOnlineState(string peerId, string peerName, long myToken)
    {
        if (!_trustStore.IsTrusted(peerId)) return;
        bool changed;
        lock (_activePeerConnTokens)
        {
            changed = !_activePeerConnTokens.TryGetValue(peerId, out long cur) || cur != myToken;
            _activePeerConnTokens[peerId] = myToken;
        }
        if (changed)
        {
            SetStatus($"已连接「{peerName}」");
        }
    }

    public async Task DialPeerAsync(string host, int port = DefaultControlPort)
    {
        string? connectedPeerId = null;
        string? connectedPeerName = null;
        LanTlsSessionTransport? transport = null;
        long myToken = Interlocked.Increment(ref _nextConnToken);
        using var connCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        try
        {
            SetStatus($"正在连接 {host}...");
            using var dialCts = CancellationTokenSource.CreateLinkedTokenSource(connCts.Token);
            dialCts.CancelAfter(TimeSpan.FromSeconds(10));
            transport = await LanTlsSessionTransport.ConnectAsync(
                host, port, _identity, _trustStore, TransportLinkKind.Lan, cancellationToken: dialCts.Token);

            await using (transport)
            {
                ActivePeerSession session = await _sessionMgr.HandshakeAsInitiatorAsync(transport, MonotonicClock.NowMs(), connCts.Token);
                string peerId = transport.PeerDeviceId;
                string peerName = session.RemoteManifest.DeviceName;
                connectedPeerId = peerId;
                connectedPeerName = peerName;

                if (!_trustStore.IsTrusted(peerId))
                {
                    var initiator = new SasPairingInitiator(_identity.SpkiFingerprintBytes, transport.RemoteSpkiFingerprint);
                    await transport.SendControlAsync(_sessionMgr.CreateEnvelope("sas_commit", new SasCommitPayload(initiator.CommitHex), CovalJsonContext.Default.SasCommitPayload, MonotonicClock.NowMs()), connCts.Token);
                    ControlEnvelope? nonceEnv = await transport.ReceiveControlAsync(connCts.Token);
                    if (nonceEnv is null || nonceEnv.Type != "sas_reply_nonce") return;
                    SasReplyNoncePayload replyNonce = QrPairUriCodec.FromJsonElement(nonceEnv.Payload, CovalJsonContext.Default.SasReplyNoncePayload);
                    SasRevealPayload reveal = initiator.OnResponderNonce(replyNonce.NonceResponderHex);
                    string sasCode = initiator.DerivedSasCode ?? "";
                    await transport.SendControlAsync(_sessionMgr.CreateEnvelope("sas_reveal", reveal, CovalJsonContext.Default.SasRevealPayload, MonotonicClock.NowMs(), nonceEnv.Id), connCts.Token);
                    ControlEnvelope? confirmEnv = await transport.ReceiveControlAsync(connCts.Token);
                    if (confirmEnv is null || confirmEnv.Type != "pairing_confirm") return;
                    PairingConfirmPayload confirm = QrPairUriCodec.FromJsonElement(confirmEnv.Payload, CovalJsonContext.Default.PairingConfirmPayload);
                    if (!string.Equals(confirm.SasCode, sasCode, StringComparison.Ordinal)) return;
                    SetStatus($"等待确认「{peerName}」");
                    SasVerificationRequested?.Invoke(peerId, peerName, sasCode);
                }
                else
                {
                    lock (_activePeerConnTokens) { _activePeerConnTokens[peerId] = myToken; }
                    SetStatus($"已连接「{peerName}」");
                }

                using JsonDocument firstPing = JsonDocument.Parse("{\"origin\":\"windows\"}");
                long now = MonotonicClock.NowMs();
                await transport.SendControlAsync(new ControlEnvelope(5, $"pc-ping-{now}", null, now, "ping", firstPing.RootElement.Clone()), connCts.Token);
                Task heartbeatTask = RunActiveHeartbeatSenderAsync(transport, connCts.Token);
                await RunControlLoopAsync(transport, peerId, peerName, myToken, allowSas: false, startHeartbeatImmediately: true, connCts, () => heartbeatTask, async () => { try { await heartbeatTask; } catch { } });
            }
        }
        catch (Exception ex) { if (connectedPeerId is null) SetStatus($"未能连接到 {host}（{ex.GetType().Name}）"); }
        finally
        {
            if (connectedPeerId is not null && transport is not null) _sessionMgr.RemoveSession(connectedPeerId, transport);
            CleanupPeerToken(connectedPeerId, connectedPeerName, myToken);
        }
    }

    private async Task RunControlLoopAsync(
        LanTlsSessionTransport transport, string peerId, string peerName, long myToken,
        bool allowSas, bool startHeartbeatImmediately, CancellationTokenSource connCts,
        Func<Task> ensureHeartbeat, Func<Task> awaitHeartbeat)
    {
        CancellationToken connCt = connCts.Token;
        _synergyHub.RegisterTransport(peerId, peerName, transport);
        try
        {
            if (startHeartbeatImmediately) ensureHeartbeat();
            while (!connCt.IsCancellationRequested)
            {
                using var readCts = CancellationTokenSource.CreateLinkedTokenSource(connCt);
                readCts.CancelAfter(IdleReadTimeout);
                ControlEnvelope? env = await transport.ReceiveControlAsync(readCts.Token);
                if (env is null) break;
                if (allowSas && env.Type == "sas_commit") { if (!await HandleSasPairingAsync(transport, env, peerId, peerName, connCt)) break; }
                else if (env.Type == "ping")
                {
                    using JsonDocument pongDoc = JsonDocument.Parse("{\"origin\":\"windows\"}");
                    await transport.SendControlAsync(new ControlEnvelope(5, $"pong-{MonotonicClock.NowMs()}", env.Id, MonotonicClock.NowMs(), "pong", pongDoc.RootElement.Clone()), connCt);
                    EnsureTrustedOnlineState(peerId, peerName, myToken);
                    ensureHeartbeat();
                }
                else if (env.Type == "pong") { EnsureTrustedOnlineState(peerId, peerName, myToken); }
                else if (_trustStore.IsTrusted(peerId)) { await _synergyHub.HandleIncomingControlAsync(peerId, peerName, transport, env, connCt); }
            }
        }
        finally { _synergyHub.UnregisterTransport(peerId, transport); await connCts.CancelAsync(); await awaitHeartbeat(); }
    }

    private void CleanupPeerToken(string? peerId, string? peerName, long myToken)
    {
        if (peerId is null) return;
        bool removed = false;
        lock (_activePeerConnTokens)
        {
            if (_activePeerConnTokens.TryGetValue(peerId, out long cur) && cur == myToken)
            {
                _activePeerConnTokens.Remove(peerId);
                removed = true;
            }
        }
        if (removed)
        {
            SetStatus($"「{peerName ?? "设备"}」已断开连接");
            if (_trustStore.IsTrusted(peerId))
            {
                _ = _bleClient.SendWakePulseAsync(peerId);
            }
        }
    }

    public void Dispose()
    {
        NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
        _bleClient.Dispose();
        _cts.Cancel();
        _cts.Dispose();
    }
}
