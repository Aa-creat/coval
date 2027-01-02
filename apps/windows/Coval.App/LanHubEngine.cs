using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Core.Transport;
using Coval.Platform.Windows;

namespace Coval.App;

internal sealed class LanHubEngine : IDisposable
{
    public const int DefaultControlPort = 47820;
    public static readonly TimeSpan HeartbeatPingInterval = TimeSpan.FromSeconds(25);
    public static readonly TimeSpan IdleReadTimeout = TimeSpan.FromSeconds(110);
    private readonly DeviceIdentity _identity;
    private readonly TrustStore _trustStore;
    private readonly PeerSessionManager _sessionMgr;
    private readonly Phase2SynergyHub _synergyHub;
    private readonly WindowsBleDoorbellClient _bleClient;
    private readonly LanPeerDirectory _peerDirectory;
    private readonly object _endpointSaveLock = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly Dictionary<string, (long Token, CancellationTokenSource? Cts, LanTlsSessionTransport? Transport)> _activePeerLinks = new(StringComparer.Ordinal);
    private readonly HashSet<string> _userDisconnectedPeers = new(StringComparer.Ordinal);
    private long _nextConnToken;
    private string _localLanIp;
    private IPAddress? _subnetBroadcastIp;
    private string _statusBanner = "正在等待附近设备连接";
    private volatile bool _strangerDiscoveryActive;
    private readonly SemaphoreSlim _standbyWake = new(0, 1);
    private readonly SemaphoreSlim _discoveryWake = new(0, 1);
    private long _allDisconnectedSinceMonoMs;

    public event Action? StateChanged;
    public event Action? NearbyPeersChanged;
    public event Action<string, string, string>? SasVerificationRequested;

    public string LocalLanIp => _localLanIp;
    public string StatusBanner => _statusBanner;

    public void SetStrangerDiscoveryActive(bool active)
    {
        _strangerDiscoveryActive = active;
        if (active) WakeFromUserActivity();
        if (!active) _peerDirectory.ClearDiscovered();
        NearbyPeersChanged?.Invoke();
    }

    public LanHubEngine(DeviceIdentity identity, TrustStore trustStore, PeerSessionManager sessionMgr, Phase2SynergyHub synergyHub)
    {
        _identity = identity; _trustStore = trustStore; _synergyHub = synergyHub; _sessionMgr = sessionMgr;
        _peerDirectory = new LanPeerDirectory(identity.DeviceId, UiLayoutHelpers.LoadPeerEndpoints(), DefaultControlPort);
        _bleClient = new WindowsBleDoorbellClient(() => _trustStore.ListTrusted().Select(p => p.DeviceId).ToList(), () => IsDeepStandby, () => EdgeSettingsStore.Load().LocalStandbyListenerEnabled, _identity.DeviceId, peerId => WanAutoDialCoordinator.TryDerivePairKey32(_identity.DeviceId, peerId, _trustStore));
        (_localLanIp, _subnetBroadcastIp) = AppLocalState.ResolvePhysicalLanIpv4();
        WanAutoDialCoordinator.IsPeerTrustedCheck = _trustStore.IsTrusted; WanAutoDialCoordinator.OnRemoteUnpairReceived = HandleRemoteUnpair;
        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
    }

    public void Start() { StartDiscoveryLoop(); StartTlsListenerLoop(); _bleClient.Start(); StartWanGuardLoop(); }
    public void RefreshLocalAddress() { (_localLanIp, _subnetBroadcastIp) = AppLocalState.ResolvePhysicalLanIpv4(); SetStatus($"已就绪 · 本机地址 {_localLanIp}"); }

    public bool IsPeerConnected(string deviceId) { lock (_activePeerLinks) { if (_activePeerLinks.ContainsKey(deviceId)) return true; } return WanAutoDialCoordinator.IsWanPeerConnected(deviceId); }
    private bool HasActiveLanLink(string deviceId) { lock (_activePeerLinks) { return _activePeerLinks.TryGetValue(deviceId, out var cur) && cur.Transport is not null; } }

    public void MarkTrustedPeerConnected(string deviceId, string displayName)
    {
        lock (_activePeerLinks) { if (!_activePeerLinks.ContainsKey(deviceId)) _activePeerLinks[deviceId] = (Interlocked.Increment(ref _nextConnToken), null, null); }
        SetStatus($"已连接「{displayName}」");
    }

    public async Task ConnectTrustedPeerAsync(string deviceId, string displayName)
    {
        WakeFromUserActivity();
        lock (_userDisconnectedPeers) { _userDisconnectedPeers.Remove(deviceId); }
        (string Host, int Port)? target = _peerDirectory.TryResolveConnectTarget(deviceId);
        if (target is not null) { await DialPeerAsync(target.Value.Host, target.Value.Port); if (IsPeerConnected(deviceId)) return; }
        SetStatus($"局域网未达「{displayName}」，尝试跨网直连…");
        if (!await WanAutoDialCoordinator.TryConnectFallbackAsync(_bleClient, _synergyHub, _identity.DeviceId, deviceId, displayName, (h, p) => DialPeerAsync(h, p), IsPeerConnected, MarkTrustedPeerConnected, pid => HandleWanDisconnected(pid, displayName), SetStatus, _cts.Token))
        { _ = _bleClient.SendWakePulseAsync(deviceId); SetStatus($"未找到「{displayName}」的可达网络，已发送蓝牙唤醒"); }
    }

    public async Task DisconnectPeerAsync(string deviceId, string displayName)
    {
        lock (_userDisconnectedPeers) { _userDisconnectedPeers.Add(deviceId); }
        await WanAutoDialCoordinator.SendControlAndCloseWanSessionAsync(deviceId, "disconnect", "user_disconnect");
        await CloseActivePeerLinkAsync(deviceId, sendDisconnectFrame: true);
        _synergyHub.ForceUnmountPeer(deviceId);
        SetStatus($"已断开与「{displayName}」的连接");
    }

    public async Task ConfirmSasPairingAsync(string peerId, string peerName, string sasCode)
    {
        if (await LanPeerSasHelper.ConfirmLocalSasAsync(peerId, peerName, sasCode, _trustStore, () => AppLocalState.SaveTrustStore(_trustStore)))
            MarkTrustedPeerConnected(peerId, peerName);
    }

    public Task RejectSasPairingAsync(string peerId) => LanPeerSasHelper.RejectLocalSasAsync(peerId);

    public void OnPeerRevoked(string deviceId, string displayName)
    {
        lock (_userDisconnectedPeers) { _userDisconnectedPeers.Add(deviceId); }
        _ = WanAutoDialCoordinator.SendControlAndCloseWanSessionAsync(deviceId, "unpair", "user_unpair");
        _ = CloseActivePeerLinkAsync(deviceId, sendDisconnectFrame: true, frameType: "unpair", reason: "user_unpair");
        _synergyHub.ForceUnmountPeer(deviceId); SetStatus($"已取消与「{displayName}」的配对");
    }
    private void HandleRemoteUnpair(string peerId) { _trustStore.Revoke(peerId); AppLocalState.SaveTrustStore(_trustStore); WanAutoDialCoordinator.CloseWanSession(peerId); _ = CloseActivePeerLinkAsync(peerId, sendDisconnectFrame: false); _synergyHub.ForceUnmountPeer(peerId); StateChanged?.Invoke(); }

    private Task CloseActivePeerLinkAsync(string deviceId, bool sendDisconnectFrame, string frameType = "disconnect", string reason = "user_disconnect")
    {
        CancellationTokenSource? cts = null; LanTlsSessionTransport? transport = null;
        lock (_activePeerLinks) { if (_activePeerLinks.TryGetValue(deviceId, out var link)) { cts = link.Cts; transport = link.Transport; _activePeerLinks.Remove(deviceId); } }
        return LanPeerSasHelper.SendDisconnectAndCloseAsync(cts, transport, sendDisconnectFrame, frameType, reason);
    }

    private void RememberPeerEndpoint(string deviceId, string host, int port)
    {
        lock (_endpointSaveLock)
        {
            if (_peerDirectory.TryRememberEndpoint(deviceId, host, port, out var snapshot) && snapshot is not null)
                UiLayoutHelpers.SavePeerEndpoints(snapshot);
        }
    }

    public List<LiveDiscoveredPeer> SnapshotUntrustedNearby()
        => _peerDirectory.SnapshotUntrusted(MonotonicClock.NowMs(), _trustStore.IsTrusted);

    private void OnNetworkAddressChanged(object? sender, EventArgs e)
    {
        string prevIp = _localLanIp;
        (_localLanIp, _subnetBroadcastIp) = AppLocalState.ResolvePhysicalLanIpv4();
        if (!string.Equals(prevIp, _localLanIp, StringComparison.Ordinal)) { WanAutoDialCoordinator.CloseAllWanSessions(); WakeFromUserActivity(); }
        int connectedCount;
        lock (_activePeerLinks) { connectedCount = _activePeerLinks.Count; }
        if (connectedCount == 0) SetStatus($"已就绪 · 本机地址 {_localLanIp}");
    }

    private bool HasDisconnectedTrustedPeer() => _trustStore.ListTrusted().Any(p => !IsPeerConnected(p.DeviceId));
    private bool IsDeepStandby { get { var t = _trustStore.ListTrusted(); if (t.Count == 0 || t.Any(p => IsPeerConnected(p.DeviceId))) { Volatile.Write(ref _allDisconnectedSinceMonoMs, 0); return false; } long since = Volatile.Read(ref _allDisconnectedSinceMonoMs); long now = MonotonicClock.NowMs(); if (since == 0) { Interlocked.CompareExchange(ref _allDisconnectedSinceMonoMs, now, 0); return false; } return PowerAdaptivePolicy.IsDeepStandby(now - since); } }
    private void ResetLocalStandbyState() { Volatile.Write(ref _allDisconnectedSinceMonoMs, 0); if (_standbyWake.CurrentCount == 0) try { _standbyWake.Release(); } catch { } if (_discoveryWake.CurrentCount == 0) try { _discoveryWake.Release(); } catch { } _bleClient.RefreshPowerState(); }
    public void WakeFromUserActivity() { ResetLocalStandbyState(); foreach (TrustedPeerRecord p in _trustStore.ListTrusted()) if (!IsPeerConnected(p.DeviceId)) _ = EdgeDoorbellCoordinator.RingPeerIfConfiguredAsync(_identity.DeviceId, p, _cts.Token); }
    private void StartWanGuardLoop() => _ = Task.Run(async () => {
        try {
            while (!_cts.IsCancellationRequested) {
                int waitMs = PowerAdaptivePolicy.WanGuardIntervalMs(HasDisconnectedTrustedPeer(), IsDeepStandby);
                if (waitMs <= 0) { _bleClient.RefreshPowerState(); await _standbyWake.WaitAsync(_cts.Token).ConfigureAwait(false); continue; }
                await Task.Delay(waitMs, _cts.Token).ConfigureAwait(false);
                if (IsDeepStandby) continue;
                foreach (TrustedPeerRecord p in _trustStore.ListTrusted()) {
                    if (IsPeerConnected(p.DeviceId)) continue;
                    bool userDisc; lock (_userDisconnectedPeers) { userDisc = _userDisconnectedPeers.Contains(p.DeviceId); }
                    if (userDisc) continue;
                    string pid = p.DeviceId, pname = p.DisplayName;
                    _ = WanAutoDialCoordinator.TryConnectFallbackAsync(_bleClient, _synergyHub, _identity.DeviceId, pid, pname, (h, port) => DialPeerAsync(h, port), IsPeerConnected, MarkTrustedPeerConnected, id => HandleWanDisconnected(id, pname), SetStatus, _cts.Token);
                }
            }
        } catch { }
    });

    private void SetStatus(string banner) { _statusBanner = banner; StateChanged?.Invoke(); }

    private void StartDiscoveryLoop()
    {
        _ = Task.Run(() => LanPeerSasHelper.RunDiscoveryLoopAsync(
            _identity.DeviceId, DefaultControlPort, () => _subnetBroadcastIp,
            () => PowerAdaptivePolicy.LanBroadcastDelayMs(_strangerDiscoveryActive, HasDisconnectedTrustedPeer(), IsDeepStandby),
            OnBeaconReceived, () => SetStatus($"已就绪 · 本机地址 {_localLanIp}"), _cts.Token, _discoveryWake));
    }

    private void OnBeaconReceived(PeerBeaconPayload peer, IPEndPoint ep)
    {
        if (string.Equals(peer.DeviceId, _identity.DeviceId, StringComparison.Ordinal)) return;
        bool isTrusted = _trustStore.IsTrusted(peer.DeviceId);
        if (!_strangerDiscoveryActive && !isTrusted) return;
        string remoteIp = ep.Address.ToString();
        bool changed = _peerDirectory.RecordBeacon(
            peer.DeviceId, peer.DeviceName, peer.Platform, remoteIp, peer.ControlPort,
            MonotonicClock.NowMs(), isTrusted, _strangerDiscoveryActive);
        if (isTrusted)
        {
            ResetLocalStandbyState();
            RememberPeerEndpoint(peer.DeviceId, remoteIp, peer.ControlPort);
            TryAutoDialTrustedPeer(peer.DeviceId, remoteIp, peer.ControlPort);
        }
        if (changed && _strangerDiscoveryActive) NearbyPeersChanged?.Invoke();
    }

    private void TryAutoDialTrustedPeer(string deviceId, string host, int port)
    {
        if (HasActiveLanLink(deviceId)) return;
        lock (_userDisconnectedPeers) { if (_userDisconnectedPeers.Contains(deviceId)) return; }
        if (!_peerDirectory.TryClaimAutoDialSlot(deviceId, MonotonicClock.NowMs())) return;
        _ = DialPeerAsync(host, port > 0 ? port : DefaultControlPort);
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
                    try { _ = HandleIncomingPeerAsync(await listener.AcceptSessionAsync(_identity, _trustStore, TransportLinkKind.Lan, _cts.Token, () => true)); }
                    catch (OperationCanceledException) { break; }
                    catch { SetStatus($"已就绪 · 本机地址 {_localLanIp}"); }
                }
            }
            catch (Exception ex) { SetStatus($"连接服务未能启动：{ex.Message}"); }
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
                string streamKind = await transport.PeekStreamKindAsync(connCts.Token);
                if (streamKind == "CVDT")
                {
                    if (!_trustStore.IsTrusted(transport.PeerDeviceId)) return;
                    await _synergyHub.HandleIncomingCvdtStreamAsync(transport, connCts.Token);
                    return;
                }
                if (streamKind == "CVMD")
                {
                    if (!_trustStore.IsTrusted(transport.PeerDeviceId)) return;
                    string? dispName = _trustStore.ListTrusted().FirstOrDefault(p => p.DeviceId == transport.PeerDeviceId)?.DisplayName;
                    await Phase3MediaUiHelper.HandleIncomingCvmdStreamAsync(_synergyHub, transport, dispName, connCts.Token);
                    return;
                }
                ActivePeerSession session = await _sessionMgr.HandshakeAsResponderAsync(transport, MonotonicClock.NowMs(), connCts.Token);
                string peerName = session.RemoteManifest.DeviceName;
                string peerId = transport.PeerDeviceId;
                connectedPeerId = peerId;
                connectedPeerName = peerName;

                if (_trustStore.IsTrusted(peerId))
                {
                    WanAutoDialCoordinator.CloseWanSession(peerId);
                    lock (_userDisconnectedPeers) { _userDisconnectedPeers.Remove(peerId); }
                    if (_trustStore.ListTrusted().Any(p => p.DeviceId == peerId && p.DisplayName != peerName)) { _trustStore.Trust(peerId, peerName, MonotonicClock.NowMs()); AppLocalState.SaveTrustStore(_trustStore); }
                    lock (_activePeerLinks) { _activePeerLinks[peerId] = (myToken, connCts, transport); }
                    SetStatus($"已连接「{peerName}」");
                }

                Task? heartbeatTask = null;
                await RunControlLoopAsync(transport, peerId, peerName, session.RemoteManifest.Platform, transport.RemoteHostAddress, DefaultControlPort, session.Descriptor.RemoteBootId, myToken, allowSas: true, startHeartbeatImmediately: false, connCts, () => heartbeatTask ??= RunActiveHeartbeatSenderAsync(transport, connCts.Token), async () => { if (heartbeatTask is not null) { try { await heartbeatTask; } catch { } } }, newId => connectedPeerId = newId);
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
        catch { }
    }

    private async Task<bool> HandleSasPairingAsync(LanTlsSessionTransport transport, ControlEnvelope commitEnv, string peerId, string peerName, Action onFinalized, CancellationToken ct)
    {
        string? sasCode = await LanPeerSasHelper.HandleResponderSasAsync(_identity, _sessionMgr, transport, commitEnv, peerName, onFinalized, ct);
        if (sasCode is null) return false;
        SasVerificationRequested?.Invoke(peerId, peerName, sasCode);
        return true;
    }

    private void EnsureTrustedOnlineState(string peerId, string peerName, long myToken, CancellationTokenSource connCts, LanTlsSessionTransport transport)
    {
        if (!_trustStore.IsTrusted(peerId)) return;
        bool changed;
        lock (_activePeerLinks) { changed = !_activePeerLinks.TryGetValue(peerId, out var cur) || cur.Token != myToken; _activePeerLinks[peerId] = (myToken, connCts, transport); }
        if (changed) SetStatus($"已连接「{peerName}」");
    }

    public async Task DialPeerAsync(string host, int port = DefaultControlPort, bool allowRevokedForPairing = false)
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
            dialCts.CancelAfter(TimeSpan.FromMilliseconds(3500));
            transport = await LanTlsSessionTransport.ConnectAsync(
                host, port, _identity, _trustStore, TransportLinkKind.Lan, cancellationToken: dialCts.Token, allowRevokedForPairing: allowRevokedForPairing);

            await using (transport)
            {
                ActivePeerSession session = await _sessionMgr.HandshakeAsInitiatorAsync(transport, MonotonicClock.NowMs(), connCts.Token);
                string peerId = transport.PeerDeviceId;
                string peerName = session.RemoteManifest.DeviceName;
                connectedPeerId = peerId;
                connectedPeerName = peerName;

                if (!_trustStore.IsTrusted(peerId))
                {
                    string? sasCode = await LanPeerSasHelper.PerformInitiatorSasAsync(_identity, _sessionMgr, transport, peerName, connCts.Token);
                    if (sasCode is null) return;
                    SetStatus($"等待确认「{peerName}」");
                    SasVerificationRequested?.Invoke(peerId, peerName, sasCode);
                }
                else
                {
                    WanAutoDialCoordinator.CloseWanSession(peerId);
                    lock (_userDisconnectedPeers) { _userDisconnectedPeers.Remove(peerId); }
                    lock (_activePeerLinks) { _activePeerLinks[peerId] = (myToken, connCts, transport); }
                    SetStatus($"已连接「{peerName}」");
                }

                using JsonDocument firstPing = JsonDocument.Parse("{\"origin\":\"windows\"}");
                long now = MonotonicClock.NowMs();
                await transport.SendControlAsync(new ControlEnvelope(5, $"pc-ping-{now}", null, now, "ping", firstPing.RootElement.Clone()), connCts.Token);
                Task heartbeatTask = RunActiveHeartbeatSenderAsync(transport, connCts.Token);
                await RunControlLoopAsync(transport, peerId, peerName, session.RemoteManifest.Platform, host, port, session.Descriptor.RemoteBootId, myToken, allowSas: true, startHeartbeatImmediately: true, connCts, () => heartbeatTask, async () => { try { await heartbeatTask; } catch { } }, newId => connectedPeerId = newId);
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
        LanTlsSessionTransport transport, string peerId, string peerName, string peerPlatform,
        string remoteHost, int remotePort, string remoteBootId, long myToken,
        bool allowSas, bool startHeartbeatImmediately, CancellationTokenSource connCts,
        Func<Task> ensureHeartbeat, Func<Task> awaitHeartbeat, Action<string> onPeerIdRotated)
    {
        CancellationToken connCt = connCts.Token;
        bool synergyRegistered = false; byte[] currentSpkiDer = transport.RemoteSpkiDer;
        void EnsureTrustedSynergy()
        {
            if (!synergyRegistered && _trustStore.IsTrusted(peerId))
            {
                synergyRegistered = true;
                RememberPeerEndpoint(peerId, remoteHost, remotePort);
                _synergyHub.RegisterCvdtSession(peerId, transport, _sessionMgr.BootId, remoteBootId, remotePort);
                _synergyHub.RegisterTransport(peerId, peerName, peerPlatform, transport);
            }
        }
        Action onSasFinalized = () => { EnsureTrustedOnlineState(peerId, peerName, myToken, connCts, transport); EnsureTrustedSynergy(); };
        EnsureTrustedSynergy(); LanPeerSasHelper.AttachFinalizer(peerId, transport, onSasFinalized);
        try
        {
            if (startHeartbeatImmediately) ensureHeartbeat();
            while (!connCt.IsCancellationRequested)
            {
                using var readCts = CancellationTokenSource.CreateLinkedTokenSource(connCt);
                readCts.CancelAfter(LanPeerSasHelper.HasPendingSas(peerId) ? TimeSpan.FromSeconds(60) : IdleReadTimeout);
                ControlEnvelope? env = await transport.ReceiveControlAsync(readCts.Token);
                if (env is null) break;
                if (allowSas && env.Type == "sas_commit") { if (!await HandleSasPairingAsync(transport, env, peerId, peerName, onSasFinalized, connCt)) break; }
                else if (env.Type == "pairing_confirm") { if (!LanPeerSasHelper.TryAcceptRemotePairingConfirm(peerId, peerName, env, _trustStore, () => AppLocalState.SaveTrustStore(_trustStore))) { await LanPeerSasHelper.RejectLocalSasAsync(peerId, "sas_mismatch"); break; } }
                else if (env.Type == "pairing_reject") { LanPeerSasHelper.ClearPendingSas(peerId, transport); break; }
                else if (env.Type == "unpair") { HandleRemoteUnpair(peerId); break; }
                else if (env.Type == PeerCryptoControlHandler.IdentityRotateEnvelopeType && _trustStore.IsTrusted(peerId))
                {
                    var rot = _sessionMgr.HandleIdentityRotateEnvelope(env, peerId, currentSpkiDer, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), MonotonicClock.NowMs(), () => AppLocalState.SaveTrustStore(_trustStore));
                    if (rot.Result.Applied && !string.IsNullOrEmpty(rot.Result.NewDeviceId))
                    {
                        string oldId = peerId; peerId = rot.Result.NewDeviceId; onPeerIdRotated(peerId);
                        if (rot.Result.NewSpkiDer is { Length: > 0 } nextSpki) currentSpkiDer = nextSpki;
                        lock (_activePeerLinks) { if (_activePeerLinks.TryGetValue(oldId, out var cur) && cur.Token == myToken) { _activePeerLinks.Remove(oldId); _activePeerLinks[peerId] = cur; } }
                        _synergyHub.UnregisterTransport(oldId, transport); synergyRegistered = false; EnsureTrustedSynergy();
                    }
                    await transport.SendControlAsync(rot.AckEnvelope, connCt);
                }
                else if (env.Type == "ping")
                {
                    using JsonDocument pongDoc = JsonDocument.Parse("{\"origin\":\"windows\"}");
                    await transport.SendControlAsync(new ControlEnvelope(5, $"pong-{MonotonicClock.NowMs()}", env.Id, MonotonicClock.NowMs(), "pong", pongDoc.RootElement.Clone()), connCt);
                    EnsureTrustedOnlineState(peerId, peerName, myToken, connCts, transport);
                    EnsureTrustedSynergy();
                    ensureHeartbeat();
                }
                else if (env.Type == "pong") { EnsureTrustedOnlineState(peerId, peerName, myToken, connCts, transport); EnsureTrustedSynergy(); }
                else if (env.Type == "disconnect") { lock (_userDisconnectedPeers) { _userDisconnectedPeers.Add(peerId); } break; }
                else if (_trustStore.IsTrusted(peerId)) { await _synergyHub.HandleIncomingControlAsync(peerId, peerName, transport, env, connCt); }
            }
        }
        finally { LanPeerSasHelper.ClearPendingSas(peerId, transport); _synergyHub.UnregisterTransport(peerId, transport); await connCts.CancelAsync(); await awaitHeartbeat(); }
    }

    private void CleanupPeerToken(string? peerId, string? peerName, long myToken)
    {
        if (peerId is null) return;
        bool removed = false;
        lock (_activePeerLinks) { if (_activePeerLinks.TryGetValue(peerId, out var cur) && cur.Token == myToken) { _activePeerLinks.Remove(peerId); removed = true; } }
        bool userDisc;
        lock (_userDisconnectedPeers) { userDisc = _userDisconnectedPeers.Contains(peerId); }
        if (removed)
        {
            SetStatus($"「{peerName ?? "设备"}」已断开连接");
            if (!userDisc && _trustStore.IsTrusted(peerId))
            {
                _ = _bleClient.SendWakePulseAsync(peerId);
                string pid = peerId;
                string pname = peerName ?? "设备";
                _ = Task.Run(async () => { await Task.Delay(1_500).ConfigureAwait(false); if (IsPeerConnected(pid)) return; (string Host, int Port)? cached = _peerDirectory.TryGetKnownEndpoint(pid); if (cached is not null) { await DialPeerAsync(cached.Value.Host, cached.Value.Port).ConfigureAwait(false); if (IsPeerConnected(pid)) return; } _ = await WanAutoDialCoordinator.TryConnectFallbackAsync(_bleClient, _synergyHub, _identity.DeviceId, pid, pname, (h, port) => DialPeerAsync(h, port), IsPeerConnected, MarkTrustedPeerConnected, p => HandleWanDisconnected(p, pname), SetStatus, _cts.Token).ConfigureAwait(false); });
            }
        }
    }

    private void HandleWanDisconnected(string peerId, string peerName)
    {
        bool hadWan;
        lock (_activePeerLinks) { hadWan = _activePeerLinks.TryGetValue(peerId, out var cur) && cur.Transport is null && _activePeerLinks.Remove(peerId); }
        if (!hadWan) return;
        SetStatus($"「{peerName}」跨网连接已断开，正在重连…");
        bool userDisc; lock (_userDisconnectedPeers) { userDisc = _userDisconnectedPeers.Contains(peerId); }
        if (userDisc || !_trustStore.IsTrusted(peerId)) return;
        _ = Task.Run(async () => { await Task.Delay(2_500).ConfigureAwait(false); if (IsPeerConnected(peerId)) return; await WanAutoDialCoordinator.TryConnectFallbackAsync(_bleClient, _synergyHub, _identity.DeviceId, peerId, peerName, (h, port) => DialPeerAsync(h, port), IsPeerConnected, MarkTrustedPeerConnected, p => HandleWanDisconnected(p, peerName), SetStatus, _cts.Token).ConfigureAwait(false); });
    }

    public void Dispose() { NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged; _bleClient.Dispose(); _cts.Cancel(); _cts.Dispose(); _standbyWake.Dispose(); _discoveryWake.Dispose(); }
}
