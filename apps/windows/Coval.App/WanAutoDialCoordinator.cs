using System.Collections.Concurrent;
using System.Net.NetworkInformation;
using System.Net.WebSockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Coval.Core.Doorbell;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Core.Transport;
using Coval.Platform.Windows;

namespace Coval.App;

/// <summary>
/// Cross-network coordinator: prefers P2P WebRTC DataChannel (via SignalBoxDO ICE/STUN/TURN
/// with WanBackoffScheduler 32 KiB backoff), seamlessly falling back to E2EE WSS 443 relay
/// when datachannel.dll is unavailable or ICE fails (Symmetric NAT, 5G, proxy).
/// Strictly preserves the PC's active Wi-Fi adapter (never disconnects or switches Wi-Fi).
/// </summary>
internal static class WanAutoDialCoordinator
{
    private sealed class ActiveWanRelay(ClientWebSocket ws, byte[] pairKey, string roomId, CancellationTokenSource cts) : IDisposable
    {
        public ClientWebSocket Socket { get; } = ws;
        public byte[] PairKey { get; } = pairKey;
        public string RoomId { get; } = roomId;
        public CancellationTokenSource Cts { get; } = cts;
        public SemaphoreSlim SendGate { get; } = new(1, 1);
        public volatile bool PeerConfirmedOnline;
        public long LastRxMonoMs = MonotonicClock.NowMs();

        public void Dispose()
        {
            PeerConfirmedOnline = false;
            try { Cts.Cancel(); } catch { }
            try { Socket.Dispose(); } catch { }
            try { Cts.Dispose(); } catch { }
            try { SendGate.Dispose(); } catch { }
        }
    }

    private static readonly ConcurrentDictionary<string, long> LastFallbackMs = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> PeerDialLocks = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<string, ActiveWanRelay> ActiveRelays = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<string, WanWebRtcSession> ActiveP2pSessions = new(StringComparer.Ordinal);
    public static WanBackoffScheduler BackoffScheduler { get; } = new();
    public static void SetMediaActive(bool active) => BackoffScheduler.SetMediaActive(active);
    public static void UpdateRtt(double srttMs, double minRttMs) => BackoffScheduler.UpdateRtt(srttMs, minRttMs);
    private static readonly string DiagPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Coval", "ble-diag.log");

    private static readonly bool DiagEnabled = PowerAdaptivePolicy.IsDiagLoggingEnabled(Environment.GetEnvironmentVariable("COVAL_DIAG_LOG"));
    private static void LogWan(string msg)
    {
        if (!DiagEnabled) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(DiagPath)!);
            File.AppendAllText(DiagPath, $"[{DateTime.Now:HH:mm:ss}] [WAN] {msg}{Environment.NewLine}");
        }
        catch { }
    }

    public static bool IsP2pPeerConnected(string peerId) =>
        ActiveP2pSessions.TryGetValue(peerId, out WanWebRtcSession? p) && p.IsConnected;

    public static bool IsWanPeerConnected(string peerId) =>
        IsP2pPeerConnected(peerId) ||
        (ActiveRelays.TryGetValue(peerId, out ActiveWanRelay? r) && r.PeerConfirmedOnline && r.Socket.State == WebSocketState.Open);

    public static string ResolveActiveLinkLabel(string peerId)
    {
        if (IsP2pPeerConnected(peerId)) return "跨网 P2P";
        if (IsWanPeerConnected(peerId)) return "跨网直连";
        try
        {
            bool hasWifi = false, hasBt = false, hasEth = false;
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                bool hasV4 = nic.GetIPProperties().UnicastAddresses.Any(u => u.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && !System.Net.IPAddress.IsLoopback(u.Address));
                if (!hasV4) continue;
                string name = $"{nic.Name} {nic.Description}";
                if (name.Contains("Bluetooth", StringComparison.OrdinalIgnoreCase) || name.Contains("藍牙", StringComparison.Ordinal) || name.Contains("蓝牙", StringComparison.Ordinal)) hasBt = true;
                else if (nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211) hasWifi = true;
                else if (nic.NetworkInterfaceType == NetworkInterfaceType.Ethernet && !name.Contains("Clash", StringComparison.OrdinalIgnoreCase) && !name.Contains("Virtual", StringComparison.OrdinalIgnoreCase)) hasEth = true;
            }
            if (hasWifi) return "Wi-Fi";
            if (hasBt) return "蓝牙网络";
            if (hasEth) return "有线网络";
        }
        catch { }
        return "局域网";
    }

    public static Func<string, bool>? IsPeerTrustedCheck { get; set; }
    public static Action<string>? OnRemoteUnpairReceived { get; set; }

    public static void CloseWanSession(string peerId)
    {
        if (ActiveP2pSessions.TryRemove(peerId, out WanWebRtcSession? p2p)) p2p.Dispose();
        if (ActiveRelays.TryRemove(peerId, out ActiveWanRelay? old)) old.Dispose();
    }

    public static async Task SendControlAndCloseWanSessionAsync(string peerId, string frameType, string reason)
    {
        ControlEnvelope env = WanSessionControlPolicy.BuildPeerControlEnvelope(frameType, reason, MonotonicClock.NowMs());
        var tasks = new List<Task>(2);
        if (ActiveP2pSessions.TryGetValue(peerId, out WanWebRtcSession? p2p))
            tasks.Add(Task.Run(async () => { using var cts = new CancellationTokenSource(800); try { await p2p.SendControlAsync(env, cts.Token).ConfigureAwait(false); } catch { } }));
        if (ActiveRelays.TryGetValue(peerId, out ActiveWanRelay? relay))
        {
            string json = JsonSerializer.Serialize(env, CovalJsonContext.Default.ControlEnvelope);
            tasks.Add(Task.Run(async () => { using var cts = new CancellationTokenSource(800); try { await SendEncryptedPlaintextAsync(relay, json, cts.Token).ConfigureAwait(false); } catch { } }));
        }
        if (tasks.Count > 0) await Task.WhenAll(tasks).ConfigureAwait(false);
        CloseWanSession(peerId);
    }

    public static void CloseAllWanSessions()
    {
        foreach (string peerId in ActiveP2pSessions.Keys.Union(ActiveRelays.Keys).ToList()) CloseWanSession(peerId);
    }

    public static byte[]? TryDerivePairKey32(string localDeviceId, string remoteDeviceId, Coval.Core.Security.TrustStore? trustStore = null) =>
        EdgeRelayFrameCodec.TryDerivePairKey32(localDeviceId, remoteDeviceId, trustStore ?? AppLocalState.ActiveTrustStore);

    public static string DeriveRoomId(byte[] pairKey32) =>
        EdgeRelayFrameCodec.DeriveRoomId(pairKey32);

    public static async Task<bool> TryConnectFallbackAsync(
        WindowsBleDoorbellClient bleClient,
        Phase2SynergyHub synergyHub,
        string localDeviceId,
        string peerId,
        string peerDisplayName,
        Func<string, int, Task> dialAsync,
        Func<string, bool> isConnected,
        Action<string, string> onWanConnected,
        Action<string> onWanDisconnected,
        Action<string> onStatus,
        CancellationToken ct)
    {
        _ = dialAsync;
        if (IsWanPeerConnected(peerId)) return true;
        SemaphoreSlim peerLock = PeerDialLocks.GetOrAdd(peerId, _ => new SemaphoreSlim(1, 1));
        if (!await peerLock.WaitAsync(0, ct).ConfigureAwait(false)) return isConnected(peerId);
        try
        {
            if (IsWanPeerConnected(peerId) || isConnected(peerId)) return true;
            long now = Environment.TickCount64;
            if (LastFallbackMs.TryGetValue(peerId, out long prev) && now - prev < 5_000) return isConnected(peerId);
            LastFallbackMs[peerId] = now;

            EdgeRelaySettings cfg = EdgeSettingsStore.Load();
            if (string.IsNullOrWhiteSpace(cfg.BaseUrl) || !Uri.TryCreate(cfg.BaseUrl, UriKind.Absolute, out Uri? baseUri))
            {
                LogWan($"Skipped {peerDisplayName}: Edge relay not configured");
                return false;
            }

            // Strict rule: NEVER switch or disconnect the PC's Wi-Fi adapter.
            byte[]? pairKey = TryDerivePairKey32(localDeviceId, peerId, AppLocalState.ActiveTrustStore);
            if (pairKey is null)
            {
                LogWan($"Skipped {peerDisplayName}: missing pairSecretHex; re-pair on LAN to enable WAN/BLE");
                return false;
            }
            WanWebRtcSession? p2p = await WanWebRtcSession.TryConnectOfferAsync(
                synergyHub, peerId, peerDisplayName, pairKey, baseUri, cfg.IssueToken, bleClient, BackoffScheduler,
                onWanConnected, pid => { ActiveP2pSessions.TryRemove(pid, out _); onWanDisconnected(pid); }, LogWan, ct).ConfigureAwait(false);
            if (p2p is not null)
            {
                if (ActiveP2pSessions.TryRemove(peerId, out WanWebRtcSession? prevP2p)) prevP2p.Dispose();
                ActiveP2pSessions[peerId] = p2p;
                onStatus($"已通过 P2P 直连「{peerDisplayName}」");
                return true;
            }

            return await ConnectWssRelayAsync(synergyHub, localDeviceId, peerId, peerDisplayName, baseUri, cfg.IssueToken, bleClient, onWanConnected, onWanDisconnected, onStatus, ct).ConfigureAwait(false);
        }
        finally { peerLock.Release(); }
    }

    private static async Task<bool> ConnectWssRelayAsync(
        Phase2SynergyHub synergyHub,
        string localDeviceId,
        string peerId,
        string peerDisplayName,
        Uri baseUri,
        string issueToken,
        WindowsBleDoorbellClient bleClient,
        Action<string, string> onWanConnected,
        Action<string> onWanDisconnected,
        Action<string> onStatus,
        CancellationToken ct)
    {
        byte[]? pairKey = TryDerivePairKey32(localDeviceId, peerId, AppLocalState.ActiveTrustStore);
        if (pairKey is null)
        {
            LogWan($"Skipped WSS relay for {peerDisplayName}: missing pairSecretHex");
            return false;
        }
        string roomId = DeriveRoomId(pairKey);
        string wsUriText = baseUri.AbsoluteUri.TrimEnd('/').Replace("https://", "wss://", StringComparison.OrdinalIgnoreCase) + $"/v1/relay/{roomId}";
        onStatus($"正在通过跨网加密通道连接「{peerDisplayName}」…");
        LogWan($"Connecting WSS relay peer={peerId[..8]} room={roomId[..12]}");

        CloseWanSession(peerId);
        var ws = new ClientWebSocket();
        var relayCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        X509Certificate2? cert = null;
        try
        {
            string? pfxPath = EdgeDoorbellClient.ResolveClientCertPath(AppLocalState.GetDataDir());
            if (pfxPath is not null)
            {
                cert = EdgeDoorbellClient.LoadClientCertificate(pfxPath);
                ws.Options.ClientCertificates.Add(cert);
            }
            EdgeRequestPopSigner? popSigner = WindowsQuickPairRuntime.CreateOptionalPopSigner();
            if (popSigner is not null)
            {
                EdgeDeviceRequestHeaders popHeaders = popSigner("GET", $"/v1/relay/{roomId}", []);
                foreach (KeyValuePair<string, string> kv in popHeaders.ToHeaderDictionary())
                {
                    ws.Options.SetRequestHeader(kv.Key, kv.Value);
                }
            }
            if (!string.IsNullOrWhiteSpace(issueToken))
            {
                ws.Options.SetRequestHeader("Authorization", $"Bearer {issueToken.Trim()}");
            }
            ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);

            using var connTimeout = CancellationTokenSource.CreateLinkedTokenSource(relayCts.Token);
            connTimeout.CancelAfter(TimeSpan.FromSeconds(10));
            await ws.ConnectAsync(new Uri(wsUriText), connTimeout.Token).ConfigureAwait(false);
            LogWan($"WSS relay connected peer={peerId[..8]}; probing remote peer");

            var relay = new ActiveWanRelay(ws, pairKey, roomId, relayCts);
            ActiveRelays[peerId] = relay;
            var peerReadyTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            _ = bleClient.SendWakePulseAsync(peerId);

            _ = Task.Run(() => RunRelayReceiveLoopAsync(synergyHub, peerId, peerDisplayName, relay, peerReadyTcs, onWanConnected, onWanDisconnected, onStatus), CancellationToken.None);
            _ = Task.Run(() => RunRelayHeartbeatLoopAsync(peerId, relay), CancellationToken.None);

            for (int i = 0; i < 8 && !relayCts.IsCancellationRequested; i++)
            {
                if (peerReadyTcs.Task.IsCompleted)
                {
                    if (peerReadyTcs.Task.Result) return true;
                    LogWan($"WSS relay closed early during probe peer={peerId[..8]} attempt={i + 1}");
                    break;
                }
                await SendEncryptedPingAsync(relay, relayCts.Token).ConfigureAwait(false);
                Task completed = await Task.WhenAny(peerReadyTcs.Task, Task.Delay(1_500, relayCts.Token)).ConfigureAwait(false);
                if (completed == peerReadyTcs.Task)
                {
                    if (peerReadyTcs.Task.Result)
                    {
                        LogWan($"WSS E2EE peer CONFIRMED ONLINE peer={peerId[..8]} attempt={i + 1}");
                        return true;
                    }
                    LogWan($"WSS relay terminated during probe peer={peerId[..8]} attempt={i + 1}");
                    break;
                }
            }

            if (!peerReadyTcs.Task.IsCompleted)
                LogWan($"WSS relay connected to edge, but peer={peerId[..8]} did not reply within 12s");
            CloseWanSession(peerId);
            return false;
        }
        catch (Exception ex)
        {
            LogWan($"WSS relay error peer={peerId[..8]}: {ex.GetType().Name}: {ex.InnerException?.Message ?? ex.Message}");
            ws.Dispose();
            relayCts.Dispose();
            return false;
        }
        finally
        {
            cert?.Dispose();
        }
    }

    private static async Task RunRelayReceiveLoopAsync(
        Phase2SynergyHub synergyHub,
        string peerId,
        string peerDisplayName,
        ActiveWanRelay relay,
        TaskCompletionSource<bool> peerReadyTcs,
        Action<string, string> onWanConnected,
        Action<string> onWanDisconnected,
        Action<string> onStatus)
    {
        byte[] buf = new byte[64 * 1024];
        Func<ControlEnvelope, CancellationToken, Task> wanSender = (env, token) =>
            SendEncryptedPlaintextAsync(relay, JsonSerializer.Serialize(env, CovalJsonContext.Default.ControlEnvelope), token);
        bool senderRegistered = false;
        try
        {
            while (!relay.Cts.IsCancellationRequested && relay.Socket.State == WebSocketState.Open)
            {
                using var ms = new MemoryStream();
                WebSocketReceiveResult res;
                do
                {
                    res = await relay.Socket.ReceiveAsync(buf, relay.Cts.Token).ConfigureAwait(false);
                    if (res.MessageType == WebSocketMessageType.Close)
                    {
                        LogWan($"WSS relay received Close peer={peerId[..8]} status={res.CloseStatus} desc={res.CloseStatusDescription}");
                        return;
                    }
                    if (res.Count > 0)
                    {
                        if (ms.Length + res.Count > 4 * 1024 * 1024)
                        {
                            LogWan($"WSS relay frame exceeded 4 MiB limit peer={peerId[..8]}, closing relay");
                            return;
                        }
                        ms.Write(buf, 0, res.Count);
                    }
                } while (!res.EndOfMessage);

                if (res.MessageType != WebSocketMessageType.Binary || ms.Length < 28) continue;
                string? plain = TryDecryptFrame(relay.PairKey, relay.RoomId, ms.ToArray());
                if (plain is null) continue;
                ControlEnvelope? env = JsonSerializer.Deserialize(plain, CovalJsonContext.Default.ControlEnvelope);
                if (env is null) continue;
                Volatile.Write(ref relay.LastRxMonoMs, MonotonicClock.NowMs());

                bool isTrusted = IsPeerTrustedCheck?.Invoke(peerId) ?? (AppLocalState.ActiveTrustStore?.IsTrusted(peerId) ?? false);
                WanInboundControlAction action = WanSessionControlPolicy.ClassifyInboundEnvelope(env.Type, isTrusted);
                if (action == WanInboundControlAction.DropUntrusted)
                {
                    LogWan($"WSS relay dropping frame from untrusted/revoked peer={peerId[..8]}");
                    return;
                }
                if (!relay.PeerConfirmedOnline && action is not (WanInboundControlAction.HandleRemoteUnpair or WanInboundControlAction.HandleRemoteDisconnect))
                {
                    relay.PeerConfirmedOnline = true;
                    senderRegistered = true;
                    synergyHub.RegisterWanSender(peerId, wanSender);
                    peerReadyTcs.TrySetResult(true);
                    onWanConnected(peerId, peerDisplayName);
                    onStatus($"已跨网连接「{peerDisplayName}」");
                }
                if (action == WanInboundControlAction.HandlePing)
                {
                    using JsonDocument pongDoc = JsonDocument.Parse("{\"origin\":\"windows-wan\"}");
                    long nowMs = MonotonicClock.NowMs();
                    string pongJson = JsonSerializer.Serialize(new ControlEnvelope(5, $"wan-pong-{nowMs}", env.Id, nowMs, "pong", pongDoc.RootElement.Clone()), CovalJsonContext.Default.ControlEnvelope);
                    await SendEncryptedPlaintextAsync(relay, pongJson, relay.Cts.Token).ConfigureAwait(false);
                }
                else if (action == WanInboundControlAction.HandleRemoteUnpair)
                {
                    LogWan($"WSS relay received remote unpair peer={peerId[..8]}");
                    OnRemoteUnpairReceived?.Invoke(peerId);
                    return;
                }
                else if (action == WanInboundControlAction.HandleRemoteDisconnect)
                {
                    LogWan($"WSS relay received remote disconnect peer={peerId[..8]}");
                    return;
                }
                else if (action == WanInboundControlAction.ForwardToSynergy)
                {
                    await synergyHub.HandleIncomingControlAsync(peerId, peerDisplayName, wanSender, env, relay.Cts.Token).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            LogWan($"WSS receive loop exception peer={peerId[..8]}: {ex.GetType().Name}: {ex.InnerException?.Message ?? ex.Message}");
        }
        finally
        {
            peerReadyTcs.TrySetResult(false);
            if (senderRegistered) synergyHub.UnregisterWanSender(peerId, wanSender);
            if (ActiveRelays.TryGetValue(peerId, out ActiveWanRelay? cur) && ReferenceEquals(cur, relay))
            {
                ActiveRelays.TryRemove(peerId, out _);
                if (relay.PeerConfirmedOnline) onWanDisconnected(peerId);
            }
            relay.Dispose();
        }
    }

    private static async Task RunRelayHeartbeatLoopAsync(string peerId, ActiveWanRelay relay)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(18));
        try
        {
            while (await timer.WaitForNextTickAsync(relay.Cts.Token).ConfigureAwait(false))
            {
                if (relay.Socket.State != WebSocketState.Open) break;
                if (relay.PeerConfirmedOnline && MonotonicClock.NowMs() - Volatile.Read(ref relay.LastRxMonoMs) > 55_000)
                {
                    LogWan($"WSS relay heartbeat timeout peer={peerId[..8]}; closing for reconnect");
                    try { await relay.Cts.CancelAsync().ConfigureAwait(false); } catch { }
                    break;
                }
                await SendEncryptedPingAsync(relay, relay.Cts.Token).ConfigureAwait(false);
            }
        }
        catch { }
    }

    private static Task SendEncryptedPingAsync(ActiveWanRelay relay, CancellationToken ct)
    {
        using JsonDocument pingDoc = JsonDocument.Parse("{\"origin\":\"windows-wan\"}");
        long nowMs = MonotonicClock.NowMs();
        string pingJson = JsonSerializer.Serialize(new ControlEnvelope(5, $"wan-ping-{nowMs}", null, nowMs, "ping", pingDoc.RootElement.Clone()), CovalJsonContext.Default.ControlEnvelope);
        return SendEncryptedPlaintextAsync(relay, pingJson, ct);
    }

    private static async Task SendEncryptedPlaintextAsync(ActiveWanRelay relay, string plaintextJson, CancellationToken ct)
    {
        byte[] cipher = EncryptFrame(relay.PairKey, relay.RoomId, Encoding.UTF8.GetBytes(plaintextJson));
        await relay.SendGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (relay.Socket.State == WebSocketState.Open)
            {
                await relay.Socket.SendAsync(cipher, WebSocketMessageType.Binary, true, ct).ConfigureAwait(false);
            }
        }
        finally { relay.SendGate.Release(); }
    }

    private static byte[] EncryptFrame(byte[] key32, string roomId, byte[] plain) =>
        EdgeRelayFrameCodec.EncryptFrame(key32, roomId, plain);

    private static string? TryDecryptFrame(byte[] key32, string roomId, byte[] raw) =>
        EdgeRelayFrameCodec.TryDecryptFrame(key32, roomId, raw);
}
