using System.Collections.Concurrent;
using System.Runtime.InteropServices.WindowsRuntime;
using Coval.Core.Session;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Devices.Enumeration;
using Windows.Storage.Streams;

namespace Coval.Platform.Windows;

/// <summary>
/// WinRT BLE GATT client that connects to paired Android peers' BleDoorbellController
/// (service 0xC0FA / wake characteristic 0xC0FB), maintains a low-power GATT session
/// (MaintainConnection = true) so strict OEM ROMs recognize active Bluetooth importance,
/// and writes hardware wake pulses whenever LAN TCP drops.
/// </summary>
public sealed class WindowsBleDoorbellClient : IDisposable
{
    public static readonly Guid ServiceUuid = Guid.Parse("0000c0fa-0000-1000-8000-00805f9b34fb");
    public static readonly Guid WakeCharUuid = Guid.Parse("0000c0fb-0000-1000-8000-00805f9b34fb");
    public static readonly Guid P2pCredCharUuid = Guid.Parse("0000c0fc-0000-1000-8000-00805f9b34fb");

    private sealed class ActiveBleLink : IDisposable
    {
        public required string Key { get; init; }
        public string? MatchedPeerPrefix { get; set; }
        public required BluetoothLEDevice Device { get; init; }
        public GattSession? Session { get; init; }
        public GattDeviceService? Service { get; init; }
        public GattCharacteristic? WakeChar { get; init; }
        public GattCharacteristic? P2pCredChar { get; init; }

        public void Dispose()
        {
            try { if (Session is not null) Session.MaintainConnection = false; } catch { }
            try { Session?.Dispose(); } catch { }
            try { Service?.Dispose(); } catch { }
            try { Device.Dispose(); } catch { }
        }
    }

    private readonly Func<IReadOnlyCollection<string>> _getTrustedDeviceIds;
    private readonly Func<bool>? _isDeepStandby;
    private readonly Func<bool>? _isLocalStandbyEnabled;
    private readonly ConcurrentDictionary<string, ActiveBleLink> _links = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, byte> _connecting = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, long> _retryAfterMs = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, int> _failStreak = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource _cts = new();
    private readonly string _diagPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Coval", "ble-diag.log");
    private BluetoothLEAdvertisementWatcher? _watcher;
    private static readonly bool DiagEnabled = PowerAdaptivePolicy.IsDiagLoggingEnabled(Environment.GetEnvironmentVariable("COVAL_DIAG_LOG"));
    private volatile bool _disposed;

    private void LogDiag(string msg)
    {
        if (!DiagEnabled) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_diagPath)!);
            File.AppendAllText(_diagPath, $"[{DateTime.Now:HH:mm:ss}] {msg}{Environment.NewLine}");
        }
        catch { }
    }

    public int ActiveLinkCount => _links.Count;

    public WindowsBleDoorbellClient(Func<IReadOnlyCollection<string>> getTrustedDeviceIds, Func<bool>? isDeepStandby = null, Func<bool>? isLocalStandbyEnabled = null)
    {
        _getTrustedDeviceIds = getTrustedDeviceIds; _isDeepStandby = isDeepStandby; _isLocalStandbyEnabled = isLocalStandbyEnabled;
    }
    public void RefreshPowerState() => UpdateWatcherPowerState();

    public void Start()
    {
        if (_disposed) return;
        _ = Task.Run(ConnectKnownPairedGattServicesAsync);
        StartAdvertisementWatcher();
        _ = Task.Run(PeriodicDiscoveryLoopAsync);
    }

    /// <summary>
    /// Writes a lightweight wake pulse to all connected BLE doorbell links (or a specific peer prefix)
    /// to hardware-wake sleeping/frozen Android peers over Bluetooth.
    /// </summary>
    public async Task SendWakePulseAsync(string? targetDeviceId = null)
    {
        if (_disposed) return;
        string? targetPrefix = targetDeviceId is { Length: >= 16 } ? targetDeviceId[..16] : null;
        byte[] payload = BitConverter.GetBytes(Environment.TickCount64);
        IBuffer buf = payload.AsBuffer();

        foreach (ActiveBleLink link in _links.Values)
        {
            if (link.WakeChar is null) continue;
            if (targetPrefix is not null &&
                link.MatchedPeerPrefix is not null &&
                !string.Equals(link.MatchedPeerPrefix, targetPrefix, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            try
            {
                await link.WakeChar.WriteValueAsync(buf, GattWriteOption.WriteWithoutResponse);
            }
            catch { }
        }
    }

    public async Task<WifiDirectPeerCredentials?> RequestDirectLinkCredentialsAsync(string targetDeviceId, CancellationToken ct)
    {
        if (_disposed) return null;
        string? targetPrefix = targetDeviceId is { Length: >= 16 } ? targetDeviceId[..16] : null;
        byte[] req = [(byte)'P', (byte)'2', (byte)'P', (byte)'!', 0x05, 0x00, 0x00, 0x01];
        foreach (ActiveBleLink link in _links.Values)
        {
            if (link.WakeChar is null || link.P2pCredChar is null) continue;
            if (targetPrefix is not null && link.MatchedPeerPrefix is not null &&
                !string.Equals(link.MatchedPeerPrefix, targetPrefix, StringComparison.OrdinalIgnoreCase)) continue;
            try
            {
                LogDiag($"RequestDirectLinkCredentialsAsync writing P2P! to {link.Device.Name} key={link.Key}");
                await link.WakeChar.WriteValueAsync(req.AsBuffer(), GattWriteOption.WriteWithoutResponse);
                for (int i = 0; i < 6 && !ct.IsCancellationRequested; i++)
                {
                    await Task.Delay(1_000, ct).ConfigureAwait(false);
                    GattReadResult res = await link.P2pCredChar.ReadValueAsync(BluetoothCacheMode.Uncached);
                    LogDiag($"P2P cred read attempt {i + 1}: status={res.Status} len={res.Value?.Length ?? 0}");
                    if (res.Status == GattCommunicationStatus.Success && res.Value is { Length: > 0 })
                    {
                        WifiDirectPeerCredentials? creds = WindowsWifiDirectConnector.TryParseBlePayload(res.Value.ToArray());
                        if (creds is not null) { LogDiag($"P2P cred parsed: ssid={creds.Ssid} ip={creds.HostIp}:{creds.Port}"); return creds; }
                    }
                }
            }
            catch { }
        }
        return null;
    }

    private void StartAdvertisementWatcher()
    {
        try
        {
            var watcher = new BluetoothLEAdvertisementWatcher
            {
                ScanningMode = BluetoothLEScanningMode.Passive
            };
            watcher.Received += OnAdvertisementReceived;
            watcher.Start();
            _watcher = watcher;
            LogDiag("BLE watcher started (Passive)");
        }
        catch (Exception ex)
        {
            LogDiag($"BLE watcher start failed: {ex.GetType().Name}: {ex.Message}");
        }
    }

    private void OnAdvertisementReceived(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementReceivedEventArgs args)
    {
        if (_disposed) return;
        string? peerPrefix = TryExtractPeerPrefix(args.Advertisement);
        bool hasSvcUuid = args.Advertisement.ServiceUuids.Contains(ServiceUuid);
        if (peerPrefix is null && !hasSvcUuid) return;
        if (peerPrefix is not null && !IsTrustedPrefix(peerPrefix)) return;

        string key = peerPrefix is not null ? $"peer:{peerPrefix}" : $"addr:{args.BluetoothAddress:X12}";
        long nowMs = Environment.TickCount64;
        if (_retryAfterMs.TryGetValue(key, out long nextAllowed) && nowMs < nextAllowed) return;
        if (_links.ContainsKey(key) || IsAddressAlreadyLinked(args.BluetoothAddress) || !_connecting.TryAdd(key, 1)) return;
        BluetoothAddressType addrType = args.BluetoothAddressType;
        LogDiag($"Matched BLE adv from addr:{args.BluetoothAddress:X12} type={addrType} prefix={peerPrefix ?? "none"} hasUuid={hasSvcUuid}");
        _ = Task.Run(async () =>
        {
            try
            {
                BluetoothLEDevice? dev = await BluetoothLEDevice.FromBluetoothAddressAsync(args.BluetoothAddress, addrType);
                if (dev is not null)
                {
                    await AttachDeviceAsync(key, dev, peerPrefix);
                }
                else
                {
                    RecordBackoff(key);
                    LogDiag($"FromBluetoothAddressAsync returned null for {key}");
                }
            }
            catch (Exception ex)
            {
                RecordBackoff(key);
                LogDiag($"Adv attach failed for {key}: {ex.GetType().Name}: {ex.Message}");
            }
            finally { _connecting.TryRemove(key, out _); }
        });
    }

    private void UpdateWatcherPowerState() {
        if (_disposed || _watcher is null) return;
        bool pause = PowerAdaptivePolicy.ShouldPauseBleWatcher(_links.Count, _getTrustedDeviceIds().Count, _isDeepStandby?.Invoke() == true, _isLocalStandbyEnabled?.Invoke() == true);
        try {
            if (pause && _watcher.Status == BluetoothLEAdvertisementWatcherStatus.Started) _watcher.Stop();
            else if (!pause && _watcher.Status is BluetoothLEAdvertisementWatcherStatus.Stopped or BluetoothLEAdvertisementWatcherStatus.Created) _watcher.Start();
        } catch { }
    }

    private async Task PeriodicDiscoveryLoopAsync() {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(PowerAdaptivePolicy.BlePeriodicDiscoveryMs));
        try {
            while (await timer.WaitForNextTickAsync(_cts.Token).ConfigureAwait(false)) {
                UpdateWatcherPowerState();
                if (PowerAdaptivePolicy.ShouldKeepLocalStandbyListeners(_isDeepStandby?.Invoke() == true, _isLocalStandbyEnabled?.Invoke() == true) && _getTrustedDeviceIds().Count > 0 && _links.Count < _getTrustedDeviceIds().Count) await ConnectKnownPairedGattServicesAsync().ConfigureAwait(false);
            }
        } catch { }
    }

    private async Task ConnectKnownPairedGattServicesAsync()
    {
        int trustedCount = _getTrustedDeviceIds().Count;
        if (_disposed || trustedCount == 0 || _links.Count >= trustedCount) return;
        try
        {
            string selector = GattDeviceService.GetDeviceSelectorFromUuid(ServiceUuid);
            DeviceInformationCollection infos = await DeviceInformation.FindAllAsync(selector);
            if (infos.Count == 0) return;
            foreach (DeviceInformation info in infos)
            {
                if (_disposed) break;
                string key = $"id:{info.Id}";
                if (_retryAfterMs.TryGetValue(key, out long nextAllowed) && Environment.TickCount64 < nextAllowed) continue;
                if (_links.ContainsKey(key) || !_connecting.TryAdd(key, 1)) continue;
                try
                {
                    GattDeviceService? svc = await GattDeviceService.FromIdAsync(info.Id);
                    if (svc is null) { RecordBackoff(key); LogDiag($"FromIdAsync returned null for {info.Id}"); continue; }
                    BluetoothLEDevice dev = svc.Device;
                    string addrKey = $"addr:{dev.BluetoothAddress:X12}";
                    if (IsAddressAlreadyLinked(dev.BluetoothAddress)) { svc.Dispose(); dev.Dispose(); continue; }
                    if (_retryAfterMs.TryGetValue(addrKey, out long addrRetry) && Environment.TickCount64 < addrRetry)
                    {
                        _retryAfterMs[key] = addrRetry;
                        svc.Dispose(); dev.Dispose();
                        continue;
                    }
                    await AttachDeviceWithServiceAsync(addrKey, dev, svc, matchedPrefix: null);
                    if (_retryAfterMs.TryGetValue(addrKey, out long postRetry) && Environment.TickCount64 < postRetry)
                        _retryAfterMs[key] = postRetry;
                }
                catch (Exception ex) { RecordBackoff(key); LogDiag($"FromIdAsync failed: {ex.GetType().Name}: {ex.Message}"); }
                finally { _connecting.TryRemove(key, out _); }
            }
        }
        catch (Exception ex) { LogDiag($"ConnectKnownPairedGattServicesAsync error: {ex.GetType().Name}: {ex.Message}"); }
    }

    private void RecordBackoff(string key)
    {
        int streak = _failStreak.AddOrUpdate(key, 1, (_, prev) => Math.Min(prev + 1, 5));
        long delayMs = Math.Min(15_000L << (streak - 1), 300_000L);
        _retryAfterMs[key] = Environment.TickCount64 + delayMs;
    }

    private async Task AttachDeviceAsync(string key, BluetoothLEDevice dev, string? matchedPrefix)
    {
        GattSession? session = null;
        try
        {
            session = await GattSession.FromDeviceIdAsync(dev.BluetoothDeviceId);
            if (session is not null) session.MaintainConnection = true;
        }
        catch { }

        GattDeviceServicesResult svcRes = await dev.GetGattServicesForUuidAsync(ServiceUuid, BluetoothCacheMode.Cached);
        if (svcRes.Status != GattCommunicationStatus.Success || svcRes.Services.Count == 0)
        {
            await Task.Delay(300).ConfigureAwait(false);
            svcRes = await dev.GetGattServicesForUuidAsync(ServiceUuid, BluetoothCacheMode.Uncached);
        }
        if (svcRes.Status != GattCommunicationStatus.Success || svcRes.Services.Count == 0)
        {
            RecordBackoff(key);
            LogDiag($"GetGattServicesForUuidAsync failed key={key} dev={dev.Name} status={svcRes.Status} count={svcRes.Services.Count}");
            try { if (session is not null) session.MaintainConnection = false; } catch { }
            try { session?.Dispose(); } catch { }
            dev.Dispose();
            return;
        }
        await AttachDeviceWithServiceAsync(key, dev, svcRes.Services[0], matchedPrefix, session);
    }

    private async Task AttachDeviceWithServiceAsync(
        string key,
        BluetoothLEDevice dev,
        GattDeviceService svc,
        string? matchedPrefix,
        GattSession? existingSession = null)
    {
        GattSession? session = existingSession;
        try
        {
            if (session is null)
            {
                session = await GattSession.FromDeviceIdAsync(dev.BluetoothDeviceId);
                if (session is not null)
                {
                    session.MaintainConnection = true;
                }
            }
            GattCharacteristicsResult charRes = await svc.GetCharacteristicsForUuidAsync(WakeCharUuid, BluetoothCacheMode.Cached);
            if (charRes.Status != GattCommunicationStatus.Success || charRes.Characteristics.Count == 0)
            {
                charRes = await svc.GetCharacteristicsForUuidAsync(WakeCharUuid, BluetoothCacheMode.Uncached);
            }
            GattCharacteristic? wakeChar = charRes.Status == GattCommunicationStatus.Success && charRes.Characteristics.Count > 0
                ? charRes.Characteristics[0]
                : null;
            GattCharacteristicsResult p2pRes = await svc.GetCharacteristicsForUuidAsync(P2pCredCharUuid, BluetoothCacheMode.Cached);
            if (p2pRes.Status != GattCommunicationStatus.Success || p2pRes.Characteristics.Count == 0)
            {
                p2pRes = await svc.GetCharacteristicsForUuidAsync(P2pCredCharUuid, BluetoothCacheMode.Uncached);
            }
            GattCharacteristic? p2pChar = p2pRes.Status == GattCommunicationStatus.Success && p2pRes.Characteristics.Count > 0
                ? p2pRes.Characteristics[0]
                : null;

            if (wakeChar is null)
            {
                RecordBackoff(key);
                LogDiag($"BLE GATT incomplete key={key} dev={dev.Name} wakeStatus={charRes.Status} p2pStatus={p2pRes.Status}; releasing");
                try { if (session is not null) session.MaintainConnection = false; } catch { }
                try { session?.Dispose(); } catch { }
                try { svc.Dispose(); } catch { }
                try { dev.Dispose(); } catch { }
                return;
            }
            _retryAfterMs.TryRemove(key, out _);
            _failStreak.TryRemove(key, out _);

            var link = new ActiveBleLink
            {
                Key = key,
                MatchedPeerPrefix = matchedPrefix,
                Device = dev,
                Session = session,
                Service = svc,
                WakeChar = wakeChar,
                P2pCredChar = p2pChar
            };

            dev.ConnectionStatusChanged += (d, _) =>
            {
                if (d.ConnectionStatus == BluetoothConnectionStatus.Disconnected)
                {
                    if (_links.TryRemove(key, out ActiveBleLink? removed)) { removed.Dispose(); UpdateWatcherPowerState(); }
                }
            };

            if (_links.TryAdd(key, link)) {
                UpdateWatcherPowerState();
                LogDiag($"BLE GATT connected key={key} dev={dev.Name} hasWakeChar={wakeChar is not null} hasP2pChar={p2pChar is not null} maintain={session?.MaintainConnection}");
                if (wakeChar is not null)
                {
                    // Initial lightweight probe ensures GATT link is physically active on the controller.
                    try
                    {
                        byte[] hello = [0x43, 0x56, 0x35, 0x01]; // "CV5\x01"
                        GattCommunicationStatus wr = await wakeChar.WriteValueAsync(hello.AsBuffer(), GattWriteOption.WriteWithoutResponse);
                        LogDiag($"Initial BLE wake probe write status={wr}");
                    }
                    catch (Exception ex) { LogDiag($"Initial BLE write error: {ex.GetType().Name}: {ex.Message}"); }
                }
            }
            else
            {
                link.Dispose();
            }
        }
        catch (Exception ex)
        {
            LogDiag($"AttachDeviceWithServiceAsync failed key={key}: {ex.GetType().Name}: {ex.Message}");
            try { session?.Dispose(); } catch { }
            try { svc.Dispose(); } catch { }
            try { dev.Dispose(); } catch { }
        }
    }

    private bool IsAddressAlreadyLinked(ulong bluetoothAddress)
    {
        if (bluetoothAddress == 0) return false;
        foreach (ActiveBleLink existing in _links.Values)
        {
            if (existing.Device.BluetoothAddress == bluetoothAddress) return true;
        }
        return false;
    }

    private bool IsTrustedPrefix(string hexPrefix16)
    {
        foreach (string id in _getTrustedDeviceIds())
        {
            if (id.StartsWith(hexPrefix16, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    private static string? TryExtractPeerPrefix(BluetoothLEAdvertisement adv)
    {
        // BLE 16-bit Service Data AD type = 0x16: [0xFA, 0xC0, <8 bytes shortTag>]
        foreach (BluetoothLEAdvertisementDataSection sec in adv.DataSections)
        {
            if (sec.DataType != 0x16 || sec.Data.Length < 10) continue;
            byte[] raw = sec.Data.ToArray();
            if (raw[0] == 0xFA && raw[1] == 0xC0)
            {
                return Convert.ToHexStringLower(raw, 2, 8);
            }
        }
        return null;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _cts.Cancel();
        try
        {
            if (_watcher is not null)
            {
                _watcher.Received -= OnAdvertisementReceived;
                _watcher.Stop();
            }
        }
        catch { }
        foreach (string key in _links.Keys.ToList())
        {
            if (_links.TryRemove(key, out ActiveBleLink? link))
            {
                link.Dispose();
            }
        }
        _cts.Dispose();
    }
}
