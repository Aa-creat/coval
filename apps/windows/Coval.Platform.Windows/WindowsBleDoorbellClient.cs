using System.Collections.Concurrent;
using System.Runtime.InteropServices.WindowsRuntime;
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

    private sealed class ActiveBleLink : IDisposable
    {
        public required string Key { get; init; }
        public string? MatchedPeerPrefix { get; set; }
        public required BluetoothLEDevice Device { get; init; }
        public GattSession? Session { get; init; }
        public GattDeviceService? Service { get; init; }
        public GattCharacteristic? WakeChar { get; init; }

        public void Dispose()
        {
            try { if (Session is not null) Session.MaintainConnection = false; } catch { }
            try { Session?.Dispose(); } catch { }
            try { Service?.Dispose(); } catch { }
            try { Device.Dispose(); } catch { }
        }
    }

    private readonly Func<IReadOnlyCollection<string>> _getTrustedDeviceIds;
    private readonly ConcurrentDictionary<string, ActiveBleLink> _links = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, byte> _connecting = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource _cts = new();
    private readonly string _diagPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Coval", "ble-diag.log");
    private BluetoothLEAdvertisementWatcher? _watcher;
    private volatile bool _disposed;

    private void LogDiag(string msg)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_diagPath)!);
            File.AppendAllText(_diagPath, $"[{DateTime.Now:HH:mm:ss}] {msg}{Environment.NewLine}");
        }
        catch { }
    }

    public int ActiveLinkCount => _links.Count;

    public WindowsBleDoorbellClient(Func<IReadOnlyCollection<string>> getTrustedDeviceIds)
    {
        _getTrustedDeviceIds = getTrustedDeviceIds;
    }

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

    private void StartAdvertisementWatcher()
    {
        try
        {
            var watcher = new BluetoothLEAdvertisementWatcher
            {
                ScanningMode = BluetoothLEScanningMode.Active
            };
            watcher.Received += OnAdvertisementReceived;
            watcher.Start();
            _watcher = watcher;
            LogDiag("BLE watcher started (Active)");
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

        string key = $"addr:{args.BluetoothAddress:X12}";
        if (_links.ContainsKey(key) || !_connecting.TryAdd(key, 1)) return;
        LogDiag($"Matched BLE adv from {key} prefix={peerPrefix ?? "none"} hasUuid={hasSvcUuid}");
        _ = Task.Run(async () =>
        {
            try
            {
                BluetoothLEDevice? dev = await BluetoothLEDevice.FromBluetoothAddressAsync(args.BluetoothAddress);
                if (dev is not null)
                {
                    await AttachDeviceAsync(key, dev, peerPrefix);
                }
                else
                {
                    LogDiag($"FromBluetoothAddressAsync returned null for {key}");
                }
            }
            catch (Exception ex) { LogDiag($"Adv attach failed for {key}: {ex.GetType().Name}: {ex.Message}"); }
            finally { _connecting.TryRemove(key, out _); }
        });
    }

    private async Task PeriodicDiscoveryLoopAsync()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        try
        {
            while (await timer.WaitForNextTickAsync(_cts.Token).ConfigureAwait(false))
            {
                if (_getTrustedDeviceIds().Count > 0)
                {
                    await ConnectKnownPairedGattServicesAsync().ConfigureAwait(false);
                }
            }
        }
        catch { }
    }

    private async Task ConnectKnownPairedGattServicesAsync()
    {
        if (_disposed || _getTrustedDeviceIds().Count == 0) return;
        try
        {
            string selector = GattDeviceService.GetDeviceSelectorFromUuid(ServiceUuid);
            DeviceInformationCollection infos = await DeviceInformation.FindAllAsync(selector);
            LogDiag($"FindAllAsync(0xC0FA) found {infos.Count} paired services");
            foreach (DeviceInformation info in infos)
            {
                if (_disposed) break;
                string key = $"id:{info.Id}";
                if (_links.ContainsKey(key) || !_connecting.TryAdd(key, 1)) continue;
                try
                {
                    GattDeviceService? svc = await GattDeviceService.FromIdAsync(info.Id);
                    if (svc is null) { LogDiag($"FromIdAsync returned null for {info.Id}"); continue; }
                    BluetoothLEDevice dev = svc.Device;
                    await AttachDeviceWithServiceAsync(key, dev, svc, matchedPrefix: null);
                }
                catch (Exception ex) { LogDiag($"FromIdAsync failed: {ex.GetType().Name}: {ex.Message}"); }
                finally { _connecting.TryRemove(key, out _); }
            }
        }
        catch (Exception ex) { LogDiag($"ConnectKnownPairedGattServicesAsync error: {ex.GetType().Name}: {ex.Message}"); }
    }

    private async Task AttachDeviceAsync(string key, BluetoothLEDevice dev, string? matchedPrefix)
    {
        GattDeviceServicesResult svcRes = await dev.GetGattServicesForUuidAsync(ServiceUuid, BluetoothCacheMode.Uncached);
        if (svcRes.Status != GattCommunicationStatus.Success || svcRes.Services.Count == 0)
        {
            dev.Dispose();
            return;
        }
        await AttachDeviceWithServiceAsync(key, dev, svcRes.Services[0], matchedPrefix);
    }

    private async Task AttachDeviceWithServiceAsync(
        string key,
        BluetoothLEDevice dev,
        GattDeviceService svc,
        string? matchedPrefix)
    {
        GattSession? session = null;
        try
        {
            session = await GattSession.FromDeviceIdAsync(dev.BluetoothDeviceId);
            if (session is not null)
            {
                session.MaintainConnection = true;
            }
            GattCharacteristicsResult charRes = await svc.GetCharacteristicsForUuidAsync(WakeCharUuid, BluetoothCacheMode.Uncached);
            GattCharacteristic? wakeChar = charRes.Status == GattCommunicationStatus.Success && charRes.Characteristics.Count > 0
                ? charRes.Characteristics[0]
                : null;

            var link = new ActiveBleLink
            {
                Key = key,
                MatchedPeerPrefix = matchedPrefix,
                Device = dev,
                Session = session,
                Service = svc,
                WakeChar = wakeChar
            };

            dev.ConnectionStatusChanged += (d, _) =>
            {
                if (d.ConnectionStatus == BluetoothConnectionStatus.Disconnected)
                {
                    if (_links.TryRemove(key, out ActiveBleLink? removed))
                    {
                        removed.Dispose();
                    }
                }
            };

            if (_links.TryAdd(key, link))
            {
                LogDiag($"BLE GATT connected key={key} dev={dev.Name} hasWakeChar={wakeChar is not null} maintain={session?.MaintainConnection}");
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
