using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security;
using System.Text;

namespace Coval.Platform.Windows;

public sealed record WifiDirectPeerCredentials(string Ssid, string Passphrase, string HostIp, int Port);

public sealed record WifiDirectConnectResult(bool Success, bool WifiPoweredOff, string Message);

/// <summary>
/// Track 1A (Near-field offline high-speed direct link):
/// Connects Windows Wi-Fi adapter to an Android peer's temporary Wi-Fi Direct Group Owner SSID
/// obtained over BLE GATT, enabling full-speed mTLS + CVDT + CVMD without a shared router.
/// </summary>
public static class WindowsWifiDirectConnector
{
    private static readonly string DiagPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Coval", "ble-diag.log");

    private static readonly bool DiagLogEnabled = string.Equals(Environment.GetEnvironmentVariable("COVAL_DIAG_LOG"), "1", StringComparison.Ordinal);

    private static void LogDiag(string msg)
    {
        if (!DiagLogEnabled) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(DiagPath)!);
            File.AppendAllText(DiagPath, $"[{DateTime.Now:HH:mm:ss}] [P2P] {msg}{Environment.NewLine}");
        }
        catch (Exception ex)
        {
            Trace.TraceWarning($"[P2P] LogDiag write failed: {ex.GetType().Name}: {ex.Message}");
        }
    }

    public static WifiDirectPeerCredentials? TryParseBlePayload(byte[] raw)
    {
        if (raw is not { Length: > 0 }) return null;
        string text = Encoding.UTF8.GetString(raw).Trim();
        string[] parts = text.Split('|');
        if (parts.Length < 5 || parts[0] != "p2p") return null;
        string ssid = parts[1], pass = parts[2], hostIp = parts[3];
        if (!IsValidWifiDirectSsid(ssid) || !IsValidPassphrase(pass)) return null;
        if (!System.Net.IPAddress.TryParse(hostIp, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork) return null;
        int port = int.TryParse(parts[4], out int p) && p is > 0 and <= 65535 ? p : 47820;
        return new WifiDirectPeerCredentials(ssid, pass, hostIp, port);
    }

    private static bool IsValidWifiDirectSsid(string ssid)
    {
        if (string.IsNullOrEmpty(ssid) || Encoding.UTF8.GetByteCount(ssid) > 32) return false;
        foreach (char c in ssid)
        {
            if (c < 0x20 || c > 0x7E || c == '"' || c == '\'' || c == '\\' || c == '&' || c == '|' || c == ';') return false;
        }
        return true;
    }

    private static bool IsValidPassphrase(string pass)
    {
        if (pass.Length is < 8 or > 63) return false;
        foreach (char c in pass) if (c < 0x20 || c > 0x7E) return false;
        return true;
    }

    public static async Task<WifiDirectConnectResult> ConnectToDirectGroupDetailedAsync(WifiDirectPeerCredentials creds, CancellationToken ct)
    {
        if (!IsValidWifiDirectSsid(creds.Ssid) || !IsValidPassphrase(creds.Passphrase))
        {
            return new WifiDirectConnectResult(false, false, "近场直连热点参数无效");
        }

        string profilePath = Path.Combine(Path.GetTempPath(), $"coval-p2p-{Guid.NewGuid():N}.xml");
        bool profileAdded = false;
        bool connected = false;
        try
        {
            string xml = BuildWpa2ProfileXml(creds.Ssid, creds.Passphrase);
            byte[] xmlBytes = Encoding.UTF8.GetBytes(xml);
            await File.WriteAllBytesAsync(profilePath, xmlBytes, ct).ConfigureAwait(false);
            (int addCode, string addOut) = await RunNetshCaptureAsync(["wlan", "add", "profile", $"filename={profilePath}", "user=current"], ct).ConfigureAwait(false);
            LogDiag($"netsh add profile ssid={creds.Ssid} code={addCode} out={addOut.Trim().ReplaceLineEndings(" ")}");
            if (addCode != 0)
            {
                bool poweredOff = addOut.Contains("powered down", StringComparison.OrdinalIgnoreCase)
                    || addOut.Contains("no wireless", StringComparison.OrdinalIgnoreCase)
                    || addOut.Contains("关闭", StringComparison.OrdinalIgnoreCase);
                return new WifiDirectConnectResult(false, poweredOff, poweredOff
                    ? "电脑 Wi-Fi 开关已关闭，请开启 Wi-Fi（无需连路由器）即可自动建立近场高速直连"
                    : $"添加直连热点的系统配置失败：{addOut.Trim()}");
            }
            profileAdded = true;

            (int connCode, string connOut) = await RunNetshCaptureAsync(["wlan", "connect", $"name={creds.Ssid}", $"ssid={creds.Ssid}"], ct).ConfigureAwait(false);
            LogDiag($"netsh connect ssid={creds.Ssid} code={connCode} out={connOut.Trim().ReplaceLineEndings(" ")}");
            if (connCode != 0)
            {
                bool poweredOff = connOut.Contains("powered down", StringComparison.OrdinalIgnoreCase)
                    || connOut.Contains("no wireless", StringComparison.OrdinalIgnoreCase)
                    || connOut.Contains("关闭", StringComparison.OrdinalIgnoreCase);
                return new WifiDirectConnectResult(false, poweredOff, poweredOff
                    ? "电脑 Wi-Fi 开关已关闭，请开启 Wi-Fi（无需连路由器）即可自动建立近场高速直连"
                    : $"连接近场直连热点失败：{connOut.Trim()}");
            }

            // Poll up to 10s for 192.168.49.x DHCP lease from Android Wi-Fi Direct Group Owner;
            // re-issue connect once at 4s in case the Android GO beacon just became visible.
            for (int i = 0; i < 20 && !ct.IsCancellationRequested; i++)
            {
                string? leaseIp = FindDirectGroupIpv4();
                if (leaseIp is not null)
                {
                    connected = true;
                    LogDiag($"Acquired Wi-Fi Direct DHCP IP {leaseIp} in {(i * 500)}ms");
                    return new WifiDirectConnectResult(true, false, $"已连入近场直连热点（{leaseIp}）");
                }
                if (i == 8)
                {
                    (int retryCode, string retryOut) = await RunNetshCaptureAsync(["wlan", "connect", $"name={creds.Ssid}", $"ssid={creds.Ssid}"], ct).ConfigureAwait(false);
                    LogDiag($"netsh connect retry ssid={creds.Ssid} code={retryCode} out={retryOut.Trim().ReplaceLineEndings(" ")}");
                }
                await Task.Delay(500, ct).ConfigureAwait(false);
            }

            LogDiag("Timed out waiting for 192.168.49.x DHCP lease");
            return new WifiDirectConnectResult(false, false, "已发起热点连接，但等待地址分配超时");
        }
        catch (Exception ex)
        {
            LogDiag($"ConnectToDirectGroup exception: {ex.GetType().Name}: {ex.Message}");
            return new WifiDirectConnectResult(false, false, ex.Message);
        }
        finally
        {
            ZeroAndDeleteTempFile(profilePath);
            if (profileAdded && !connected)
            {
                try
                {
                    using var cleanupCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    await DeleteProfileAsync(creds.Ssid, cleanupCts.Token).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    Trace.TraceWarning($"[P2P] Cleanup DeleteProfileAsync failed: {ex.GetType().Name}: {ex.Message}");
                }
            }
        }
    }

    public static async Task<bool> DeleteProfileAsync(string ssid, CancellationToken ct = default)
    {
        if (!IsValidWifiDirectSsid(ssid)) return false;
        try
        {
            (int code, string output) = await RunNetshCaptureAsync(["wlan", "delete", "profile", $"name={ssid}"], ct).ConfigureAwait(false);
            LogDiag($"netsh delete profile ssid={ssid} code={code} out={output.Trim().ReplaceLineEndings(" ")}");
            return code == 0;
        }
        catch (Exception ex)
        {
            LogDiag($"DeleteProfile exception: {ex.GetType().Name}: {ex.Message}");
            return false;
        }
    }

    public static async Task DisconnectAndCleanupAsync(string ssid, CancellationToken ct = default)
    {
        try
        {
            _ = await RunNetshCaptureAsync(["wlan", "disconnect"], ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Trace.TraceWarning($"[P2P] netsh wlan disconnect failed: {ex.GetType().Name}: {ex.Message}");
        }
        using var cleanupCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await DeleteProfileAsync(ssid, cleanupCts.Token).ConfigureAwait(false);
    }

    public static async Task<bool> ConnectToDirectGroupAsync(WifiDirectPeerCredentials creds, CancellationToken ct) =>
        (await ConnectToDirectGroupDetailedAsync(creds, ct).ConfigureAwait(false)).Success;

    private static void ZeroAndDeleteTempFile(string path)
    {
        try
        {
            if (!File.Exists(path)) return;
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
                long remaining = fs.Length;
                if (remaining > 0)
                {
                    byte[] zeros = new byte[(int)Math.Min(remaining, 4096)];
                    while (remaining > 0)
                    {
                        int chunk = (int)Math.Min(remaining, zeros.Length);
                        fs.Write(zeros, 0, chunk);
                        remaining -= chunk;
                    }
                    fs.Flush(flushToDisk: true);
                }
            }
            finally
            {
                try { File.Delete(path); }
                catch (Exception ex)
                {
                    Trace.TraceWarning($"[P2P] Temp profile delete failed: {ex.GetType().Name}: {ex.Message}");
                }
            }
        }
        catch (Exception ex)
        {
            Trace.TraceWarning($"[P2P] ZeroAndDeleteTempFile failed: {ex.GetType().Name}: {ex.Message}");
        }
    }

    private static string? FindDirectGroupIpv4()
    {
        try
        {
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                foreach (UnicastIPAddressInformation ua in nic.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    string ip = ua.Address.ToString();
                    if (ip.StartsWith("192.168.49.", StringComparison.Ordinal)) return ip;
                }
            }
        }
        catch (Exception ex)
        {
            Trace.TraceWarning($"[P2P] FindDirectGroupIpv4 failed: {ex.GetType().Name}: {ex.Message}");
        }
        return null;
    }

    private static string BuildWpa2ProfileXml(string ssid, string passphrase)
    {
        string escSsid = SecurityElement.Escape(ssid) ?? ssid;
        string escPass = SecurityElement.Escape(passphrase) ?? passphrase;
        return $"""
            <?xml version="1.0"?>
            <WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
              <name>{escSsid}</name>
              <SSIDConfig><SSID><name>{escSsid}</name></SSID><nonBroadcast>true</nonBroadcast></SSIDConfig>
              <connectionType>ESS</connectionType>
              <connectionMode>manual</connectionMode>
              <MSM><security>
                <authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption>
                <sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{escPass}</keyMaterial></sharedKey>
              </security></MSM>
            </WLANProfile>
            """;
    }

    private static async Task<(int ExitCode, string Output)> RunNetshCaptureAsync(IEnumerable<string> args, CancellationToken ct)
    {
        var psi = new ProcessStartInfo("netsh")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (string a in args) psi.ArgumentList.Add(a);
        using var proc = new Process { StartInfo = psi };
        if (!proc.Start()) return (-1, string.Empty);
        string stdout = await proc.StandardOutput.ReadToEndAsync(ct).ConfigureAwait(false);
        string stderr = await proc.StandardError.ReadToEndAsync(ct).ConfigureAwait(false);
        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        return (proc.ExitCode, string.IsNullOrWhiteSpace(stderr) ? stdout : $"{stdout} {stderr}");
    }
}
