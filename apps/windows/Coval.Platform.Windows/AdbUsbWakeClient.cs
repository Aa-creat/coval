using System.Diagnostics;
using System.Net.Sockets;
using System.Text;

namespace Coval.Platform.Windows;

public sealed record AdbDeviceEntry(string Serial, string State);

public sealed class AdbUsbWakeClient
{
    public const string BootstrapAuthority = "dev.coval.app.usbbootstrap";

    public static async Task<bool> IsAdbServerListeningAsync(CancellationToken cancellationToken = default)
    {
        using var tcp = new TcpClient();
        try
        {
            await tcp.ConnectAsync("127.0.0.1", AdbSmartSocketProtocol.DefaultServerPort, cancellationToken)
                .ConfigureAwait(false);
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    /// <summary>
    /// Starts adb server silently ONLY when 127.0.0.1:5037 is not already listening.
    /// NEVER invokes `adb kill-server`.
    /// </summary>
    public static async Task<bool> EnsureServerRunningAsync(string adbExePath = "adb.exe", CancellationToken cancellationToken = default)
    {
        if (await IsAdbServerListeningAsync(cancellationToken).ConfigureAwait(false))
        {
            return true;
        }

        var psi = new ProcessStartInfo
        {
            FileName = adbExePath,
            Arguments = "start-server",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using var proc = Process.Start(psi);
        if (proc is null) return false;
        await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        return proc.ExitCode == 0 && await IsAdbServerListeningAsync(cancellationToken).ConfigureAwait(false);
    }

    public static IReadOnlyList<AdbDeviceEntry> ParseTrackDevicesPayload(string payload)
    {
        var list = new List<AdbDeviceEntry>();
        foreach (string rawLine in payload.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (line.Length == 0) continue;
            string[] parts = line.Split('\t', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
            {
                list.Add(new AdbDeviceEntry(parts[0], parts[1]));
            }
        }
        return list;
    }

    public static async Task<string> QuerySmartSocketAsync(string command, CancellationToken cancellationToken = default)
    {
        using var tcp = new TcpClient { NoDelay = true };
        await tcp.ConnectAsync("127.0.0.1", AdbSmartSocketProtocol.DefaultServerPort, cancellationToken)
            .ConfigureAwait(false);

        NetworkStream stream = tcp.GetStream();
        byte[] packet = AdbSmartSocketProtocol.EncodeCommand(command);
        await stream.WriteAsync(packet, cancellationToken).ConfigureAwait(false);

        string status = await ReadAsciiExactAsync(stream, 4, cancellationToken).ConfigureAwait(false);
        if (status != "OKAY")
        {
            string failLenHex = await ReadAsciiExactAsync(stream, 4, cancellationToken).ConfigureAwait(false);
            int failLen = Convert.ToInt32(failLenHex, 16);
            string failMsg = failLen > 0 ? await ReadUtf8ExactAsync(stream, failLen, cancellationToken).ConfigureAwait(false) : "unknown";
            throw new IOException($"ADB smart-socket failed ({status}): {failMsg}");
        }

        string lenHex = await ReadAsciiExactAsync(stream, 4, cancellationToken).ConfigureAwait(false);
        int payloadLen = Convert.ToInt32(lenHex, 16);
        return payloadLen == 0
            ? string.Empty
            : await ReadUtf8ExactAsync(stream, payloadLen, cancellationToken).ConfigureAwait(false);
    }

    public static string BuildReverseTunnelCommand(string serial, int localPort) =>
        $"host-serial:{serial}:reverse:forward:tcp:{localPort};tcp:{localPort}";

    public static string BuildUsbWakeShellCommand(int localPort) =>
        $"content call --uri content://{BootstrapAuthority} --method wake_usb --extra port:i:{localPort}";

    private static async Task<string> ReadAsciiExactAsync(Stream stream, int count, CancellationToken ct)
    {
        byte[] buf = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            int n = await stream.ReadAsync(buf.AsMemory(offset), ct).ConfigureAwait(false);
            if (n == 0) throw new EndOfStreamException("ADB smart-socket closed unexpectedly.");
            offset += n;
        }
        return Encoding.ASCII.GetString(buf);
    }

    private static async Task<string> ReadUtf8ExactAsync(Stream stream, int count, CancellationToken ct)
    {
        byte[] buf = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            int n = await stream.ReadAsync(buf.AsMemory(offset), ct).ConfigureAwait(false);
            if (n == 0) throw new EndOfStreamException("ADB smart-socket payload truncated.");
            offset += n;
        }
        return Encoding.UTF8.GetString(buf);
    }
}
