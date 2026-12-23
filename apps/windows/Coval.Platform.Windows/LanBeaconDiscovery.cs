using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Coval.Core.Protocol;

namespace Coval.Platform.Windows;

public sealed class LanBeaconDiscovery : IDisposable
{
    public const int DefaultBeaconPort = 47821;
    private readonly UdpClient _udp;

    public LanBeaconDiscovery(int listenPort = DefaultBeaconPort)
    {
        _udp = new UdpClient();
        _udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _udp.Client.Bind(new IPEndPoint(IPAddress.Any, listenPort));
        _udp.EnableBroadcast = true;
    }

    public async Task BroadcastAsync(PeerBeaconPayload beacon, int targetPort = DefaultBeaconPort, CancellationToken cancellationToken = default)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(beacon, CovalJsonContext.Default.PeerBeaconPayload);
        await _udp.SendAsync(bytes, new IPEndPoint(IPAddress.Broadcast, targetPort), cancellationToken).ConfigureAwait(false);
    }

    public async Task BroadcastToEndpointAsync(PeerBeaconPayload beacon, IPAddress targetAddress, int targetPort = DefaultBeaconPort, CancellationToken cancellationToken = default)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(beacon, CovalJsonContext.Default.PeerBeaconPayload);
        await _udp.SendAsync(bytes, new IPEndPoint(targetAddress, targetPort), cancellationToken).ConfigureAwait(false);
    }

    public async Task<(PeerBeaconPayload Beacon, IPEndPoint RemoteEndPoint)?> ReceiveOnceAsync(CancellationToken cancellationToken = default)
    {
        UdpReceiveResult res = await _udp.ReceiveAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            PeerBeaconPayload? parsed = JsonSerializer.Deserialize(res.Buffer, CovalJsonContext.Default.PeerBeaconPayload);
            if (parsed is null || parsed.V != 5 || parsed.DeviceId.Length != 64)
            {
                return null;
            }
            return (parsed, res.RemoteEndPoint);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public void Dispose() => _udp.Dispose();
}
