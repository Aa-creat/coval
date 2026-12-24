using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace Coval.Core.Vfs;

public sealed record ActivePeerDataEndpoint(
    string PeerId,
    string RemoteHost,
    int RemotePort,
    CvdtSessionCredentials Credentials);

/// <summary>
/// Tracks active session credentials and endpoints for CVDT binary data pools
/// so inbound data connections validate SessionId + PoolToken in constant time
/// and reject stale zombie sessions immediately.
/// </summary>
public sealed class CvdtSessionRegistry
{
    private readonly ConcurrentDictionary<string, ActivePeerDataEndpoint> _peers = new(StringComparer.Ordinal);

    public void Register(string peerId, string remoteHost, int remotePort, CvdtSessionCredentials creds)
    {
        _peers[peerId] = new ActivePeerDataEndpoint(peerId, remoteHost, remotePort, creds);
    }

    public void Unregister(string peerId)
    {
        _peers.TryRemove(peerId, out _);
    }

    public bool TryGet(string peerId, out ActivePeerDataEndpoint? endpoint) =>
        _peers.TryGetValue(peerId, out endpoint);

    public CvdtHandshakeStatus ValidateHandshake(string peerId, byte protoVer, ReadOnlySpan<byte> sessionId16, ReadOnlySpan<byte> poolToken32)
    {
        if (protoVer != CvdtProtocol.ProtoVersion)
            return CvdtHandshakeStatus.ErrVer;
        if (!_peers.TryGetValue(peerId, out ActivePeerDataEndpoint? ep))
            return CvdtHandshakeStatus.ErrStaleSession;
        if (!CryptographicOperations.FixedTimeEquals(ep.Credentials.SessionId16, sessionId16))
            return CvdtHandshakeStatus.ErrStaleSession;
        if (!CryptographicOperations.FixedTimeEquals(ep.Credentials.PoolToken32, poolToken32))
            return CvdtHandshakeStatus.ErrAuth;
        return CvdtHandshakeStatus.Ok;
    }
}
