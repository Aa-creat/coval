using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;

namespace Coval.Core.Transport;

public sealed class LanTlsSessionTransport : ISessionTransport
{
    private readonly TcpClient _tcpClient;
    private readonly SslStream _sslStream;
    private Stream _readStream;
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly PriorityChunkScheduler _chunkScheduler = new();

    public TransportLinkKind LinkKind { get; }
    public string PeerDeviceId { get; }
    public string RemoteDeviceId => PeerDeviceId;
    public byte[] RemoteSpkiFingerprint { get; }
    public byte[] RemoteSpkiDer { get; }
    public string RemoteHostAddress => (_tcpClient.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? string.Empty;
    public Stream RawStream => _sslStream;
    public bool IsMediaStreamingActive { get; set; }
    public bool IsConnected => _tcpClient.Connected && _sslStream.IsAuthenticated;
    public SslProtocols NegotiatedProtocol { get; }
    public TlsCipherSuite NegotiatedCipherSuite { get; }
    public string NegotiatedTlsSummary { get; }
    public TlsHandshakeSnapshot NegotiatedTlsSnapshot { get; }
    public string NegotiatedBlackBoxLine { get; }

    public static string FormatNegotiatedTlsSummary(SslProtocols protocol, TlsCipherSuite cipherSuite) =>
        $"{protocol}/{cipherSuite}";

    public string FormatBlackBoxTlsLine(string role) =>
        TlsHandshakeTelemetry.FormatBlackBoxLine(NegotiatedTlsSnapshot, role);

    private LanTlsSessionTransport(
        TcpClient tcpClient,
        SslStream sslStream,
        TransportLinkKind linkKind,
        byte[] remoteSpkiFp,
        byte[] remoteSpkiDer,
        string handshakeRole)
    {
        _tcpClient = tcpClient;
        _sslStream = sslStream;
        _readStream = sslStream;
        LinkKind = linkKind;
        RemoteSpkiFingerprint = remoteSpkiFp;
        RemoteSpkiDer = remoteSpkiDer;
        PeerDeviceId = Convert.ToHexStringLower(remoteSpkiFp);
        NegotiatedProtocol = sslStream.SslProtocol;
        NegotiatedCipherSuite = sslStream.NegotiatedCipherSuite;
        NegotiatedTlsSummary = FormatNegotiatedTlsSummary(NegotiatedProtocol, NegotiatedCipherSuite);
        NegotiatedTlsSnapshot = TlsHandshakeTelemetry.FromSslProtocol(
            NegotiatedProtocol,
            NegotiatedCipherSuite,
            peerDeviceId: PeerDeviceId);
        TlsHandshakeTelemetry.EnsureTls13(NegotiatedTlsSnapshot);
        NegotiatedBlackBoxLine = TlsHandshakeTelemetry.FormatBlackBoxLine(NegotiatedTlsSnapshot, handshakeRole);
    }

    public static async Task<LanTlsSessionTransport> ConnectAsync(
        string host,
        int port,
        DeviceIdentity localIdentity,
        TrustStore trustStore,
        TransportLinkKind linkKind = TransportLinkKind.Lan,
        string? expectedRemoteDeviceId = null,
        CancellationToken cancellationToken = default,
        bool allowRevokedForPairing = false)
    {
        var tcp = new TcpClient { NoDelay = true, SendBufferSize = 1024 * 1024, ReceiveBufferSize = 1024 * 1024 };
        ConfigureTcpKeepAlive(tcp.Client);
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectCts.CancelAfter(TimeSpan.FromSeconds(10));
        SslStream? ssl = null;
        try
        {
            await tcp.ConnectAsync(host, port, connectCts.Token).ConfigureAwait(false);
            byte[]? capturedRemoteFp = null;
            byte[]? capturedRemoteSpkiDer = null;

            ssl = new SslStream(
                tcp.GetStream(),
                leaveInnerStreamOpen: false,
                userCertificateValidationCallback: (_, cert, _, _) =>
                    ValidatePeerCertificate(cert, trustStore, expectedRemoteDeviceId, allowRevokedForPairing, out capturedRemoteFp, out capturedRemoteSpkiDer));

            var clientCertContext = SslStreamCertificateContext.Create(
                localIdentity.Certificate,
                additionalCertificates: null,
                offline: true);

            var options = new SslClientAuthenticationOptions
            {
                TargetHost = "coval.local",
                EnabledSslProtocols = SslProtocols.Tls13,
                ClientCertificateContext = clientCertContext,
                ClientCertificates = new X509CertificateCollection { localIdentity.Certificate },
                LocalCertificateSelectionCallback = (_, _, _, _, _) => localIdentity.Certificate,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            };

            await ssl.AuthenticateAsClientAsync(options, connectCts.Token).ConfigureAwait(false);
            if (capturedRemoteFp is null || capturedRemoteSpkiDer is null)
            {
                throw new AuthenticationException("Remote peer did not present a valid certificate.");
            }
            return new LanTlsSessionTransport(tcp, ssl, linkKind, capturedRemoteFp, capturedRemoteSpkiDer, handshakeRole: "lan-client");
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            ssl?.Dispose();
            tcp.Dispose();
            throw new TimeoutException($"Timed out connecting to {host}:{port} after 10 seconds.", ex);
        }
        catch
        {
            ssl?.Dispose();
            tcp.Dispose();
            throw;
        }
    }

    public static async Task<LanTlsSessionTransport> AcceptAsync(
        TcpClient acceptedClient,
        DeviceIdentity localIdentity,
        TrustStore trustStore,
        TransportLinkKind linkKind = TransportLinkKind.Lan,
        CancellationToken cancellationToken = default,
        bool allowRevokedForPairing = false)
    {
        acceptedClient.NoDelay = true;
        acceptedClient.SendBufferSize = 1024 * 1024;
        acceptedClient.ReceiveBufferSize = 1024 * 1024;
        ConfigureTcpKeepAlive(acceptedClient.Client);
        SslStream? ssl = null;
        try
        {
            byte[]? capturedRemoteFp = null;
            byte[]? capturedRemoteSpkiDer = null;

            ssl = new SslStream(
                acceptedClient.GetStream(),
                leaveInnerStreamOpen: false,
                userCertificateValidationCallback: (_, cert, _, _) =>
                    ValidatePeerCertificate(cert, trustStore, expectedDeviceId: null, allowRevokedForPairing, out capturedRemoteFp, out capturedRemoteSpkiDer));

            var serverCertContext = SslStreamCertificateContext.Create(
                localIdentity.Certificate,
                additionalCertificates: null,
                offline: true,
                trust: SslCertificateTrust.CreateForX509Collection([], sendTrustInHandshake: false));

            var options = new SslServerAuthenticationOptions
            {
                ServerCertificateContext = serverCertContext,
                ClientCertificateRequired = true,
                EnabledSslProtocols = SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            };

            using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            handshakeCts.CancelAfter(TimeSpan.FromSeconds(10));
            await ssl.AuthenticateAsServerAsync(options, handshakeCts.Token).ConfigureAwait(false);
            if (capturedRemoteFp is null || capturedRemoteSpkiDer is null)
            {
                throw new AuthenticationException("Client did not present a valid mTLS certificate.");
            }
            return new LanTlsSessionTransport(acceptedClient, ssl, linkKind, capturedRemoteFp, capturedRemoteSpkiDer, handshakeRole: "lan-server");
        }
        catch
        {
            ssl?.Dispose();
            acceptedClient.Dispose();
            throw;
        }
    }

    public async ValueTask SendControlAsync(ControlEnvelope envelope, CancellationToken cancellationToken = default)
    {
        await _sendLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await ControlFrameCodec.WriteFrameAsync(_sslStream, envelope, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _sendLock.Release();
        }
    }

    public ValueTask SendDataChunkAsync(DataChunkHeader header, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        _chunkScheduler.Enqueue(header, payload);
        return ValueTask.CompletedTask;
    }

    public bool TryDequeueScheduledChunk(out QueuedChunk? chunk) => _chunkScheduler.TryDequeue(out chunk);

    /// <summary>
    /// Peeks the first 4 bytes after mTLS handshake to route "CVDT" binary data pool connections
    /// on the same 47820 port without breaking existing control JSON framing.
    /// </summary>
    public async Task<string> PeekStreamKindAsync(CancellationToken ct = default)
    {
        byte[] first4 = new byte[4];
        bool ok = await Coval.Core.Vfs.CvdtProtocol.ReadExactAsync(_sslStream, first4, ct).ConfigureAwait(false);
        if (!ok) return "EOF";
        if (Coval.Core.Vfs.CvdtProtocol.IsCvdtMagic(first4)) return "CVDT";
        if (Coval.Core.Media.CvmdStreamProtocol.IsCvmdMagic(first4)) return "CVMD";
        _readStream = new PrefixedReadStream(first4, _sslStream);
        return "CTRL";
    }

    public async Task<bool> PeekIsCvdtDataStreamAsync(CancellationToken ct = default) =>
        await PeekStreamKindAsync(ct).ConfigureAwait(false) == "CVDT";

    public Task<ControlEnvelope?> ReceiveControlAsync(CancellationToken cancellationToken = default) =>
        ControlFrameCodec.ReadFrameAsync(_readStream, cancellationToken);

    private sealed class PrefixedReadStream(byte[] prefix, Stream inner) : Stream
    {
        private int _prefixPos;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_prefixPos < prefix.Length)
            {
                int copy = Math.Min(buffer.Length, prefix.Length - _prefixPos);
                prefix.AsSpan(_prefixPos, copy).CopyTo(buffer.Span);
                _prefixPos += copy;
                return copy;
            }
            return await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private int _disposed;

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { await _sslStream.DisposeAsync().ConfigureAwait(false); } catch { }
        try { _tcpClient.Dispose(); } catch { }
    }

    private static bool ValidatePeerCertificate(
        X509Certificate? cert,
        TrustStore trustStore,
        string? expectedDeviceId,
        bool allowRevokedForPairing,
        out byte[]? spkiFp,
        out byte[]? spkiDerOut)
    {
        spkiFp = null;
        spkiDerOut = null;
        if (cert is null) return false;

        using var x509 = new X509Certificate2(cert);
        byte[] spkiDer = x509.PublicKey.ExportSubjectPublicKeyInfo();
        byte[] fp = SHA256.HashData(spkiDer);
        string deviceId = Convert.ToHexStringLower(fp);

        if (!allowRevokedForPairing && trustStore.IsRevoked(deviceId))
        {
            return false;
        }
        if (expectedDeviceId is not null && !string.Equals(expectedDeviceId, deviceId, StringComparison.Ordinal))
        {
            return false;
        }

        spkiFp = fp;
        spkiDerOut = spkiDer;
        return true;
    }

    private static void ConfigureTcpKeepAlive(Socket socket)
    {
        try
        {
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 15);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 5);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 3);
        }
        catch
        {
            // Some platforms or virtual sockets may not support fine-grained TCP keep-alive tuning.
        }
    }
}

public sealed class LanTlsListener : IDisposable
{
    private readonly TcpListener _listener;

    public int BoundPort => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public LanTlsListener(IPAddress bindAddress, int port = 0)
    {
        _listener = new TcpListener(bindAddress, port);
    }

    public void Start() => _listener.Start();

    public async Task<LanTlsSessionTransport> AcceptSessionAsync(
        DeviceIdentity localIdentity,
        TrustStore trustStore,
        TransportLinkKind linkKind = TransportLinkKind.Lan,
        CancellationToken cancellationToken = default,
        Func<bool>? allowRevokedForPairing = null)
    {
        TcpClient client = await _listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
        return await LanTlsSessionTransport.AcceptAsync(
                client, localIdentity, trustStore, linkKind, cancellationToken,
                allowRevokedForPairing: allowRevokedForPairing?.Invoke() == true)
            .ConfigureAwait(false);
    }

    public void Dispose() => _listener.Stop();
}
