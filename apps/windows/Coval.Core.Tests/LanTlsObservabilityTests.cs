using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using Coval.Core.Security;
using Coval.Core.Transport;
using Xunit;

namespace Coval.Core.Tests;

public sealed class LanTlsObservabilityTests
{
    [Fact]
    public void FormatNegotiatedTlsSummary_IncludesProtocolAndCipherSuite()
    {
        string summary = LanTlsSessionTransport.FormatNegotiatedTlsSummary(
            SslProtocols.Tls13,
            TlsCipherSuite.TLS_AES_256_GCM_SHA384);

        Assert.Equal("Tls13/TLS_AES_256_GCM_SHA384", summary);
    }

    [Fact]
    public async Task LoopbackMtlsHandshake_ExposesTls13ObservabilityPropertiesAndTelemetrySnapshot()
    {
        using DeviceIdentity serverIdentity = DeviceIdentity.Generate("coval-srv-test");
        using DeviceIdentity clientIdentity = DeviceIdentity.Generate("coval-cli-test");
        var serverTrust = new TrustStore();
        var clientTrust = new TrustStore();
        serverTrust.Trust(clientIdentity.DeviceId, "client", 1);
        clientTrust.Trust(serverIdentity.DeviceId, "server", 1);

        using var listener = new LanTlsListener(IPAddress.Loopback, 0);
        listener.Start();

        Task<LanTlsSessionTransport> acceptTask = listener.AcceptSessionAsync(serverIdentity, serverTrust);
        await using LanTlsSessionTransport client = await LanTlsSessionTransport.ConnectAsync(
            "127.0.0.1",
            listener.BoundPort,
            clientIdentity,
            clientTrust,
            expectedRemoteDeviceId: serverIdentity.DeviceId);
        await using LanTlsSessionTransport server = await acceptTask;

        TlsCipherSuite expectedSuite = client.NegotiatedCipherSuite;
        string expectedSummary = client.NegotiatedTlsSummary;
        string expectedServerFp = $"{serverIdentity.DeviceId[..4].ToUpperInvariant()}-{serverIdentity.DeviceId[4..8].ToUpperInvariant()}";
        string expectedClientFp = $"{clientIdentity.DeviceId[..4].ToUpperInvariant()}-{clientIdentity.DeviceId[4..8].ToUpperInvariant()}";

        Assert.Equal(SslProtocols.Tls13, client.NegotiatedProtocol);
        Assert.Equal(SslProtocols.Tls13, server.NegotiatedProtocol);
        Assert.Equal(expectedSuite, server.NegotiatedCipherSuite);
        Assert.StartsWith("Tls13/", expectedSummary, StringComparison.Ordinal);
        Assert.Equal(expectedSummary, server.NegotiatedTlsSummary);

        Assert.True(client.NegotiatedTlsSnapshot.IsTls13);
        Assert.True(server.NegotiatedTlsSnapshot.IsTls13);
        Assert.Equal(TlsHandshakeTelemetry.Tls13, client.NegotiatedTlsSnapshot.Protocol);
        Assert.Equal(expectedSuite.ToString(), client.NegotiatedTlsSnapshot.CipherSuite);
        Assert.Equal(expectedServerFp, client.NegotiatedTlsSnapshot.PeerShortFingerprint);
        Assert.Equal(expectedClientFp, server.NegotiatedTlsSnapshot.PeerShortFingerprint);

        Assert.Contains("tls_handshake role=lan-client tls=TLSv1.3 ", client.NegotiatedBlackBoxLine, StringComparison.Ordinal);
        Assert.Contains($"peer={expectedServerFp}", client.NegotiatedBlackBoxLine, StringComparison.Ordinal);
        Assert.Contains("tls_handshake role=lan-server tls=TLSv1.3 ", server.NegotiatedBlackBoxLine, StringComparison.Ordinal);
        Assert.Contains($"peer={expectedClientFp}", server.NegotiatedBlackBoxLine, StringComparison.Ordinal);
        Assert.StartsWith("tls_handshake role=custom-role tls=TLSv1.3 ", client.FormatBlackBoxTlsLine("custom-role"), StringComparison.Ordinal);

        // Cached TLS metadata must remain readable without throwing ObjectDisposedException after disposal.
        await client.DisposeAsync();
        await server.DisposeAsync();

        Assert.Equal(SslProtocols.Tls13, client.NegotiatedProtocol);
        Assert.Equal(SslProtocols.Tls13, server.NegotiatedProtocol);
        Assert.Equal(expectedSuite, client.NegotiatedCipherSuite);
        Assert.Equal(expectedSuite, server.NegotiatedCipherSuite);
        Assert.Equal(expectedSummary, client.NegotiatedTlsSummary);
        Assert.Equal(expectedSummary, server.NegotiatedTlsSummary);
        Assert.Equal(expectedServerFp, client.NegotiatedTlsSnapshot.PeerShortFingerprint);
        Assert.Equal(expectedClientFp, server.NegotiatedTlsSnapshot.PeerShortFingerprint);
        Assert.Contains("role=lan-client", client.NegotiatedBlackBoxLine, StringComparison.Ordinal);
        Assert.Contains("role=lan-server", server.NegotiatedBlackBoxLine, StringComparison.Ordinal);
    }
}
