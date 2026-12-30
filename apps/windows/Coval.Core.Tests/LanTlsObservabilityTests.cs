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
    public async Task LoopbackMtlsHandshake_ExposesTls13ObservabilityProperties()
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

        Assert.Equal(SslProtocols.Tls13, client.NegotiatedProtocol);
        Assert.Equal(SslProtocols.Tls13, server.NegotiatedProtocol);
        Assert.Equal(expectedSuite, server.NegotiatedCipherSuite);
        Assert.StartsWith("Tls13/", expectedSummary, StringComparison.Ordinal);
        Assert.Equal(expectedSummary, server.NegotiatedTlsSummary);

        // Cached TLS metadata must remain readable without throwing ObjectDisposedException after disposal.
        await client.DisposeAsync();
        await server.DisposeAsync();

        Assert.Equal(SslProtocols.Tls13, client.NegotiatedProtocol);
        Assert.Equal(SslProtocols.Tls13, server.NegotiatedProtocol);
        Assert.Equal(expectedSuite, client.NegotiatedCipherSuite);
        Assert.Equal(expectedSuite, server.NegotiatedCipherSuite);
        Assert.Equal(expectedSummary, client.NegotiatedTlsSummary);
        Assert.Equal(expectedSummary, server.NegotiatedTlsSummary);
    }
}
