using System.Net;
using System.Security.Cryptography;
using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeSignalBoxClientTests
{
    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(handler(request));
    }

    [Fact]
    public void ValidateRendezvousId_RejectsPathTraversalAndNonHex()
    {
        string upper = new('A', 64);
        Assert.Equal(new string('a', 64), EdgeSignalBoxClient.ValidateRendezvousId(upper));

        Assert.Throws<ArgumentException>(() => EdgeSignalBoxClient.ValidateRendezvousId("../wake"));
        Assert.Throws<ArgumentException>(() => EdgeSignalBoxClient.ValidateRendezvousId(new string('a', 63)));
        Assert.Throws<ArgumentException>(() => EdgeSignalBoxClient.ValidateRendezvousId(new string('g', 64)));
    }

    [Fact]
    public async Task PostAndFetchSignalAsync_RoundTripsE2eeBlobAndEnforcesHttps()
    {
        byte[] pairKey = RandomNumberGenerator.GetBytes(32);
        string rvId = EdgeSignalBoxClient.DeriveRendezvousIdForTime(pairKey, 1_800_000_060L);
        string? storedBody = null;
        string? seenAuth = null;

        using var http = new HttpClient(new StubHandler(req =>
        {
            seenAuth = req.Headers.Authorization?.ToString();
            if (req.Method == HttpMethod.Post)
            {
                storedBody = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                return new HttpResponseMessage(HttpStatusCode.OK);
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(storedBody ?? "{}")
            };
        }));

        using var client = new EdgeSignalBoxClient(http);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.PostSignalAsync(new Uri("http://insecure.example.com"), rvId, "offer", pairKey, "{}"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.PostSignalAsync(new Uri("https://edge.example.com"), "../wake", "offer", pairKey, "{}"));

        var baseUri = new Uri("https://edge.example.com");
        bool posted = await client.PostSignalAsync(baseUri, rvId, "offer", pairKey, """{"sdp":"v=0"}""", "tok_xyz");
        Assert.True(posted);
        Assert.Equal("Bearer tok_xyz", seenAuth);

        string? fetched = await client.FetchSignalAsync(baseUri, rvId, "offer", pairKey, "tok_xyz");
        Assert.Equal("""{"sdp":"v=0"}""", fetched);
    }
}
