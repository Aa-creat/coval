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

    [Fact]
    public async Task PostAndFetchSignalAsync_SignsWithDevicePop_WhenPopSignerConfigured()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        long fixedNowMs = 1_735_600_000_000L;
        byte[] pairKey = RandomNumberGenerator.GetBytes(32);
        string rvId = EdgeSignalBoxClient.DeriveRendezvousIdForTime(pairKey, 1_800_000_060L);
        string? storedBody = null;
        var verifiedMethods = new List<string>();

        using var http = new HttpClient(new StubHandler(req =>
        {
            Assert.Null(req.Headers.Authorization);
            string method = req.Method.Method;
            string path = req.RequestUri!.AbsolutePath;
            byte[] body = req.Content is null ? [] : req.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();

            var headers = new EdgeDeviceRequestHeaders(
                Assert.Single(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderDeviceId)),
                Assert.Single(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderKeyAlg)),
                long.Parse(
                    Assert.Single(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderTimestamp)),
                    System.Globalization.CultureInfo.InvariantCulture),
                Assert.Single(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderNonce)),
                Assert.Single(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderSignature)));

            EdgeDeviceAuthVerifyResult verify = EdgeDeviceAuthSigner.Verify(headers, method, path, body, spki, fixedNowMs);
            Assert.True(verify.IsValid, verify.ErrorCode);
            verifiedMethods.Add($"{method} {path}");

            if (req.Method == HttpMethod.Post)
            {
                storedBody = System.Text.Encoding.UTF8.GetString(body);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(storedBody ?? "{}")
            };
        }));

        using var client = new EdgeSignalBoxClient(
            http,
            popSigner: (m, p, b) => EdgeDeviceAuthSigner.SignEs256(key, m, p, b, fixedNowMs));

        var baseUri = new Uri("https://edge.example.com");
        Assert.True(await client.PostSignalAsync(baseUri, rvId, "offer", pairKey, """{"sdp":"v=0"}""", "ignored_tok"));
        Assert.Equal("""{"sdp":"v=0"}""", await client.FetchSignalAsync(baseUri, rvId, "offer", pairKey, "ignored_tok"));
        Assert.Equal([$"POST /v1/signal/{rvId}", $"GET /v1/signal/{rvId}"], verifiedMethods);
    }
}
