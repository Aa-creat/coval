using System.Net;
using System.Security.Cryptography;
using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeDoorbellClientTests
{
    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(handler(request));
    }

    [Fact]
    public async Task EdgeDoorbellClient_RequiresHttps_AndSendsBearerAndWakePayload()
    {
        string? seenAuth = null;
        string? seenPath = null;
        using var http = new HttpClient(new StubHandler(req =>
        {
            seenPath = req.RequestUri?.AbsolutePath;
            seenAuth = req.Headers.Authorization?.ToString();
            if (seenPath == "/v1/ticket/issue")
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"wakeTicket":"tok_abc","expMs":9999999999999}""")
                };
            }
            if (seenPath == "/v1/wake")
            {
                var r = new HttpResponseMessage((HttpStatusCode)429);
                r.Headers.TryAddWithoutValidation("Retry-After", "900");
                return r;
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"ok":true}""") };
        }));

        var client = new EdgeDoorbellClient(http);
        await Assert.ThrowsAsync<ArgumentException>(() => client.CheckHealthAsync(new Uri("http://insecure.example.com")));

        var baseUri = new Uri("https://edge.example.com");
        Assert.True(await client.CheckHealthAsync(baseUri));

        string targetId = new('a', 64);
        string callerHash = new('b', 64);
        EdgeTicketIssueResponse? issued = await client.IssueWakeTicketAsync(
            baseUri,
            "secret_token_123",
            new EdgeTicketIssueRequest("fcm_tok", targetId, callerHash));
        Assert.NotNull(issued);
        Assert.Equal("tok_abc", issued!.WakeTicket);
        Assert.Equal("Bearer secret_token_123", seenAuth);

        byte[] pairKey = RandomNumberGenerator.GetBytes(32);
        EdgeWakeResult wakeRes = await client.SendWakeAsync(baseUri, targetId, callerHash, "tok_abc", pairKey, "wake");
        Assert.Equal(429, wakeRes.StatusCode);
        Assert.False(wakeRes.Accepted);
        Assert.Equal(900, wakeRes.RetryAfterSec);
    }

    [Fact]
    public async Task EdgeDoorbellClient_RejectsWake_WhenFcmDispatchedIsFalse()
    {
        int call = 0;
        using var http = new HttpClient(new StubHandler(_ =>
        {
            call++;
            if (call == 1)
            {
                return new HttpResponseMessage(HttpStatusCode.Accepted)
                {
                    Content = new StringContent("""{"status":"accepted","fcmDispatched":false,"cooldownSec":900}""")
                };
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"status":"dispatched","fcmDispatched":true,"cooldownSec":900}""")
            };
        }));

        var client = new EdgeDoorbellClient(http);
        var baseUri = new Uri("https://edge.example.com");
        string targetId = new('a', 64);
        string callerHash = new('b', 64);
        byte[] pairKey = RandomNumberGenerator.GetBytes(32);

        EdgeWakeResult noopRes = await client.SendWakeAsync(baseUri, targetId, callerHash, "tok_1", pairKey, "wake");
        Assert.Equal(202, noopRes.StatusCode);
        Assert.False(noopRes.Accepted);

        EdgeWakeResult okRes = await client.SendWakeAsync(baseUri, targetId, callerHash, "tok_2", pairKey, "wake");
        Assert.Equal(200, okRes.StatusCode);
        Assert.True(okRes.Accepted);
    }

    [Fact]
    public async Task EdgeDoorbellClient_CachesTurnIceUrls_WithinTtl()
    {
        EdgeDoorbellClient.ClearTurnCache();
        int turnCalls = 0;
        using var http = new HttpClient(new StubHandler(_ =>
        {
            turnCalls++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"iceUrls":["turn:edge.example.com:3478?transport=udp"],"ttlSec":3600}""")
            };
        }));

        var client = new EdgeDoorbellClient(http);
        var baseUri = new Uri("https://edge-cache.example.com");
        string[] first = await client.FetchTurnIceUrlsAsync(baseUri, "tok-a");
        string[] second = await client.FetchTurnIceUrlsAsync(baseUri, "tok-a");

        Assert.Single(first);
        Assert.Equal(first, second);
        Assert.Equal(1, turnCalls);
        EdgeDoorbellClient.ClearTurnCache();
    }

    [Fact]
    public async Task EdgeDoorbellClient_SkipsTurnCache_WhenTtlWithinSafetyMargin()
    {
        EdgeDoorbellClient.ClearTurnCache();
        Assert.Equal(0, EdgeDoorbellClient.ComputeTurnCacheTtlSec(60));
        Assert.Equal(0, EdgeDoorbellClient.ComputeTurnCacheTtlSec(600));
        Assert.Equal(50, EdgeDoorbellClient.ComputeTurnCacheTtlSec(650));
        Assert.Equal(3000, EdgeDoorbellClient.ComputeTurnCacheTtlSec(86400));

        int turnCalls = 0;
        using var http = new HttpClient(new StubHandler(_ =>
        {
            turnCalls++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"iceUrls":["turn:short.example.com:3478"],"ttlSec":60}""")
            };
        }));

        var client = new EdgeDoorbellClient(http);
        var baseUri = new Uri("https://edge-short-ttl.example.com");
        _ = await client.FetchTurnIceUrlsAsync(baseUri, "tok-short");
        _ = await client.FetchTurnIceUrlsAsync(baseUri, "tok-short");

        Assert.Equal(2, turnCalls);
        EdgeDoorbellClient.ClearTurnCache();
    }

    [Fact]
    public async Task EdgeDoorbellClient_SignsRequestsWithDevicePop_WhenPopSignerConfigured()
    {
        EdgeDoorbellClient.ClearTurnCache();
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        string expectedDeviceId = EdgeEnrollmentCodec.ComputeDeviceIdFromSpki(spki);
        long fixedNowMs = 1_735_600_000_000L;

        var verifiedPaths = new List<string>();
        using var http = new HttpClient(new StubHandler(req =>
        {
            Assert.Null(req.Headers.Authorization);
            string method = req.Method.Method;
            string path = req.RequestUri!.AbsolutePath;
            byte[] body = req.Content is null ? [] : req.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();

            string deviceId = Assert.Single(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderDeviceId));
            string alg = Assert.Single(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderKeyAlg));
            long ts = long.Parse(
                Assert.Single(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderTimestamp)),
                System.Globalization.CultureInfo.InvariantCulture);
            string nonce = Assert.Single(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderNonce));
            string sig = Assert.Single(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderSignature));

            Assert.Equal(expectedDeviceId, deviceId);
            var headers = new EdgeDeviceRequestHeaders(deviceId, alg, ts, nonce, sig);
            EdgeDeviceAuthVerifyResult verify = EdgeDeviceAuthSigner.Verify(
                headers, method, path, body, spki, fixedNowMs);
            Assert.True(verify.IsValid, verify.ErrorCode);
            verifiedPaths.Add(path);

            return path switch
            {
                "/v1/turn-credentials" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"iceUrls":["turns:edge.example.com:5349"],"ttlSec":3600}""")
                },
                "/v1/ticket/issue" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"wakeTicket":"pop_tok","expMs":9999999999999}""")
                },
                "/v1/wake" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"status":"dispatched","fcmDispatched":true}""")
                },
                _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"ok":true}""") }
            };
        }));

        var client = new EdgeDoorbellClient(
            http,
            popSigner: (method, path, body) => EdgeDeviceAuthSigner.SignEs256(key, method, path, body, fixedNowMs));

        var baseUri = new Uri("https://edge-pop.example.com");
        Assert.True(await client.CheckHealthAsync(baseUri, bearerToken: "ignored_bearer"));

        string[] urls = await client.FetchTurnIceUrlsAsync(baseUri);
        Assert.Single(urls);

        string targetId = new('a', 64);
        string callerHash = new('b', 64);
        EdgeTicketIssueResponse? issued = await client.IssueWakeTicketAsync(
            baseUri,
            issueBearerToken: null,
            new EdgeTicketIssueRequest("fcm_tok", targetId, callerHash));
        Assert.NotNull(issued);
        Assert.Equal("pop_tok", issued!.WakeTicket);

        byte[] pairKey = RandomNumberGenerator.GetBytes(32);
        EdgeWakeResult wakeRes = await client.SendWakeAsync(baseUri, targetId, callerHash, "pop_tok", pairKey, "wake");
        Assert.True(wakeRes.Accepted);

        Assert.Equal(["/health", "/v1/turn-credentials", "/v1/ticket/issue", "/v1/wake"], verifiedPaths);
        EdgeDoorbellClient.ClearTurnCache();
    }

    [Fact]
    public async Task EdgeDoorbellClient_IsolatesTurnCache_AcrossPopIdentitiesAndInstances()
    {
        EdgeDoorbellClient.ClearTurnCache();
        using ECDsa keyA = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa keyB = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        long fixedNowMs = 1_735_600_000_000L;
        int calls = 0;

        using var http = new HttpClient(new StubHandler(_ =>
        {
            int n = ++calls;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($$"""{"iceUrls":["turns:turn-{{n}}.example.com:5349"],"ttlSec":3600}""")
            };
        }));

        var baseUri = new Uri("https://edge-pop-iso.example.com");
        var clientA = new EdgeDoorbellClient(http, popSigner: (m, p, b) => EdgeDeviceAuthSigner.SignEs256(keyA, m, p, b, fixedNowMs));
        var clientB = new EdgeDoorbellClient(http, popSigner: (m, p, b) => EdgeDeviceAuthSigner.SignEs256(keyB, m, p, b, fixedNowMs));

        // Distinct instances without explicit popCacheIdentity must not collide
        string[] a1 = await clientA.FetchTurnIceUrlsAsync(baseUri);
        string[] b1 = await clientB.FetchTurnIceUrlsAsync(baseUri);
        Assert.NotEqual(a1[0], b1[0]);
        Assert.Equal(2, calls);

        // Explicit popCacheIdentity isolates different devices and shares same device identity
        var dev1First = new EdgeDoorbellClient(
            http,
            popSigner: (m, p, b) => EdgeDeviceAuthSigner.SignEs256(keyA, m, p, b, fixedNowMs),
            popCacheIdentity: "dev-1");
        var dev1Second = new EdgeDoorbellClient(
            http,
            popSigner: (m, p, b) => EdgeDeviceAuthSigner.SignEs256(keyA, m, p, b, fixedNowMs),
            popCacheIdentity: "dev-1");
        var dev2 = new EdgeDoorbellClient(
            http,
            popSigner: (m, p, b) => EdgeDeviceAuthSigner.SignEs256(keyB, m, p, b, fixedNowMs),
            popCacheIdentity: "dev-2");

        string[] d1a = await dev1First.FetchTurnIceUrlsAsync(baseUri);
        string[] d1b = await dev1Second.FetchTurnIceUrlsAsync(baseUri);
        string[] d2 = await dev2.FetchTurnIceUrlsAsync(baseUri);
        Assert.Equal(d1a[0], d1b[0]);
        Assert.NotEqual(d1a[0], d2[0]);
        Assert.Equal(4, calls);
        EdgeDoorbellClient.ClearTurnCache();
    }
}
