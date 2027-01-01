using System.Net;
using System.Net.WebSockets;
using System.Text;
using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeSignalBoxWebSocketTests
{
    private static readonly byte[] PairKey = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    private static readonly string RvId = EdgeSignalBoxClient.DeriveRendezvousIdForTime(PairKey, 1_700_000_000);
    private static readonly string PrevRvId = EdgeSignalBoxClient.DeriveRendezvousIdForTime(PairKey, 1_700_000_000 - 60);
    private static readonly Uri BaseUri = new("https://edge.coval.example");

    [Fact]
    public void BuildSignalWebSocketUri_ConvertsHttpsToWssWithRoleQuery()
    {
        Uri wsUri = EdgeSignalBoxWebSocketSubscriber.BuildSignalWebSocketUri(BaseUri, RvId, "answer");
        Assert.Equal("wss", wsUri.Scheme);
        Assert.Equal($"/v1/signal/{RvId}", wsUri.AbsolutePath);
        Assert.Equal("?role=answer", wsUri.Query);
    }

    [Fact]
    public void BuildSignalWebSocketUri_RejectsNonHttpsOrInvalidRole()
    {
        Assert.Throws<ArgumentException>(() =>
            EdgeSignalBoxWebSocketSubscriber.BuildSignalWebSocketUri(new Uri("http://edge.coval.example"), RvId, "offer"));
        Assert.Throws<ArgumentException>(() =>
            EdgeSignalBoxWebSocketSubscriber.BuildSignalWebSocketUri(BaseUri, RvId, "invalid"));
    }

    [Fact]
    public void BuildAuthHeaders_PrefersPopSignerOverBearerAndSignsPathWithoutQuery()
    {
        Uri wsUri = EdgeSignalBoxWebSocketSubscriber.BuildSignalWebSocketUri(BaseUri, RvId, "offer");
        string? signedPath = null;
        IReadOnlyDictionary<string, string> headers = EdgeSignalBoxWebSocketSubscriber.BuildAuthHeaders(
            wsUri,
            bearerToken: "legacy-token",
            popSigner: (method, path, body) =>
            {
                Assert.Equal("GET", method);
                Assert.Empty(body);
                signedPath = path;
                return new EdgeDeviceRequestHeaders("dev-1", "ES256", 1_700_000_000_000L, "aa11", "sig-b64");
            });

        Assert.Equal($"/v1/signal/{RvId}", signedPath);
        Assert.Equal("dev-1", headers[EdgeDeviceRequestHeaders.HeaderDeviceId]);
        Assert.Equal("ES256", headers[EdgeDeviceRequestHeaders.HeaderKeyAlg]);
        Assert.False(headers.ContainsKey("Authorization"));

        IReadOnlyDictionary<string, string> bearerHeaders = EdgeSignalBoxWebSocketSubscriber.BuildAuthHeaders(
            wsUri,
            bearerToken: "  secret-tok  ",
            popSigner: null);
        Assert.Equal("Bearer secret-tok", bearerHeaders["Authorization"]);
    }

    [Fact]
    public async Task ReadSingleTextMessageAsync_ReassemblesFragmentedTextFrames()
    {
        using var ws = new FakeWebSocket(
            (Encoding.UTF8.GetBytes("{\"role\":\"answer\","), WebSocketMessageType.Text, false),
            (Encoding.UTF8.GetBytes("\"blob\":\"abc\"}"), WebSocketMessageType.Text, true));

        string? text = await EdgeSignalBoxWebSocketSubscriber.ReadSingleTextMessageAsync(ws, TestContext.Current.CancellationToken);
        Assert.Equal("{\"role\":\"answer\",\"blob\":\"abc\"}", text);
    }

    [Fact]
    public async Task ReadSingleTextMessageAsync_ReturnsNullOnCloseOrOversizedFrame()
    {
        using var closeWs = new FakeWebSocket((Array.Empty<byte>(), WebSocketMessageType.Close, true));
        Assert.Null(await EdgeSignalBoxWebSocketSubscriber.ReadSingleTextMessageAsync(closeWs, TestContext.Current.CancellationToken));

        byte[] huge = new byte[EdgeSignalBoxWebSocketSubscriber.MaxSignalFrameBytes + 128];
        Array.Fill(huge, (byte)'a');
        using var bigWs = new FakeWebSocket((huge, WebSocketMessageType.Text, true));
        Assert.Null(await EdgeSignalBoxWebSocketSubscriber.ReadSingleTextMessageAsync(bigWs, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task WaitForSignalAsync_ReturnsWebSocketPushImmediatelyWithoutHttpFallback()
    {
        string expectedJson = "{\"type\":\"answer\",\"sdp\":\"v=0\"}";
        string blob = EdgeSignalBoxClient.EncryptSignalBlobB64(PairKey, expectedJson, RvId, "answer");
        string wsFrame = $"{{\"role\":\"answer\",\"blob\":\"{blob}\"}}";

        int httpCalls = 0;
        using var http = new HttpClient(new StubHandler(_ =>
        {
            httpCalls++;
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }));
        using var client = new EdgeSignalBoxClient(http, ownsHttp: false);

        string? result = await client.WaitForSignalAsync(
            BaseUri,
            RvId,
            "answer",
            PairKey,
            TimeSpan.FromSeconds(5),
            wsRawReceiver: (_, _, _) => Task.FromResult<string?>(wsFrame),
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(expectedJson, result);
        Assert.Equal(0, httpCalls);
    }

    [Fact]
    public async Task WaitForSignalAsync_FallsBackToHttpWhenWebSocketFails()
    {
        string expectedJson = "{\"type\":\"answer\",\"sdp\":\"v=0-http\"}";
        string blob = EdgeSignalBoxClient.EncryptSignalBlobB64(PairKey, expectedJson, RvId, "answer");
        string httpPayload = $"{{\"role\":\"answer\",\"blob\":\"{blob}\"}}";

        int httpCalls = 0;
        using var http = new HttpClient(new StubHandler(req =>
        {
            httpCalls++;
            if (req.RequestUri!.AbsolutePath.EndsWith(RvId, StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(httpPayload, Encoding.UTF8, "application/json")
                };
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }));
        using var client = new EdgeSignalBoxClient(http, ownsHttp: false);

        string? result = await client.WaitForSignalAsync(
            BaseUri,
            RvId,
            "answer",
            PairKey,
            TimeSpan.FromSeconds(3),
            fallbackRendezvousId: PrevRvId,
            wsRawReceiver: (_, _, _) => throw new WebSocketException("upgrade rejected"),
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(expectedJson, result);
        Assert.True(httpCalls >= 2);
    }

    [Fact]
    public async Task WaitForSignalAsync_ContinuesHttpPollingAfterEarlyCleanWebSocketClose()
    {
        string expectedJson = "{\"type\":\"answer\",\"sdp\":\"v=0-after-clean-close\"}";
        string blob = EdgeSignalBoxClient.EncryptSignalBlobB64(PairKey, expectedJson, RvId, "answer");
        string httpPayload = $"{{\"role\":\"answer\",\"blob\":\"{blob}\"}}";

        int primaryPolls = 0;
        using var http = new HttpClient(new StubHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath.EndsWith(RvId, StringComparison.Ordinal))
            {
                primaryPolls++;
                if (primaryPolls >= 2)
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(httpPayload, Encoding.UTF8, "application/json")
                    };
                }
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }));
        using var client = new EdgeSignalBoxClient(http, ownsHttp: false);

        string? result = await client.WaitForSignalAsync(
            BaseUri,
            RvId,
            "answer",
            PairKey,
            TimeSpan.FromSeconds(4),
            wsRawReceiver: (_, _, _) => Task.FromResult<string?>(null),
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(expectedJson, result);
        Assert.True(primaryPolls >= 2);
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(handler(request));
    }

    private sealed class FakeWebSocket(params (byte[] Payload, WebSocketMessageType Type, bool EndOfMessage)[] frames) : WebSocket
    {
        private int _index;
        private int _offset;
        public override WebSocketCloseStatus? CloseStatus => null;
        public override string? CloseStatusDescription => null;
        public override WebSocketState State => WebSocketState.Open;
        public override string? SubProtocol => null;
        public override void Abort() { }
        public override Task CloseAsync(WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken) => Task.CompletedTask;
        public override Task CloseOutputAsync(WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken) => Task.CompletedTask;
        public override void Dispose() { }
        public override Task SendAsync(ArraySegment<byte> buffer, WebSocketMessageType messageType, bool endOfMessage, CancellationToken cancellationToken) => Task.CompletedTask;

        public override Task<WebSocketReceiveResult> ReceiveAsync(ArraySegment<byte> buffer, CancellationToken cancellationToken)
        {
            if (_index >= frames.Length)
            {
                return Task.FromResult(new WebSocketReceiveResult(0, WebSocketMessageType.Close, true, WebSocketCloseStatus.NormalClosure, "eof"));
            }
            (byte[] payload, WebSocketMessageType type, bool eom) = frames[_index];
            int remaining = payload.Length - _offset;
            int toCopy = Math.Min(remaining, buffer.Count);
            if (toCopy > 0)
            {
                Array.Copy(payload, _offset, buffer.Array!, buffer.Offset, toCopy);
                _offset += toCopy;
            }
            bool frameDone = _offset >= payload.Length;
            if (frameDone)
            {
                _index++;
                _offset = 0;
            }
            return Task.FromResult(new WebSocketReceiveResult(toCopy, type, frameDone && eom));
        }
    }
}
