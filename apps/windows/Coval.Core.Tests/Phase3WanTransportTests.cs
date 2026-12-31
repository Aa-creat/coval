using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Doorbell;
using Coval.Core.Transport;
using Coval.Transport.WebRtc;
using Xunit;

namespace Coval.Core.Tests;

public sealed class Phase3WanTransportTests
{
    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(handler(request));
    }

    [Fact]
    public void WanBackoffScheduler_Yields_During_Active_Media_And_Srtt_Spike()
    {
        var sched = new WanBackoffScheduler();
        Assert.Equal(WanBackoffScheduler.NormalChunkBytes, sched.GetCurrentChunkLimitBytes());
        Assert.False(sched.ShouldPauseBulkData(64 * 1024));
        Assert.Equal(256 * 1024, sched.ComputeNextChunkSize(512 * 1024, 64 * 1024));

        sched.SetMediaActive(true);
        Assert.Equal(WanBackoffScheduler.MediaActiveChunkBytes, sched.GetCurrentChunkLimitBytes());
        Assert.Equal(32 * 1024, sched.ComputeNextChunkSize(512 * 1024, 16 * 1024));
        Assert.True(sched.ShouldPauseBulkData(32 * 1024));
        Assert.Equal(0, sched.ComputeNextChunkSize(512 * 1024, 32 * 1024));

        sched.UpdateRtt(srttMs: 70.0, minRttMs: 35.0);
        Assert.True(sched.ShouldPauseBulkData(0));
        Assert.Equal(0, sched.ComputeNextChunkSize(8 * 1024, 0));

        sched.UpdateRtt(srttMs: 45.0, minRttMs: 35.0);
        Assert.False(sched.ShouldPauseBulkData(8 * 1024));
        Assert.Equal(8 * 1024, sched.ComputeNextChunkSize(8 * 1024, 8 * 1024));

        sched.ResetRtt();
        Assert.Equal(0.0, sched.CurrentSrttMs);
        Assert.Equal(0.0, sched.CurrentMinRttMs);
    }

    [Fact]
    public void EdgeSignalBoxClient_EncryptDecrypt_RoundTrip_And_Aad_Check()
    {
        byte[] pairKey = new byte[32];
        for (int i = 0; i < pairKey.Length; i++) pairKey[i] = (byte)(i + 1);

        string rvId = EdgeSignalBoxClient.DeriveRendezvousIdForTime(pairKey, 1_800_000_060L);
        Assert.Equal(64, rvId.Length);

        const string plain = """{"type":"offer","sdp":"v=0","candidates":[]}""";
        string blob = EdgeSignalBoxClient.EncryptSignalBlobB64(pairKey, plain, rvId, "offer");
        string decoded = EdgeSignalBoxClient.DecryptSignalBlobB64(pairKey, blob, rvId, "offer");
        Assert.Equal(plain, decoded);

        Assert.ThrowsAny<CryptographicException>(() =>
            EdgeSignalBoxClient.DecryptSignalBlobB64(pairKey, blob, rvId, "answer"));
        Assert.ThrowsAny<ArgumentException>(() =>
            EdgeSignalBoxClient.EncryptSignalBlobB64(pairKey, plain, rvId, "invalid"));
    }

    [Fact]
    public async Task EdgeSignalBoxClient_Post_And_Fetch_Use_Https_And_Bearer()
    {
        string? storedBody = null;
        string? seenAuth = null;
        using var http = new HttpClient(new StubHandler(req =>
        {
            seenAuth = req.Headers.Authorization?.ToString();
            if (req.Method == HttpMethod.Post)
            {
                storedBody = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"status":"stored","role":"offer"}""")
                };
            }
            if (storedBody is null) return new HttpResponseMessage(HttpStatusCode.NotFound);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(storedBody) };
        }));

        byte[] pairKey = RandomNumberGenerator.GetBytes(32);
        var baseUri = new Uri("https://edge.example.com");
        string rvId = EdgeSignalBoxClient.DeriveRendezvousIdForTime(pairKey, 1_800_000_060L);
        using var client = new EdgeSignalBoxClient(http, ownsHttp: false);

        const string offerJson = """{"type":"offer","sdp":"v=0","candidates":[]}""";
        bool ok = await client.PostSignalAsync(baseUri, rvId, "offer", pairKey, offerJson, "tok_xyz");
        Assert.True(ok);
        Assert.Equal("Bearer tok_xyz", seenAuth);

        string? fetched = await client.FetchSignalAsync(baseUri, rvId, "offer", pairKey, "tok_xyz");
        Assert.Equal(offerJson, fetched);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.PostSignalAsync(new Uri("http://insecure.example.com"), rvId, "offer", pairKey, offerJson));
    }

    [Fact]
    public async Task EdgeDoorbellClient_FetchTurnIceUrlsAsync_Parses_Ice_Servers()
    {
        using var http = new HttpClient(new StubHandler(req =>
        {
            Assert.Equal("/v1/turn-credentials", req.RequestUri?.AbsolutePath);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"iceUrls":["stun:stun.example.com:3478","turn:u:p@turn.example.com:3478"],"ttlSec":3600}""")
            };
        }));
        using var doorbell = new EdgeDoorbellClient(http, ownsHttp: false);
        string[] urls = await doorbell.FetchTurnIceUrlsAsync(new Uri("https://edge.example.com"), "tok_xyz");
        Assert.Equal(2, urls.Length);
        Assert.Equal("stun:stun.example.com:3478", urls[0]);
    }

    [Fact]
    public void RtcPeerSession_Backoff_Returns_False_When_Closed_And_Matches_State_Constants()
    {
        Assert.Equal(2, RtcPeerState.Connected);
        Assert.Equal(4, RtcPeerState.Failed);
        Assert.Equal(5, RtcPeerState.Closed);
        using var session = new RtcPeerSession("peer-a", "sess-a");
        Assert.False(session.IsControlOpen);
        Assert.False(session.TrySendControlWithBackoff("hello"u8, new WanBackoffScheduler()));
    }

    [Fact]
    public void RtcPeerSession_CopyNativeMessagePayload_Decodes_Binary_And_Utf8_Text_Frames()
    {
        byte[] bin = [0x01, 0x02, 0xFF, 0x10];
        nint binPtr = Marshal.AllocHGlobal(bin.Length);
        try
        {
            Marshal.Copy(bin, 0, binPtr, bin.Length);
            byte[]? decodedBin = RtcPeerSession.CopyNativeMessagePayload(binPtr, bin.Length);
            Assert.NotNull(decodedBin);
            Assert.Equal(bin, decodedBin);
        }
        finally
        {
            Marshal.FreeHGlobal(binPtr);
        }

        const string json = """{"v":5,"type":"ping","text":"你好世界"}""";
        byte[] expectedUtf8 = Encoding.UTF8.GetBytes(json);
        nint textPtr = Marshal.StringToCoTaskMemUTF8(json);
        try
        {
            byte[]? decodedText = RtcPeerSession.CopyNativeMessagePayload(textPtr, -1);
            Assert.NotNull(decodedText);
            Assert.Equal(expectedUtf8, decodedText);

            byte[]? decodedNegLen = RtcPeerSession.CopyNativeMessagePayload(textPtr, -(expectedUtf8.Length + 1));
            Assert.NotNull(decodedNegLen);
            Assert.Equal(expectedUtf8, decodedNegLen);
        }
        finally
        {
            Marshal.FreeCoTaskMem(textPtr);
        }

        Assert.Null(RtcPeerSession.CopyNativeMessagePayload(0, 10));
        Assert.Null(RtcPeerSession.CopyNativeMessagePayload(1, 0));
        Assert.Null(RtcPeerSession.CopyNativeMessagePayload(1, int.MinValue));
        Assert.Null(RtcPeerSession.CopyNativeMessagePayload(1, RtcPeerSession.MaxNativeMessageBytes + 1));
    }
}
