using System.Text.Json;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Core.Transport;
using Coval.Core.Vfs;
using Xunit;

namespace Coval.Core.Tests;

public sealed class Phase1CoreTests
{
    [Fact]
    public void DeviceIdentity_GeneratesValidP256AndTrustStoreHonorsRevocation()
    {
        using var identity = DeviceIdentity.Generate("coval-test");
        Assert.Equal(64, identity.DeviceId.Length);
        Assert.Equal(identity.DeviceId, identity.DeviceId.ToLowerInvariant());
        Assert.Equal(identity.DeviceId, DeviceIdentity.ComputeDeviceId(identity.Certificate));

        var store = new TrustStore();
        Assert.False(store.IsTrusted(identity.DeviceId));

        store.Trust(identity.DeviceId, "Pixel Test", 1000);
        Assert.True(store.IsTrusted(identity.DeviceId));

        store.Revoke(identity.DeviceId);
        Assert.False(store.IsTrusted(identity.DeviceId));
        Assert.True(store.IsRevoked(identity.DeviceId));
        Assert.Throws<InvalidOperationException>(() => store.Trust(identity.DeviceId, "Pixel Test", 2000));
    }

    [Fact]
    public async Task ControlFrameCodec_RoundTripsEnvelopeAsync()
    {
        using JsonDocument payloadDoc = JsonDocument.Parse("{\"protocolVersion\":5,\"bootId\":\"boot-1\"}");
        var envelope = new ControlEnvelope(
            V: 5,
            Id: "msg-001",
            ReplyTo: null,
            MonoMs: 123456,
            Type: "hello",
            Payload: payloadDoc.RootElement.Clone());

        using var ms = new MemoryStream();
        await ControlFrameCodec.WriteFrameAsync(ms, envelope);
        ms.Position = 0;

        ControlEnvelope? decoded = await ControlFrameCodec.ReadFrameAsync(ms);
        Assert.NotNull(decoded);
        Assert.Equal(5, decoded.V);
        Assert.Equal("msg-001", decoded.Id);
        Assert.Equal("hello", decoded.Type);
        Assert.Equal(5, decoded.Payload.GetProperty("protocolVersion").GetInt32());
    }

    [Fact]
    public void PriorityChunkScheduler_HighPriorityPreemptsBulk()
    {
        var scheduler = new PriorityChunkScheduler();
        byte[] bulkPayload = new byte[16];
        byte[] highPayload = new byte[8];

        scheduler.Enqueue(new DataChunkHeader(1, 0, ChunkPriority.Bulk, ChunkFlags.None, 16), bulkPayload);
        scheduler.Enqueue(new DataChunkHeader(2, 0, ChunkPriority.Normal, ChunkFlags.None, 16), bulkPayload);
        scheduler.Enqueue(new DataChunkHeader(3, 0, ChunkPriority.High, ChunkFlags.Fin, 8), highPayload);

        Assert.True(scheduler.TryDequeue(out QueuedChunk? first));
        Assert.Equal(3u, first!.Header.StreamId);

        Assert.True(scheduler.TryDequeue(out QueuedChunk? second));
        Assert.Equal(2u, second!.Header.StreamId);

        Assert.True(scheduler.TryDequeue(out QueuedChunk? third));
        Assert.Equal(1u, third!.Header.StreamId);
    }

    [Fact]
    public void ReconnectStateMachine_FollowsBackoffAndIdleWatchdog()
    {
        var sm = new ReconnectStateMachine();
        Assert.Equal(LinkState.Disconnected, sm.State);

        sm.StartConnecting(1000);
        Assert.Equal(LinkState.Connecting, sm.State);

        Assert.Equal(2_000, sm.ScheduleBackoff(1000));
        Assert.Equal(5_000, sm.ScheduleBackoff(3000));
        Assert.Equal(15_000, sm.ScheduleBackoff(8000));
        Assert.False(sm.ShouldRetryNow(22_999));
        Assert.True(sm.ShouldRetryNow(23_000));

        sm.InterruptBackoff(10_000);
        Assert.True(sm.ShouldRetryNow(10_000));

        sm.MarkConnected(10_000);
        Assert.False(sm.IsIdleTimedOut(79_999));
        Assert.True(sm.IsIdleTimedOut(80_000));
    }

    [Fact]
    public void CvdtSessionRegistry_RejectsUntrustedPeerAndClearsOnUnregister()
    {
        byte[] fpLocal = new byte[32]; fpLocal[0] = 0x22;
        byte[] fpRemote = new byte[32]; fpRemote[0] = 0x33;
        CvdtSessionCredentials creds = CvdtProtocol.DeriveSessionCredentials(fpLocal, fpRemote, "boot1:boot2");

        var registry = new CvdtSessionRegistry();
        Assert.Equal(
            CvdtHandshakeStatus.ErrStaleSession,
            registry.ValidateHandshake("untrusted-peer", CvdtProtocol.ProtoVersion, creds.SessionId16, creds.PoolToken32));

        registry.Register("trusted-peer", "192.168.1.20", 47820, creds);
        Assert.Equal(
            CvdtHandshakeStatus.Ok,
            registry.ValidateHandshake("trusted-peer", CvdtProtocol.ProtoVersion, creds.SessionId16, creds.PoolToken32));

        registry.Unregister("trusted-peer");
        Assert.Equal(
            CvdtHandshakeStatus.ErrStaleSession,
            registry.ValidateHandshake("trusted-peer", CvdtProtocol.ProtoVersion, creds.SessionId16, creds.PoolToken32));
    }
}
