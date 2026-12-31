using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Xunit;

namespace Coval.Core.Tests;

public sealed class ProtocolManifestAndVersionTests
{
    [Fact]
    public void CreateLocalManifest_AdvertisesRealTier1Capabilities()
    {
        using DeviceIdentity id = DeviceIdentity.Generate("test-win");
        var manager = new PeerSessionManager(id, new TrustStore(), "test-win");
        CapabilityManifest manifest = manager.CreateLocalManifest();

        Assert.True(manifest.Features.CloudFilesVfs);
        Assert.True(manifest.Features.Thumbnails);
        Assert.True(manifest.Features.ClipboardAutoPush);
        Assert.True(manifest.Features.NotificationsInlineReply);
        Assert.True(manifest.Features.SctpScreenCast);
        Assert.True(manifest.Features.VirtualWebcam);
        Assert.False(manifest.Features.Tier2MultiWindow);
    }

    [Fact]
    public void ValidateHelloAckVersion_AcceptsNegotiatedV5_AndRejectsMismatch()
    {
        using DeviceIdentity id = DeviceIdentity.Generate("test-peer");
        var manager = new PeerSessionManager(id, new TrustStore(), "test-peer");
        CapabilityManifest manifest = manager.CreateLocalManifest();

        var validAck = new HelloAckPayload(5, 5, 5, id.DeviceId, "boot-1234", 1, 100, manifest);
        PeerSessionManager.ValidateHelloAckVersion(validAck);

        var mismatchedEffective = new HelloAckPayload(5, 5, 4, id.DeviceId, "boot-1234", 1, 100, manifest);
        Assert.Throws<InvalidOperationException>(() => PeerSessionManager.ValidateHelloAckVersion(mismatchedEffective));

        var incompatibleRemote = new HelloAckPayload(4, 4, 4, id.DeviceId, "boot-1234", 1, 100, manifest);
        Assert.Throws<InvalidOperationException>(() => PeerSessionManager.ValidateHelloAckVersion(incompatibleRemote));
    }

    [Fact]
    public void CreateEnvelope_AlwaysProducesIdOfAtLeast8Characters()
    {
        using DeviceIdentity id = DeviceIdentity.Generate("test-win");
        var manager = new PeerSessionManager(id, new TrustStore(), "test-win");
        ControlEnvelope env = manager.CreateEnvelope(
            "error",
            new ErrorPayload("ERR_TEST", "ok"),
            CovalJsonContext.Default.ErrorPayload,
            1000L);

        Assert.True(env.Id.Length >= 8, $"Expected envelope id >= 8 chars, got '{env.Id}'");
    }
}
