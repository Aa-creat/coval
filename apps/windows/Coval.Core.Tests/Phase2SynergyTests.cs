using System.Text.Json;
using Coval.Core.Protocol;
using Coval.Core.Vfs;
using Xunit;

namespace Coval.Core.Tests;

public sealed class Phase2SynergyTests
{
    [Fact]
    public void ClipboardGuard_BlocksSensitiveAndPemPrivateKeys()
    {
        Assert.True(ClipboardGuard.ShouldBlockSensitive("anything", platformMarkedSensitive: true));
        Assert.True(ClipboardGuard.ShouldBlockSensitive("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----", false));
        Assert.False(ClipboardGuard.ShouldBlockSensitive("Hello Coval Phase 2", false));
        Assert.Equal(64, ClipboardGuard.ComputeSha256Hex("hello").Length);
    }

    [Fact]
    public void Phase2Payloads_RoundtripSourceGeneratedJson()
    {
        var clip = new ClipboardPushPayload("hello", ClipboardGuard.ComputeSha256Hex("hello"), "MyPC", false);
        string clipJson = JsonSerializer.Serialize(clip, Phase2JsonContext.Default.ClipboardPushPayload);
        ClipboardPushPayload? clipBack = JsonSerializer.Deserialize(clipJson, Phase2JsonContext.Default.ClipboardPushPayload);
        Assert.Equal(clip, clipBack);

        var vfs = new VfsListResultPayload("/Download", true, null,
        [
            new VfsEntryDto("photo.jpg", "/Download/photo.jpg", false, 4096, 1735000000000)
        ], NextCursor: 1024, HasMore: true);
        string vfsJson = JsonSerializer.Serialize(vfs, Phase2JsonContext.Default.VfsListResultPayload);
        VfsListResultPayload? vfsBack = JsonSerializer.Deserialize(vfsJson, Phase2JsonContext.Default.VfsListResultPayload);
        Assert.NotNull(vfsBack);
        Assert.Single(vfsBack!.Entries);
        Assert.Equal("/Download/photo.jpg", vfsBack.Entries[0].PosixPath);
        Assert.Equal(1024, vfsBack.NextCursor);
        Assert.True(vfsBack.HasMore);

        var stat = new VfsStatResultPayload("/Download/archive.zip", true, true, false, 12345678, 1735000000000);
        string statJson = JsonSerializer.Serialize(stat, Phase2JsonContext.Default.VfsStatResultPayload);
        VfsStatResultPayload? statBack = JsonSerializer.Deserialize(statJson, Phase2JsonContext.Default.VfsStatResultPayload);
        Assert.Equal(stat, statBack);
    }

    [Fact]
    public void NormalizeSafePosixPath_PreventsTraversal()
    {
        Assert.Equal("/", ClipboardGuard.NormalizeSafePosixPath("/../../etc/passwd/../../.."));
        Assert.Equal("/Download/sub", ClipboardGuard.NormalizeSafePosixPath("\\Download\\a\\..\\sub\\"));
    }

    [Fact]
    public void FileIdentityCodec_SanitizesNtfsAndPreservesPosixPath()
    {
        string deviceId = new('c', 64);
        string posix = "/Pictures/2026:12*test?.jpg";
        byte[] encoded = FileIdentityCodec.Encode(deviceId, posix);
        (string outDev, string outPosix) = FileIdentityCodec.Decode(encoded);
        Assert.Equal(deviceId, outDev);
        Assert.Equal(posix, outPosix);
        Assert.Equal("2026_12_test_.jpg", FileIdentityCodec.SanitizeNtfsDisplayName("2026:12*test?.jpg"));
    }

    [Fact]
    public void CvdtProtocol_SessionCredentialsAreSymmetricAndValidateInRegistry()
    {
        byte[] fpA = new byte[32]; fpA[0] = 0xAA;
        byte[] fpB = new byte[32]; fpB[0] = 0x11;
        CvdtSessionCredentials c1 = CvdtProtocol.DeriveSessionCredentials(fpA, fpB, "bootA:bootB");
        CvdtSessionCredentials c2 = CvdtProtocol.DeriveSessionCredentials(fpB, fpA, "bootA:bootB");
        Assert.Equal(c1.SessionId16, c2.SessionId16);
        Assert.Equal(c1.PoolToken32, c2.PoolToken32);

        var reg = new CvdtSessionRegistry();
        reg.Register("peer-1", "10.0.0.2", 47820, c1);
        Assert.Equal(CvdtHandshakeStatus.Ok, reg.ValidateHandshake("peer-1", CvdtProtocol.ProtoVersion, c2.SessionId16, c2.PoolToken32));
        Assert.Equal(CvdtHandshakeStatus.ErrStaleSession, reg.ValidateHandshake("peer-1", CvdtProtocol.ProtoVersion, new byte[16], c2.PoolToken32));
        Assert.Equal(CvdtHandshakeStatus.ErrVer, reg.ValidateHandshake("peer-1", 99, c2.SessionId16, c2.PoolToken32));
    }
}
