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
        ]);
        string vfsJson = JsonSerializer.Serialize(vfs, Phase2JsonContext.Default.VfsListResultPayload);
        VfsListResultPayload? vfsBack = JsonSerializer.Deserialize(vfsJson, Phase2JsonContext.Default.VfsListResultPayload);
        Assert.NotNull(vfsBack);
        Assert.Single(vfsBack!.Entries);
        Assert.Equal("/Download/photo.jpg", vfsBack.Entries[0].PosixPath);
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
}
