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

    [Fact]
    public void WinFspHandleTable_IsolatesHandlesDefersDeleteUntilLastCloseAndUpdatesRenameAtomically()
    {
        var table = new WinFspHandleTable();
        IntPtr h1 = table.Open("\\Download\\a.txt", "/Download/a.txt", isDirectory: false, sizeBytes: 100, modifiedMs: 1000);
        IntPtr h2 = table.Open("\\Download\\a.txt", "/Download/a.txt", isDirectory: false, sizeBytes: 100, modifiedMs: 1000);
        Assert.NotEqual(h1, h2);

        Assert.True(table.TryRename(h1, "\\Download\\b.txt", "/Download/b.txt", out string oldWin, out string oldPosix));
        Assert.Equal("\\Download\\a.txt", oldWin);
        Assert.Equal("/Download/a.txt", oldPosix);
        Assert.True(table.TryGetSnapshot(h2, out WinFspPathSnapshot snap2));
        Assert.Equal("/Download/b.txt", snap2.PosixPath);

        Assert.True(table.TrySetDelete(h1, deleteFile: true));
        Assert.True(table.TryCleanup(h1, cleanupDeleteFlag: true, out WinFspCleanupAction c1));
        Assert.False(c1.ShouldDelete);
        Assert.True(table.TryClose(h1, out WinFspCloseAction cl1));
        Assert.False(cl1.LastHandleClosed);
        Assert.False(cl1.ShouldDelete);

        Assert.True(table.TryCleanup(h2, cleanupDeleteFlag: false, out WinFspCleanupAction c2));
        Assert.False(c2.ShouldDelete);
        Assert.True(table.TryClose(h2, out WinFspCloseAction cl2));
        Assert.True(cl2.LastHandleClosed);
        Assert.True(cl2.ShouldDelete);
        Assert.Equal("/Download/b.txt", cl2.PosixPath);
    }

    [Fact]
    public void WinFspHandleTable_FlushesOnlyWhenWritten()
    {
        var table = new WinFspHandleTable();
        IntPtr reader = table.Open("\\Download\\r.bin", "/Download/r.bin", false, 512, 2000);
        Assert.False(table.TryConsumeFlush(reader, out _));
        Assert.True(table.TryCleanup(reader, cleanupDeleteFlag: false, out WinFspCleanupAction cRead));
        Assert.False(cRead.ShouldFlush);

        Assert.True(table.TryRecordWrite(reader, 1024, 3000, out WinFspPathSnapshot updated));
        Assert.Equal(1024, updated.SizeBytes);
        Assert.True(table.TryCleanup(reader, cleanupDeleteFlag: false, out WinFspCleanupAction cWrite));
        Assert.True(cWrite.ShouldFlush);
        Assert.True(table.TryClose(reader, out WinFspCloseAction cl));
        Assert.True(cl.LastHandleClosed);
        Assert.False(cl.ShouldFlush);
    }

    [Fact]
    public void WinFspHandleTable_KeepsFirstHandleResolvableWhileFcbHasOpenRefs()
    {
        var table = new WinFspHandleTable();
        IntPtr h1 = table.Open("\\Download\\shared.txt", "/Download/shared.txt", false, 128, 1000);
        IntPtr h2 = table.Open("\\Download\\shared.txt", "/Download/shared.txt", false, 128, 1000);

        Assert.True(table.TryClose(h1, out WinFspCloseAction cl1));
        Assert.False(cl1.LastHandleClosed);
        // WinFsp may reuse the first UserContext handle while FCB RefCount > 0.
        Assert.True(table.TryGetSnapshot(h1, out WinFspPathSnapshot reusedSnap));
        Assert.Equal("/Download/shared.txt", reusedSnap.PosixPath);

        Assert.True(table.TryClose(h2, out WinFspCloseAction cl2));
        Assert.True(cl2.LastHandleClosed);
        Assert.False(table.TryGetSnapshot(h1, out _));
        Assert.False(table.TryGetSnapshot(h2, out _));
    }

    [Fact]
    public void WinFspHandleTable_ReadOnlyHandleFlushDoesNotClearWriterDirtyFlag()
    {
        var table = new WinFspHandleTable();
        IntPtr writer = table.Open("\\Download\\w.bin", "/Download/w.bin", false, 64, 1000);
        IntPtr reader = table.Open("\\Download\\w.bin", "/Download/w.bin", false, 64, 1000);

        Assert.True(table.TryRecordWrite(writer, 256, 2000, out _));
        Assert.False(table.TryConsumeFlush(reader, out _));

        // Writer's dirty state must remain intact until writer flushes or cleans up.
        Assert.True(table.TryConsumeFlush(writer, out WinFspPathSnapshot flushed));
        Assert.Equal(256, flushed.SizeBytes);
        Assert.False(table.TryConsumeFlush(writer, out _));
    }
}
