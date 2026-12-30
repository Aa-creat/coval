using Coval.Capabilities;
using Coval.Core.Vfs;
using Xunit;

namespace Coval.Core.Tests;

public sealed class VfsLoopbackAndWriteBufferTests
{
    [Fact]
    public void ResolveWindowsPhysicalPath_BlocksCovalMountedDriveToPreventLoopback()
    {
        const char testDrive = 'Q';
        WinFspDriveHost.SetMountedDriveForTesting(testDrive, mounted: true);
        try
        {
            Assert.Null(SingleSyncRootManager.ResolveWindowsPhysicalPath($"/{testDrive}"));
            Assert.Null(SingleSyncRootManager.ResolveWindowsPhysicalPath($"/{testDrive}/DCIM/photo.jpg"));
            Assert.Null(SingleSyncRootManager.ResolveWindowsPhysicalPath($"/{char.ToLowerInvariant(testDrive)}/notes.txt"));
        }
        finally
        {
            WinFspDriveHost.SetMountedDriveForTesting(testDrive, mounted: false);
        }

        // Unmounted drive letter resolves normally again.
        Assert.Equal($"{testDrive}:\\notes.txt", SingleSyncRootManager.ResolveWindowsPhysicalPath($"/{testDrive}/notes.txt"));
    }

    [Fact]
    public async Task WinFspWriteBuffer_ReleaseSlotAndDiscardReclaimSlots()
    {
        var flushed = new List<(string Path, long Offset, int Len)>();
        using var buf = new WinFspWriteBuffer((peer, path, off, data) =>
        {
            flushed.Add((path, off, data.Length));
            return Task.FromResult(CovalFsError.Ok);
        });

        Assert.Equal(CovalFsError.Ok, await buf.WriteAsync("peer1", "/a.bin", 0, new byte[128]));
        Assert.Equal(CovalFsError.Ok, await buf.WriteAsync("peer1", "/b.bin", 0, new byte[64]));
        Assert.Equal(2, buf.SlotCount);

        // ReleaseSlot does not evict a slot with pending unflushed data.
        buf.ReleaseSlot("peer1", "/a.bin");
        Assert.Equal(2, buf.SlotCount);

        // After flush, ReleaseSlot reclaims the slot.
        Assert.Equal(CovalFsError.Ok, await buf.FlushAsync("peer1", "/a.bin"));
        buf.ReleaseSlot("peer1", "/a.bin");
        Assert.Equal(1, buf.SlotCount);
        Assert.Single(flushed);

        // Discard drops pending data and reclaims the slot immediately.
        buf.Discard("peer1", "/b.bin");
        Assert.Equal(0, buf.SlotCount);
    }
}
