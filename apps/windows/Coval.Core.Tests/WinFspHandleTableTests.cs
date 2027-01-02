using Coval.Core.Vfs;
using Xunit;

namespace Coval.Core.Tests;

public sealed class WinFspHandleTableTests
{
    [Fact]
    public void TryCleanup_DeletesWhenKernelPassesCleanupDeleteWithoutPriorSetDelete()
    {
        var table = new WinFspHandleTable();
        IntPtr h = table.Open(@"\\DCIM\\a.jpg", "/DCIM/a.jpg", isDirectory: false, sizeBytes: 128, modifiedMs: 1_000);

        Assert.True(table.TryCleanup(h, cleanupDeleteFlag: true, out WinFspCleanupAction cleanup));
        Assert.True(cleanup.ShouldDelete);
        Assert.Equal("/DCIM/a.jpg", cleanup.PosixPath);

        Assert.True(table.TryClose(h, out WinFspCloseAction close));
        Assert.True(close.LastHandleClosed);
        Assert.False(close.ShouldDelete);
    }

    [Fact]
    public void TryCleanup_DefersDeleteAcrossConcurrentHandlesUntilLastHandleCleansUp()
    {
        var table = new WinFspHandleTable();
        IntPtr h1 = table.Open(@"\\DCIM\\b.jpg", "/DCIM/b.jpg", isDirectory: false, sizeBytes: 256, modifiedMs: 1_000);
        IntPtr h2 = table.Open(@"\\DCIM\\b.jpg", "/DCIM/b.jpg", isDirectory: false, sizeBytes: 256, modifiedMs: 1_000);

        Assert.True(table.TryCleanup(h1, cleanupDeleteFlag: true, out WinFspCleanupAction firstCleanup));
        Assert.False(firstCleanup.ShouldDelete);
        Assert.True(table.TryClose(h1, out WinFspCloseAction firstClose));
        Assert.False(firstClose.LastHandleClosed);
        Assert.False(firstClose.ShouldDelete);

        Assert.True(table.TryCleanup(h2, cleanupDeleteFlag: false, out WinFspCleanupAction secondCleanup));
        Assert.True(secondCleanup.ShouldDelete);
        Assert.True(table.TryClose(h2, out WinFspCloseAction secondClose));
        Assert.True(secondClose.LastHandleClosed);
        Assert.False(secondClose.ShouldDelete);
    }

    [Fact]
    public void TrySetDelete_FalseCancelsPendingDelete()
    {
        var table = new WinFspHandleTable();
        IntPtr h = table.Open(@"\\DCIM\\c.jpg", "/DCIM/c.jpg", isDirectory: false, sizeBytes: 64, modifiedMs: 1_000);

        Assert.True(table.TrySetDelete(h, deleteFile: true));
        Assert.True(table.TrySetDelete(h, deleteFile: false));
        Assert.True(table.TryCleanup(h, cleanupDeleteFlag: false, out WinFspCleanupAction cleanup));
        Assert.False(cleanup.ShouldDelete);
        Assert.True(table.TryClose(h, out WinFspCloseAction close));
        Assert.False(close.ShouldDelete);
    }
}
