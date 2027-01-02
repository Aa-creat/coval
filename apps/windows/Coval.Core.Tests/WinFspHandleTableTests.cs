using Coval.Core.Vfs;
using Xunit;

namespace Coval.Core.Tests;

public sealed class WinFspHandleTableTests
{
    [Fact]
    public void TrySetDelete_OnOpenDeleteOnCloseDeletesInCleanupWithoutDoubleDeleteOnClose()
    {
        var table = new WinFspHandleTable();
        IntPtr h = table.Open(@"\\DCIM\\a.jpg", "/DCIM/a.jpg", isDirectory: false, sizeBytes: 128, modifiedMs: 1_000);

        Assert.True(table.TrySetDelete(h, deleteFile: true));
        Assert.True(table.TryCleanup(h, cleanupDeleteFlag: true, out WinFspCleanupAction cleanup));
        Assert.True(cleanup.ShouldDelete);
        Assert.Equal("/DCIM/a.jpg", cleanup.PosixPath);

        Assert.True(table.TryClose(h, out WinFspCloseAction close));
        Assert.True(close.LastHandleClosed);
        Assert.False(close.ShouldDelete);
    }

    [Fact]
    public void TrySetDelete_WithCleanupFlagFalseStillDeletesOnLastHandleClose()
    {
        var table = new WinFspHandleTable();
        IntPtr h = table.Open(@"\\DCIM\\b.jpg", "/DCIM/b.jpg", isDirectory: false, sizeBytes: 256, modifiedMs: 1_000);

        Assert.True(table.TrySetDelete(h, deleteFile: true));
        Assert.True(table.TryCleanup(h, cleanupDeleteFlag: false, out WinFspCleanupAction cleanup));
        Assert.False(cleanup.ShouldDelete);

        Assert.True(table.TryClose(h, out WinFspCloseAction close));
        Assert.True(close.LastHandleClosed);
        Assert.True(close.ShouldDelete);
        Assert.Equal("/DCIM/b.jpg", close.PosixPath);
    }

    [Fact]
    public void TrySetDelete_FalseCancelsPendingDelete()
    {
        var table = new WinFspHandleTable();
        IntPtr h = table.Open(@"\\DCIM\\c.jpg", "/DCIM/c.jpg", isDirectory: false, sizeBytes: 64, modifiedMs: 1_000);

        Assert.True(table.TrySetDelete(h, deleteFile: true));
        Assert.True(table.TrySetDelete(h, deleteFile: false));
        Assert.True(table.TryCleanup(h, cleanupDeleteFlag: true, out WinFspCleanupAction cleanup));
        Assert.False(cleanup.ShouldDelete);
        Assert.True(table.TryClose(h, out WinFspCloseAction close));
        Assert.False(close.ShouldDelete);
    }
}
