using Coval.Capabilities;
using Coval.Core.Protocol;
using Coval.Core.Vfs;
using Xunit;

namespace Coval.Core.Tests;

public sealed class WinFspDirCacheTests
{
    [Fact]
    public void TryGet_RespectsMonotonicTtlAndEvictsExpiredEntries()
    {
        long now = 1_000;
        var cache = new WinFspDirCache<string>(maxEntries: 4, ttlMs: 30_000, monoClockMs: () => now);
        cache.Set(@"\DCIM", "v1");

        Assert.True(cache.TryGet(@"\dcim", out string? hit));
        Assert.Equal("v1", hit);

        now += 30_000;
        Assert.False(cache.TryGet(@"\DCIM", out _));
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public void Set_EnforcesMaxEntries_EvictingExpiredFirstThenOldest()
    {
        long now = 10_000;
        var cache = new WinFspDirCache<int>(maxEntries: 3, ttlMs: 5_000, monoClockMs: () => now);

        cache.Set(@"\a", 1);
        now += 1_000;
        cache.Set(@"\b", 2);
        now += 1_000;
        cache.Set(@"\c", 3);
        Assert.Equal(3, cache.Count);

        // Inserting a 4th while all are live evicts oldest (\a).
        now += 1_000;
        cache.Set(@"\d", 4);
        Assert.Equal(3, cache.Count);
        Assert.False(cache.TryGet(@"\a", out _));
        Assert.True(cache.TryGet(@"\b", out _));
        Assert.True(cache.TryGet(@"\c", out _));
        Assert.True(cache.TryGet(@"\d", out _));

        // Advance time so \b expires, then insert \e: expired \b is evicted while \c and \d stay.
        now = 16_500;
        cache.Set(@"\e", 5);
        Assert.False(cache.TryGet(@"\b", out _));
        Assert.True(cache.TryGet(@"\c", out _));
        Assert.True(cache.TryGet(@"\d", out _));
        Assert.True(cache.TryGet(@"\e", out _));
    }

    [Fact]
    public void InvalidateTree_RemovesExactDirAndDescendantsOnly()
    {
        var cache = new WinFspDirCache<int>(maxEntries: 16, ttlMs: 30_000, monoClockMs: () => 1_000);
        cache.Set(@"\DCIM", 1);
        cache.Set(@"\DCIM\Camera", 2);
        cache.Set(@"\DCIM\Screenshots", 3);
        cache.Set(@"\DCIM_Backup", 4);
        cache.Set(@"\Download", 5);

        int removed = cache.InvalidateTree(@"\dcim");
        Assert.Equal(3, removed);
        Assert.False(cache.TryGet(@"\DCIM", out _));
        Assert.False(cache.TryGet(@"\DCIM\Camera", out _));
        Assert.False(cache.TryGet(@"\DCIM\Screenshots", out _));
        Assert.True(cache.TryGet(@"\DCIM_Backup", out _));
        Assert.True(cache.TryGet(@"\Download", out _));

        Assert.Equal(2, cache.InvalidateTree(@"\"));
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public void WinFspPathMapper_ResolvePosixToWin_PreservesSanitizedAndDisambiguatedPaths()
    {
        var mapper = new WinFspPathMapper();
        var entries = new List<VfsEntryDto>
        {
            new("a:b.jpg", "/DCIM/a:b.jpg", false, 100, 1_000),
            new("a*b.jpg", "/DCIM/a*b.jpg", false, 200, 1_000),
            new("Work:Docs", "/Work:Docs", true, 0, 1_000),
        };

        var registered = mapper.RegisterDirectoryEntries(@"\DCIM", entries.GetRange(0, 2));
        Assert.Equal(2, registered.Count);
        string win1 = mapper.ResolvePosixToWin("/DCIM/a:b.jpg");
        string win2 = mapper.ResolvePosixToWin("/DCIM/a*b.jpg");
        Assert.NotEqual(win1, win2);
        Assert.Equal(@"\DCIM\" + registered[0].WinName, win1);
        Assert.Equal(@"\DCIM\" + registered[1].WinName, win2);

        var rootReg = mapper.RegisterDirectoryEntries(@"\", new List<VfsEntryDto> { entries[2] });
        string nestedChildWin = mapper.ResolvePosixToWin("/Work:Docs/report.pdf");
        Assert.Equal(@"\" + rootReg[0].WinName + @"\report.pdf", nestedChildWin);
        Assert.Equal(@"\", mapper.ResolvePosixToWin("/"));
    }
}
