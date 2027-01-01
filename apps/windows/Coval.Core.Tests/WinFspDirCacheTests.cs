using Coval.Capabilities;
using Coval.Core.Protocol;
using Coval.Core.Vfs;
using Xunit;

namespace Coval.Core.Tests;

public sealed class WinFspDirCacheTests
{
    [Fact]
    public void Constructor_RejectsNonPositiveCapacityOrTtl()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new WinFspDirCache<string>(maxEntries: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new WinFspDirCache<string>(maxEntries: -5));
        Assert.Throws<ArgumentOutOfRangeException>(() => new WinFspDirCache<string>(ttlMs: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new WinFspDirCache<string>(ttlMs: -1));
    }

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

        // Overwriting an existing key at full capacity must not evict unrelated entries.
        now += 500;
        cache.Set(@"\A", 10);
        Assert.Equal(3, cache.Count);
        Assert.True(cache.TryGet(@"\a", out int overwritten));
        Assert.Equal(10, overwritten);
        Assert.True(cache.TryGet(@"\b", out _));
        Assert.True(cache.TryGet(@"\c", out _));

        // Inserting a 4th while all are live evicts oldest (\b, since \a was refreshed).
        now += 500;
        cache.Set(@"\d", 4);
        Assert.Equal(3, cache.Count);
        Assert.False(cache.TryGet(@"\b", out _));
        Assert.True(cache.TryGet(@"\a", out _));
        Assert.True(cache.TryGet(@"\c", out _));
        Assert.True(cache.TryGet(@"\d", out _));

        // Advance time so \c expires, then insert \e: expired \c is evicted while \a and \d stay.
        now = 17_000;
        cache.Set(@"\e", 5);
        Assert.False(cache.TryGet(@"\c", out _));
        Assert.True(cache.TryGet(@"\a", out _));
        Assert.True(cache.TryGet(@"\d", out _));
        Assert.True(cache.TryGet(@"\e", out _));
    }

    [Fact]
    public void Set_EvictsCleanlyAtLongMaxValueClockBoundary()
    {
        var cache = new WinFspDirCache<int>(maxEntries: 1, ttlMs: 5_000, monoClockMs: () => long.MaxValue);
        cache.Set(@"\a", 1);
        cache.Set(@"\b", 2);
        Assert.Equal(1, cache.Count);
    }

    [Fact]
    public async Task ConcurrentSetAndTryGet_RemainsThreadSafeAndBounded()
    {
        long tick = 1_000;
        var cache = new WinFspDirCache<int>(maxEntries: 8, ttlMs: 10_000, monoClockMs: () => Interlocked.Increment(ref tick));
        Task[] tasks = Enumerable.Range(0, 6).Select(worker => Task.Run(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                string key = $@"\dir_{worker}_{i % 12}";
                cache.Set(key, i);
                cache.TryGet(key, out _);
            }
        })).ToArray();

        await Task.WhenAll(tasks);
        Assert.InRange(cache.Count, 0, 8);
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

        // Unmapped child segments containing illegal Windows chars must also be sanitized.
        string sanitizedUnmappedChild = mapper.ResolvePosixToWin("/Work:Docs/sub:dir/a*b.txt");
        Assert.DoesNotContain(':', sanitizedUnmappedChild);
        Assert.DoesNotContain('*', sanitizedUnmappedChild);
        Assert.StartsWith(@"\" + rootReg[0].WinName + @"\", sanitizedUnmappedChild);

        Assert.Equal(@"\", mapper.ResolvePosixToWin("/"));
    }
}
