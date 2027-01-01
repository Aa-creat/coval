using Coval.Capabilities;
using Xunit;

namespace Coval.Core.Tests;

public sealed class CvdtBlockLruCacheTests
{
    [Fact]
    public void Constructor_RejectsNonPositiveCapacity()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new CvdtBlockLruCache(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new CvdtBlockLruCache(-4));
    }

    [Fact]
    public void PutAndTryGet_PromotesRecencyEvictsOldestAndSupportsOverwrite()
    {
        var cache = new CvdtBlockLruCache(maxBlocks: 2);
        var k1 = new CvdtBlockCacheKey("p1", "/a.bin", 100, 10, 0);
        var k2 = new CvdtBlockCacheKey("p1", "/a.bin", 100, 10, 1);
        var k3 = new CvdtBlockCacheKey("p1", "/a.bin", 100, 10, 2);

        cache.Put(k1, [1, 2], eof: false);
        cache.Put(k2, [3, 4], eof: true);
        Assert.Equal(2, cache.Count);

        // Touch k1 so k2 becomes LRU
        Assert.True(cache.TryGet(k1, out byte[]? d1, out bool eof1));
        Assert.Equal(new byte[] { 1, 2 }, d1);
        Assert.False(eof1);

        // Inserting k3 evicts k2
        cache.Put(k3, [5, 6], eof: true);
        Assert.Equal(2, cache.Count);
        Assert.False(cache.TryGet(k2, out _, out _));
        Assert.True(cache.TryGet(k1, out _, out _));

        // Overwriting k3 replaces payload without growing Count
        cache.Put(k3, [9], eof: false);
        Assert.Equal(2, cache.Count);
        Assert.True(cache.TryGet(k3, out byte[]? d3, out bool eof3));
        Assert.Equal(new byte[] { 9 }, d3);
        Assert.False(eof3);
    }

    [Fact]
    public void InvalidatePath_RemovesMatchingPeerAndPathOnlyAndIgnoresEmpty()
    {
        var cache = new CvdtBlockLruCache(maxBlocks: 8);
        var target0 = new CvdtBlockCacheKey("p1", "/docs/a.txt", 10, 1, 0);
        var target1 = new CvdtBlockCacheKey("p1", "/docs/a.txt", 10, 1, 1);
        var otherPath = new CvdtBlockCacheKey("p1", "/docs/b.txt", 10, 1, 0);
        var otherPeer = new CvdtBlockCacheKey("p2", "/docs/a.txt", 10, 1, 0);

        cache.Put(target0, [1], false);
        cache.Put(target1, [2], true);
        cache.Put(otherPath, [3], true);
        cache.Put(otherPeer, [4], true);

        Assert.Equal(0, cache.InvalidatePath(string.Empty, "/docs/a.txt"));
        Assert.Equal(0, cache.InvalidatePath("p1", string.Empty));
        Assert.Equal(4, cache.Count);

        Assert.Equal(2, cache.InvalidatePath("p1", "/docs/a.txt"));
        Assert.Equal(2, cache.Count);
        Assert.False(cache.TryGet(target0, out _, out _));
        Assert.False(cache.TryGet(target1, out _, out _));
        Assert.True(cache.TryGet(otherPath, out _, out _));
        Assert.True(cache.TryGet(otherPeer, out _, out _));

        cache.Clear();
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public async Task ConcurrentPutGetInvalidate_RemainsConsistentWithinBound()
    {
        var cache = new CvdtBlockLruCache(maxBlocks: 16);
        using var gate = new ManualResetEventSlim(false);

        var tasks = Enumerable.Range(0, 6).Select(worker => Task.Run(() =>
        {
            gate.Wait();
            for (int i = 0; i < 60; i++)
            {
                var key = new CvdtBlockCacheKey("p1", $"/f{i % 4}.bin", 1024, 1, i % 20);
                cache.Put(key, [(byte)worker, (byte)i], eof: i % 5 == 0);
                cache.TryGet(key, out _, out _);
                if (i % 15 == 0) cache.InvalidatePath("p1", "/f0.bin");
            }
        })).ToArray();

        gate.Set();
        await Task.WhenAll(tasks);
        Assert.InRange(cache.Count, 0, 16);
    }
}
