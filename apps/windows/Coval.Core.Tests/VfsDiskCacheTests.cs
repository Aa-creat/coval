using Coval.Core.Vfs;
using Xunit;

namespace Coval.Core.Tests;

public sealed class VfsDiskCacheTests
{
    [Fact]
    public void DiskBlockCache_PutGet_VersionMismatch_And_InvalidatePath()
    {
        string dir = Path.Combine(Path.GetTempPath(), "coval-disk-cache-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var cache = new VfsDiskBlockCache(dir, maxBytes: 1024 * 1024);
            byte[] payload = [1, 2, 3, 4, 5, 6, 7, 8];
            cache.Put("peer-a", "/DCIM/photo.jpg", 8, 1700000000L, 0, payload, eof: true);

            Assert.True(cache.TryGet("peer-a", "/DCIM/photo.jpg", 8, 1700000000L, 0, out byte[] got, out bool eof));
            Assert.True(eof);
            Assert.Equal(payload, got);

            // Different mtime must miss
            Assert.False(cache.TryGet("peer-a", "/DCIM/photo.jpg", 8, 1700000001L, 0, out _, out _));

            // InvalidatePath must evict all blocks for that file
            cache.InvalidatePath("peer-a", "/DCIM/photo.jpg");
            Assert.False(cache.TryGet("peer-a", "/DCIM/photo.jpg", 8, 1700000000L, 0, out _, out _));
            Assert.Equal(0, cache.EntryCount);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void DiskBlockCache_EnforcesTrueLruQuota_NotFifo()
    {
        string dir = Path.Combine(Path.GetTempPath(), "coval-disk-quota-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            // Quota = 64 KiB minimum; store blocks 0 & 1, touch block 0 so block 1 becomes LRU victim when block 2 is inserted.
            var cache = new VfsDiskBlockCache(dir, maxBytes: 64 * 1024);
            byte[] block = new byte[30 * 1024];
            block[0] = 0xAA;
            cache.Put("peer-a", "/f.bin", 90_000, 100L, 0, block, false);
            cache.Put("peer-a", "/f.bin", 90_000, 100L, 1, block, false);
            Assert.True(cache.TryGet("peer-a", "/f.bin", 90_000, 100L, 0, out _, out _));
            cache.Put("peer-a", "/f.bin", 90_000, 100L, 2, block, true);

            Assert.True(cache.TotalBytes <= 64 * 1024);
            Assert.True(cache.TryGet("peer-a", "/f.bin", 90_000, 100L, 0, out _, out _));
            Assert.False(cache.TryGet("peer-a", "/f.bin", 90_000, 100L, 1, out _, out _));
            Assert.True(cache.TryGet("peer-a", "/f.bin", 90_000, 100L, 2, out _, out bool eof));
            Assert.True(eof);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void DiskBlockCache_PersistsAcrossRestart_SupportsPostRestartInvalidate_AndHandlesEdgeSizes()
    {
        string dir = Path.Combine(Path.GetTempPath(), "coval-disk-restart-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(dir);
            string staleTmp = Path.Combine(dir, "orphan.1234.tmp");
            File.WriteAllBytes(staleTmp, [0x01, 0x02]);

            var cache1 = new VfsDiskBlockCache(dir, maxBytes: 64 * 1024);
            Assert.False(File.Exists(staleTmp));

            // Empty block round-trips cleanly; oversized block (> maxBytes) is ignored
            cache1.Put("peer-a", "/empty.txt", 0, 50L, 0, [], eof: true);
            cache1.Put("peer-a", "/huge.bin", 128 * 1024, 50L, 0, new byte[80 * 1024], eof: false);
            cache1.Put("peer-a", "/doc.bin", 4, 99L, 0, [9, 8, 7, 6], eof: true);

            // Simulate process restart with new cache instance
            var cache2 = new VfsDiskBlockCache(dir, maxBytes: 64 * 1024);
            Assert.True(cache2.TryGet("peer-a", "/empty.txt", 0, 50L, 0, out byte[] emptyGot, out bool emptyEof));
            Assert.Empty(emptyGot);
            Assert.True(emptyEof);
            Assert.False(cache2.TryGet("peer-a", "/huge.bin", 128 * 1024, 50L, 0, out _, out _));
            Assert.True(cache2.TryGet("peer-a", "/doc.bin", 4, 99L, 0, out byte[] docGot, out _));
            Assert.Equal([9, 8, 7, 6], docGot);

            // InvalidatePath must evict entries loaded from disk prior to restart
            cache2.InvalidatePath("peer-a", "/doc.bin");
            Assert.False(cache2.TryGet("peer-a", "/doc.bin", 4, 99L, 0, out _, out _));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }
}
