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
    public void DiskBlockCache_EnforcesMaxBytesLruQuota()
    {
        string dir = Path.Combine(Path.GetTempPath(), "coval-disk-quota-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            // Quota = 64 KiB minimum; store 3 x 30 KiB blocks so oldest block must be evicted
            var cache = new VfsDiskBlockCache(dir, maxBytes: 64 * 1024);
            byte[] block = new byte[30 * 1024];
            block[0] = 0xAA;
            cache.Put("peer-a", "/f.bin", 90_000, 100L, 0, block, false);
            cache.Put("peer-a", "/f.bin", 90_000, 100L, 1, block, false);
            cache.Put("peer-a", "/f.bin", 90_000, 100L, 2, block, true);

            Assert.True(cache.TotalBytes <= 64 * 1024);
            Assert.False(cache.TryGet("peer-a", "/f.bin", 90_000, 100L, 0, out _, out _));
            Assert.True(cache.TryGet("peer-a", "/f.bin", 90_000, 100L, 2, out _, out bool eof));
            Assert.True(eof);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }
}
