using System.Text;
using Coval.Capabilities;
using Xunit;

namespace Coval.Core.Tests;

public sealed class CvdtReadHandlePoolTests : IDisposable
{
    private readonly string _tempDir;

    public CvdtReadHandlePoolTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "coval-cvdt-pool-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private string CreateFile(string name, string content)
    {
        string path = Path.Combine(_tempDir, name);
        File.WriteAllBytes(path, Encoding.UTF8.GetBytes(content));
        return path;
    }

    [Fact]
    public void Constructor_RejectsNonPositiveArguments()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new CvdtReadHandlePool(maxPoolSize: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new CvdtReadHandlePool(maxPoolSize: -2));
        Assert.Throws<ArgumentOutOfRangeException>(() => new CvdtReadHandlePool(maxPoolSize: 4, idleTtlMs: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new CvdtReadHandlePool(maxPoolSize: 4, idleTtlMs: -1));
    }

    [Fact]
    public void Acquire_ReusesHandleAndReadsWithEofSemantics()
    {
        string file = CreateFile("sample.txt", "abcdefghij");
        using var pool = new CvdtReadHandlePool(maxPoolSize: 4, idleTtlMs: 5_000);

        var h1 = pool.Acquire(file);
        var h2 = pool.Acquire(file);
        try
        {
            Assert.Same(h1, h2);
            Assert.Equal(1, pool.Count);

            byte[] buf = new byte[4];
            int n1 = h1.ReadAt(2, buf, 4, out bool eof1);
            Assert.Equal(4, n1);
            Assert.False(eof1);
            Assert.Equal("cdef", Encoding.UTF8.GetString(buf, 0, n1));

            int n2 = h2.ReadAt(8, buf, 4, out bool eof2);
            Assert.Equal(2, n2);
            Assert.True(eof2);
            Assert.Equal("ij", Encoding.UTF8.GetString(buf, 0, n2));

            int n3 = h1.ReadAt(100, buf, 4, out bool eof3);
            Assert.Equal(0, n3);
            Assert.True(eof3);
        }
        finally
        {
            h1.Release();
            h2.Release();
        }
    }

    [Fact]
    public void Evict_WhileCheckedOut_AllowsActiveReaderToFinishBeforeDisposing()
    {
        string file = CreateFile("active.txt", "hello world");
        using var pool = new CvdtReadHandlePool(maxPoolSize: 4, idleTtlMs: 5_000);

        var active = pool.Acquire(file);
        pool.Evict(file);
        Assert.Equal(0, pool.Count);

        byte[] buf = new byte[5];
        int n = active.ReadAt(0, buf, 5, out bool eof);
        Assert.Equal(5, n);
        Assert.False(eof);
        Assert.Equal("hello", Encoding.UTF8.GetString(buf, 0, n));

        active.Release();
        Assert.False(active.TryAddRef());
    }

    [Fact]
    public void Evict_IgnoresNullOrEmptyPathWithoutRemovingEntries()
    {
        string file = CreateFile("keep.txt", "keep");
        using var pool = new CvdtReadHandlePool(maxPoolSize: 4, idleTtlMs: 5_000);

        var h = pool.Acquire(file);
        try
        {
            pool.Evict(null!);
            pool.Evict(string.Empty);
            Assert.Equal(1, pool.Count);
        }
        finally
        {
            h.Release();
        }
    }

    [Fact]
    public void Acquire_AtCapacity_EvictsExpiredAndOldestEntries()
    {
        long now = 1_000;
        string f1 = CreateFile("f1.txt", "111");
        string f2 = CreateFile("f2.txt", "222");
        string f3 = CreateFile("f3.txt", "333");
        using var pool = new CvdtReadHandlePool(maxPoolSize: 2, idleTtlMs: 500, monoClockMs: () => now);

        var h1 = pool.Acquire(f1);
        h1.Release();

        now = 1_200;
        var h2 = pool.Acquire(f2);
        h2.Release();

        // Touch f1 so f2 becomes the oldest
        now = 1_300;
        byte[] tmp = new byte[3];
        var h1Again = pool.Acquire(f1);
        h1Again.ReadAt(0, tmp, 3, out _);
        h1Again.Release();

        // Acquiring f3 at capacity evicts f2 (oldest)
        var h3 = pool.Acquire(f3);
        h3.Release();

        Assert.Equal(2, pool.Count);
        Assert.False(h2.TryAddRef());
        Assert.True(h1.TryAddRef());
        h1.Release();

        // Advance past TTL so f1 and f3 expire on next new file acquire
        now = 2_500;
        string f4 = CreateFile("f4.txt", "444");
        var h4 = pool.Acquire(f4);
        h4.Release();

        Assert.Equal(1, pool.Count);
        Assert.False(h1.TryAddRef());
        Assert.False(h3.TryAddRef());
    }

    [Fact]
    public void Dispose_ReleasesAllPooledHandlesAndRejectsSubsequentAcquire()
    {
        string file = CreateFile("dispose.txt", "xyz");
        var pool = new CvdtReadHandlePool(maxPoolSize: 4, idleTtlMs: 5_000);
        var h = pool.Acquire(file);
        h.Release();

        pool.Dispose();
        Assert.Equal(0, pool.Count);
        Assert.False(h.TryAddRef());
        Assert.Throws<ObjectDisposedException>(() => pool.Acquire(file));
    }

    [Fact]
    public void Acquire_RejectsNullOrEmptyPath()
    {
        using var pool = new CvdtReadHandlePool(maxPoolSize: 4, idleTtlMs: 5_000);
        Assert.Throws<ArgumentException>(() => pool.Acquire(string.Empty));
        Assert.Throws<ArgumentException>(() => pool.Acquire(null!));
    }

    [Fact]
    public async Task Acquire_ConcurrentFirstOpen_SharesSinglePooledHandleWithoutLeaking()
    {
        string file = CreateFile("race-open.txt", "concurrent-payload");
        using var pool = new CvdtReadHandlePool(maxPoolSize: 4, idleTtlMs: 5_000);

        using var gate = new ManualResetEventSlim(false);
        var tasks = Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            gate.Wait();
            return pool.Acquire(file);
        })).ToArray();

        gate.Set();
        CvdtPooledReadHandle[] handles = await Task.WhenAll(tasks);
        try
        {
            Assert.Equal(1, pool.Count);
            foreach (var h in handles) Assert.Same(handles[0], h);
        }
        finally
        {
            foreach (var h in handles) h.Release();
        }
    }

    [Fact]
    public async Task Acquire_RacingWithDispose_NeverLeaksPooledHandle()
    {
        string file = CreateFile("race-dispose.txt", "race-body");
        for (int iter = 0; iter < 25; iter++)
        {
            var pool = new CvdtReadHandlePool(maxPoolSize: 4, idleTtlMs: 5_000);
            using var gate = new ManualResetEventSlim(false);

            var acquireTasks = Enumerable.Range(0, 4).Select(i => Task.Run(() =>
            {
                gate.Wait();
                try
                {
                    var h = pool.Acquire(file);
                    byte[] buf = new byte[4];
                    h.ReadAt(0, buf, buf.Length, out bool _);
                    h.Release();
                    return h;
                }
                catch (ObjectDisposedException)
                {
                    return null;
                }
            })).ToArray();

            var disposeTask = Task.Run(() =>
            {
                gate.Wait();
                pool.Dispose();
            });

            gate.Set();
            await Task.WhenAll(acquireTasks);
            await disposeTask;

            Assert.Equal(0, pool.Count);
            foreach (var t in acquireTasks)
            {
                if (t.Result is not null) Assert.False(t.Result.TryAddRef());
            }
        }
    }
}
