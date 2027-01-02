using System.Text.Json;
using Coval.Capabilities;
using Coval.Core.Protocol;
using Coval.Core.Vfs;
using Xunit;

namespace Coval.Core.Tests;

public sealed class VfsChangeNotifyTests
{
    [Fact]
    public void ChangeTracker_BumpsChildAndParentEpochs_AndCoalescesBursts()
    {
        using var tracker = new VfsChangeTracker(coalesceWindowMs: 500);
        var batches = new List<(string PeerId, IReadOnlyList<string> Parents)>();
        tracker.BatchInvalidated += (p, parents) => batches.Add((p, parents));

        long e1 = tracker.NotifyPathChanged("peer-1", "/DCIM/Camera/a.jpg");
        long e2 = tracker.NotifyPathChanged("peer-1", "/DCIM/Camera/b.jpg");
        Assert.True(e2 > e1);
        Assert.Equal(e2, tracker.GetPathEpoch("peer-1", "/DCIM/Camera"));
        Assert.Equal(e2, tracker.GetPathEpoch("peer-1", "/DCIM/Camera/c.jpg"));
        Assert.Equal(0, tracker.GetPathEpoch("peer-1", "/Download/other.txt"));

        tracker.FlushNow();
        var batch = Assert.Single(batches);
        Assert.Equal("peer-1", batch.PeerId);
        Assert.Equal(["/DCIM/Camera"], batch.Parents);
    }

    [Fact]
    public void ChangeTracker_NotifyDirectoryChanged_InvalidatesDirectoryItself()
    {
        using var tracker = new VfsChangeTracker(coalesceWindowMs: 500);
        var batches = new List<(string PeerId, IReadOnlyList<string> Dirs)>();
        tracker.BatchInvalidated += (p, dirs) => batches.Add((p, dirs));

        long ep = tracker.NotifyDirectoryChanged("peer-dir", "/DCIM/Camera/");
        Assert.Equal(ep, tracker.GetPathEpoch("peer-dir", "/DCIM/Camera"));
        Assert.Equal(ep, tracker.GetPathEpoch("peer-dir", "/DCIM/Camera/photo.jpg"));

        tracker.FlushNow();
        var batch = Assert.Single(batches);
        Assert.Equal("peer-dir", batch.PeerId);
        Assert.Equal(["/DCIM/Camera"], batch.Dirs);
    }

    [Fact]
    public void ChangeTracker_IsolatesSubscriberExceptions_AndNotifiesRemainingSubscribers()
    {
        using var tracker = new VfsChangeTracker(coalesceWindowMs: 500);
        var batches = new List<(string PeerId, IReadOnlyList<string> Parents)>();
        tracker.BatchInvalidated += (_, _) => throw new InvalidOperationException("subscriber boom");
        tracker.BatchInvalidated += (p, parents) => batches.Add((p, parents));

        tracker.NotifyPathChanged("peer-2", "/Download/report.pdf");
        tracker.FlushNow();

        var batch = Assert.Single(batches);
        Assert.Equal("peer-2", batch.PeerId);
        Assert.Equal(["/Download"], batch.Parents);
    }

    [Fact]
    public async Task ChangeTracker_ConcurrentNotifications_RemainMonotonic()
    {
        using var tracker = new VfsChangeTracker(coalesceWindowMs: 500);
        long maxObserved = 0;
        Task[] tasks = Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            for (int i = 0; i < 64; i++)
            {
                long ep = tracker.NotifyPathChanged("peer-c", $"/DCIM/Camera/img_{i}.jpg");
                long cur;
                do
                {
                    cur = Volatile.Read(ref maxObserved);
                } while (ep > cur && Interlocked.CompareExchange(ref maxObserved, ep, cur) != cur);
            }
        })).ToArray();

        await Task.WhenAll(tasks);
        Assert.Equal(maxObserved, tracker.GetPathEpoch("peer-c", "/DCIM/Camera"));
    }

    [Fact]
    public void VfsMutateResultPayload_RoundTripsChangedParent_AndDefaultsNullForLegacyPeers()
    {
        string jsonWithParent = """{"ok":true,"changedParent":"/DCIM/Camera"}""";
        var parsed = JsonSerializer.Deserialize(jsonWithParent, Phase2JsonContext.Default.VfsMutateResultPayload);
        Assert.NotNull(parsed);
        Assert.True(parsed!.Ok);
        Assert.Null(parsed.Error);
        Assert.Equal("/DCIM/Camera", parsed.ChangedParent);

        string legacyJson = """{"ok":true}""";
        var legacy = JsonSerializer.Deserialize(legacyJson, Phase2JsonContext.Default.VfsMutateResultPayload);
        Assert.NotNull(legacy);
        Assert.True(legacy!.Ok);
        Assert.Null(legacy.ChangedParent);
    }

    [Fact]
    public void WinFspDriveHost_NotifyRemoteChangeAndDirectoryChanged_InvalidatesVolumeAndBlockCache()
    {
        var fakeFs = new FakeRemoteFsClient();
        using var host = new WinFspDriveHost(fakeFs, changeCoalesceWindowMs: 500, enableShellNotify: false);
        using var vol = new WinFspDeviceVolume("peer-winfsp", "Phone", "Z:", fakeFs);
        host.RegisterVolumeForTesting("peer-winfsp", vol);

        // First read populates WinFspDirCache; second read hits cache (ListCallCount stays 1).
        var first = vol.GetOrFetchDirEntries("\\DCIM\\Camera", "/DCIM/Camera");
        var second = vol.GetOrFetchDirEntries("\\DCIM\\Camera", "/DCIM/Camera");
        Assert.Single(first);
        Assert.Single(second);
        Assert.Equal(1, fakeFs.ListCallCount);

        // NotifyRemoteChange invalidates both CVDT path cache and parent directory cache.
        host.NotifyRemoteChange("peer-winfsp", "/DCIM/Camera/new.jpg");
        Assert.Contains(("peer-winfsp", "/DCIM/Camera/new.jpg"), fakeFs.InvalidatedPaths);
        Assert.True(host.GetPathEpoch("peer-winfsp", "/DCIM/Camera/new.jpg") > 0);

        _ = vol.GetOrFetchDirEntries("\\DCIM\\Camera", "/DCIM/Camera");
        Assert.Equal(2, fakeFs.ListCallCount);

        // NotifyRemoteDirectoryChanged (e.g. from vfs_mutate_result.changedParent) invalidates subtree cache
        // synchronously, and later coalesced batch flush does NOT redundantly wipe freshly fetched cache entries.
        host.NotifyRemoteDirectoryChanged("peer-winfsp", "/DCIM/Camera");
        Assert.Contains(("peer-winfsp", "/DCIM/Camera"), fakeFs.InvalidatedPaths);
        _ = vol.GetOrFetchDirEntries("\\DCIM\\Camera", "/DCIM/Camera");
        Assert.Equal(3, fakeFs.ListCallCount);
        host.FlushChangeTrackerForTesting();
        _ = vol.GetOrFetchDirEntries("\\DCIM\\Camera", "/DCIM/Camera");
        Assert.Equal(3, fakeFs.ListCallCount);
        Assert.Equal("Z:\\DCIM\\Camera", vol.ResolvePosixToDrivePath("/DCIM/Camera"));
    }

    [Fact]
    public void WinFspDriveHost_NotifyRemoteMutationResult_DeduplicatesSameParent_AndInvalidatesCrossDirSource()
    {
        var fakeFs = new FakeRemoteFsClient();
        using var host = new WinFspDriveHost(fakeFs, changeCoalesceWindowMs: 500, enableShellNotify: false);
        using var vol = new WinFspDeviceVolume("peer-mut", "Phone", "Z:", fakeFs);
        host.RegisterVolumeForTesting("peer-mut", vol);

        _ = vol.GetOrFetchDirEntries("\\DCIM\\Camera", "/DCIM/Camera");
        _ = vol.GetOrFetchDirEntries("\\Download", "/Download");
        Assert.Equal(2, fakeFs.ListCallCount);

        // Same-parent delete with changedParent="/DCIM/Camera": epoch bumps once and exact file CVDT cache is evicted.
        host.NotifyRemoteMutationResult("peer-mut", "/DCIM/Camera/old.jpg", null, "/DCIM/Camera");
        long epochAfterSameParent = host.GetPathEpoch("peer-mut", "/DCIM/Camera");
        Assert.Equal(1, epochAfterSameParent);
        Assert.Contains(("peer-mut", "/DCIM/Camera"), fakeFs.InvalidatedPaths);
        Assert.Contains(("peer-mut", "/DCIM/Camera/old.jpg"), fakeFs.InvalidatedPaths);
        _ = vol.GetOrFetchDirEntries("\\DCIM\\Camera", "/DCIM/Camera");
        Assert.Equal(3, fakeFs.ListCallCount);

        // Cross-directory rename (/DCIM/Camera/a.jpg -> /Download/a.jpg) with changedParent="/Download":
        // invalidates both /Download (via changedParent) and /DCIM/Camera (via source path) without duplicating /Download.
        host.NotifyRemoteMutationResult("peer-mut", "/DCIM/Camera/a.jpg", "/Download/a.jpg", "/Download");
        Assert.True(host.GetPathEpoch("peer-mut", "/Download") > 0);
        Assert.True(host.GetPathEpoch("peer-mut", "/DCIM/Camera") > epochAfterSameParent);
        _ = vol.GetOrFetchDirEntries("\\Download", "/Download");
        _ = vol.GetOrFetchDirEntries("\\DCIM\\Camera", "/DCIM/Camera");
        Assert.Equal(5, fakeFs.ListCallCount);
    }

    [Fact]
    public void WinFspDeviceVolume_FailedListIsNotCached_AndSubsequentListRecovers()
    {
        var fakeFs = new FakeRemoteFsClient { FailFirstCalls = 2 };
        using var vol = new WinFspDeviceVolume("peer-fail", "Tablet", "Y:", fakeFs);

        Assert.False(vol.TryGetOrFetchDirEntries("\\", "/", out var failedEntries));
        Assert.Empty(failedEntries);
        Assert.Equal(2, fakeFs.ListCallCount);

        // Next call must hit remote again (failed empty list was never cached) and succeed.
        Assert.True(vol.TryGetOrFetchDirEntries("\\", "/", out var recovered));
        Assert.Single(recovered);
        Assert.Equal(3, fakeFs.ListCallCount);
    }

    private sealed class FakeRemoteFsClient : IRemoteFsClient
    {
        public int FailFirstCalls { get; set; }
        public int ListCallCount { get; private set; }
        public List<(string PeerId, string Path)> InvalidatedPaths { get; } = [];

        public DataTransportProfile GetTransportProfile(string peerId) => DataTransportProfile.LanDefault;

        public Task<VfsListResultPayload?> ListAsync(string peerId, string posixPath, CancellationToken ct = default)
        {
            ListCallCount++;
            if (ListCallCount <= FailFirstCalls)
                return Task.FromResult<VfsListResultPayload?>(null);
            return Task.FromResult<VfsListResultPayload?>(new VfsListResultPayload(
                posixPath,
                true,
                null,
                [new VfsEntryDto("a.jpg", $"{posixPath.TrimEnd('/')}/a.jpg", false, 128, 1_700_000_000_000)]));
        }

        public Task<VfsStatResultPayload?> StatAsync(string peerId, string posixPath, CancellationToken ct = default) =>
            Task.FromResult<VfsStatResultPayload?>(null);

        public Task<CvdtReadResult> ReadAsync(string peerId, string posixPath, long offset, int length, long knownSize, long knownMtimeMs, ushort priority = 0, CancellationToken ct = default) =>
            Task.FromResult(new CvdtReadResult(false, CovalFsError.Enoent, [], true));

        public Task<CovalFsError> WriteAsync(string peerId, string posixPath, long offset, ReadOnlyMemory<byte> data, CvdtWriteFlags flags = CvdtWriteFlags.None, CancellationToken ct = default) =>
            Task.FromResult(CovalFsError.Ok);

        public Task<CovalFsError> TruncateAsync(string peerId, string posixPath, long newSize, CancellationToken ct = default) =>
            Task.FromResult(CovalFsError.Ok);

        public Task<CovalFsError> FlushCloseAsync(string peerId, string posixPath, CancellationToken ct = default) =>
            Task.FromResult(CovalFsError.Ok);

        public Task<bool> MutateAsync(string peerId, VfsMutateRequestPayload request, CancellationToken ct = default) =>
            Task.FromResult(true);

        public void CancelActiveReads(string peerId, string posixPath) { }

        public void InvalidatePathCache(string peerId, string posixPath) =>
            InvalidatedPaths.Add((peerId, posixPath));
    }
}
