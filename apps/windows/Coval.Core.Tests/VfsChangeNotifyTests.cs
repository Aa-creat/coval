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
}
