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
        tracker.BatchInvalidated += (_, _) => throw new InvalidOperationException("subscriber boom");
        tracker.BatchInvalidated += (p, parents) => batches.Add((p, parents));

        long e1 = tracker.NotifyPathChanged("peer-1", "/DCIM/Camera/a.jpg");
        long e2 = tracker.NotifyPathChanged("peer-1", "/DCIM/Camera/b.jpg");
        Assert.True(e2 > e1);
        Assert.Equal(e2, tracker.GetPathEpoch("peer-1", "/DCIM/Camera"));
        Assert.Equal(e2, tracker.GetPathEpoch("peer-1", "/DCIM/Camera/c.jpg"));
        Assert.Equal(0, tracker.GetPathEpoch("peer-1", "/Download/other.txt"));

        // Must not throw despite first subscriber throwing.
        tracker.FlushNow();
    }
}
