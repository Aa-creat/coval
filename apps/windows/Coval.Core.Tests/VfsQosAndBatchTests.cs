using Coval.Core.Vfs;
using Xunit;

namespace Coval.Core.Tests;

public sealed class VfsQosAndBatchTests
{
    [Fact]
    public async Task QosGate_CapsBulkTraffic_WhileKeepingInteractiveSlotsAvailable()
    {
        using var gate = new VfsQosGate(maxTotal: 6, reservedInteractive: 2);
        Assert.Equal(4, gate.MaxBulk);
        Assert.Equal(2, gate.ReservedInteractive);

        var bulkLeases = new List<VfsQosGate.Lease>();
        for (int i = 0; i < 4; i++)
        {
            bulkLeases.Add(await gate.AcquireAsync(VfsQosLane.Bulk));
        }

        // 5th bulk request must block while 4 bulk leases are held
        using var cts = new CancellationTokenSource(80);
        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await gate.AcquireAsync(VfsQosLane.Bulk, cts.Token));

        // Interactive lane must still acquire both reserved slots immediately
        using var i1 = await gate.AcquireAsync(VfsQosLane.Interactive);
        using var i2 = await gate.AcquireAsync(VfsQosLane.Interactive);

        foreach (var l in bulkLeases)
        {
            l.Dispose();
            l.Dispose(); // Must be idempotent
        }
    }

    [Fact]
    public async Task QosGate_SafeDisposeWhileLeasesInFlight()
    {
        var gate = new VfsQosGate(maxTotal: 4, reservedInteractive: 1);
        var lease = await gate.AcquireAsync(VfsQosLane.Bulk);
        gate.Dispose();
        // Releasing lease after gate.Dispose() must not throw ObjectDisposedException
        lease.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () =>
            await gate.AcquireAsync(VfsQosLane.Interactive));
    }

    [Fact]
    public void QosGate_ClassifiesPriorityThreshold()
    {
        Assert.Equal(VfsQosLane.Interactive, VfsQosGate.ClassifyPriority(0));
        Assert.Equal(VfsQosLane.Interactive, VfsQosGate.ClassifyPriority(60));
        Assert.Equal(VfsQosLane.Bulk, VfsQosGate.ClassifyPriority(100));
    }

    [Fact]
    public async Task QosGate_BulkCancelledWhileWaitingTotalSlots_ReleasesBulkSlot()
    {
        using var gate = new VfsQosGate(maxTotal: 2, reservedInteractive: 1);
        using var i1 = await gate.AcquireAsync(VfsQosLane.Interactive);
        using var i2 = await gate.AcquireAsync(VfsQosLane.Interactive);

        using var cts = new CancellationTokenSource(80);
        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await gate.AcquireAsync(VfsQosLane.Bulk, cts.Token));

        i2.Dispose();
        using var b1 = await gate.AcquireAsync(VfsQosLane.Bulk);
        Assert.NotNull(b1);
    }
}
