namespace Coval.Core.Vfs;

public enum VfsQosLane
{
    Interactive = 0,
    Bulk = 1
}

/// <summary>
/// Dual-lane async QoS gate for CVDT connections.
/// Reserves Interactive slots (Stat / ListDir / light head reads / user reads)
/// so bulk sequential prefetch or multi-GB copy traffic can never starve UI browsing.
/// Uses reference-counted disposal and a reference-type Lease so concurrent Dispose()
/// or repeated Lease.Dispose() never throws ObjectDisposedException or SemaphoreFullException.
/// </summary>
public sealed class VfsQosGate : IDisposable
{
    private readonly SemaphoreSlim _totalSlots;
    private readonly SemaphoreSlim _bulkSlots;
    private int _disposed;
    private int _activeRefs = 1; // 1 for the gate itself; semaphores disposed only when refcount hits 0

    public int MaxTotal { get; }
    public int MaxBulk { get; }
    public int ReservedInteractive => MaxTotal - MaxBulk;

    public VfsQosGate(int maxTotal = 6, int reservedInteractive = 2)
    {
        MaxTotal = Math.Max(2, maxTotal);
        int reserved = Math.Clamp(reservedInteractive, 1, MaxTotal - 1);
        MaxBulk = MaxTotal - reserved;
        _totalSlots = new SemaphoreSlim(MaxTotal, MaxTotal);
        _bulkSlots = new SemaphoreSlim(MaxBulk, MaxBulk);
    }

    public async ValueTask<Lease> AcquireAsync(VfsQosLane lane, CancellationToken ct = default)
    {
        if (!TryAddRef()) throw new ObjectDisposedException(nameof(VfsQosGate));
        bool bulkAcquired = false;
        try
        {
            if (lane == VfsQosLane.Bulk)
            {
                await _bulkSlots.WaitAsync(ct).ConfigureAwait(false);
                bulkAcquired = true;
            }
            await _totalSlots.WaitAsync(ct).ConfigureAwait(false);
            return new Lease(this, isBulk: lane == VfsQosLane.Bulk);
        }
        catch
        {
            if (bulkAcquired) _bulkSlots.Release();
            ReleaseRef();
            throw;
        }
    }

    public static VfsQosLane ClassifyPriority(ushort priority) =>
        priority >= 100 ? VfsQosLane.Bulk : VfsQosLane.Interactive;

    private void ReleaseLease(bool isBulk)
    {
        _totalSlots.Release();
        if (isBulk) _bulkSlots.Release();
        ReleaseRef();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        ReleaseRef();
    }

    private bool TryAddRef()
    {
        while (true)
        {
            int cur = Volatile.Read(ref _activeRefs);
            if (cur == 0 || Volatile.Read(ref _disposed) != 0) return false;
            if (Interlocked.CompareExchange(ref _activeRefs, cur + 1, cur) == cur) return true;
        }
    }

    private void ReleaseRef()
    {
        if (Interlocked.Decrement(ref _activeRefs) == 0)
        {
            _totalSlots.Dispose();
            _bulkSlots.Dispose();
        }
    }

    public sealed class Lease : IDisposable
    {
        private VfsQosGate? _gate;
        private readonly bool _isBulk;

        internal Lease(VfsQosGate gate, bool isBulk)
        {
            _gate = gate;
            _isBulk = isBulk;
        }

        public void Dispose()
        {
            VfsQosGate? gate = Interlocked.Exchange(ref _gate, null);
            gate?.ReleaseLease(_isBulk);
        }
    }
}
