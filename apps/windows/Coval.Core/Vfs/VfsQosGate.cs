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
/// </summary>
public sealed class VfsQosGate : IDisposable
{
    private readonly SemaphoreSlim _totalSlots;
    private readonly SemaphoreSlim _bulkSlots;
    private int _disposed;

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
        if (lane == VfsQosLane.Bulk)
        {
            await _bulkSlots.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await _totalSlots.WaitAsync(ct).ConfigureAwait(false);
                return new Lease(this, isBulk: true);
            }
            catch
            {
                _bulkSlots.Release();
                throw;
            }
        }

        await _totalSlots.WaitAsync(ct).ConfigureAwait(false);
        return new Lease(this, isBulk: false);
    }

    public static VfsQosLane ClassifyPriority(ushort priority) =>
        priority >= 100 ? VfsQosLane.Bulk : VfsQosLane.Interactive;

    private void Release(bool isBulk)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        _totalSlots.Release();
        if (isBulk) _bulkSlots.Release();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _totalSlots.Dispose();
        _bulkSlots.Dispose();
    }

    public struct Lease : IDisposable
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
            gate?.Release(_isBulk);
        }
    }
}
