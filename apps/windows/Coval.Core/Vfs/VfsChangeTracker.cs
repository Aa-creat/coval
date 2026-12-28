using System.Collections.Concurrent;

namespace Coval.Core.Vfs;

/// <summary>
/// Tracks per-peer VFS path and parent-directory mutation epochs with burst coalescing
/// so WinFsp directory/stat caches stay coherent with remote device changes.
/// </summary>
public sealed class VfsChangeTracker : IDisposable
{
    public const int DefaultCoalesceWindowMs = 150;
    private readonly ConcurrentDictionary<string, long> _epochs = new(StringComparer.Ordinal);
    private readonly object _batchLock = new();
    private readonly Dictionary<string, HashSet<string>> _pendingParents = new(StringComparer.Ordinal);
    private readonly int _coalesceWindowMs;
    private long _globalEpoch;
    private Timer? _flushTimer;
    private bool _disposed;

    public event Action<string, IReadOnlyList<string>>? BatchInvalidated;

    public VfsChangeTracker(int coalesceWindowMs = DefaultCoalesceWindowMs)
    {
        _coalesceWindowMs = Math.Clamp(coalesceWindowMs, 10, 5_000);
    }

    public long NotifyPathChanged(string peerId, string posixPath)
    {
        string norm = NormalizePosix(posixPath);
        string parent = GetParentPosix(norm);
        long epoch = Interlocked.Increment(ref _globalEpoch);

        _epochs.AddOrUpdate(MakeKey(peerId, norm), epoch, static (_, prev) => Math.Max(prev, epoch));
        _epochs.AddOrUpdate(MakeKey(peerId, parent), epoch, static (_, prev) => Math.Max(prev, epoch));

        lock (_batchLock)
        {
            if (_disposed) return epoch;
            if (!_pendingParents.TryGetValue(peerId, out var set))
            {
                set = new HashSet<string>(StringComparer.Ordinal);
                _pendingParents[peerId] = set;
            }
            set.Add(parent);
            _flushTimer ??= new Timer(_ => FlushPending(), null, _coalesceWindowMs, Timeout.Infinite);
        }
        return epoch;
    }

    public long GetPathEpoch(string peerId, string posixPath)
    {
        string norm = NormalizePosix(posixPath);
        long selfEpoch = _epochs.TryGetValue(MakeKey(peerId, norm), out long e1) ? e1 : 0;
        string parent = GetParentPosix(norm);
        long parentEpoch = _epochs.TryGetValue(MakeKey(peerId, parent), out long e2) ? e2 : 0;
        return Math.Max(selfEpoch, parentEpoch);
    }

    public void FlushNow() => FlushPending();

    public void Dispose()
    {
        lock (_batchLock)
        {
            if (_disposed) return;
            _disposed = true;
            _flushTimer?.Dispose();
            _flushTimer = null;
            _pendingParents.Clear();
        }
    }

    private void FlushPending()
    {
        List<(string PeerId, List<string> Parents)> batches = [];
        lock (_batchLock)
        {
            if (_disposed) return;
            _flushTimer?.Dispose();
            _flushTimer = null;
            foreach (var kv in _pendingParents)
            {
                if (kv.Value.Count > 0)
                {
                    batches.Add((kv.Key, [.. kv.Value]));
                }
            }
            _pendingParents.Clear();
        }
        foreach (var (peerId, parents) in batches)
        {
            try
            {
                BatchInvalidated?.Invoke(peerId, parents);
            }
            catch
            {
                // Isolate subscriber exceptions so timer threads never crash the host process.
            }
        }
    }

    public static string NormalizePosix(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw == "/") return "/";
        string s = raw.Replace('\\', '/').TrimEnd('/');
        return s.StartsWith('/') ? s : "/" + s;
    }

    public static string GetParentPosix(string normalizedPosix)
    {
        if (string.IsNullOrEmpty(normalizedPosix) || normalizedPosix == "/") return "/";
        int idx = normalizedPosix.LastIndexOf('/');
        return idx <= 0 ? "/" : normalizedPosix[..idx];
    }

    private static string MakeKey(string peerId, string posixPath) => $"{peerId}:{posixPath}";
}
