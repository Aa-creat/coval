namespace Coval.Core.Vfs;

public sealed record WinFspPathSnapshot(
    string WinPath,
    string PosixPath,
    bool IsDirectory,
    long SizeBytes,
    long ModifiedMs);

public sealed record WinFspCleanupAction(
    string WinPath,
    string PosixPath,
    bool ShouldDelete,
    bool ShouldFlush);

public sealed record WinFspCloseAction(
    string WinPath,
    string PosixPath,
    bool LastHandleClosed,
    bool ShouldDelete,
    bool ShouldFlush);

/// <summary>
/// Thread-safe handle table separating per-open handle state from shared per-path FCB state
/// so concurrent WinFsp handles do not clobber DeleteOnClose/WasWritten or race with Rename.
/// </summary>
public sealed class WinFspHandleTable
{
    private readonly object _gate = new();
    private readonly Dictionary<IntPtr, OpenHandle> _handles = new();
    private readonly Dictionary<string, FileFcb> _fcbs = new(StringComparer.OrdinalIgnoreCase);
    private long _nextHandleId = 1;

    public IntPtr Open(
        string normWinPath,
        string posixPath,
        bool isDirectory,
        long sizeBytes,
        long modifiedMs,
        bool markWritten = false)
    {
        lock (_gate)
        {
            if (!_fcbs.TryGetValue(normWinPath, out FileFcb? fcb))
            {
                fcb = new FileFcb(normWinPath, posixPath, isDirectory, sizeBytes, modifiedMs);
                _fcbs[normWinPath] = fcb;
            }
            else
            {
                fcb.PosixPath = posixPath;
                fcb.IsDirectory = isDirectory;
                if (!fcb.Dirty)
                {
                    fcb.SizeBytes = sizeBytes;
                    fcb.ModifiedMs = modifiedMs;
                }
            }

            fcb.RefCount++;
            if (markWritten) fcb.Dirty = true;

            IntPtr handle = new(Interlocked.Increment(ref _nextHandleId));
            _handles[handle] = new OpenHandle(handle, fcb, markWritten);
            fcb.OwnedHandles.Add(handle);
            return handle;
        }
    }

    public bool TryGetSnapshot(IntPtr handle, out WinFspPathSnapshot snapshot)
    {
        lock (_gate)
        {
            if (!_handles.TryGetValue(handle, out OpenHandle? h))
            {
                snapshot = default!;
                return false;
            }
            FileFcb f = h.Fcb;
            snapshot = new WinFspPathSnapshot(f.WinPath, f.PosixPath, f.IsDirectory, f.SizeBytes, f.ModifiedMs);
            return true;
        }
    }

    public bool TryRecordWrite(IntPtr handle, long newEndOffset, long modifiedMs, out WinFspPathSnapshot snapshot)
    {
        lock (_gate)
        {
            if (!_handles.TryGetValue(handle, out OpenHandle? h))
            {
                snapshot = default!;
                return false;
            }
            h.WasWritten = true;
            FileFcb f = h.Fcb;
            f.Dirty = true;
            if (newEndOffset > f.SizeBytes) f.SizeBytes = newEndOffset;
            f.ModifiedMs = modifiedMs;
            snapshot = new WinFspPathSnapshot(f.WinPath, f.PosixPath, f.IsDirectory, f.SizeBytes, f.ModifiedMs);
            return true;
        }
    }

    public bool TryRecordTruncate(IntPtr handle, long newSize, long modifiedMs, out WinFspPathSnapshot snapshot)
    {
        lock (_gate)
        {
            if (!_handles.TryGetValue(handle, out OpenHandle? h))
            {
                snapshot = default!;
                return false;
            }
            h.WasWritten = true;
            FileFcb f = h.Fcb;
            f.Dirty = true;
            f.SizeBytes = newSize;
            f.ModifiedMs = modifiedMs;
            snapshot = new WinFspPathSnapshot(f.WinPath, f.PosixPath, f.IsDirectory, f.SizeBytes, f.ModifiedMs);
            return true;
        }
    }

    public bool TryConsumeFlush(IntPtr handle, out WinFspPathSnapshot snapshot)
    {
        lock (_gate)
        {
            if (!_handles.TryGetValue(handle, out OpenHandle? h))
            {
                snapshot = default!;
                return false;
            }
            FileFcb f = h.Fcb;
            if (!h.WasWritten || !f.Dirty)
            {
                snapshot = default!;
                return false;
            }
            h.WasWritten = false;
            f.Dirty = false;
            snapshot = new WinFspPathSnapshot(f.WinPath, f.PosixPath, f.IsDirectory, f.SizeBytes, f.ModifiedMs);
            return true;
        }
    }

    public bool TrySetDelete(IntPtr handle, bool deleteFile)
    {
        lock (_gate)
        {
            if (!_handles.TryGetValue(handle, out OpenHandle? h)) return false;
            if (h.DeleteOnClose != deleteFile)
            {
                h.DeleteOnClose = deleteFile;
                h.Fcb.DeleteVotes += deleteFile ? 1 : -1;
                h.Fcb.PendingDelete = h.Fcb.DeleteVotes > 0;
            }
            return true;
        }
    }

    public bool TryRename(
        IntPtr handle,
        string newNormWinPath,
        string newPosixPath,
        out string oldWinPath,
        out string oldPosixPath)
    {
        lock (_gate)
        {
            if (!_handles.TryGetValue(handle, out OpenHandle? h))
            {
                oldWinPath = string.Empty;
                oldPosixPath = string.Empty;
                return false;
            }
            FileFcb f = h.Fcb;
            oldWinPath = f.WinPath;
            oldPosixPath = f.PosixPath;
            if (_fcbs.TryGetValue(oldWinPath, out FileFcb? cur) && ReferenceEquals(cur, f))
            {
                _fcbs.Remove(oldWinPath);
            }
            f.WinPath = newNormWinPath;
            f.PosixPath = newPosixPath;
            _fcbs[newNormWinPath] = f;
            return true;
        }
    }

    public bool TryCleanup(IntPtr handle, bool cleanupDeleteFlag, out WinFspCleanupAction action)
    {
        lock (_gate)
        {
            if (!_handles.TryGetValue(handle, out OpenHandle? h))
            {
                action = default!;
                return false;
            }
            FileFcb f = h.Fcb;
            if (cleanupDeleteFlag)
            {
                h.DeleteOnClose = true;
                if (!f.PendingDelete)
                {
                    f.PendingDelete = true;
                    f.DeleteVotes = Math.Max(1, f.DeleteVotes);
                }
            }
            bool deleteNow = (cleanupDeleteFlag || h.DeleteOnClose || f.PendingDelete) && f.RefCount == 1;
            if (deleteNow)
            {
                f.PendingDelete = false;
                f.DeleteVotes = 0;
                h.DeleteOnClose = false;
                f.Dirty = false;
                h.WasWritten = false;
                action = new WinFspCleanupAction(f.WinPath, f.PosixPath, ShouldDelete: true, ShouldFlush: false);
                return true;
            }

            bool flushNow = h.WasWritten && f.Dirty;
            if (flushNow)
            {
                h.WasWritten = false;
                f.Dirty = false;
            }
            action = new WinFspCleanupAction(f.WinPath, f.PosixPath, ShouldDelete: false, ShouldFlush: flushNow);
            return true;
        }
    }

    public bool TryClose(IntPtr handle, out WinFspCloseAction action)
    {
        lock (_gate)
        {
            if (!_handles.TryGetValue(handle, out OpenHandle? h))
            {
                action = default!;
                return false;
            }
            FileFcb f = h.Fcb;
            f.RefCount--;
            bool lastClosed = f.RefCount <= 0;
            if (!lastClosed)
            {
                // Keep handle mapped while FCB RefCount > 0 so WinFsp FCB UserContext reuse
                // (e.g. OnGetFileInfo/OnReadDirectory on the first handle) never hits GetFileInfo MISS.
                action = new WinFspCloseAction(f.WinPath, f.PosixPath, LastHandleClosed: false, ShouldDelete: false, ShouldFlush: false);
                return true;
            }

            foreach (IntPtr owned in f.OwnedHandles)
            {
                _handles.Remove(owned);
            }
            f.OwnedHandles.Clear();
            if (_fcbs.TryGetValue(f.WinPath, out FileFcb? cur) && ReferenceEquals(cur, f))
            {
                _fcbs.Remove(f.WinPath);
            }
            bool shouldDelete = f.PendingDelete;
            bool shouldFlush = !shouldDelete && (h.WasWritten || f.Dirty);
            action = new WinFspCloseAction(f.WinPath, f.PosixPath, LastHandleClosed: true, ShouldDelete: shouldDelete, ShouldFlush: shouldFlush);
            return true;
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _handles.Clear();
            _fcbs.Clear();
        }
    }

    private sealed class FileFcb(string winPath, string posixPath, bool isDir, long size, long mtimeMs)
    {
        public string WinPath = winPath;
        public string PosixPath = posixPath;
        public bool IsDirectory = isDir;
        public long SizeBytes = size;
        public long ModifiedMs = mtimeMs;
        public int RefCount;
        public int DeleteVotes;
        public bool PendingDelete;
        public bool Dirty;
        public readonly List<IntPtr> OwnedHandles = new();
    }

    private sealed class OpenHandle(IntPtr handle, FileFcb fcb, bool wasWritten)
    {
        public readonly IntPtr Handle = handle;
        public readonly FileFcb Fcb = fcb;
        public bool WasWritten = wasWritten;
        public bool DeleteOnClose;
    }
}
