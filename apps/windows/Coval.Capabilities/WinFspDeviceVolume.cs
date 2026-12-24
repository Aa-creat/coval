using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Text;
using Coval.Core.Protocol;
using Coval.Core.Vfs;

namespace Coval.Capabilities;

internal sealed unsafe class WinFspDeviceVolume : IDisposable
{
    private const long DirCacheTtlMs = 30_000;
    private const long SpaceCacheTtlMs = 30_000;
    private readonly string _peerId;
    private readonly string _label;
    private readonly IRemoteFsClient _fs;
    private readonly WinFspPathMapper _mapper = new();
    private readonly ConcurrentDictionary<string, CachedDir> _dirCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<IntPtr, OpenFileCtx> _openHandles = new();
    private readonly Dictionary<string, OpenFileCtx> _pathContexts = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _handleGate = new();
    private long _nextHandleId = 1;
    private ulong _cachedTotalBytes;
    private ulong _cachedFreeBytes;
    private long _spaceFetchedAtMonoMs;
    private int _spaceRefreshInFlight;
    private IntPtr _fsPtr;
    private IntPtr _ifacePtr;

    private readonly Delegate[] _pinnedCallbacks;

    public string DriveLetter { get; }

    public WinFspDeviceVolume(string peerId, string label, string driveLetter, IRemoteFsClient fs)
    {
        _peerId = peerId;
        _label = string.IsNullOrWhiteSpace(label) ? "Coval" : label;
        DriveLetter = driveLetter;
        _fs = fs;
        _pinnedCallbacks =
        [
            new WinFspNative.GetVolumeInfoDelegate(OnGetVolumeInfo),
            new WinFspNative.GetSecurityByNameDelegate(OnGetSecurityByName),
            new WinFspNative.CreateDelegate(OnCreate),
            new WinFspNative.OpenDelegate(OnOpen),
            new WinFspNative.OverwriteDelegate(OnOverwrite),
            new WinFspNative.CleanupDelegate(OnCleanup),
            new WinFspNative.CloseDelegate(OnClose),
            new WinFspNative.ReadDelegate(OnRead),
            new WinFspNative.WriteDelegate(OnWrite),
            new WinFspNative.FlushDelegate(OnFlush),
            new WinFspNative.GetFileInfoDelegate(OnGetFileInfo),
            new WinFspNative.SetFileSizeDelegate(OnSetFileSize),
            new WinFspNative.CanDeleteDelegate(OnCanDelete),
            new WinFspNative.SetDeleteDelegate(OnSetDelete),
            new WinFspNative.RenameDelegate(OnRename),
            new WinFspNative.GetSecurityDelegate(OnGetSecurity),
            new WinFspNative.ReadDirectoryDelegate(OnReadDirectory)
        ];
    }

    public bool Start()
    {
        var vp = new WinFspNative.FSP_FSCTL_VOLUME_PARAMS
        {
            SectorSize = 4096, SectorsPerAllocationUnit = 1, MaxComponentLength = 255,
            VolumeCreationTime = (ulong)DateTime.UtcNow.ToFileTimeUtc(),
            VolumeSerialNumber = (uint)_peerId.GetHashCode(StringComparison.Ordinal),
            TransactTimeout = 0, IrpTimeout = 60_000, FileInfoTimeout = 10_000,
            VolumeInfoTimeout = 30_000, DirInfoTimeout = 10_000, SecurityTimeout = 60_000,
            Flags = 0x00000006
        };
        WinFspNative.WriteFixedString(vp.FileSystemName, 16, "CovalFS");

        var iface = new WinFspNative.FSP_FILE_SYSTEM_INTERFACE
        {
            GetVolumeInfo = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[0]), GetSecurityByName = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[1]),
            Create = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[2]), Open = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[3]),
            Overwrite = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[4]), Cleanup = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[5]),
            Close = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[6]), Read = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[7]),
            Write = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[8]), Flush = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[9]),
            GetFileInfo = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[10]), SetFileSize = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[11]),
            CanDelete = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[12]), SetDelete = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[13]),
            Rename = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[14]), GetSecurity = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[15]),
            ReadDirectory = Marshal.GetFunctionPointerForDelegate(_pinnedCallbacks[16])
        };

        _ifacePtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinFspNative.FSP_FILE_SYSTEM_INTERFACE>());
        Marshal.StructureToPtr(iface, _ifacePtr, false);

        uint hrCreate = WinFspNative.FspFileSystemCreate("WinFsp.Disk", in vp, _ifacePtr, out _fsPtr);
        WinFspDriveHost.Log($"FspFileSystemCreate drive={DriveLetter} status=0x{hrCreate:X8} fsPtr=0x{_fsPtr:X}");
        if (hrCreate != WinFspNative.STATUS_SUCCESS) return false;
        // WinFsp defaults OpGuardStrategy to FSP_FILE_SYSTEM_OPERATION_GUARD_STRATEGY_FINE (0).
        uint hrMount = WinFspNative.FspFileSystemSetMountPoint(_fsPtr, DriveLetter);
        WinFspDriveHost.Log($"FspFileSystemSetMountPoint drive={DriveLetter} status=0x{hrMount:X8}");
        if (hrMount != WinFspNative.STATUS_SUCCESS) return false;
        uint hrDisp = WinFspNative.FspFileSystemStartDispatcher(_fsPtr, 0);
        WinFspDriveHost.Log($"FspFileSystemStartDispatcher drive={DriveLetter} status=0x{hrDisp:X8}");
        return hrDisp == WinFspNative.STATUS_SUCCESS;
    }

    private uint OnGetVolumeInfo(IntPtr fs, WinFspNative.FSP_FSCTL_VOLUME_INFO* info)
    {
        RefreshSpaceIfStale();
        info->TotalSize = _cachedTotalBytes > 0 ? _cachedTotalBytes : 1024UL * 1024 * 1024;
        info->FreeSize = _cachedTotalBytes > 0 ? Math.Min(_cachedFreeBytes, _cachedTotalBytes) : 0UL;
        string lbl = _label.Length > 31 ? _label[..31] : _label;
        WinFspNative.WriteFixedString(info->VolumeLabel, 32, lbl);
        info->VolumeLabelLength = (ushort)(lbl.Length * 2);
        return WinFspNative.STATUS_SUCCESS;
    }

    private void RefreshSpaceIfStale()
    {
        long now = Environment.TickCount64;
        if (_spaceFetchedAtMonoMs != 0 && now - _spaceFetchedAtMonoMs < SpaceCacheTtlMs) return;
        if (_spaceFetchedAtMonoMs == 0) { TryFetchSpace(TimeSpan.FromMilliseconds(1500)); return; }
        if (Interlocked.CompareExchange(ref _spaceRefreshInFlight, 1, 0) != 0) return;
        _ = Task.Run(() => { try { TryFetchSpace(TimeSpan.FromSeconds(5)); } finally { Interlocked.Exchange(ref _spaceRefreshInFlight, 0); } });
    }

    private void TryFetchSpace(TimeSpan timeout)
    {
        try
        {
            VfsStatResultPayload? st = _fs.StatAsync(_peerId, "/").WaitAsync(timeout).GetAwaiter().GetResult();
            if (st is not null && st.Ok && st.TotalBytes > 0) { _cachedTotalBytes = (ulong)st.TotalBytes; _cachedFreeBytes = (ulong)Math.Max(0, st.FreeBytes); _spaceFetchedAtMonoMs = Environment.TickCount64; }
        }
        catch { }
    }

    private uint OnGetSecurity(IntPtr fs, IntPtr fileContext, IntPtr securityDesc, ulong* securityDescSize) =>
        WinFspNative.CopySecurityDescriptor(securityDesc, securityDescSize);

    private uint OnGetSecurityByName(IntPtr fs, char* fileNamePtr, uint* fileAttributes, IntPtr securityDesc, ulong* securityDescSize)
    {
        try
        {
            string winPath = new(fileNamePtr);
            if (WinFspPathMapper.IsSystemNoisePath(winPath) || !TryStatWinPath(winPath, out _, out bool isDir, out _, out _)) return WinFspNative.STATUS_OBJECT_NAME_NOT_FOUND;
            if (fileAttributes != null) { bool h = WinFspNative.IsHiddenDotName(winPath); *fileAttributes = isDir ? (WinFspNative.FILE_ATTRIBUTE_DIRECTORY | (h ? WinFspNative.FILE_ATTRIBUTE_HIDDEN : 0u)) : (h ? WinFspNative.FILE_ATTRIBUTE_HIDDEN : WinFspNative.FILE_ATTRIBUTE_NORMAL); }
            return WinFspNative.CopySecurityDescriptor(securityDesc, securityDescSize);
        }
        catch (Exception ex) { WinFspDriveHost.Log($"OnGetSecurityByName EX drive={DriveLetter}: {ex.Message}"); return WinFspNative.STATUS_IO_DEVICE_ERROR; }
    }

    private OpenFileCtx AcquireOrCreateHandle(string normWin, string posixPath, bool isDir, long size, long mtimeMs)
    {
        lock (_handleGate)
        {
            if (_pathContexts.TryGetValue(normWin, out var existing))
            {
                existing.RefCount++;
                existing.PosixPath = posixPath;
                existing.IsDirectory = isDir;
                if (!existing.WasWritten) { existing.SizeBytes = size; existing.ModifiedMs = mtimeMs; }
                return existing;
            }
            IntPtr handle = new(Interlocked.Increment(ref _nextHandleId));
            var ctx = new OpenFileCtx(handle, normWin, posixPath, isDir, size, mtimeMs);
            _pathContexts[normWin] = ctx;
            _openHandles[handle] = ctx;
            return ctx;
        }
    }

    private uint OnOpen(IntPtr fs, char* fileNamePtr, uint createOpts, uint grantedAccess, IntPtr* fileContext, WinFspNative.FSP_FSCTL_FILE_INFO* fileInfo)
    {
        try
        {
            string winPath = new(fileNamePtr);
            if (WinFspPathMapper.IsSystemNoisePath(winPath) || !TryStatWinPath(winPath, out string posixPath, out bool isDir, out long size, out long mtimeMs))
                return WinFspNative.STATUS_OBJECT_NAME_NOT_FOUND;
            OpenFileCtx ctx = AcquireOrCreateHandle(WinFspPathMapper.NormalizeWinPath(winPath), posixPath, isDir, size, mtimeMs);
            *fileContext = ctx.Handle;
            WinFspNative.FillFileInfo(fileInfo, ctx.IsDirectory, ctx.SizeBytes, ctx.ModifiedMs, WinFspNative.IsHiddenDotName(winPath));
            return WinFspNative.STATUS_SUCCESS;
        }
        catch (Exception ex) { WinFspDriveHost.Log($"OnOpen EX drive={DriveLetter}: {ex.Message}"); return WinFspNative.STATUS_IO_DEVICE_ERROR; }
    }

    private uint OnCreate(IntPtr fs, char* fileNamePtr, uint createOpts, uint grantedAccess, uint fileAttrs, IntPtr sd, ulong allocSize, IntPtr* fileContext, WinFspNative.FSP_FSCTL_FILE_INFO* fileInfo)
    {
        string winPath = new(fileNamePtr);
        if (WinFspPathMapper.IsSystemNoisePath(winPath)) return WinFspNative.STATUS_ACCESS_DENIED;
        string normWin = WinFspPathMapper.NormalizeWinPath(winPath);
        string posixPath = _mapper.ResolveWinToPosix(normWin);
        bool isDir = (fileAttrs & WinFspNative.FILE_ATTRIBUTE_DIRECTORY) != 0;

        bool ok = isDir
            ? _fs.MutateAsync(_peerId, new VfsMutateRequestPayload("mkdir", posixPath)).GetAwaiter().GetResult()
            : _fs.WriteAsync(_peerId, posixPath, 0, ReadOnlyMemory<byte>.Empty, CvdtWriteFlags.CreateTruncate).GetAwaiter().GetResult() == CovalFsError.Ok;
        if (!ok) return WinFspNative.STATUS_IO_DEVICE_ERROR;

        InvalidateDirCache(WinFspPathMapper.GetParentWinPath(normWin));
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        OpenFileCtx ctx = AcquireOrCreateHandle(normWin, posixPath, isDir, 0, nowMs);
        ctx.WasWritten = !isDir;
        *fileContext = ctx.Handle;
        WinFspNative.FillFileInfo(fileInfo, isDir, 0, nowMs);
        return WinFspNative.STATUS_SUCCESS;
    }

    private uint OnOverwrite(IntPtr fs, IntPtr fileContext, uint fileAttrs, byte replaceFileAttrs, ulong allocSize, WinFspNative.FSP_FSCTL_FILE_INFO* fileInfo)
    {
        if (!_openHandles.TryGetValue(fileContext, out var ctx)) return WinFspNative.STATUS_INVALID_PARAMETER;
        CovalFsError err = _fs.TruncateAsync(_peerId, ctx.PosixPath, 0).GetAwaiter().GetResult();
        if (err != CovalFsError.Ok) return WinFspNative.MapFsErrorToNtStatus(err);
        ctx.SizeBytes = 0;
        ctx.WasWritten = true;
        WinFspNative.FillFileInfo(fileInfo, false, 0, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        return WinFspNative.STATUS_SUCCESS;
    }

    private void OnCleanup(IntPtr fs, IntPtr fileContext, char* fileNamePtr, uint flags)
    {
        if (!_openHandles.TryGetValue(fileContext, out var ctx)) return;
        if ((flags & WinFspNative.FspCleanupDelete) != 0 && ctx.DeleteOnClose)
        {
            _ = _fs.MutateAsync(_peerId, new VfsMutateRequestPayload("delete", ctx.PosixPath)).GetAwaiter().GetResult();
            _mapper.OnDelete(ctx.WinPath);
            _fs.InvalidatePathCache(_peerId, ctx.PosixPath);
            InvalidateDirCache(WinFspPathMapper.GetParentWinPath(ctx.WinPath));
        }
        else if (ctx.WasWritten)
        {
            _ = _fs.FlushCloseAsync(_peerId, ctx.PosixPath).GetAwaiter().GetResult();
            ctx.WasWritten = false;
        }
    }

    private void OnClose(IntPtr fs, IntPtr fileContext)
    {
        OpenFileCtx? released = null;
        lock (_handleGate)
        {
            if (_openHandles.TryGetValue(fileContext, out var ctx) && --ctx.RefCount <= 0)
            {
                _openHandles.TryRemove(fileContext, out _);
                if (_pathContexts.TryGetValue(ctx.WinPath, out var cur) && ReferenceEquals(cur, ctx)) _pathContexts.Remove(ctx.WinPath);
                released = ctx;
            }
        }
        if (released is not null) { _fs.CancelActiveReads(_peerId, released.PosixPath); if (released.WasWritten) _ = _fs.FlushCloseAsync(_peerId, released.PosixPath).GetAwaiter().GetResult(); }
    }

    private uint OnRead(IntPtr fs, IntPtr fileContext, IntPtr buffer, ulong offset, uint length, uint* bytesTransferred)
    {
        *bytesTransferred = 0;
        if (!_openHandles.TryGetValue(fileContext, out var ctx) || ctx.IsDirectory) return WinFspNative.STATUS_INVALID_PARAMETER;
        if ((long)offset >= ctx.SizeBytes) return WinFspNative.STATUS_END_OF_FILE;
        int target = (int)Math.Min(length, (ulong)Math.Max(0, ctx.SizeBytes - (long)offset));
        int copied = 0;
        while (copied < target)
        {
            CvdtReadResult res = _fs.ReadAsync(_peerId, ctx.PosixPath, (long)offset + copied, target - copied, ctx.SizeBytes, ctx.ModifiedMs).GetAwaiter().GetResult();
            if (!res.Ok) return copied > 0 ? WinFspNative.STATUS_SUCCESS : WinFspNative.MapFsErrorToNtStatus(res.Error);
            if (res.Data.Length == 0) break;
            int n = Math.Min(target - copied, res.Data.Length);
            Marshal.Copy(res.Data, 0, buffer + copied, n);
            copied += n;
            *bytesTransferred = (uint)copied;
            if (res.Eof && (long)offset + copied >= ctx.SizeBytes) break;
        }
        return copied > 0 ? WinFspNative.STATUS_SUCCESS : WinFspNative.STATUS_END_OF_FILE;
    }

    private uint OnWrite(IntPtr fs, IntPtr fileContext, IntPtr buffer, ulong offset, uint length, byte writeToEof, byte constrainedIo, uint* bytesTransferred, WinFspNative.FSP_FSCTL_FILE_INFO* fileInfo)
    {
        *bytesTransferred = 0;
        if (!_openHandles.TryGetValue(fileContext, out var ctx) || ctx.IsDirectory) return WinFspNative.STATUS_INVALID_PARAMETER;
        long targetOffset = writeToEof != 0 ? ctx.SizeBytes : (long)offset;
        byte[] data = new byte[length];
        if (length > 0) Marshal.Copy(buffer, data, 0, (int)length);
        CovalFsError err = _fs.WriteAsync(_peerId, ctx.PosixPath, targetOffset, data).GetAwaiter().GetResult();
        if (err != CovalFsError.Ok) return WinFspNative.MapFsErrorToNtStatus(err);
        ctx.WasWritten = true;
        if (targetOffset + length > ctx.SizeBytes) ctx.SizeBytes = targetOffset + length;
        ctx.ModifiedMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        *bytesTransferred = length;
        WinFspNative.FillFileInfo(fileInfo, false, ctx.SizeBytes, ctx.ModifiedMs);
        return WinFspNative.STATUS_SUCCESS;
    }

    private uint OnFlush(IntPtr fs, IntPtr fileContext, WinFspNative.FSP_FSCTL_FILE_INFO* fileInfo)
    {
        if (fileContext != IntPtr.Zero && _openHandles.TryGetValue(fileContext, out var ctx) && ctx.WasWritten)
        {
            _ = _fs.FlushCloseAsync(_peerId, ctx.PosixPath).GetAwaiter().GetResult();
            ctx.WasWritten = false;
            WinFspNative.FillFileInfo(fileInfo, ctx.IsDirectory, ctx.SizeBytes, ctx.ModifiedMs);
        }
        return WinFspNative.STATUS_SUCCESS;
    }

    private uint OnGetFileInfo(IntPtr fs, IntPtr fileContext, WinFspNative.FSP_FSCTL_FILE_INFO* fileInfo)
    {
        if (!_openHandles.TryGetValue(fileContext, out var ctx)) { WinFspDriveHost.Log($"GetFileInfo MISS drive={DriveLetter} h={fileContext}"); return WinFspNative.STATUS_INVALID_PARAMETER; }
        WinFspNative.FillFileInfo(fileInfo, ctx.IsDirectory, ctx.SizeBytes, ctx.ModifiedMs, WinFspNative.IsHiddenDotName(ctx.WinPath));
        return WinFspNative.STATUS_SUCCESS;
    }

    private uint OnSetFileSize(IntPtr fs, IntPtr fileContext, ulong newSize, byte setAllocSize, WinFspNative.FSP_FSCTL_FILE_INFO* fileInfo)
    {
        if (!_openHandles.TryGetValue(fileContext, out var ctx) || ctx.IsDirectory) return WinFspNative.STATUS_INVALID_PARAMETER;
        if (setAllocSize == 0)
        {
            CovalFsError err = _fs.TruncateAsync(_peerId, ctx.PosixPath, (long)newSize).GetAwaiter().GetResult();
            if (err != CovalFsError.Ok) return WinFspNative.MapFsErrorToNtStatus(err);
            ctx.SizeBytes = (long)newSize;
            ctx.WasWritten = true;
        }
        WinFspNative.FillFileInfo(fileInfo, false, ctx.SizeBytes, ctx.ModifiedMs);
        return WinFspNative.STATUS_SUCCESS;
    }

    private uint OnCanDelete(IntPtr fs, IntPtr fileContext, char* fileNamePtr) =>
        _openHandles.TryGetValue(fileContext, out var ctx) ? ((ctx.DeleteOnClose = true) ? WinFspNative.STATUS_SUCCESS : 0u) : WinFspNative.STATUS_INVALID_PARAMETER;
    private uint OnSetDelete(IntPtr fs, IntPtr fileContext, char* fileNamePtr, byte deleteFile)
    {
        if (!_openHandles.TryGetValue(fileContext, out var ctx)) return WinFspNative.STATUS_INVALID_PARAMETER;
        ctx.DeleteOnClose = deleteFile != 0; return WinFspNative.STATUS_SUCCESS;
    }

    private uint OnRename(IntPtr fs, IntPtr fileContext, char* oldNamePtr, char* newNamePtr, byte replaceIfExists)
    {
        if (!_openHandles.TryGetValue(fileContext, out var ctx)) return WinFspNative.STATUS_INVALID_PARAMETER;
        string newWin = WinFspPathMapper.NormalizeWinPath(new(newNamePtr));
        string newPosix = _mapper.ResolveWinToPosix(newWin);
        bool ok = _fs.MutateAsync(_peerId, new VfsMutateRequestPayload("rename", ctx.PosixPath, newPosix)).GetAwaiter().GetResult();
        if (!ok) return WinFspNative.STATUS_IO_DEVICE_ERROR;
        _mapper.OnRename(ctx.WinPath, newWin, newPosix);
        _fs.InvalidatePathCache(_peerId, ctx.PosixPath); _fs.InvalidatePathCache(_peerId, newPosix);
        InvalidateDirCache(WinFspPathMapper.GetParentWinPath(ctx.WinPath)); InvalidateDirCache(WinFspPathMapper.GetParentWinPath(newWin));
        lock (_handleGate)
        {
            if (_pathContexts.TryGetValue(ctx.WinPath, out var cur) && ReferenceEquals(cur, ctx)) _pathContexts.Remove(ctx.WinPath);
            ctx.WinPath = newWin; ctx.PosixPath = newPosix;
            _pathContexts[newWin] = ctx;
        }
        return WinFspNative.STATUS_SUCCESS;
    }

    private uint OnReadDirectory(IntPtr fs, IntPtr fileContext, char* patternPtr, char* markerPtr, IntPtr buffer, uint length, uint* bytesTransferred)
    {
        try
        {
            uint totalWritten = 0;
            *bytesTransferred = 0;
            if (!_openHandles.TryGetValue(fileContext, out var ctx) || !ctx.IsDirectory) { WinFspDriveHost.Log($"ReadDir MISS drive={DriveLetter} h={fileContext}"); return WinFspNative.STATUS_NOT_A_DIRECTORY; }
            List<(string WinName, VfsEntryDto Entry)> entries = GetOrFetchDirEntries(ctx.WinPath, ctx.PosixPath);
            string? marker = markerPtr != null ? new(markerPtr) : null;
            bool passedMarker = marker is null;
            if (ctx.WinPath != "\\")
            {
                foreach (string dot in new[] { ".", ".." })
                {
                    if (!passedMarker) { if (string.Equals(dot, marker, StringComparison.OrdinalIgnoreCase)) passedMarker = true; continue; }
                    if (!WinFspNative.TryAddDirEntry(dot, true, 0, ctx.ModifiedMs, buffer, length, ref totalWritten)) { *bytesTransferred = totalWritten; return WinFspNative.STATUS_SUCCESS; }
                }
            }
            int added = 0;
            foreach ((string winName, VfsEntryDto e) in entries)
            {
                if (!passedMarker) { if (string.Equals(winName, marker, StringComparison.OrdinalIgnoreCase)) passedMarker = true; continue; }
                if (!WinFspNative.TryAddDirEntry(winName, e.IsDirectory, e.SizeBytes, e.ModifiedMs, buffer, length, ref totalWritten))
                {
                    *bytesTransferred = totalWritten;
                    if (ctx.WinPath == "\\") WinFspDriveHost.Log($"ReadDir PARTIAL drive={DriveLetter} total={entries.Count} added={added} marker={marker ?? "null"} len={length} xfer={totalWritten}");
                    return WinFspNative.STATUS_SUCCESS;
                }
                added++;
            }
            WinFspNative.FspFileSystemAddDirInfo(IntPtr.Zero, buffer, length, ref totalWritten);
            *bytesTransferred = totalWritten;
            if (ctx.WinPath == "\\") WinFspDriveHost.Log($"ReadDir DONE drive={DriveLetter} total={entries.Count} added={added} marker={marker ?? "null"} len={length} xfer={totalWritten}");
            return WinFspNative.STATUS_SUCCESS;
        }
        catch (Exception ex) { WinFspDriveHost.Log($"ReadDir EX drive={DriveLetter}: {ex.Message}"); return WinFspNative.STATUS_IO_DEVICE_ERROR; }
    }

    private bool TryStatWinPath(string winPath, out string posixPath, out bool isDir, out long size, out long mtimeMs)
    {
        string norm = WinFspPathMapper.NormalizeWinPath(winPath);
        if (norm == "\\") { posixPath = "/"; isDir = true; size = 0; mtimeMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(); return true; }
        string parentWin = WinFspPathMapper.GetParentWinPath(norm);
        if (_dirCache.TryGetValue(parentWin, out var cached) && Environment.TickCount64 - cached.FetchedAtMonoMs < DirCacheTtlMs)
        {
            string leaf = norm[(norm.LastIndexOf('\\') + 1)..];
            foreach (var item in cached.Entries)
            {
                if (string.Equals(item.WinName, leaf, StringComparison.OrdinalIgnoreCase))
                {
                    posixPath = item.Entry.PosixPath; isDir = item.Entry.IsDirectory; size = item.Entry.SizeBytes; mtimeMs = item.Entry.ModifiedMs;
                    return true;
                }
            }
        }
        posixPath = _mapper.ResolveWinToPosix(norm);
        VfsStatResultPayload? st = _fs.StatAsync(_peerId, posixPath).GetAwaiter().GetResult();
        if ((st is null || !st.Ok || !st.Exists) && WinFspPathMapper.HasSanitizedCandidateChars(norm))
        {
            _ = GetOrFetchDirEntries(parentWin, _mapper.ResolveWinToPosix(parentWin), forceRefresh: true);
            posixPath = _mapper.ResolveWinToPosix(norm);
            st = _fs.StatAsync(_peerId, posixPath).GetAwaiter().GetResult();
        }
        if (st is not null && st.Ok && st.Exists) { isDir = st.IsDirectory; size = st.SizeBytes; mtimeMs = st.ModifiedMs; return true; }
        isDir = false; size = 0; mtimeMs = 0;
        return false;
    }

    private List<(string WinName, VfsEntryDto Entry)> GetOrFetchDirEntries(string winPath, string posixPath, bool forceRefresh = false)
    {
        string norm = WinFspPathMapper.NormalizeWinPath(winPath);
        if (!forceRefresh && _dirCache.TryGetValue(norm, out var cached) && Environment.TickCount64 - cached.FetchedAtMonoMs < DirCacheTtlMs)
            return cached.Entries;
        VfsListResultPayload? res = _fs.ListAsync(_peerId, posixPath).GetAwaiter().GetResult();
        var mapped = res is not null && res.Ok ? _mapper.RegisterDirectoryEntries(norm, res.Entries) : [];
        _dirCache[norm] = new CachedDir(mapped, Environment.TickCount64);
        return mapped;
    }

    private void InvalidateDirCache(string winPath) => _dirCache.TryRemove(WinFspPathMapper.NormalizeWinPath(winPath), out _);

    public void Dispose()
    {
        if (_fsPtr != IntPtr.Zero) { try { WinFspNative.FspFileSystemStopDispatcher(_fsPtr); } catch { } try { WinFspNative.FspFileSystemDelete(_fsPtr); } catch { } _fsPtr = IntPtr.Zero; }
        if (_ifacePtr != IntPtr.Zero) { Marshal.FreeHGlobal(_ifacePtr); _ifacePtr = IntPtr.Zero; }
        lock (_handleGate) { _openHandles.Clear(); _pathContexts.Clear(); }
        _dirCache.Clear(); _mapper.Clear();
    }

    private sealed record CachedDir(List<(string WinName, VfsEntryDto Entry)> Entries, long FetchedAtMonoMs);
    private sealed class OpenFileCtx(IntPtr handle, string winPath, string posixPath, bool isDir, long size, long mtimeMs)
    {
        public readonly IntPtr Handle = handle;
        public string WinPath = winPath, PosixPath = posixPath;
        public bool IsDirectory = isDir, DeleteOnClose, WasWritten;
        public long SizeBytes = size, ModifiedMs = mtimeMs;
        public int RefCount = 1;
    }
}
