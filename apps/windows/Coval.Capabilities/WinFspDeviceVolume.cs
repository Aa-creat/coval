using System.Runtime.InteropServices;
using Coval.Core.Protocol;
using Coval.Core.Vfs;

namespace Coval.Capabilities;

internal sealed unsafe class WinFspDeviceVolume : IDisposable
{
    private const long DirCacheTtlMs = 30_000;
    private const long SpaceCacheTtlMs = 30_000;
    private const uint DefaultIrpTimeoutMs = 8_000;
    private readonly string _peerId, _label;
    private readonly IRemoteFsClient _fs;
    private readonly WinFspPathMapper _mapper = new();
    private readonly WinFspDirCache<List<(string WinName, VfsEntryDto Entry)>> _dirCache = new(WinFspDirCache<List<(string WinName, VfsEntryDto Entry)>>.DefaultMaxEntries, DirCacheTtlMs);
    private readonly WinFspHandleTable _handles = new();
    private readonly WinFspWriteBuffer _writeBuf;
    private ulong _cachedTotalBytes, _cachedFreeBytes;
    private long _spaceFetchedAtMonoMs;
    private int _spaceRefreshInFlight;
    private IntPtr _fsPtr, _ifacePtr;
    private readonly Delegate[] _pinnedCallbacks;

    public string DriveLetter { get; }

    public WinFspDeviceVolume(string peerId, string label, string driveLetter, IRemoteFsClient fs)
    {
        _peerId = peerId; _label = string.IsNullOrWhiteSpace(label) ? "Coval" : label; DriveLetter = driveLetter; _fs = fs;
        _writeBuf = new WinFspWriteBuffer((p, path, off, buf) => _fs.WriteAsync(p, path, off, buf));
        _pinnedCallbacks =
        [
            new WinFspNative.GetVolumeInfoDelegate(OnGetVolumeInfo), new WinFspNative.GetSecurityByNameDelegate(OnGetSecurityByName),
            new WinFspNative.CreateDelegate(OnCreate), new WinFspNative.OpenDelegate(OnOpen),
            new WinFspNative.OverwriteDelegate(OnOverwrite), new WinFspNative.CleanupDelegate(OnCleanup),
            new WinFspNative.CloseDelegate(OnClose), new WinFspNative.ReadDelegate(OnRead),
            new WinFspNative.WriteDelegate(OnWrite), new WinFspNative.FlushDelegate(OnFlush),
            new WinFspNative.GetFileInfoDelegate(OnGetFileInfo), new WinFspNative.SetFileSizeDelegate(OnSetFileSize),
            new WinFspNative.CanDeleteDelegate(OnCanDelete), new WinFspNative.SetDeleteDelegate(OnSetDelete),
            new WinFspNative.RenameDelegate(OnRename), new WinFspNative.GetSecurityDelegate(OnGetSecurity),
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
            TransactTimeout = DefaultIrpTimeoutMs, IrpTimeout = DefaultIrpTimeoutMs, FileInfoTimeout = 10_000,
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
        if (hrCreate != WinFspNative.STATUS_SUCCESS) return false;
        if (WinFspNative.FspFileSystemSetMountPoint(_fsPtr, DriveLetter) != WinFspNative.STATUS_SUCCESS) return false;
        return WinFspNative.FspFileSystemStartDispatcher(_fsPtr, 0) == WinFspNative.STATUS_SUCCESS;
    }

    private uint LogEx(string op, Exception ex) { WinFspDriveHost.Log($"{op} EX drive={DriveLetter}: {ex.Message}"); return WinFspNative.STATUS_IO_DEVICE_ERROR; }

    private uint OnGetVolumeInfo(IntPtr fs, WinFspNative.FSP_FSCTL_VOLUME_INFO* info)
    {
        try
        {
            RefreshSpaceIfStale();
            info->TotalSize = _cachedTotalBytes > 0 ? _cachedTotalBytes : 1024UL * 1024 * 1024;
            info->FreeSize = _cachedTotalBytes > 0 ? Math.Min(_cachedFreeBytes, _cachedTotalBytes) : 0UL;
            string lbl = _label.Length > 31 ? _label[..31] : _label;
            WinFspNative.WriteFixedString(info->VolumeLabel, 32, lbl);
            info->VolumeLabelLength = (ushort)(lbl.Length * 2);
            return WinFspNative.STATUS_SUCCESS;
        }
        catch (Exception ex) { return LogEx(nameof(OnGetVolumeInfo), ex); }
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
        catch (Exception ex) { WinFspDriveHost.Log($"TryFetchSpace EX drive={DriveLetter}: {ex.Message}"); }
    }

    private uint OnGetSecurity(IntPtr fs, IntPtr fileContext, IntPtr securityDesc, ulong* securityDescSize) { try { return WinFspNative.CopySecurityDescriptor(securityDesc, securityDescSize); } catch (Exception ex) { return LogEx(nameof(OnGetSecurity), ex); } }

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

    private uint OnOpen(IntPtr fs, char* fileNamePtr, uint createOpts, uint grantedAccess, IntPtr* fileContext, WinFspNative.FSP_FSCTL_FILE_INFO* fileInfo)
    {
        try
        {
            string winPath = new(fileNamePtr);
            if (WinFspPathMapper.IsSystemNoisePath(winPath) || !TryStatWinPath(winPath, out string posixPath, out bool isDir, out long size, out long mtimeMs))
                return WinFspNative.STATUS_OBJECT_NAME_NOT_FOUND;
            IntPtr handle = _handles.Open(WinFspPathMapper.NormalizeWinPath(winPath), posixPath, isDir, size, mtimeMs);
            if ((createOpts & WinFspNative.FILE_DELETE_ON_CLOSE) != 0) _handles.TrySetDelete(handle, true);
            *fileContext = handle;
            if (_handles.TryGetSnapshot(handle, out WinFspPathSnapshot snap))
                WinFspNative.FillFileInfo(fileInfo, snap.IsDirectory, snap.SizeBytes, snap.ModifiedMs, WinFspNative.IsHiddenDotName(winPath));
            return WinFspNative.STATUS_SUCCESS;
        }
        catch (Exception ex) { WinFspDriveHost.Log($"OnOpen EX drive={DriveLetter}: {ex.Message}"); return WinFspNative.STATUS_IO_DEVICE_ERROR; }
    }

    private uint OnCreate(IntPtr fs, char* fileNamePtr, uint createOpts, uint grantedAccess, uint fileAttrs, IntPtr sd, ulong allocSize, IntPtr* fileContext, WinFspNative.FSP_FSCTL_FILE_INFO* fileInfo)
    {
        try
        {
            string winPath = new(fileNamePtr);
            if (WinFspPathMapper.IsSystemNoisePath(winPath)) return WinFspNative.STATUS_ACCESS_DENIED;
            string normWin = WinFspPathMapper.NormalizeWinPath(winPath);
            string posixPath = _mapper.ResolveWinToPosix(normWin);
            bool isDir = (createOpts & WinFspNative.FILE_DIRECTORY_FILE) != 0 || (fileAttrs & WinFspNative.FILE_ATTRIBUTE_DIRECTORY) != 0;

            bool ok = isDir
                ? _fs.MutateAsync(_peerId, new VfsMutateRequestPayload("mkdir", posixPath)).GetAwaiter().GetResult()
                : _fs.WriteAsync(_peerId, posixPath, 0, ReadOnlyMemory<byte>.Empty, CvdtWriteFlags.CreateTruncate).GetAwaiter().GetResult() == CovalFsError.Ok;
            if (!ok) return WinFspNative.STATUS_IO_DEVICE_ERROR;

            InvalidateDirCache(WinFspPathMapper.GetParentWinPath(normWin));
            long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            IntPtr handle = _handles.Open(normWin, posixPath, isDir, 0, nowMs, markWritten: !isDir);
            if ((createOpts & WinFspNative.FILE_DELETE_ON_CLOSE) != 0) _handles.TrySetDelete(handle, true);
            *fileContext = handle;
            WinFspNative.FillFileInfo(fileInfo, isDir, 0, nowMs, WinFspNative.IsHiddenDotName(normWin));
            return WinFspNative.STATUS_SUCCESS;
        }
        catch (Exception ex) { WinFspDriveHost.Log($"OnCreate EX drive={DriveLetter}: {ex.Message}"); return WinFspNative.STATUS_IO_DEVICE_ERROR; }
    }

    private uint OnOverwrite(IntPtr fs, IntPtr fileContext, uint fileAttrs, byte replaceFileAttrs, ulong allocSize, WinFspNative.FSP_FSCTL_FILE_INFO* fileInfo)
    {
        try
        {
            if (!_handles.TryGetSnapshot(fileContext, out WinFspPathSnapshot snap)) return WinFspNative.STATUS_INVALID_PARAMETER;
            _writeBuf.Discard(_peerId, snap.PosixPath); CovalFsError err = _fs.TruncateAsync(_peerId, snap.PosixPath, 0).GetAwaiter().GetResult();
            if (err != CovalFsError.Ok) return WinFspNative.MapFsErrorToNtStatus(err);
            long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            _handles.TryRecordTruncate(fileContext, 0, nowMs, out _);
            InvalidateDirCache(WinFspPathMapper.GetParentWinPath(snap.WinPath));
            WinFspNative.FillFileInfo(fileInfo, false, 0, nowMs, WinFspNative.IsHiddenDotName(snap.WinPath));
            return WinFspNative.STATUS_SUCCESS;
        }
        catch (Exception ex) { WinFspDriveHost.Log($"OnOverwrite EX drive={DriveLetter}: {ex.Message}"); return WinFspNative.STATUS_IO_DEVICE_ERROR; }
    }

    private void OnCleanup(IntPtr fs, IntPtr fileContext, char* fileNamePtr, uint flags)
    {
        try
        {
            if (!_handles.TryCleanup(fileContext, (flags & WinFspNative.FspCleanupDelete) != 0, out WinFspCleanupAction act)) return;
            if (act.ShouldDelete) ExecuteDeletePath(act.WinPath, act.PosixPath);
            else if (act.ShouldFlush) { _ = _writeBuf.FlushBlocking(_peerId, act.PosixPath); _ = _fs.FlushCloseAsync(_peerId, act.PosixPath).GetAwaiter().GetResult(); }
        }
        catch (Exception ex) { WinFspDriveHost.Log($"OnCleanup EX drive={DriveLetter}: {ex.Message}"); }
    }

    private void OnClose(IntPtr fs, IntPtr fileContext)
    {
        try
        {
            if (!_handles.TryClose(fileContext, out WinFspCloseAction act) || !act.LastHandleClosed) return;
            _fs.CancelActiveReads(_peerId, act.PosixPath);
            if (act.ShouldDelete) ExecuteDeletePath(act.WinPath, act.PosixPath);
            else if (act.ShouldFlush) { _ = _writeBuf.FlushBlocking(_peerId, act.PosixPath); _ = _fs.FlushCloseAsync(_peerId, act.PosixPath).GetAwaiter().GetResult(); _writeBuf.ReleaseSlot(_peerId, act.PosixPath); }
            else _writeBuf.ReleaseSlot(_peerId, act.PosixPath);
        }
        catch (Exception ex) { WinFspDriveHost.Log($"OnClose EX drive={DriveLetter}: {ex.Message}"); }
    }

    private void ExecuteDeletePath(string winPath, string posixPath)
    {
        bool deleted = _fs.MutateAsync(_peerId, new VfsMutateRequestPayload("delete", posixPath)).GetAwaiter().GetResult();
        if (deleted) { _writeBuf.Discard(_peerId, posixPath); _mapper.OnDelete(winPath); }
        else WinFspDriveHost.Log($"Delete FAILED drive={DriveLetter} path={posixPath} (local write buffer preserved)");
        _fs.InvalidatePathCache(_peerId, posixPath); InvalidateDirCache(WinFspPathMapper.GetParentWinPath(winPath));
    }

    private uint OnRead(IntPtr fs, IntPtr fileContext, IntPtr buffer, ulong offset, uint length, uint* bytesTransferred)
    {
        try
        {
            *bytesTransferred = 0;
            if (!_handles.TryGetSnapshot(fileContext, out WinFspPathSnapshot snap) || snap.IsDirectory) return WinFspNative.STATUS_INVALID_PARAMETER;
            CovalFsError wErr = _writeBuf.FlushBlocking(_peerId, snap.PosixPath); if (wErr != CovalFsError.Ok) return WinFspNative.MapFsErrorToNtStatus(wErr); if ((long)offset >= snap.SizeBytes) return WinFspNative.STATUS_END_OF_FILE;
            int target = (int)Math.Min(length, (ulong)Math.Max(0, snap.SizeBytes - (long)offset));
            int copied = 0;
            while (copied < target)
            {
                CvdtReadResult res = _fs.ReadAsync(_peerId, snap.PosixPath, (long)offset + copied, target - copied, snap.SizeBytes, snap.ModifiedMs).GetAwaiter().GetResult();
                if (!res.Ok) return copied > 0 ? WinFspNative.STATUS_SUCCESS : WinFspNative.MapFsErrorToNtStatus(res.Error);
                if (res.Data.Length == 0) break;
                int n = Math.Min(target - copied, res.Data.Length);
                Marshal.Copy(res.Data, 0, buffer + copied, n);
                copied += n;
                *bytesTransferred = (uint)copied;
                if (res.Eof && (long)offset + copied >= snap.SizeBytes) break;
            }
            return copied > 0 ? WinFspNative.STATUS_SUCCESS : WinFspNative.STATUS_END_OF_FILE;
        }
        catch (Exception ex) { WinFspDriveHost.Log($"OnRead EX drive={DriveLetter}: {ex.Message}"); return WinFspNative.STATUS_IO_DEVICE_ERROR; }
    }

    private uint OnWrite(IntPtr fs, IntPtr fileContext, IntPtr buffer, ulong offset, uint length, byte writeToEof, byte constrainedIo, uint* bytesTransferred, WinFspNative.FSP_FSCTL_FILE_INFO* fileInfo)
    {
        try
        {
            *bytesTransferred = 0;
            if (!_handles.TryGetSnapshot(fileContext, out WinFspPathSnapshot snap) || snap.IsDirectory) return WinFspNative.STATUS_INVALID_PARAMETER;
            long targetOffset = writeToEof != 0 ? snap.SizeBytes : (long)offset;
            uint writeLen = length;
            if (constrainedIo != 0)
            {
                if (targetOffset >= snap.SizeBytes) { WinFspNative.FillFileInfo(fileInfo, false, snap.SizeBytes, snap.ModifiedMs, WinFspNative.IsHiddenDotName(snap.WinPath)); return WinFspNative.STATUS_SUCCESS; }
                writeLen = (uint)Math.Min(length, (ulong)(snap.SizeBytes - targetOffset));
            }
            byte[] data = new byte[writeLen];
            if (writeLen > 0) Marshal.Copy(buffer, data, 0, (int)writeLen);
            CovalFsError err = _writeBuf.WriteBlocking(_peerId, snap.PosixPath, targetOffset, data);
            if (err != CovalFsError.Ok) return WinFspNative.MapFsErrorToNtStatus(err);
            long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (_handles.TryRecordWrite(fileContext, targetOffset + writeLen, nowMs, out WinFspPathSnapshot updated))
            {
                if (updated.SizeBytes != snap.SizeBytes) InvalidateDirCache(WinFspPathMapper.GetParentWinPath(snap.WinPath));
                WinFspNative.FillFileInfo(fileInfo, false, updated.SizeBytes, updated.ModifiedMs, WinFspNative.IsHiddenDotName(updated.WinPath));
            }
            *bytesTransferred = writeLen;
            return WinFspNative.STATUS_SUCCESS;
        }
        catch (Exception ex) { WinFspDriveHost.Log($"OnWrite EX drive={DriveLetter}: {ex.Message}"); return WinFspNative.STATUS_IO_DEVICE_ERROR; }
    }

    private uint OnFlush(IntPtr fs, IntPtr fileContext, WinFspNative.FSP_FSCTL_FILE_INFO* fileInfo)
    {
        try
        {
            if (fileContext != IntPtr.Zero && _handles.TryConsumeFlush(fileContext, out WinFspPathSnapshot snap))
            {
                CovalFsError wErr = _writeBuf.FlushBlocking(_peerId, snap.PosixPath); if (wErr != CovalFsError.Ok) return WinFspNative.MapFsErrorToNtStatus(wErr); _ = _fs.FlushCloseAsync(_peerId, snap.PosixPath).GetAwaiter().GetResult();
                WinFspNative.FillFileInfo(fileInfo, snap.IsDirectory, snap.SizeBytes, snap.ModifiedMs, WinFspNative.IsHiddenDotName(snap.WinPath));
            }
            return WinFspNative.STATUS_SUCCESS;
        }
        catch (Exception ex) { WinFspDriveHost.Log($"OnFlush EX drive={DriveLetter}: {ex.Message}"); return WinFspNative.STATUS_IO_DEVICE_ERROR; }
    }

    private uint OnGetFileInfo(IntPtr fs, IntPtr fileContext, WinFspNative.FSP_FSCTL_FILE_INFO* fileInfo)
    {
        try { if (!_handles.TryGetSnapshot(fileContext, out WinFspPathSnapshot snap)) { WinFspDriveHost.Log($"GetFileInfo MISS drive={DriveLetter} h={fileContext}"); return WinFspNative.STATUS_INVALID_PARAMETER; } WinFspNative.FillFileInfo(fileInfo, snap.IsDirectory, snap.SizeBytes, snap.ModifiedMs, WinFspNative.IsHiddenDotName(snap.WinPath)); return WinFspNative.STATUS_SUCCESS; }
        catch (Exception ex) { return LogEx(nameof(OnGetFileInfo), ex); }
    }

    private uint OnSetFileSize(IntPtr fs, IntPtr fileContext, ulong newSize, byte setAllocSize, WinFspNative.FSP_FSCTL_FILE_INFO* fileInfo)
    {
        try
        {
            if (!_handles.TryGetSnapshot(fileContext, out WinFspPathSnapshot snap) || snap.IsDirectory) return WinFspNative.STATUS_INVALID_PARAMETER;
            if (setAllocSize == 0)
            {
                CovalFsError wErr = _writeBuf.FlushBlocking(_peerId, snap.PosixPath); if (wErr != CovalFsError.Ok) return WinFspNative.MapFsErrorToNtStatus(wErr); CovalFsError err = _fs.TruncateAsync(_peerId, snap.PosixPath, (long)newSize).GetAwaiter().GetResult();
                if (err != CovalFsError.Ok) return WinFspNative.MapFsErrorToNtStatus(err);
                _handles.TryRecordTruncate(fileContext, (long)newSize, snap.ModifiedMs, out snap);
                InvalidateDirCache(WinFspPathMapper.GetParentWinPath(snap.WinPath));
            }
            WinFspNative.FillFileInfo(fileInfo, false, snap.SizeBytes, snap.ModifiedMs, WinFspNative.IsHiddenDotName(snap.WinPath));
            return WinFspNative.STATUS_SUCCESS;
        }
        catch (Exception ex) { WinFspDriveHost.Log($"OnSetFileSize EX drive={DriveLetter}: {ex.Message}"); return WinFspNative.STATUS_IO_DEVICE_ERROR; }
    }

    private uint OnCanDelete(IntPtr fs, IntPtr fileContext, char* fileNamePtr)
    {
        try { if (!_handles.TryGetSnapshot(fileContext, out WinFspPathSnapshot snap)) return WinFspNative.STATUS_INVALID_PARAMETER; if (snap.WinPath == "\\") return WinFspNative.STATUS_ACCESS_DENIED; if (!snap.IsDirectory) return WinFspNative.STATUS_SUCCESS; if (!TryGetOrFetchDirEntries(snap.WinPath, snap.PosixPath, out var entries, forceRefresh: true)) return WinFspNative.STATUS_IO_DEVICE_ERROR; return entries.Count > 0 ? WinFspNative.STATUS_DIRECTORY_NOT_EMPTY : WinFspNative.STATUS_SUCCESS; }
        catch (Exception ex) { return LogEx(nameof(OnCanDelete), ex); }
    }

    private uint OnSetDelete(IntPtr fs, IntPtr fileContext, char* fileNamePtr, byte deleteFile)
    {
        try { if (deleteFile != 0) { uint canDel = OnCanDelete(fs, fileContext, fileNamePtr); if (canDel != WinFspNative.STATUS_SUCCESS) return canDel; } return _handles.TrySetDelete(fileContext, deleteFile != 0) ? WinFspNative.STATUS_SUCCESS : WinFspNative.STATUS_INVALID_PARAMETER; }
        catch (Exception ex) { return LogEx(nameof(OnSetDelete), ex); }
    }

    private uint OnRename(IntPtr fs, IntPtr fileContext, char* oldNamePtr, char* newNamePtr, byte replaceIfExists)
    {
        try
        {
            if (!_handles.TryGetSnapshot(fileContext, out WinFspPathSnapshot snap)) return WinFspNative.STATUS_INVALID_PARAMETER;
            string newWin = WinFspPathMapper.NormalizeWinPath(new(newNamePtr));
            if (replaceIfExists == 0 && !string.Equals(snap.WinPath, newWin, StringComparison.OrdinalIgnoreCase) && TryStatWinPath(newWin, out _, out _, out _, out _))
                return WinFspNative.STATUS_OBJECT_NAME_COLLISION;
            string newPosix = _mapper.ResolveWinToPosix(newWin);
            CovalFsError wErr = _writeBuf.FlushBlocking(_peerId, snap.PosixPath); if (wErr != CovalFsError.Ok) return WinFspNative.MapFsErrorToNtStatus(wErr);
            if (!_fs.MutateAsync(_peerId, new VfsMutateRequestPayload("rename", snap.PosixPath, newPosix)).GetAwaiter().GetResult()) return WinFspNative.STATUS_IO_DEVICE_ERROR;
            _mapper.OnRename(snap.WinPath, newWin, newPosix, snap.IsDirectory);
            _fs.InvalidatePathCache(_peerId, snap.PosixPath); _fs.InvalidatePathCache(_peerId, newPosix);
            InvalidateDirCache(WinFspPathMapper.GetParentWinPath(snap.WinPath)); InvalidateDirCache(WinFspPathMapper.GetParentWinPath(newWin));
            if (snap.IsDirectory) InvalidateDirCacheTree(snap.WinPath);
            _handles.TryRename(fileContext, newWin, newPosix, out _, out _);
            return WinFspNative.STATUS_SUCCESS;
        }
        catch (Exception ex) { WinFspDriveHost.Log($"OnRename EX drive={DriveLetter}: {ex.Message}"); return WinFspNative.STATUS_IO_DEVICE_ERROR; }
    }

    private uint OnReadDirectory(IntPtr fs, IntPtr fileContext, char* patternPtr, char* markerPtr, IntPtr buffer, uint length, uint* bytesTransferred)
    {
        try
        {
            uint totalWritten = 0;
            *bytesTransferred = 0;
            if (!_handles.TryGetSnapshot(fileContext, out WinFspPathSnapshot snap) || !snap.IsDirectory) { WinFspDriveHost.Log($"ReadDir MISS drive={DriveLetter} h={fileContext}"); return WinFspNative.STATUS_NOT_A_DIRECTORY; }
            if (!TryGetOrFetchDirEntries(snap.WinPath, snap.PosixPath, out var entries)) return WinFspNative.STATUS_IO_DEVICE_ERROR;
            string? marker = markerPtr != null ? new(markerPtr) : null;
            bool passedMarker = marker is null;
            if (snap.WinPath != "\\")
            {
                foreach (string dot in new[] { ".", ".." })
                {
                    if (!passedMarker) { if (string.Equals(dot, marker, StringComparison.OrdinalIgnoreCase)) passedMarker = true; continue; }
                    if (!WinFspNative.TryAddDirEntry(dot, true, 0, snap.ModifiedMs, buffer, length, ref totalWritten)) { *bytesTransferred = totalWritten; return WinFspNative.STATUS_SUCCESS; }
                }
            }
            foreach ((string winName, VfsEntryDto e) in entries)
            {
                if (!passedMarker) { if (string.Equals(winName, marker, StringComparison.OrdinalIgnoreCase)) passedMarker = true; continue; }
                if (!WinFspNative.TryAddDirEntry(winName, e.IsDirectory, e.SizeBytes, e.ModifiedMs, buffer, length, ref totalWritten)) { *bytesTransferred = totalWritten; return WinFspNative.STATUS_SUCCESS; }
            }
            WinFspNative.FspFileSystemAddDirInfo(IntPtr.Zero, buffer, length, ref totalWritten);
            *bytesTransferred = totalWritten;
            return WinFspNative.STATUS_SUCCESS;
        }
        catch (Exception ex) { WinFspDriveHost.Log($"ReadDir EX drive={DriveLetter}: {ex.Message}"); return WinFspNative.STATUS_IO_DEVICE_ERROR; }
    }

    private bool TryStatWinPath(string winPath, out string posixPath, out bool isDir, out long size, out long mtimeMs)
    {
        string norm = WinFspPathMapper.NormalizeWinPath(winPath);
        if (norm == "\\") { posixPath = "/"; isDir = true; size = 0; mtimeMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(); return true; }
        string parentWin = WinFspPathMapper.GetParentWinPath(norm);
        if (_dirCache.TryGet(parentWin, out var cachedEntries))
        {
            string leaf = norm[(norm.LastIndexOf('\\') + 1)..];
            foreach (var item in cachedEntries)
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

    internal List<(string WinName, VfsEntryDto Entry)> GetOrFetchDirEntries(string winPath, string posixPath, bool forceRefresh = false) => TryGetOrFetchDirEntries(winPath, posixPath, out var entries, forceRefresh) ? entries : [];

    internal bool TryGetOrFetchDirEntries(string winPath, string posixPath, out List<(string WinName, VfsEntryDto Entry)> entries, bool forceRefresh = false)
    {
        string norm = WinFspPathMapper.NormalizeWinPath(winPath);
        if (!forceRefresh && _dirCache.TryGet(norm, out var cachedEntries)) { entries = cachedEntries; return true; }
        VfsListResultPayload? res = _fs.ListAsync(_peerId, posixPath).GetAwaiter().GetResult();
        if (res is null || !res.Ok) { Thread.Sleep(250); res = _fs.ListAsync(_peerId, posixPath).GetAwaiter().GetResult(); }
        if (res is null || !res.Ok) { entries = []; return false; }
        entries = _mapper.RegisterDirectoryEntries(norm, res.Entries);
        _dirCache.Set(norm, entries);
        return true;
    }

    public void NotifyRemoteChange(string changedPosixPath)
    {
        string normPosix = VfsChangeTracker.NormalizePosix(changedPosixPath);
        string winPath = _mapper.ResolvePosixToWin(normPosix);
        string parentWin = WinFspPathMapper.GetParentWinPath(winPath);
        InvalidateDirCache(parentWin); InvalidateDirCacheTree(winPath);
        _mapper.InvalidateDirectory(parentWin); _writeBuf.Discard(_peerId, normPosix);
    }

    public void NotifyRemoteDirectoryChanged(string changedDirPosixPath)
    {
        string winDir = _mapper.ResolvePosixToWin(changedDirPosixPath);
        InvalidateDirCacheTree(winDir); _mapper.InvalidateDirectory(winDir);
    }

    internal string ResolvePosixToDrivePath(string posixPath) => DriveLetter + _mapper.ResolvePosixToWin(posixPath);

    private void InvalidateDirCache(string winPath) => _dirCache.Invalidate(WinFspPathMapper.NormalizeWinPath(winPath));

    private void InvalidateDirCacheTree(string winDir) => _dirCache.InvalidateTree(WinFspPathMapper.NormalizeWinPath(winDir));

    public void Dispose()
    {
        _writeBuf.Dispose();
        if (_fsPtr != IntPtr.Zero) { try { WinFspNative.FspFileSystemStopDispatcher(_fsPtr); } catch { } try { WinFspNative.FspFileSystemDelete(_fsPtr); } catch { } _fsPtr = IntPtr.Zero; }
        if (_ifacePtr != IntPtr.Zero) { Marshal.FreeHGlobal(_ifacePtr); _ifacePtr = IntPtr.Zero; }
        _handles.Clear(); _dirCache.Clear(); _mapper.Clear();
    }
}
