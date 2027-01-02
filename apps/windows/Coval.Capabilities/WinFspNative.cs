using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Coval.Core.Vfs;

namespace Coval.Capabilities;

/// <summary>
/// Zero-reflection [LibraryImport] P/Invoke bindings for WinFsp (winfsp-x64.dll / winfsp-a64.dll).
/// Dynamically resolves the WinFsp DLL from HKLM\SOFTWARE\WOW6432Node\WinFsp\InstallDir
/// via NativeLibrary.SetDllImportResolver so PublishTrimmed works cleanly without WinFsp.Launcher.
/// </summary>
internal static unsafe partial class WinFspNative
{
    public const string DllAlias = "winfsp_native";
    public const int FSP_FILE_SYSTEM_OPERATION_GUARD_STRATEGY_FINE = 0;

    public const uint STATUS_SUCCESS = 0x00000000;
    public const uint STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034;
    public const uint STATUS_ACCESS_DENIED = 0xC0000022;
    public const uint STATUS_IO_DEVICE_ERROR = 0xC0000185;
    public const uint STATUS_DEVICE_NOT_CONNECTED = 0xC000009D;
    public const uint STATUS_DISK_FULL = 0xC000007F;
    public const uint STATUS_SHARING_VIOLATION = 0xC0000043;
    public const uint STATUS_OBJECT_NAME_COLLISION = 0xC0000035;
    public const uint STATUS_FILE_IS_A_DIRECTORY = 0xC00000BA;
    public const uint STATUS_NOT_A_DIRECTORY = 0xC0000103;
    public const uint STATUS_DIRECTORY_NOT_EMPTY = 0xC0000101;
    public const uint STATUS_INVALID_PARAMETER = 0xC000000D;
    public const uint STATUS_IO_TIMEOUT = 0xC00000B5;
    public const uint STATUS_END_OF_FILE = 0xC0000011;
    public const uint STATUS_BUFFER_TOO_SMALL = 0xC0000023;
    public const uint STATUS_BUFFER_OVERFLOW = 0x80000005;
    public const uint STATUS_NOT_IMPLEMENTED = 0xC0000002;

    public const uint FspCleanupDelete = 0x01;
    public const uint FILE_DIRECTORY_FILE = 0x00000001u;
    public const uint FILE_DELETE_ON_CLOSE = 0x00001000u;
    public const uint FILE_ATTRIBUTE_HIDDEN = 0x02;
    public const uint FILE_ATTRIBUTE_DIRECTORY = 0x10;
    public const uint FILE_ATTRIBUTE_NORMAL = 0x80;

    public static bool IsHiddenDotName(string nameOrWinPath)
    {
        if (string.IsNullOrEmpty(nameOrWinPath) || nameOrWinPath == "\\" || nameOrWinPath == "." || nameOrWinPath == "..") return false;
        int sep = nameOrWinPath.LastIndexOf('\\');
        string leaf = sep >= 0 ? nameOrWinPath[(sep + 1)..] : nameOrWinPath;
        return leaf.Length > 1 && leaf[0] == '.' && leaf != "..";
    }

    private static int _resolverRegistered;
    private static string? _resolvedDllPath;

    public static bool IsWinFspInstalled() => ResolveWinFspDllPath() is not null;

    public static string? ResolveWinFspDllPath()
    {
        if (_resolvedDllPath is not null) return File.Exists(_resolvedDllPath) ? _resolvedDllPath : null;
        string dllName = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "winfsp-a64.dll" : "winfsp-x64.dll";
        string[] candidates =
        [
            ReadRegInstallDir(@"SOFTWARE\WOW6432Node\WinFsp"),
            ReadRegInstallDir(@"SOFTWARE\WinFsp"),
            @"C:\Program Files (x86)\WinFsp",
            @"C:\Program Files\WinFsp"
        ];
        foreach (string dir in candidates)
        {
            if (string.IsNullOrWhiteSpace(dir)) continue;
            string full = Path.Combine(dir, "bin", dllName);
            if (File.Exists(full))
            {
                _resolvedDllPath = full;
                return full;
            }
        }
        return null;
    }

    public static void EnsureResolverRegistered()
    {
        if (Interlocked.Exchange(ref _resolverRegistered, 1) != 0) return;
        NativeLibrary.SetDllImportResolver(typeof(WinFspNative).Assembly, (name, _, _) =>
        {
            if (!string.Equals(name, DllAlias, StringComparison.Ordinal)) return IntPtr.Zero;
            string? path = ResolveWinFspDllPath();
            return path is not null && NativeLibrary.TryLoad(path, out IntPtr handle) ? handle : IntPtr.Zero;
        });
    }

    public static uint MapFsErrorToNtStatus(CovalFsError err) => err switch
    {
        CovalFsError.Ok => STATUS_SUCCESS,
        CovalFsError.Enoent => STATUS_OBJECT_NAME_NOT_FOUND,
        CovalFsError.Eacces => STATUS_ACCESS_DENIED,
        CovalFsError.Estale => STATUS_DEVICE_NOT_CONNECTED,
        CovalFsError.Enospc => STATUS_DISK_FULL,
        CovalFsError.Ebusy => STATUS_SHARING_VIOLATION,
        CovalFsError.Eexist => STATUS_OBJECT_NAME_COLLISION,
        CovalFsError.Eisdir => STATUS_FILE_IS_A_DIRECTORY,
        CovalFsError.Enotdir => STATUS_NOT_A_DIRECTORY,
        CovalFsError.Enotempty => STATUS_DIRECTORY_NOT_EMPTY,
        CovalFsError.Einval => STATUS_INVALID_PARAMETER,
        CovalFsError.Etimedout => STATUS_IO_TIMEOUT,
        _ => STATUS_IO_DEVICE_ERROR
    };

    private static string ReadRegInstallDir(string subKey)
    {
        if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, subKey, 0, KEY_READ, out IntPtr hKey) != 0) return string.Empty;
        try
        {
            uint cb = 1024;
            byte[] buf = new byte[cb];
            if (RegQueryValueEx(hKey, "InstallDir", IntPtr.Zero, out _, buf, ref cb) != 0 || cb < 2) return string.Empty;
            return Encoding.Unicode.GetString(buf, 0, (int)cb).TrimEnd('\0');
        }
        finally { RegCloseKey(hKey); }
    }

    private static readonly IntPtr HKEY_LOCAL_MACHINE = new(unchecked((int)0x80000002));
    private const uint KEY_READ = 0x20019;

    [LibraryImport("advapi32.dll", EntryPoint = "RegOpenKeyExW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int RegOpenKeyEx(IntPtr hKey, string lpSubKey, uint ulOptions, uint samDesired, out IntPtr phkResult);

    [LibraryImport("advapi32.dll", EntryPoint = "RegQueryValueExW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int RegQueryValueEx(IntPtr hKey, string lpValueName, IntPtr lpReserved, out uint lpType, byte[] lpData, ref uint lpcbData);

    [LibraryImport("advapi32.dll")]
    private static partial int RegCloseKey(IntPtr hKey);

    [LibraryImport("advapi32.dll", EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string stringSecurityDescriptor,
        uint stringSDRevision,
        out IntPtr securityDescriptor,
        out uint securityDescriptorSize);

    [LibraryImport("kernel32.dll")]
    private static partial IntPtr LocalFree(IntPtr hMem);

    private static byte[]? _defaultSdBytes;

    public static byte[] GetDefaultSecurityDescriptor()
    {
        if (_defaultSdBytes is not null) return _defaultSdBytes;
        string userSid = "IU";
        try
        {
            string? sid = WindowsIdentity.GetCurrent().User?.Value;
            if (!string.IsNullOrWhiteSpace(sid) && sid.StartsWith("S-1-", StringComparison.Ordinal)) userSid = sid;
        }
        catch { }
        // Restrict virtual drive to SYSTEM, Administrators, current logged-in user (no Everyone/WD), and AppContainer (Win11 inbox apps).
        string sddl = $"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{userSid})(A;;FA;;;AC)";
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out IntPtr pSd, out uint sdLen) && pSd != IntPtr.Zero && sdLen > 0)
        {
            try
            {
                byte[] copy = new byte[sdLen];
                Marshal.Copy(pSd, copy, 0, (int)sdLen);
                _defaultSdBytes = copy;
                return copy;
            }
            finally { _ = LocalFree(pSd); }
        }
        return [];
    }

    public static uint CopySecurityDescriptor(IntPtr dest, ulong* destSize)
    {
        if (destSize == null) return STATUS_SUCCESS;
        byte[] sd = GetDefaultSecurityDescriptor();
        if (sd.Length == 0) { *destSize = 0; return STATUS_SUCCESS; }
        if (dest == IntPtr.Zero || *destSize < (ulong)sd.Length)
        {
            *destSize = (ulong)sd.Length;
            return dest == IntPtr.Zero ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
        }
        Marshal.Copy(sd, 0, dest, sd.Length);
        *destSize = (ulong)sd.Length;
        return STATUS_SUCCESS;
    }

    public const uint DRIVE_FIXED = 3;

    [LibraryImport("kernel32.dll")]
    public static partial uint GetLogicalDrives();

    [LibraryImport("kernel32.dll", EntryPoint = "GetDriveTypeW", StringMarshalling = StringMarshalling.Utf16)]
    public static partial uint GetDriveTypeW(string lpRootPathName);

    [LibraryImport("kernel32.dll", EntryPoint = "GetDiskFreeSpaceExW", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetDiskFreeSpaceExW(
        string lpDirectoryName,
        out ulong lpFreeBytesAvailableToCaller,
        out ulong lpTotalNumberOfBytes,
        out ulong lpTotalNumberOfFreeBytes);

    [StructLayout(LayoutKind.Sequential)]
    public struct FSP_FSCTL_VOLUME_PARAMS
    {
        public ushort Version;
        public ushort SectorSize;
        public ushort SectorsPerAllocationUnit;
        public ushort MaxComponentLength;
        public ulong VolumeCreationTime;
        public uint VolumeSerialNumber;
        public uint TransactTimeout;
        public uint IrpTimeout;
        public uint IrpCapacity;
        public uint FileInfoTimeout;
        public uint Flags; // bitfield: CaseSensitiveSearch, CasePreservedNames, UnicodeOnDisk, PersistentAcls, etc.
        public fixed ushort Prefix[192];
        public fixed ushort FileSystemName[16];
        public uint AdditionalFlags;
        public ushort VolumeInfoTimeout;
        public ushort DirInfoTimeout;
        public ushort SecurityTimeout;
        public ushort StreamInfoTimeout;
        public ushort EaTimeout;
        public ushort FsextControlCode;
        public fixed uint Reserved[2];
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FSP_FSCTL_VOLUME_INFO
    {
        public ulong TotalSize;
        public ulong FreeSize;
        public ushort VolumeLabelLength;
        public fixed ushort VolumeLabel[32];
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FSP_FSCTL_FILE_INFO
    {
        public uint FileAttributes;
        public uint ReparseTag;
        public ulong AllocationSize;
        public ulong FileSize;
        public ulong CreationTime;
        public ulong LastAccessTime;
        public ulong LastWriteTime;
        public ulong ChangeTime;
        public ulong IndexNumber;
        public uint HardLinks;
        public uint EaSize;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FSP_FILE_SYSTEM_INTERFACE
    {
        public IntPtr GetVolumeInfo;
        public IntPtr SetVolumeLabel;
        public IntPtr GetSecurityByName;
        public IntPtr Create;
        public IntPtr Open;
        public IntPtr Overwrite;
        public IntPtr Cleanup;
        public IntPtr Close;
        public IntPtr Read;
        public IntPtr Write;
        public IntPtr Flush;
        public IntPtr GetFileInfo;
        public IntPtr SetBasicInfo;
        public IntPtr SetFileSize;
        public IntPtr CanDelete;
        public IntPtr Rename;
        public IntPtr GetSecurity;
        public IntPtr SetSecurity;
        public IntPtr ReadDirectory;
        public IntPtr ResolveReparsePoints;
        public IntPtr GetReparsePoint;
        public IntPtr SetReparsePoint;
        public IntPtr DeleteReparsePoint;
        public IntPtr GetStreamInfo;
        public IntPtr GetDirInfoByName;
        public IntPtr Control;
        public IntPtr SetDelete;
        public IntPtr CreateEx;
        public IntPtr OverwriteEx;
        public IntPtr GetEa;
        public IntPtr SetEa;
        public IntPtr Obsolete0;
        public IntPtr DispatcherStopped;
        public fixed ulong Reserved[31];
    }

    [LibraryImport(DllAlias, StringMarshalling = StringMarshalling.Utf16)]
    public static partial uint FspFileSystemCreate(
        string devicePath,
        in FSP_FSCTL_VOLUME_PARAMS volumeParams,
        IntPtr fsInterface,
        out IntPtr fileSystem);

    [LibraryImport(DllAlias)]
    public static partial void FspFileSystemDelete(IntPtr fileSystem);

    [LibraryImport(DllAlias, StringMarshalling = StringMarshalling.Utf16)]
    public static partial uint FspFileSystemSetMountPoint(IntPtr fileSystem, string? mountPoint);

    [LibraryImport(DllAlias)]
    public static partial uint FspFileSystemStartDispatcher(IntPtr fileSystem, uint threadCount);

    [LibraryImport(DllAlias)]
    public static partial void FspFileSystemStopDispatcher(IntPtr fileSystem);

    [LibraryImport(DllAlias)]
    [return: MarshalAs(UnmanagedType.U1)]
    public static partial bool FspFileSystemAddDirInfo(IntPtr dirInfo, IntPtr buffer, uint length, ref uint bytesTransferred);

    public static void FillFileInfo(FSP_FSCTL_FILE_INFO* info, bool isDir, long size, long mtimeMs, bool isHidden = false)
    {
        *info = default;
        ulong ft = mtimeMs > 0 ? (ulong)DateTimeOffset.FromUnixTimeMilliseconds(mtimeMs).UtcDateTime.ToFileTimeUtc() : (ulong)DateTime.UtcNow.ToFileTimeUtc();
        uint attrs = isDir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
        if (isHidden) attrs = isDir ? (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_HIDDEN) : FILE_ATTRIBUTE_HIDDEN;
        info->FileAttributes = attrs;
        info->FileSize = isDir ? 0 : (ulong)Math.Max(0, size);
        info->AllocationSize = isDir ? 0 : ((info->FileSize + 4095) & ~4095UL);
        info->CreationTime = ft; info->LastAccessTime = ft; info->LastWriteTime = ft; info->ChangeTime = ft;
    }

    public static void WriteFixedString(ushort* dest, int maxChars, string value)
    {
        int n = Math.Min(maxChars - 1, value.Length);
        for (int i = 0; i < n; i++) dest[i] = value[i];
        dest[n] = 0;
    }

    public static bool TryAddDirEntry(string name, bool isDir, long size, long mtimeMs, IntPtr buffer, uint length, ref uint bytesTransferred)
    {
        int nameBytes = name.Length * 2;
        int totalSize = 104 + nameBytes;
        byte[] entryBuf = new byte[totalSize];
        BitConverter.TryWriteBytes(entryBuf.AsSpan(0, 2), (ushort)totalSize);
        fixed (byte* p = entryBuf)
        {
            FillFileInfo((FSP_FSCTL_FILE_INFO*)(p + 8), isDir, size, mtimeMs, IsHiddenDotName(name));
            Encoding.Unicode.GetBytes(name, entryBuf.AsSpan(104, nameBytes));
            return FspFileSystemAddDirInfo((IntPtr)p, buffer, length, ref bytesTransferred);
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint GetVolumeInfoDelegate(IntPtr fs, FSP_FSCTL_VOLUME_INFO* info);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint GetSecurityByNameDelegate(IntPtr fs, char* fileName, uint* attrs, IntPtr sd, ulong* sdSize);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint CreateDelegate(IntPtr fs, char* fileName, uint createOpts, uint access, uint attrs, IntPtr sd, ulong alloc, IntPtr* ctx, FSP_FSCTL_FILE_INFO* info);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint OpenDelegate(IntPtr fs, char* fileName, uint createOpts, uint access, IntPtr* ctx, FSP_FSCTL_FILE_INFO* info);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint OverwriteDelegate(IntPtr fs, IntPtr ctx, uint attrs, byte replace, ulong alloc, FSP_FSCTL_FILE_INFO* info);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate void CleanupDelegate(IntPtr fs, IntPtr ctx, char* fileName, uint flags);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate void CloseDelegate(IntPtr fs, IntPtr ctx);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint ReadDelegate(IntPtr fs, IntPtr ctx, IntPtr buf, ulong off, uint len, uint* xfer);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint WriteDelegate(IntPtr fs, IntPtr ctx, IntPtr buf, ulong off, uint len, byte writeToEof, byte constrained, uint* xfer, FSP_FSCTL_FILE_INFO* info);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint FlushDelegate(IntPtr fs, IntPtr ctx, FSP_FSCTL_FILE_INFO* info);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint GetFileInfoDelegate(IntPtr fs, IntPtr ctx, FSP_FSCTL_FILE_INFO* info);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint SetFileSizeDelegate(IntPtr fs, IntPtr ctx, ulong newSize, byte setAlloc, FSP_FSCTL_FILE_INFO* info);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint CanDeleteDelegate(IntPtr fs, IntPtr ctx, char* fileName);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint SetDeleteDelegate(IntPtr fs, IntPtr ctx, char* fileName, byte del);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint RenameDelegate(IntPtr fs, IntPtr ctx, char* oldName, char* newName, byte replace);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint GetSecurityDelegate(IntPtr fs, IntPtr ctx, IntPtr sd, ulong* sdSize);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate uint ReadDirectoryDelegate(IntPtr fs, IntPtr ctx, char* pattern, char* marker, IntPtr buf, uint len, uint* xfer);
}
