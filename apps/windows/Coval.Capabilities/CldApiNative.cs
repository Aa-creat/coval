using System.Runtime.InteropServices;

namespace Coval.Capabilities;

internal static unsafe partial class CldApiNative
{
    public const int CF_CONNECT_FLAG_NONE = 0;
    public const int CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO = 0x02;
    public const ushort CF_HYDRATION_POLICY_PARTIAL = 0x0001;
    public const ushort CF_HYDRATION_POLICY_FULL = 0x0002;
    public const ushort CF_HYDRATION_POLICY_MODIFIER_STREAMING_ALLOWED = 0x0004;
    public const ushort CF_POPULATION_POLICY_FULL = 0x0002;
    public const int CF_REGISTER_FLAG_UPDATE = 0x01;
    public const int CF_REGISTER_FLAG_DISABLE_ON_DEMAND_POPULATION_ON_ROOT = 0x02;
    public const int CF_PLACEHOLDER_CREATE_FLAG_NONE = 0;
    public const int CF_PLACEHOLDER_CREATE_FLAG_DISABLE_ON_DEMAND_POPULATION = 0x01;
    public const int CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC = 0x02;
    public const int CF_PLACEHOLDER_CREATE_FLAG_SUPERSEDE = 0x04;
    public const uint FILE_ATTRIBUTE_DIRECTORY = 0x10;
    public const uint FILE_ATTRIBUTE_NORMAL = 0x80;

    public const int CF_CALLBACK_TYPE_FETCH_DATA = 0;
    public const int CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS = 3;
    public const int CF_CALLBACK_TYPE_NONE = unchecked((int)0xFFFFFFFF);

    public const int CF_OPERATION_TYPE_TRANSFER_DATA = 0;
    public const int CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS = 4;

    public const int CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_NONE = 0;
    public const int CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_STOP_ON_ERROR = 0x01;
    public const int CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_DISABLE_ON_DEMAND_POPULATION = 0x02;

    public const int STATUS_SUCCESS = 0;
    public const int STATUS_UNSUCCESSFUL = unchecked((int)0xC0000001);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate void CF_CALLBACK(in CF_CALLBACK_INFO callbackInfo, in CF_CALLBACK_PARAMETERS callbackParameters);

    [StructLayout(LayoutKind.Sequential)]
    public struct CF_SYNC_REGISTRATION
    {
        public uint StructSize;
        public IntPtr ProviderName;
        public IntPtr ProviderVersion;
        public IntPtr SyncRootIdentity;
        public uint SyncRootIdentityLength;
        public IntPtr FileIdentity;
        public uint FileIdentityLength;
        public Guid ProviderId;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CF_SYNC_POLICIES
    {
        public uint StructSize;
        public ushort HydrationPrimary;
        public ushort HydrationModifier;
        public ushort PopulationPrimary;
        public ushort PopulationModifier;
        public uint InSync;
        public uint HardLink;
        public uint PlaceholderManagement;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CF_CALLBACK_REGISTRATION
    {
        public int Type;
        public IntPtr Callback;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CF_CALLBACK_INFO
    {
        public uint StructSize;
        public long ConnectionKey;
        public IntPtr CallbackContext;
        public IntPtr VolumeGuidName;
        public IntPtr VolumeDosName;
        public uint VolumeSerialNumber;
        public long SyncRootFileId;
        public IntPtr SyncRootIdentity;
        public uint SyncRootIdentityLength;
        public long FileId;
        public long FileSize;
        public IntPtr FileIdentity;
        public uint FileIdentityLength;
        public IntPtr NormalizedPath;
        public long TransferKey;
        public byte PriorityHint;
        public IntPtr CorrelationVector;
        public IntPtr ProcessInfo;
        public long RequestKey;
    }

    [StructLayout(LayoutKind.Explicit)]
    public struct CF_CALLBACK_PARAMETERS
    {
        [FieldOffset(0)] public uint ParamSize;
        // FetchData union member
        [FieldOffset(8)] public uint FetchDataFlags;
        [FieldOffset(16)] public long RequiredFileOffset;
        [FieldOffset(24)] public long RequiredLength;
        [FieldOffset(32)] public long OptionalFileOffset;
        [FieldOffset(40)] public long OptionalLength;
        [FieldOffset(48)] public long LastDehydrationTime;
        [FieldOffset(56)] public uint LastDehydrationReason;
        // FetchPlaceholders union member
        [FieldOffset(8)] public uint FetchPlaceholdersFlags;
        [FieldOffset(16)] public IntPtr Pattern;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CF_FS_METADATA
    {
        // FILE_BASIC_INFO (40 bytes)
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public long ChangeTime;
        public uint FileAttributes;
        public uint ReservedPadding;
        public long FileSize;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CF_PLACEHOLDER_CREATE_INFO
    {
        public IntPtr RelativeFileName;
        public CF_FS_METADATA FsMetadata;
        public IntPtr FileIdentity;
        public uint FileIdentityLength;
        public uint Flags;
        public int Result;
        public long CreateUsn;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CF_OPERATION_INFO
    {
        public uint StructSize;
        public int Type;
        public long ConnectionKey;
        public long TransferKey;
        public IntPtr CorrelationVector;
        public IntPtr SyncStatus;
        public long RequestKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CF_OPERATION_TRANSFER_DATA_PARAMS
    {
        public uint ParamSize;
        public uint Reserved;
        public uint Flags;
        public int CompletionStatus;
        public IntPtr Buffer;
        public long Offset;
        public long Length;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CF_OPERATION_TRANSFER_PLACEHOLDERS_PARAMS
    {
        public uint ParamSize;
        public uint Reserved;
        public uint Flags;
        public int CompletionStatus;
        public long PlaceholderTotalCount;
        public IntPtr PlaceholderArray;
        public uint PlaceholderCount;
        public uint EntriesProcessed;
    }

    [LibraryImport("cldapi.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int CfRegisterSyncRoot(
        string syncRootPath,
        in CF_SYNC_REGISTRATION registration,
        in CF_SYNC_POLICIES policies,
        uint registerFlags);

    [LibraryImport("cldapi.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int CfUnregisterSyncRoot(string syncRootPath);

    [LibraryImport("cldapi.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int CfConnectSyncRoot(
        string syncRootPath,
        [In] CF_CALLBACK_REGISTRATION[] callbackTable,
        IntPtr callbackContext,
        uint connectFlags,
        out long connectionKey);

    [LibraryImport("cldapi.dll")]
    public static partial int CfDisconnectSyncRoot(long connectionKey);

    [LibraryImport("cldapi.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int CfCreatePlaceholders(
        string baseDirectoryPath,
        [In, Out] CF_PLACEHOLDER_CREATE_INFO[] placeholderArray,
        uint placeholderCount,
        uint createFlags,
        out uint entriesProcessed);

    [LibraryImport("cldapi.dll")]
    public static partial int CfExecute(in CF_OPERATION_INFO opInfo, ref CF_OPERATION_TRANSFER_DATA_PARAMS opParams);

    [LibraryImport("cldapi.dll")]
    public static partial int CfExecute(in CF_OPERATION_INFO opInfo, ref CF_OPERATION_TRANSFER_PLACEHOLDERS_PARAMS opParams);

    public static readonly IntPtr HKEY_CURRENT_USER = new(unchecked((int)0x80000001));
    public const uint KEY_WRITE = 0x20006;
    public const uint REG_SZ = 1;
    public const uint REG_EXPAND_SZ = 2;
    public const uint REG_DWORD = 4;

    [LibraryImport("advapi32.dll", EntryPoint = "RegCreateKeyExW", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int RegCreateKeyEx(
        IntPtr hKey,
        string lpSubKey,
        uint reserved,
        string? lpClass,
        uint dwOptions,
        uint samDesired,
        IntPtr lpSecurityAttributes,
        out IntPtr phkResult,
        out uint lpdwDisposition);

    [LibraryImport("advapi32.dll", EntryPoint = "RegSetValueExW", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int RegSetValueEx(
        IntPtr hKey,
        string? lpValueName,
        uint reserved,
        uint dwType,
        byte[] lpData,
        uint cbData);

    [LibraryImport("advapi32.dll")]
    public static partial int RegCloseKey(IntPtr hKey);

    [LibraryImport("advapi32.dll", EntryPoint = "RegDeleteTreeW", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int RegDeleteTree(IntPtr hKey, string? lpSubKey);

    [LibraryImport("advapi32.dll", EntryPoint = "RegOpenKeyExW", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int RegOpenKeyEx(IntPtr hKey, string lpSubKey, uint ulOptions, uint samDesired, out IntPtr phkResult);

    [LibraryImport("advapi32.dll", EntryPoint = "RegDeleteValueW", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int RegDeleteValue(IntPtr hKey, string lpValueName);

    public const uint SHCNE_UPDATEDIR = 0x00001000;
    public const uint SHCNE_ASSOCCHANGED = 0x08000000;
    public const uint SHCNF_IDLIST = 0x0000;
    public const uint SHCNF_PATHW = 0x0005;
    public const uint SHCNF_FLUSHNOWAIT = 0x2000;

    [LibraryImport("shell32.dll")]
    public static partial void SHChangeNotify(uint wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);

    [LibraryImport("shell32.dll", EntryPoint = "SHChangeNotify", StringMarshalling = StringMarshalling.Utf16)]
    public static partial void SHChangeNotifyPath(uint wEventId, uint uFlags, string? dwItem1, string? dwItem2);
}
