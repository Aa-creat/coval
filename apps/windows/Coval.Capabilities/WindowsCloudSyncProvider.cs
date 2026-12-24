using System.Runtime.InteropServices;
using System.Text;
using Coval.Core.Protocol;
using Coval.Core.Vfs;

namespace Coval.Capabilities;

/// <summary>
/// Registers and connects the single Windows 11 Explorer Cloud Files SyncRoot (%USERPROFILE%\Coval\),
/// pins it alongside "This PC" in Explorer's left navigation pane (HKCU Shell Namespace),
/// and mounts each online peer's full root directory with on-demand listing & transparent hydration.
/// </summary>
public sealed class WindowsCloudSyncProvider : IDisposable
{
    private static readonly Guid ProviderGuid = new("7C0A5E2B-8D41-4A9E-9F22-C0A150000005");
    private const string ClsidString = "{7C0A5E2B-8D41-4A9E-9F22-C0A150000005}";
    private readonly Func<string, string, Task<VfsListResultPayload?>> _listRemoteAsync;
    private readonly Func<string, string, long, int, Task<VfsReadResultPayload?>> _readRemoteAsync;
    private readonly CldApiNative.CF_CALLBACK _fetchPlaceholdersCallback;
    private readonly CldApiNative.CF_CALLBACK _fetchDataCallback;
    private long _connectionKey;
    private bool _isConnected;

    public string StatusSummary { get; private set; } = "未挂载";
    public bool IsConnected => _isConnected;

    public WindowsCloudSyncProvider(
        Func<string, string, Task<VfsListResultPayload?>> listRemoteAsync,
        Func<string, string, long, int, Task<VfsReadResultPayload?>> readRemoteAsync)
    {
        _listRemoteAsync = listRemoteAsync;
        _readRemoteAsync = readRemoteAsync;
        _fetchPlaceholdersCallback = OnFetchPlaceholders;
        _fetchDataCallback = OnFetchData;
    }

    public bool Start()
    {
        if (_isConnected) return true;
        string rootPath = SingleSyncRootManager.EnsureRootDirectory();
        EnsureExplorerNavigationPaneEntry(rootPath);

        byte[] syncRootIdBytes = Encoding.UTF8.GetBytes("CovalSyncRootV5");
        IntPtr providerNamePtr = Marshal.StringToHGlobalUni(SingleSyncRootLayout.SyncRootDisplayName);
        IntPtr providerVerPtr = Marshal.StringToHGlobalUni("5.0.0");
        IntPtr syncIdPtr = Marshal.AllocHGlobal(syncRootIdBytes.Length);
        Marshal.Copy(syncRootIdBytes, 0, syncIdPtr, syncRootIdBytes.Length);
        try
        {
            var reg = new CldApiNative.CF_SYNC_REGISTRATION
            {
                StructSize = (uint)Marshal.SizeOf<CldApiNative.CF_SYNC_REGISTRATION>(),
                ProviderName = providerNamePtr,
                ProviderVersion = providerVerPtr,
                SyncRootIdentity = syncIdPtr,
                SyncRootIdentityLength = (uint)syncRootIdBytes.Length,
                FileIdentity = IntPtr.Zero,
                FileIdentityLength = 0,
                ProviderId = ProviderGuid
            };
            var policies = new CldApiNative.CF_SYNC_POLICIES
            {
                StructSize = (uint)Marshal.SizeOf<CldApiNative.CF_SYNC_POLICIES>(),
                HydrationPrimary = 2, // CF_HYDRATION_POLICY_FULL
                HydrationModifier = 0,
                PopulationPrimary = 2, // CF_POPULATION_POLICY_FULL
                PopulationModifier = 0,
                InSync = 0,
                HardLink = 0,
                PlaceholderManagement = 0
            };

            // First try clean register; if already registered, update in place.
            int regHr = CldApiNative.CfRegisterSyncRoot(
                rootPath,
                in reg,
                in policies,
                CldApiNative.CF_REGISTER_FLAG_DISABLE_ON_DEMAND_POPULATION_ON_ROOT);
            if (regHr < 0)
            {
                regHr = CldApiNative.CfRegisterSyncRoot(
                    rootPath,
                    in reg,
                    in policies,
                    CldApiNative.CF_REGISTER_FLAG_UPDATE | CldApiNative.CF_REGISTER_FLAG_DISABLE_ON_DEMAND_POPULATION_ON_ROOT);
            }

            var callbacks = new[]
            {
                new CldApiNative.CF_CALLBACK_REGISTRATION
                {
                    Type = CldApiNative.CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS,
                    Callback = Marshal.GetFunctionPointerForDelegate(_fetchPlaceholdersCallback)
                },
                new CldApiNative.CF_CALLBACK_REGISTRATION
                {
                    Type = CldApiNative.CF_CALLBACK_TYPE_FETCH_DATA,
                    Callback = Marshal.GetFunctionPointerForDelegate(_fetchDataCallback)
                },
                new CldApiNative.CF_CALLBACK_REGISTRATION
                {
                    Type = CldApiNative.CF_CALLBACK_TYPE_NONE,
                    Callback = IntPtr.Zero
                }
            };

            int connHr = CldApiNative.CfConnectSyncRoot(
                rootPath,
                callbacks,
                IntPtr.Zero,
                CldApiNative.CF_CONNECT_FLAG_NONE,
                out _connectionKey);

            _isConnected = connHr >= 0;
            LogSync($"Start root={rootPath} regHr=0x{regHr:X8} connHr=0x{connHr:X8} key={_connectionKey}");
            StatusSummary = _isConnected
                ? $"已挂载至资源管理器侧边栏与 {rootPath}"
                : $"挂载失败（reg=0x{regHr:X8}, conn=0x{connHr:X8}）";
            return _isConnected;
        }
        catch (Exception ex)
        {
            StatusSummary = $"挂载异常：{ex.Message}";
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(providerNamePtr);
            Marshal.FreeHGlobal(providerVerPtr);
            Marshal.FreeHGlobal(syncIdPtr);
        }
    }

    /// <summary>
    /// Pins "Coval" directly at the same hierarchy level as "This PC" in Explorer's left navigation pane (HKCU only, no UAC).
    /// </summary>
    private static void EnsureExplorerNavigationPaneEntry(string rootPath)
    {
        try
        {
            string iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "coval.ico");
            string iconValue = File.Exists(iconPath) ? $"{iconPath},0" : "%SystemRoot%\\System32\\imageres.dll,-1043";
            string baseKey = $@"Software\Classes\CLSID\{ClsidString}";

            SetRegString(baseKey, null, SingleSyncRootLayout.SyncRootDisplayName, expand: false);
            SetRegDword(baseKey, "System.IsPinnedToNameSpaceTree", 1);
            SetRegDword(baseKey, "SortOrderIndex", 0x42);
            SetRegString($@"{baseKey}\DefaultIcon", null, iconValue, expand: false);
            SetRegString($@"{baseKey}\InProcServer32", null, "%SystemRoot%\\System32\\shell32.dll", expand: true);
            SetRegString($@"{baseKey}\Instance", "CLSID", "{0E5AAE11-A475-4c5b-AB00-C66DE400274E}", expand: false);
            SetRegDword($@"{baseKey}\Instance\InitPropertyBag", "Attributes", 0x11);
            SetRegString($@"{baseKey}\Instance\InitPropertyBag", "TargetFolderPath", rootPath, expand: true);
            SetRegDword($@"{baseKey}\ShellFolder", "FolderValueFlags", 0x28);
            SetRegDword($@"{baseKey}\ShellFolder", "Attributes", unchecked((int)0xF080004D));
            SetRegString($@"Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace\{ClsidString}", null, SingleSyncRootLayout.SyncRootDisplayName, expand: false);
            SetRegDword(@"Software\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel", ClsidString, 1);
        }
        catch { }
    }

    private static void SetRegString(string subKey, string? valueName, string value, bool expand)
    {
        if (CldApiNative.RegCreateKeyEx(CldApiNative.HKEY_CURRENT_USER, subKey, 0, null, 0, CldApiNative.KEY_WRITE, IntPtr.Zero, out IntPtr hKey, out _) != 0)
            return;
        try
        {
            byte[] bytes = Encoding.Unicode.GetBytes(value + "\0");
            CldApiNative.RegSetValueEx(hKey, valueName, 0, expand ? CldApiNative.REG_EXPAND_SZ : CldApiNative.REG_SZ, bytes, (uint)bytes.Length);
        }
        finally { CldApiNative.RegCloseKey(hKey); }
    }

    private static void SetRegDword(string subKey, string valueName, int value)
    {
        if (CldApiNative.RegCreateKeyEx(CldApiNative.HKEY_CURRENT_USER, subKey, 0, null, 0, CldApiNative.KEY_WRITE, IntPtr.Zero, out IntPtr hKey, out _) != 0)
            return;
        try
        {
            byte[] bytes = BitConverter.GetBytes(value);
            CldApiNative.RegSetValueEx(hKey, valueName, 0, CldApiNative.REG_DWORD, bytes, (uint)bytes.Length);
        }
        finally { CldApiNative.RegCloseKey(hKey); }
    }

    public void MountDeviceRoot(string deviceId, string rawDeviceDisplayName)
    {
        if (!_isConnected) return;
        string rootPath = SingleSyncRootManager.EnsureRootDirectory();
        string safeFolderName = FileIdentityCodec.SanitizeNtfsDisplayName(rawDeviceDisplayName);
        string fullDevicePath = Path.Combine(rootPath, safeFolderName);

        // If an earlier non-placeholder empty folder exists from Phase 2 preview, remove it so CfCreatePlaceholders creates a real cloud placeholder.
        try
        {
            if (Directory.Exists(fullDevicePath) && !Directory.EnumerateFileSystemEntries(fullDevicePath).Any())
            {
                Directory.Delete(fullDevicePath, recursive: false);
            }
        }
        catch { }

        byte[] identityBytes = FileIdentityCodec.Encode(deviceId, "/");
        IntPtr namePtr = Marshal.StringToHGlobalUni(safeFolderName);
        IntPtr idPtr = Marshal.AllocHGlobal(identityBytes.Length);
        try
        {
            Marshal.Copy(identityBytes, 0, idPtr, identityBytes.Length);
            long nowFt = DateTime.UtcNow.ToFileTimeUtc();
            var info = new[]
            {
                new CldApiNative.CF_PLACEHOLDER_CREATE_INFO
                {
                    RelativeFileName = namePtr,
                    FsMetadata = new CldApiNative.CF_FS_METADATA
                    {
                        CreationTime = nowFt,
                        LastAccessTime = nowFt,
                        LastWriteTime = nowFt,
                        ChangeTime = nowFt,
                        FileAttributes = CldApiNative.FILE_ATTRIBUTE_DIRECTORY,
                        FileSize = 0
                    },
                    FileIdentity = idPtr,
                    FileIdentityLength = (uint)identityBytes.Length,
                    Flags = CldApiNative.CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC | CldApiNative.CF_PLACEHOLDER_CREATE_FLAG_SUPERSEDE
                }
            };
            CldApiNative.CfCreatePlaceholders(rootPath, info, 1, 0, out _);
        }
        catch { }
        finally
        {
            Marshal.FreeHGlobal(namePtr);
            Marshal.FreeHGlobal(idPtr);
        }
    }

    private void OnFetchPlaceholders(in CldApiNative.CF_CALLBACK_INFO info, in CldApiNative.CF_CALLBACK_PARAMETERS parameters)
    {
        var opInfo = CreateOpInfo(info, CldApiNative.CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS);
        bool decodedOk = TryDecodeIdentity(info, out string deviceId, out string posixPath);
        LogSync($"OnFetchPlaceholders decoded={decodedOk} idLen={info.FileIdentityLength} dev={(deviceId.Length >= 8 ? deviceId[..8] : deviceId)} path={posixPath} key={info.ConnectionKey} xfer={info.TransferKey}");
        if (!decodedOk)
        {
            CompletePlaceholdersError(opInfo);
            return;
        }

        _ = Task.Run(async () =>
        {
            List<IntPtr> allocs = [];
            try
            {
                VfsListResultPayload? res = await _listRemoteAsync(deviceId, posixPath).ConfigureAwait(false);
                if (res is null || !res.Ok)
                {
                    CompletePlaceholdersError(opInfo);
                    return;
                }

                int count = res.Entries.Count;
                IntPtr arrayPtr = IntPtr.Zero;
                int structSize = Marshal.SizeOf<CldApiNative.CF_PLACEHOLDER_CREATE_INFO>();
                if (count > 0)
                {
                    arrayPtr = Marshal.AllocHGlobal(structSize * count);
                    allocs.Add(arrayPtr);
                    for (int i = 0; i < count; i++)
                    {
                        VfsEntryDto e = res.Entries[i];
                        string safeName = FileIdentityCodec.SanitizeNtfsDisplayName(e.Name);
                        byte[] idBytes = FileIdentityCodec.Encode(deviceId, e.PosixPath);
                        IntPtr namePtr = Marshal.StringToHGlobalUni(safeName);
                        IntPtr idPtr = Marshal.AllocHGlobal(idBytes.Length);
                        allocs.Add(namePtr);
                        allocs.Add(idPtr);
                        Marshal.Copy(idBytes, 0, idPtr, idBytes.Length);
                        long ft = e.ModifiedMs > 0
                            ? DateTimeOffset.FromUnixTimeMilliseconds(e.ModifiedMs).UtcDateTime.ToFileTimeUtc()
                            : DateTime.UtcNow.ToFileTimeUtc();

                        var item = new CldApiNative.CF_PLACEHOLDER_CREATE_INFO
                        {
                            RelativeFileName = namePtr,
                            FsMetadata = new CldApiNative.CF_FS_METADATA
                            {
                                CreationTime = ft,
                                LastAccessTime = ft,
                                LastWriteTime = ft,
                                ChangeTime = ft,
                                FileAttributes = e.IsDirectory ? CldApiNative.FILE_ATTRIBUTE_DIRECTORY : CldApiNative.FILE_ATTRIBUTE_NORMAL,
                                FileSize = e.IsDirectory ? 0 : e.SizeBytes
                            },
                            FileIdentity = idPtr,
                            FileIdentityLength = (uint)idBytes.Length,
                            Flags = CldApiNative.CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC | CldApiNative.CF_PLACEHOLDER_CREATE_FLAG_SUPERSEDE
                        };
                        Marshal.StructureToPtr(item, IntPtr.Add(arrayPtr, i * structSize), false);
                    }
                }

                var opParams = new CldApiNative.CF_OPERATION_TRANSFER_PLACEHOLDERS_PARAMS
                {
                    ParamSize = (uint)Marshal.SizeOf<CldApiNative.CF_OPERATION_TRANSFER_PLACEHOLDERS_PARAMS>(),
                    Flags = CldApiNative.CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_DISABLE_ON_DEMAND_POPULATION,
                    CompletionStatus = CldApiNative.STATUS_SUCCESS,
                    PlaceholderTotalCount = count,
                    PlaceholderArray = arrayPtr,
                    PlaceholderCount = (uint)count
                };
                int execHr = CldApiNative.CfExecute(in opInfo, ref opParams);
                LogSync($"OnFetchPlaceholders CfExecute count={count} hr=0x{execHr:X8} processed={opParams.EntriesProcessed}");
            }
            catch (Exception ex)
            {
                LogSync($"OnFetchPlaceholders exception={ex.GetType().Name}: {ex.Message}");
                CompletePlaceholdersError(opInfo);
            }
            finally
            {
                foreach (IntPtr ptr in allocs) Marshal.FreeHGlobal(ptr);
            }
        });
    }

    private void OnFetchData(in CldApiNative.CF_CALLBACK_INFO info, in CldApiNative.CF_CALLBACK_PARAMETERS parameters)
    {
        var opInfo = CreateOpInfo(info, CldApiNative.CF_OPERATION_TYPE_TRANSFER_DATA);
        long startOffset = parameters.RequiredFileOffset;
        long totalRequired = parameters.RequiredLength;
        if (!TryDecodeIdentity(info, out string deviceId, out string posixPath))
        {
            CompleteDataError(opInfo, startOffset, totalRequired);
            return;
        }

        _ = Task.Run(async () =>
        {
            long cursor = startOffset;
            long remaining = totalRequired;
            try
            {
                while (remaining > 0)
                {
                    int chunkLen = (int)Math.Min(remaining, SingleSyncRootManager.MaxReadChunkBytes);
                    VfsReadResultPayload? res = await _readRemoteAsync(deviceId, posixPath, cursor, chunkLen).ConfigureAwait(false);
                    if (res is null || !res.Ok)
                    {
                        CompleteDataError(opInfo, cursor, remaining);
                        return;
                    }
                    byte[] data = string.IsNullOrEmpty(res.DataB64) ? [] : Convert.FromBase64String(res.DataB64);
                    if (data.Length == 0)
                    {
                        CompleteDataError(opInfo, cursor, remaining);
                        return;
                    }

                    IntPtr bufPtr = Marshal.AllocHGlobal(data.Length);
                    try
                    {
                        Marshal.Copy(data, 0, bufPtr, data.Length);
                        var opParams = new CldApiNative.CF_OPERATION_TRANSFER_DATA_PARAMS
                        {
                            ParamSize = (uint)Marshal.SizeOf<CldApiNative.CF_OPERATION_TRANSFER_DATA_PARAMS>(),
                            Flags = 0,
                            CompletionStatus = CldApiNative.STATUS_SUCCESS,
                            Buffer = bufPtr,
                            Offset = cursor,
                            Length = data.Length
                        };
                        int dataHr = CldApiNative.CfExecute(in opInfo, ref opParams);
                        LogSync($"OnFetchData path={posixPath} off={cursor} len={data.Length} hr=0x{dataHr:X8}");
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(bufPtr);
                    }

                    cursor += data.Length;
                    remaining -= data.Length;
                    if (res.Eof) break;
                }
            }
            catch
            {
                CompleteDataError(opInfo, cursor, remaining);
            }
        });
    }

    private static bool TryDecodeIdentity(in CldApiNative.CF_CALLBACK_INFO info, out string deviceId, out string posixPath)
    {
        deviceId = string.Empty;
        posixPath = "/";
        if (info.FileIdentity == IntPtr.Zero || info.FileIdentityLength == 0 || info.FileIdentityLength > 4096) return false;
        try
        {
            byte[] buf = new byte[info.FileIdentityLength];
            Marshal.Copy(info.FileIdentity, buf, 0, buf.Length);
            (deviceId, posixPath) = FileIdentityCodec.Decode(buf);
            return true;
        }
        catch { return false; }
    }

    private static CldApiNative.CF_OPERATION_INFO CreateOpInfo(in CldApiNative.CF_CALLBACK_INFO info, int opType) => new()
    {
        StructSize = (uint)Marshal.SizeOf<CldApiNative.CF_OPERATION_INFO>(),
        Type = opType,
        ConnectionKey = info.ConnectionKey,
        TransferKey = info.TransferKey,
        RequestKey = info.RequestKey
    };

    private static void CompletePlaceholdersError(CldApiNative.CF_OPERATION_INFO opInfo)
    {
        var opParams = new CldApiNative.CF_OPERATION_TRANSFER_PLACEHOLDERS_PARAMS
        {
            ParamSize = (uint)Marshal.SizeOf<CldApiNative.CF_OPERATION_TRANSFER_PLACEHOLDERS_PARAMS>(),
            CompletionStatus = CldApiNative.STATUS_UNSUCCESSFUL
        };
        CldApiNative.CfExecute(in opInfo, ref opParams);
    }

    private static void CompleteDataError(CldApiNative.CF_OPERATION_INFO opInfo, long offset, long length)
    {
        var opParams = new CldApiNative.CF_OPERATION_TRANSFER_DATA_PARAMS
        {
            ParamSize = (uint)Marshal.SizeOf<CldApiNative.CF_OPERATION_TRANSFER_DATA_PARAMS>(),
            CompletionStatus = CldApiNative.STATUS_UNSUCCESSFUL,
            Offset = offset,
            Length = length
        };
        CldApiNative.CfExecute(in opInfo, ref opParams);
    }

    private static void LogSync(string msg) { try { File.AppendAllText(Path.Combine(Path.GetTempPath(), "coval-sync-debug.log"), $"{DateTime.Now:HH:mm:ss.fff} {msg}\n"); } catch { } }

    public void Dispose() { if (_isConnected) { CldApiNative.CfDisconnectSyncRoot(_connectionKey); _isConnected = false; } }
}
