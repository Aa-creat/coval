# 跨端协同参考原型架构逆向调研文档（中文完整版）

本文档汇总了对两套跨端协同参考原型的架构级调研结果，聚焦于进程拓扑、通信传输、保活唤醒、原生库分工与跨端封装结构（不含任何鉴权、计费、授权或反编译业务源码）：

1. **Lenovo / Motorola Smart Connect**：结合开源 Linux 协议实现（`Lalitmukesh69/smartconnect-Linux`）与官方 Android 客户端安装包（`com.motorola.mobiledesktop`，版本 `09.0.4.005.0` / `versionCode 9040050`）。
2. **AndroMeld**：覆盖 Android 端（`com.catchingnow.andfiles.helper`，v2.1.0 / `26121413`）、Windows 端（`andromeld-win-2.1.1-3-x64.exe` 解包后 MSI 与依赖清单）及 Web 端（`https://app.andromeld.catchingnow.com/` 及 `/132/` 面板）。

## 一、Lenovo / Motorola Smart Connect（免特权常驻参考）

### 1.1 拓扑结构与信任模型（基于 `smartconnect-Linux` 协议验证）
- **服务端 / 锚点**：PC 侧运行常驻 TLS WebSocket 服务（`wss://<pc-ip>:<wsPort>/readyfor/`）。
- **客户端 / 拨号方**：Android 手机主动向 PC 发起控制通道 WebSocket 连接。
- **局域网发现**：
  - 前台通过 mDNS（`_readyformdns._tcp.local`）与 TLS WebSocket `/readyfor/mdns` 交换二进制 AES-256-GCM 封装的发现帧。
  - 手机退到后台后会停止 mDNS 广播与 `/readyfor/mdns` 监听，但保持已建立的控制通道 WebSocket 存活。
- **身份与配对信任**：
  - PC 端生成自签名 RSA-2048 X.509 证书，手机通过带外通道（二维码或密文邀请）固定其 SHA-256 指纹。
  - 固定 16 字节 `realDeviceId` 配合约每 30 分钟轮换的隐私 `nonceId`（`8B salt || SHA-256(realDeviceId || salt)[0..8]`）。
  - 通过 `EXCHANGE_KEY`（`svc 0 cmd 1`）协商每对设备专属的 32 字节 AES-256-GCM 密钥，专门用于封装发现帧与唤醒邀请帧。

### 1.2 保活、重连状态机与 BLE 门铃唤醒
1. **活跃会话看门狗**：
   - PC 每 **20 秒**发送一次 WebSocket Ping，手机回复 Pong。
   - 任意数据帧均可重置存活计时器；连续 **70 秒**无任何帧则判定链路死亡并触发重连。
   - 用户主动断开（`svc 0 cmd 6`）会置位 `user_disconnected = true`，抑制自动重连。
2. **BLE GATT 硬件门铃唤醒**：
   - 手机在后台持续广播 16-bit Service UUID `0x5246` 的 Service Data（约 250 ms 间隔、约 -7 dBm，携带 4 字节能力头 + 16 字节轮换 `nonceId`）。
   - PC 端不按 UUID 过滤，而是扫描并筛选 Service Data，作为 GATT Central 连接 `0x5246`，开启 `0x0722` Indication 与 `0x0726` Notification，向 `0x0722` 写入一条 AES-256-GCM 封装的 `cmd: 1` 邀请帧（含 PC IP 列表、`wsPort`、证书指纹与 60 秒有效 `token`）。
   - 手机在 GATT 回调中被系统唤醒，约 **0.3 秒**内主动回拨 PC 的 `wss://` 控制通道，随后断开 BLE。
3. **低成本局域网在线探测与系统事件触发**：
   - 退避重连阶梯为 `[2, 5, 15, 30, 60, 300]` 秒（手机在局域网内时前 `EAGER_ATTEMPTS = 15` 次上限锁定 60 秒）。
   - 退避间隙中，PC 每 **30 秒**向手机上次已知 LAN IP 的关闭端口 `11000` 发起 2 秒超时的 TCP SYN 探测：`ConnectionRefused` / `ConnectionReset` 判定为 `Present`（手机内核仍在局域网内），`TimedOut` / `HostUnreachable` 判定为 `Absent`。状态由 `Absent -> Present` 跃迁时立刻打断退避并重连。
   - 以下系统事件立即清零退避并触发重连：PC 休眠唤醒（`CLOCK_BOOTTIME - CLOCK_MONOTONIC > 10s`）、Netlink / 网卡 IP 变化、USB 网卡插拔（USB 网卡 IP 优先排在 Wi-Fi 之前，自动剔除容器/VPN/Tailscale 虚拟网卡）、PC 蓝牙开关开启。
4. **已知局限**：
   - 脱离厂商云通道（通道 0/9/10）后，手机后台不会自主回拨 Windows PC；若 PC 无蓝牙或 BLE 扫描漏包，需用户手动打开手机端应用。

### 1.3 官方 Android 客户端（`09.0.4.005.0` `.apkm`）结构解析
- **安装包拆分**（总计 71.79 MB，包名 `com.motorola.mobiledesktop`，`versionCode 9040050`）：
  - `base.apk`（76.50 MB，含 7 个 DEX 文件）+ `split_config.arm64_v8a.apk`（40.40 MB）。
- **`arm64-v8a` 原生 `.so` 库矩阵（共 9 个）**：

| 原生库文件 | 体积 | 架构角色 |
| :--- | :--- | :--- |
| `libgojni.so` | 14,414.2 KB | Go 语言跨平台网络/通道运行时（JNI 桥接） |
| `libjingle_peerconnection_so.so` | 8,892.3 KB | Google WebRTC 媒体与数据通道引擎 |
| `libsqlcipher.so` | 6,417.4 KB | 加密本地 SQLite 存储 |
| `libbarhopper_v3.so` | 4,830.8 KB | 本地二维码扫描（配对扫码） |
| `libdt2socket.so` | 4,323.0 KB | 底层传输隧道 / Socket 适配层 |
| `libc++_shared.so` | 1,224.2 KB | C++ 标准运行时 |
| `libelliptic_tap_detector_engine.so` | 1,057.9 KB | 超声波/近场触碰检测引擎 |
| `libnativenfsclient.so` | 70.0 KB | 原生 NFS 客户端 |
| `libnativenfs.so` | 59.3 KB | 原生 NFS 服务端/文件系统桥接 |

- **组件与进程模型（单进程多前台服务）**：
  - **7 个 `foregroundServiceType="0x10"`（`connectedDevice`）前台服务**：`MotoBleService`、`ConnectForegroundService`、`OnlineForegroundService`、`DriveService`、`ProjectionService`、`AppStreamService`、`MessageService`。
  - **核心协同与保活组件**：`FirebaseMessagingService`（远程唤醒）、`ShareMainService`、`motowebsocket.ConnectService`、`FileStationService`、`ClipboardMonitorService`、`NotificationMonitorService`、`AospApiService`（非 Moto 机型的标准 AOSP 降级实现）、`NFSFileProvider`、`SelectFileProvider`、`MLLBootReceiver`、`ShareHubReceiver`。

### 1.4 官方 Windows 客户端（`C:\Program Files\Lenovo\Ready For Assistant\`，`9.0.4.0`）结构解析
与 Android 客户端 `09.0.4.005.0` 同代，PC 端采用 **CEF 外壳 + 多插件进程 + 内核/用户态虚拟驱动矩阵** 架构：

1. **主外壳与插件调度（`plugins.json`）**：
   - `SmartConnect.exe`（6.90 MB，`9.0.4.0`）：Win32 / D2D1 / D3D11 / DComp / OpenGL / GDI+ 原生宿主，内嵌 **Chromium CEF**（`libcef.dll` 253.3 MB，`144.0.12+chromium-144.0.7559.110`）渲染 `html/` 界面，通过 `RfaRpc.dll`（7.89 MB）进行本地 RPC 通信，并通过 `superlink20.dll`（9.29 MB，`01.3.93.0002`）承载跨端传输与会话通道。
   - **4 个独立子进程插件**：`ScreenSharePlugin.exe`（cap `202`）、`VaultPlugin.exe`（caps `201/168`，导入 `libcef.dll` + `ShareHubServer.dll` + `dokan_nfs.dll`）、`SmartAIPlugin.exe`（caps `31/311/313`）、`iOSPlugin.exe`（cap `204`）。
   - **4 个进程内原生 DLL 插件**：`AppStream.dll`（2.40 MB，caps `15/16/21`，导入 `SDL3.dll` + `superlink20.dll` + `D3D11/D2D1/DXGI/DComp/DWrite` + `DragDrop.dll`）、`ClipBoard.dll`（cap `9`）、`DragDrop.dll`（cap `24`）、`VirtualCameraPlugin.dll`（581 KB，cap `3`，导入 `superlink20.dll` + `D3D11/DXGI`）。
   - **其他辅助进程**：`BtHci.exe`（318 KB，蓝牙 HCI 辅助）、`Firewall.exe`（6.44 MB，防火墙规则配置）、`ScMcpServer.exe`（8.53 MB，内置 MCP 服务）。
2. **虚拟驱动矩阵（`drivers/`）**：

| 子系统 | 关键驱动 / 模块 | 架构与技术特征 |
| :--- | :--- | :--- |
| **虚拟摄像头** | `RFCamera.sys`（1.89 MB）+ `RFCameraMft0.dll`（312 KB） | 内核态 AVStream / KS 驱动（硬件 ID `ReadyForCamera`，显示名 `Smart Connect Camera`）+ Device MFT0 COM 代理（导出标准 4 个 `Dll*`） |
| **虚拟文件盘** | `RFDriveFs2.sys`（408 KB）+ `dokan_nfs.dll`（1.71 MB）+ `libnfs.dll` | 基于 **Dokan 2.3.x**（`RFDriveFs.ini` 标注 `2.3.0.1000`，`third_party/dokany_2.3.1.1000.zip`）与 **`libnfs 5.0.2`**；`dokan_nfs.dll` 导出 21 个接口，含 `Mount` / `Umount` / `FilesPaginationRequest` / `ConvertHEICToJPEG` / `SetPeerCertFp` / `InvalidateDirCache` / `SendFileChangeNotification` 等 |
| **虚拟显示器** | `lenovoDisplayUmode1_0.dll` / `1_2.dll` | UMDF `WUDFRD` Indirect Display Driver（基于 datronicsoft spacedesk 架构 OEM 定制） |
| **虚拟音频** | `lenovoDriverAudio.sys`（124 KB） | `SYSVAD_SA` 虚拟音频渲染/采集驱动（硬件 ID `VID_DATRONICSOFT&PID_SPACEDESK_VIRTUAL_AUDIO_RENDER/CAPTURE`） |
| **虚拟总线 / HID** | `lenovoDriverBus.sys`（106 KB）+ `lenovoDriverHid.dll`（118 KB）+ `LenovoKbfilter.sys`（33 KB） | `Root\VID_LENOVO_INC_PID_LENOVO_VIRTUAL_BUS_0001` 总线 + `VhidminiUm` 用户态 HID（`SwDeviceCreate`）+ 内核键盘过滤驱动 |
| **驱动统一门面** | `SDDriversInterface.dll` | 被 `ScreenShareService.exe`（932 KB）静态导入 56 个函数，统一调度上述投屏/音频/输入驱动 |

3. **Windows 11 右键菜单扩展（`SmartConnectExt/`）**：
   - 采用 **Sparse Package**（`SmartConnectExtPackage.msix`，`uap10:AllowExternalContent="true"`，`rescap:runFullTrust` + `unvirtualizedResources`）。
   - 注册 `windows.fileExplorerContextMenus`（`ItemType="*"`）指向 `com:SurrogateServer`（`ThreadingModel="STA"`，CLSID `{917CF159-A4B5-41C8-8E8D-0E23A6605395}`）；`SmartConnectExt.dll`（331 KB）导出 `DllCanUnloadNow`、`DllGetActivationFactory`、`DllGetClassObject`。

4. **多端文件挂载与五层传输性能管道（`vaultPlugin/` + `drivers/FileSystemBackup/`）**：
   - **PC 看手机（独立盘符）**：内核层使用 `RFDriveFs2.sys`（`dokany_2.3.1.1000` 改名重签，`SERVICE_FILE_SYSTEM_DRIVER`、`SERVICE_SYSTEM_START`、`LoadOrderGroup = "File System"`）；`RFDriveFsControl.exe` 调 `dokan2.dll` 管理挂载点（`/l a`、`/u M:`、`/u C:\mount\dokan`）；`dokan_nfs.dll` 调 `dokanfuse2.dll`（8 个接口）将设备挂载为独立盘符（`driveLetter=%c`），关键挂载参数为 `-omax_read=4194304`（4 MiB）、`-omax_write=4194304`（4 MiB）、`-odaemon_timeout=30`（30s 超时）、`-oforce_stop_notify=%p`（卸载抢占），重挂前先关闭同 `device_id` 的旧 `DOKAN_HANDLE`。
   - **手机看 PC（反向导出）**：`ShareHubServer.dll`（`ShareHubServerMemoryFs` + `CMemoryFileSystem` 内存目录树 + 内嵌 NFS 服务端）向手机端 `libnativenfsclient.so` 导出共享目录，并通过 `ShareHubServer_SetCacheInvalidationCallback` 推送缓存失效。
   - **手机看手机（Android 端对端，已由本机 `.apkm` 内 `base.apk` 与 `libnativenfs*.so` 实证）**：
     - **`libnativenfs.so`**（59.3 KB，`DT_NEEDED: libdt2socket.so`）为 `com.lenovo.nfsserver.socket.{CertJni,Dt2SocketJni}` 的 JNI 桥接层，将 Android 端 NFS 服务端（`com.lenovo.nfsserver.NfsServer` / `RPCServer` / `NFSProg`）的 socket 与 X.509 指纹固定（`addPeerFp`/`removeClientFp`）直接嫁接到 **`libdt2socket.so`**。
     - **`libnativenfsclient.so`**（70.0 KB，`DT_NEEDED: libdt2socket.so`）为 **魔改版 `com.emc.ecs.nfsclient.network.{CertJni,Dt2SocketJni}`**（EMC ECS Java NFS 客户端）的 JNI 桥接层，同样直连 `libdt2socket.so`。
     - **Android 端系统级“伪装本地硬盘”与块大小**：通过 `com.lenovo.hec.lenovoextend.nfsclientlib.SelectFileProvider` + **`PFDCallback`（`ProxyFileDescriptorCallback` + `openProxyFileDescriptor` 可随机 Seek 的代理 FD）** + `androidx.core.content.NFSFileProvider` 对系统和应用暴露远端文件；DEX 日志实证其 **`BLOCK_SIZE = 524288`（512 KiB）**，同样支持 `procedureREADCATEGORYDIR`（分类分页）、批量删除与 `live_photo_auto_convert_heic_image`。
     - 因此 **PC↔手机、手机↔手机** 全部复用同一套 **NFS over `dt2socket`（QUIC + mTLS 指纹固定）** 底座；Android 端无内核挂载，靠 `ProxyFileDescriptor` 提供接近本地盘的随机读体验。
   - **五层传输性能管道**：
     1. **L0 `dt2socket.dll`（MsQuic + OpenSSL）**：`libnfs.dll` 静态导入 `Dt2Create`/`Dt2Connect`/`Dt2Poll`/`Dt2Read`/`Dt2Writev`/`Dt2Close`，基于 QUIC 多路复用流、`ConnFlowControlWindow`、`InitialWindowPackets`、MTU 自动探测（`MinimumMtu`/`MaximumMtu`）、`Dt2Writev` scatter-gather 聚合写与 `Dt2Cert_*` 自签名指纹固定。
     2. **L1 定制 `libnfs.dll`（多线程 + 扩展 RPC）**：独立事件循环（`nfs_mt_service_thread_start`）、内置目录缓存（`nfs_set_dircache`）及手机场景扩展 RPC——`nfs_pread_thumb`（缩略图直读，且 `fuse_nfs_read` 内置 `readThumb` 缓存分支）、`nfs_readcategorydir`（分类分页）、`nfs_transfer_heic`（远端 HEIC→JPEG 转码）、`nfs_remove_files`（批量删）、`nfs_file_change_notify_async`（异步变更通知）、`nfs_cache_lookup_delete`（精准失效）。
     3. **L2 目录与属性缓存（`VDirCache` + `AttrBlockCacheEntry`）**：带 TTL 过期与 `MAX_VDIR_CACHE_ENTRIES` 上限（满额淘汰最老项），配合 `InvalidateDirCache` / `InvalidatePathCache` 精准击穿失效；对 `/desktop.ini` 等系统噪声显式处理，并支持按设备 OS 类型开关虚拟目录（`VPath disabled for iOS devices`）。
     4. **L3 双层块缓存 + SQLite 索引（`MemoryCache` + `DiskCache`）**：内存缓存 + `.DiskCache` 磁盘块缓存，使用 SQLite `WITHOUT ROWID` 索引表 `block_cache(block_index PRIMARY KEY, mnt_hash, path_hash, offset)` 配合 LRU 淘汰链表（支持 INI 开关），并支持**单块（`block_index`）/ 单挂载点（`mnt_hash`）/ 单文件（`mnt_hash AND path_hash`）三粒度精准清理**；两层缓存均记录 `valid_end`，遇到部分命中时计算 `first_hit` / `first_miss` / `gap_len` **只补拉缺失区间（Gap 补读）**。
     5. **L4 顺序预读与随机读分离（`DoReadAhead` + `cTaskMgr`）**：`ReadFile2` 区分顺序读与随机读（对齐偏移 `alignedOffset`、`blockCount`、`prefetchLength`）；异步预读队列（`cTaskMgr::is_being_prefetched` 去重）通过 `Rebase` 跳过已缓存区间，并在卸载置位时立即中止在途预读。

## 二、AndroMeld（特权多进程与跨端全栈参考）

### 2.1 Android 端（v2.1.0，`com.catchingnow.andfiles.helper`）进程与权限拓扑
AndroMeld 将职责拆分为**无特权 UI/桥接主进程**、**8 个隔离辅助微进程**以及经 `app_process` 拉起的 **UID 2000（`shell`）特权守护进程族**：

1. **主 App 进程（`com.catchingnow.andfiles.helper`）**：
   - UI：`AndroMeldMainActivity`、`ShareActivity`、`WidgetPickerActivity`、`WidgetConfigActivity`、`ReadClipboardActivity`（透明窗口焦点兜底读取剪贴板）。
   - 3 个 `connectedDevice`（`0x10`）前台服务：`MacLinkForegroundService`（桌面直连）、`MacPairingForegroundService`（配对）、`WebServiceForegroundService`（Web/远程网关）。
   - 自愈与唤醒：`AgentReconnectJob`（`JobService`，覆写 `onNetworkChanged` / `onStartJob` / `onStopJob`）、`AgentReconnectTrigger`（`BOOT_COMPLETED`）、`AgentSelfPairing`（`AGENT_READY`）、`WebClientConnectedReceiver`（监听 `WEB_CLIENT_CONNECTED` / `MAC_LINK_CHANGED` / `AGENT_READY`）、`WebWakeMessagingService`（FCM 远程唤醒）、`WebServiceWidgetProvider`（桌面小组件）。
   - Providers：`FileHelperProvider`、`FileProvider`、`rikka.shizuku.ShizukuProvider`。
2. **8 个隔离 Android 子进程**：
   - `:ime`：`MirrorInputMethodService` + `MirrorImeBridgeReceiver`（`BIND_MIRROR_IME_BRIDGE`）+ `FusionSecondaryHomeActivity`（副屏桌面宿主），实现 PC 键盘/输入法/听写原生注入，绕开 `adb input` 中文失效问题。
   - `:Service`：内置 `moe.shizuku.manager.wireless_adb.component.AdbPairingService`（`connectedDevice`）搭配 `libadb.so`（91 KB），支持 Android 14+ 无线调试自激活，不强依赖第三方 Shizuku。
   - `:agentwatch`：`AgentWatchProvider`（隔离于 UI 进程的 `ContentProvider.call()` 看门狗）。
   - `:webusb`：`WebUsbBootstrapProvider`（隔离的 WebUSB 引导通道）。
   - `:filesave`：`AndroidFileSaveActivity`、`AndroidFileSaveBridgeReceiver`、`MirrorFileShareBridgeReceiver`。
   - `:fusionlink`：`FusionLinkBrowserActivity`、`FusionLinkBridgeReceiver`。
   - `:agentauth`：`DeviceAgentAuthReceiver`、`DeviceAgentAuthDecisionReceiver`。
   - `:notification`：`NotificationPendingIntentActivity`。
3. **UID 2000（`shell`）`app_process` 守护进程族**：
   - 启动器：`ShellExecMain` + `libshellexec.so`（9 KB，`nativeExecAsShell`），将守护进程从激活会话中剥离常驻。
   - 核心编排守护进程：`DeviceAgentMain`，脱离普通 App 生命周期运行，天然免疫 OEM 墓碑冻结与 Doze 查杀。
   - 功能守护进程：`MirrorServerMain`（投屏与单应用 `VirtualDisplay` 多窗口流化）、`MirrorCleanupWatchdogMain`（崩溃清理看门狗，在 `MirrorServerMain` 异常退出时回收孤儿 `VirtualDisplay` 并恢复显示/输入法状态）、`CameraStreamServerMain`（相机流）、`StorageMain`（高速存储后端）、`LaunchableAppsMain`（应用列表与拉起）、`McpUiMain`（UI 自动化 / MCP 桥接）。
   - 隐藏 API 访问：内置 `org.lsposed.hiddenapibypass`（`HiddenApiBypass`），在 `shell` 上下文中干净反射 Android 系统 API。

### 2.2 Android 端跨进程 IPC、网络与保活栈
- **Binder-over-Broadcast 模式**：`shell` 守护进程将活体 `IBinder` 封装为 `Parcelable`（`DeviceAgentBinderParcel`、`MirrorImeBridgeBinderParcel`），通过显式 Intent 广播（`BIND_MIRROR_IME_BRIDGE`、`BIND_FUSION_LINK_BRIDGE`、`BIND_ANDROID_FILE_SAVE_BRIDGE`、`DEVICE_AGENT_PAIR_REQUEST`）递交给各隔离微进程。
- **ContentProvider 同步唤醒**：`AgentWatchProvider` 与 `WebUsbBootstrapProvider` 暴露 `ContentProvider.call()`，允许 `shell` 进程在不拉起 Activity 的情况下同步唤醒或查询辅助进程。
- **生命周期广播总线**：`AGENT_READY`、`MAC_LINK_CHANGED`、`WEB_CLIENT_CONNECTED`、`WEB_STATE_CHANGED` 负责同步服务、界面与小组件状态。
- **零蓝牙设计**：Manifest 中无任何 `BLUETOOTH_*` 权限，不使用 BLE 唤醒。
- **媒体与跨网栈**：
  - `libjingle_peerconnection_so.so`（12.1 MB Google WebRTC）承担低延迟音视频与数据通道。
  - `libandromeld_tsnet.so`（14.8 MB 内嵌 Go Tailscale 用户态 `tsnet`，经 `TailscaleNative` 暴露 `nativeStartBridge` / `nativeUpdateLocalPort` / `nativeSetNetworkState` / `nativeProbe` / `nativeStop` / `onActiveConnsChanged`）将远程组网流量桥接到 `127.0.0.1:<localPort>`，不占用 Android 唯一的系统 VPN 槽位。
  - `libdatastore_shared_counter.so`（7 KB）用于多进程 DataStore 共享计数。
- **四层保活**：UID 2000 `DeviceAgentMain` 脱离 App 查杀 + `connectedDevice` 前台服务与 `BOOT_COMPLETED` + `AgentReconnectJob`（`onNetworkChanged`）与 `:agentwatch` 网络自愈 + FCM `WebWakeMessagingService` 跨网唤醒。

### 2.3 Windows 端（`andromeld-win-2.1.1-3-x64.exe` 解包验证）
- **安装器封装与平台门禁**：
  - 外壳为自定义原生 x64 C++ 安装器（`AndroMeldInstallerWindow`，总计 41.0 MB），内置 40.68 MB `RT_RCDATA` 资源（`AMZ1`，Windows `Cabinet.dll` LZMS 压缩），展开后为 113.9 MB WiX MSI（共 160 个文件）。
  - 强制要求 **Windows 11 22H2 及以上**（显式拒绝 Windows 10 与旧版 Win11，并引导至 Web 端）。
  - 提权安装（`runas`）至受保护目录（`C:\Program Files\AndroMeld\`），依赖 `api-ms-win-appmodel-runtime-l1-1-2` 以配合防火墙规则、Shell 扩展/COM 注册及 AppModel 运行时能力。
- **解包后确认的核心技术栈与关键文件**：
  - 框架：**C# `.NET 10.0`（`10.0.15`，`PublishTrimmed` 自包含发布）+ WinUI 3（`WindowsAppSDK 2.7.2` / `WinUI 2.3.9`）Unpackaged 模式**。
  - 关键组件清单：

| 组件文件 | 体积 / 版本 | 架构角色 |
| :--- | :--- | :--- |
| `AndroMeld.dll` | 3.21 MB | WinUI 3 桌面主程序与界面层 |
| `AndroMeld.Core.dll` | 1.64 MB | 跨端协议、会话与核心业务逻辑 |
| `datachannel.dll` | 1.82 MB | `libdatachannel`（轻量 ICE/DTLS/SRTP/SCTP 传输层，替代数百 MB `libwebrtc`） |
| `Vortice.MediaFoundation` / `Direct3D11` / `Direct2D1` / `DXGI` | 3.8.3 | Windows 原生硬解与 D3D11 零拷贝渲染管线 |
| `andromeld_tsnet.dll` | 16.00 MB | 内嵌 Go Tailscale `tsnet` 用户态跨网桥接 |
| `adb.exe` | 8.09 MB | 随包附带的 ADB 激活工具 |
| `andfiles-helper.apk` | 9.80 MB | 随包内置的 Android 端安装包（支持一键推送安装） |
| `AndroMeld.Shell.dll` | 0.25 MB | Windows Shell 缩略图与预览窗格扩展（**未接入 `cldapi.dll`**，详见 §2.3.1） |

#### 2.3.1 `AndroMeld.Shell.dll` 导出与 COM 接口清单（`llvm-mingw 20261006` 静态构建，264,192 B）
- **PE 导出表（仅 2 项）**：`DllCanUnloadNow`（ordinal 1）与 `DllGetClassObject`（ordinal 2）；**未导出 `DllRegisterServer`**，且导入表（17 个 DLL / 157 个函数）中**完全不含 `cldapi.dll`**。
- **核心定位**：Android 安装包（`.apk` / `.apks` / `.xapk` / `.apkm`）的 **Thumbnail & Preview Handler**（窗口类名 `AndroMeldPackagePreview`），而非云盘 SyncRoot 扩展。
- **实现的 COM 接口（RTTI 与 `.rdata` IID 双重确认）**：
  - `IClassFactory`（`00000001-0000-0000-c000-000000000046`，`Factory` 类）
  - `IInitializeWithStream`（`b824b49d-22ac-4161-ac8a-9916e8fa3f7f`）
  - `IThumbnailProvider`（`e357fccd-a995-4576-b01f-234630154e96`）
  - `IPreviewHandler`（`8895b1c6-b41f-4c1c-a562-0d564250836f`）
  - `IPreviewHandlerVisuals`（`fec87aaf-35f9-447a-adb7-20234491401a`）
  - `IObjectWithSite`（`fc4801a3-2ba9-11cf-a229-00aa003d7352`）
  - `IOleWindow`（`00000114-0000-0000-c000-000000000046`）
- **工作机制**：将 `IStream` 落盘至临时目录 `\AndroMeldShell-<GUID>\input.{apk,apks,xapk,apkm}`，通过 `CreateJobObjectW` + `AssignProcessToJobObject` + `CreateProcessW` 调用 `AndroMeld.exe --package-reader "<path>"` 解析包元数据并写入 `\result`；随后使用 `gdiplus.dll`（48 个导入）与 `USER32.dll`（24 个导入）绘制缩略图与原生预览窗格（读取 `AppsUseLightTheme` 适配深浅色）。

#### 2.3.2 守护进程控制指令与协议枚举（基于 `AndroMeld.Core.dll` `2.1.1.3` 与内置 `andfiles-helper.apk` `2.1.1` / `26122120`）
- **`DeviceAgentMain` 启动与载体**：监听 `0.0.0.0` 并强制 **`TLSv1.3`** mTLS（证书文件 `identity.crt` / `identity.p8` / `clients.json` / `pending_credential.json`），支持 `--nearby-disabled` / `--wait-takeover` 参数；载体枚举 `AgentLink = { UsbTunnel=0, Network=1 }`、`AgentCarrier = { Tcp=0, Rtc=1, Tailscale=2 }`、`DeviceRoute = { Usb=0, Lan=1, RemoteDirect=2, RemoteRelay=3 }`，交互式 Shell 复用 `Exec2Channel = { Stdin=0, Stdout=1, Stderr=2, Exit=3, CloseStdin=4 }`。
- **`MirrorServerMain` 会话与采集模式**：
  - `MirrorSessionKind = { Mirror=1, Camera=2, Call=3 }`、`MirrorHandshakeStatus = { Accepted=0, Truncated=1, BadMagic=2, ClientTooOld=3, HelperTooOld=4, UnknownKind=5, KindMismatch=6 }`、`MirrorSessionEnd = { Closed=0, Stalled=1, ClientTooOld=2, HelperTooOld=3, Failed=4 }`、`MirrorInboundStall = { None=0, HalfOpen=1, Trickle=2 }`。
  - `MirrorTransportMode = { Video=0, DeviceAuxiliary=1, DeviceAudio=2, FocusedApp=3, DeviceCall=4 }`、`MirrorDisplayMode = { MirrorSource=0, OwnContent=1 }`、`MirrorVideoCodec = { H264=1, Hevc=2 }`、`DeviceAudioRoute = { Disabled=0, Forwarding=1, PhoneHeadphones=2 }`。
  - 启动环境变量覆盖 `MIRROR_SOURCE`（`focused_app`、`foreground_app`、`own_content`、`audio_only`、`device_audio`、`device_auxiliary`、`device_shared`）、`MIRROR_IME_*`（`BRIDGE`/`CAN_OWN_TEXT_INPUT`/`CAN_USE_CLIPBOARD_BRIDGE`/`DISPLAY_ID`/`GENERATION`/`SERVER_EPOCH`/`SWITCHING_SUPPORTED` 等）与 `MIRROR_FILE_SHARE_*`（`BRIDGE`/`DISPLAY_ID`/`PROTOCOL_VERSION`/`SESSION_TOKEN`/`USER_ID`）。
- **控制指令集合**：
  - **输入与手势**：`MirrorPointerAction = { Hover=0, Down=1, Move=2, Up=3, Cancel=4 }`、`MirrorKeyAction = { Down=0, Up=1 }`、`MirrorPinchPhase` / `MirrorSystemGesturePhase = { Begin=0, Change=1, End=2, Cancel=3 }`、`MirrorSystemGestureKind = { LeftEdgeBack=1, BottomNavigation=2, TopNotification=3 }`、`MirrorEditorCommand = { Copy=1, Paste=2, SelectAll=3, SelectLeft=4, SelectRight=5, SelectUp=6, SelectDown=7, Cut=8, Undo=9, Redo=10 }`。
  - **通知与媒体**：`MirrorNotificationCommand = { Refresh=1, Dismiss=2, Snooze=3, DeleteRecent=5, Open=6, Action=7, Reply=8, MediaPlay=9, MediaPause=10, MediaNext=11, MediaPrevious=12, MediaSeekTo=13 }`。
  - **相机与通话**：`MirrorCameraCommand = { RequestSyncFrame=4, Heartbeat=10, StopSession=11 }`、`MirrorCallAction = { Answer=1, HangUp=2 }`、`MirrorCallPhase = { Idle=0, Ringing=1, Dialing=2, Active=3, Holding=4 }`。
  - **剪贴板、电源与拖出传文件**：`MirrorClipboardKind = { Empty=0, Text=1, Image=2, Unsupported=3, TooLarge=4 }`、`MirrorDisplayPower = { Unknown=0, Awake=1, Asleep=2, Waking=3 }`、`DragOutPhase = { Idle=0, Ready=1, Live=2, HandoffPending=3, AwaitingMetadata=4, Dragging=5, Terminal=6 }`（配合 `Ok=1..Internal=20` 共 20 种 `DragOutStatus` 终态码）。

### 2.4 Web 端（`https://app.andromeld.catchingnow.com/` 及 `/132/`）
- **原生 ES Modules 零重型框架入口**：直接基于原生 ES Modules（`js/root.js`、`132/js/shell.js`），面向现代 Chromium 内核（`>= 147`）。
- **域名根 PWA 与版本化面板解耦**：根目录托管稳定的 `manifest.webmanifest`，实际业务面板按版本号隔离部署（如 `/132/#ip=&port=&t=`），便于灰度升级与无感切换。
- **双模接入**：通过 `caps.js` 探测运行环境能力，同时支持无线直连与浏览器 **WebUSB** 有线直连。
- **双形态与统一窗口模型**：区分“普通浏览器标签页内的虚拟桌面”与“已安装 PWA 的独立 Hub 窗口”；统一窗口模板承载 `phone`（投屏）、`filemanager`（文件管理）、`xterm`（终端）三类子窗口。
- **拖拽传出防护交互**：从手机窗口向桌面拖出文件时启用 **transfer-progress veil（传输进度遮罩）** 作为输入屏障，避免传输未完成时的误操作中断。

## 三、双参考原型核心权衡对比与未覆盖边界

### 3.1 架构权衡对比

| 维度 | Lenovo / Motorola Smart Connect | AndroMeld（2.1.0 Android / 2.1.1-3 Win / Web 132） |
| :--- | :--- | :--- |
| **重启后免激活存活** | 无需 ADB/Shizuku，重启后直接常驻可用 | UID 2000 守护进程随重启终止，需经无线 ADB / USB / Shizuku 重新激活 |
| **后台与熄屏抗杀** | PC-as-Server + 70s 心跳 + BLE GATT 硬件门铃唤醒 + 30s LAN 探测 | UID 2000 `app_process` 脱离 OEM 墓碑 + `JobService.onNetworkChanged` + FCM 唤醒 |
| **多窗口与输入深度** | 依赖厂商系统特权，非 Moto 机型降级至 `AospApiService` | 单应用 `VirtualDisplay` + `MirrorCleanupWatchdogMain` + `:ime` 虚拟输入法 |
| **桌面端媒体底座** | 官方 Android 端使用 `libjingle_peerconnection_so.so`（8.89 MB） | Android 端 `libjingle_peerconnection_so.so`（12.1 MB）+ Win 端 `datachannel.dll`（1.82 MB）+ `Vortice.MediaFoundation/D3D11` |
| **远程 / 跨网连接** | 依赖厂商云通道 + `libgojni.so` | WebRTC（STUN/TURN）+ 内嵌 `tsnet`（不占 VPN 槽）+ FCM 唤醒 |
| **文件共享机制** | 原生 NFS 双向桥接（`libnativenfs.so` / `libnativenfsclient.so`） | `StorageMain` 守护进程 + `AndroMeld.Shell.dll` |
| **进程隔离与容错** | 单进程多 `connectedDevice` 前台服务 | 主进程 + 8 个功能微进程 + UID 2000 守护进程族 + Binder-over-Broadcast |

### 3.2 本调研明确未覆盖的边界
原 §3.2 列出的 **Smart Connect 官方 Windows 客户端**、**AndroMeld 守护进程控制指令与协议枚举** 及 **`AndroMeld.Shell.dll` COM 接口导出清单** 均已基于本机已安装产物完成静态逆向补全（分别见 §1.4、§2.3.1、§2.3.2）。仍保留的未覆盖边界：
1. **Smart Connect 私有信道 0/9/10 云端协议** 与 **两套产品底层二进制帧的逐字节线格式**（仅完成控制枚举与架构边界映射，未反编译业务源码或涉鉴权/计费逻辑）。
2. **`RFCamera.sys` / `superlink20.dll` / `RfaRpc.dll` 内部函数级控制流**（如需可按具体模块再做深挖）。
