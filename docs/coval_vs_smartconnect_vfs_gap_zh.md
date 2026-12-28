# Coval vs Smart Connect：多端“伪装本地硬盘”与传输性能管道对比及优化清单

> **目标**：让跨端设备在 Windows（资源管理器/任意应用）与 Android（系统文件/任意第三方 App）上**真正伪装成本地硬盘**，在随机打开、缩略图、视频拖动、大文件写入、目录浏览与断线容错上全面逼近乃至超越 Smart Connect（`9.0.4.0` Win / `09.0.4.005.0` Android）。
>
> **用途**：本文件汇总了基于 REA 逆向实证的 Smart Connect 完整设计、Coval 当前源码审计发现的真实差距与可立即执行的 AI 施工任务清单（P0 / P1 / P2）。完整参考原型数据见 [reference_architecture_dossier_zh.md](reference_architecture_dossier_zh.md)。

---

## 一、核心架构与参数逐层对比

| 维度 | Smart Connect（`9.0.4.0` / `09.0.4.005.0`） | Coval 当前实现（Phase 2 进行中） | 差距评级 |
| :--- | :--- | :--- | :--- |
| **Windows 挂载底座** | Dokan 2.3 内核驱动（`RFDriveFs2.sys`）+ `dokanfuse2.dll` + 独立盘符 | **WinFsp 用户态驱动**（`WinFspDriveHost.cs` + `WinFspDeviceVolume.cs`）+ 独立盘符 `M:`–`Z:`，非提权进程内动态加载 | **Coval 更轻**（免自签内核驱动、免 Session 0 服务） |
| **Windows 单次最大 I/O** | `-omax_read=4194304` / `-omax_write=4194304`（**4 MiB**） | `DataTransportProfile.LanDefault` = **`256 KiB`** 块（`MaxChunkSize = 262144`） | **明显差距**（局域网吞吐受限于单块尺寸与同步 RTT） |
| **Windows 超时与防卡死** | `-odaemon_timeout=30` + `-oforce_stop_notify=%p` | `TransactTimeout = 25000` / `IrpTimeout = 25000`（**25s**，PR 1 已由 8s 放宽）+ `FileInfoTimeout = 10000` | **已接近对齐**（抗局域网瞬时抖动，仍保留有界超时） |
| **Android 挂载/打开** | `SelectFileProvider` + `NFSFileProvider` + `PFDCallback`（`openProxyFileDescriptor`），**`BLOCK_SIZE = 524288`（512 KiB）** | `CovalDocumentsProvider.kt` + `StorageManager.openProxyFileDescriptor`（4 线程 `HandlerThread` 池），**`256 KiB`** 块 | **持平偏弱**（缺少专用缩略图/分类与磁盘缓存） |
| **手机↔手机底座** | `libnativenfs.so`（`com.lenovo.nfsserver`）+ `libnativenfsclient.so`（魔改 `com.emc.ecs.nfsclient`）共走 `libdt2socket.so` | 对称 `CvdtDataServer.kt` + `CvdtDataClientPool.kt` 共走 `47820` `"CVDT"` 魔数分流 | **架构已对齐**（但传输与缓存层有提升空间） |
| **L0 底层传输协议** | **`dt2socket.dll`（MsQuic QUIC + OpenSSL mTLS 指纹固定）**，支持多路复用流、`Dt2Writev` scatter-gather 写、MTU 探测、无 TCP 队头阻塞 | **TCP + TLS 1.3 mTLS**（每对端 1–4 条长连接池） | **关键性能差距**（弱网丢包下 TCP 存在队头阻塞，且连接数少时大读易堵小元数据） |
| **L1 协议扩展能力** | 定制 `libnfs.dll`：`nfs_pread_thumb`（缩略图直读）、`nfs_readcategorydir`（分类分页）、`nfs_transfer_heic`（远端 HEIC→JPEG）、`nfs_remove_files`（批量删）、`nfs_file_change_notify_async`（异步变更通知） | `"CVDT"` 纯二进制：`READ_REQ`、`CANCEL_REQ`、`WRITE_REQ`、`TRUNCATE_REQ`、`FLUSH_CLOSE_REQ`；控制面 `vfs_list`/`vfs_stat`/`vfs_mutate` | **体验差距大**（缺缩略图直读、缺变更主动推送、缺批量删、缺 HEIC 转码） |
| **L2 目录与属性缓存** | `VDirCache`（TTL + `MAX_VDIR_CACHE_ENTRIES` 淘汰）+ `AttrBlockCacheEntry` + 远端推送 `InvalidateDirCache` 精准击穿 | Windows `_dirCache` **固定 3s TTL**（`DirCacheTtlMs = 3_000`，**无容量上限**、无远端主动推送）；`SpaceCacheTtlMs = 30_000` | **中度差距**（Explorer 浏览大目录 3s 后反复重拉，且缺少主动失效导致改完可能延迟看到） |
| **L3 块缓存架构** | **双层缓存**：`MemoryCache` + `.DiskCache` 磁盘块缓存（**SQLite `WITHOUT ROWID` 索引 + LRU**）+ **三粒度精准清理**（单块/单盘/单文件） | **纯内存 LRU**：Win **64 MiB**（256 × 256 KiB），Android **16 MiB**（64 × 256 KiB，PR 1 已修正旧 `4 MiB` 注释）；**无磁盘缓存** | **明显差距**（看大图/翻视频进度/重开文件需反复走网络） |
| **L3 部分命中 Gap 补读** | 追踪每块 `valid_end`，计算 `first_hit`/`first_miss`/`gap_len` **只补拉缺失区间** | 仅整块缓存，未命中则重拉完整 256 KiB 块 | **中度差距**（随机读跨块或局部预读被中断时浪费带宽） |
| **L4 预读与取消** | `DoReadAhead[Rebase]`（跳过已缓存区间）+ 异步队列去重（`cTaskMgr::is_being_prefetched`）+ 卸载即刻中止 | 顺序检测（`SeqTracker`）+ 预读 `N+1`/`N+2`（`priority=100`）+ `CANCEL_REQ` 打断预读 | **Coval 取消机制已很好**（可增强 Rebase 跳过与动态预读深度） |
| **写入管道** | `-omax_write=4194304` + QUIC `Dt2Writev` 聚合并发 | `WinFspDeviceVolume.OnWrite` **逐次同步等待 ACK**，无写合并（Write Coalescing）/异步写回缓冲 | **重大性能短板**（小块顺序写入如复制/解压/保存文件极慢） |
| **本地盘噪声与属性打磨** | 过滤 `/desktop.ini`，区分 OS 虚拟目录策略，缩略图 `readThumb` 独立缓存 | 已短路 `$RECYCLE.BIN` / `System Volume Information` / `desktop.ini` / `autorun.inf` / `Thumbs.db` / `folder.jpg` / `folder.gif`；`.` 开头标 `HIDDEN` | **PR 1 已修复**：`OnCreate`/`OnOverwrite`/`OnWrite`/`OnFlush`/`OnSetFileSize` 均透传 `IsHiddenDotName`，`OnRename` 后自动刷新 |

---

## 二、Coval 当前源码审计发现的具体问题（已对照实码）

以下问题均为本轮读取源码直接定位，建议按顺序优先修补：

1. **写入无缓冲、同步 RTT 放大（性能头号杀手）**
   - 位置：[WinFspDeviceVolume.cs](../apps/windows/Coval.Capabilities/WinFspDeviceVolume.cs#L283-L298)
   - 现状：每次 `OnWrite` 都直接 `WriteAsync(...).GetAwaiter().GetResult()` 同步阻塞等远端回包；当应用以 4 KiB / 64 KiB 粒度写入大文件时，吞吐直接被局域网 RTT 锁死。
2. **块尺寸偏小且仅纯内存缓存（16 MiB / 8 MiB）**
   - 位置：[CvdtProtocol.cs](../apps/windows/Coval.Core/Vfs/CvdtProtocol.cs#L61-L65)、[CvdtDataClientPool.cs](../apps/windows/Coval.Capabilities/CvdtDataClientPool.cs#L19)、[CvdtDataClientPool.kt](../apps/android/app/src/main/kotlin/dev/coval/app/vfs/CvdtDataClientPool.kt#L35)
   - 现状：LAN 单块仅 `256 KiB`（Smart Connect Android 为 `512 KiB`，Win `max_read/write` 为 `4 MiB`）；没有磁盘 LRU 缓存，大视频拖动/图片重复预览会频繁逐出重拉。此外 `CvdtDataClientPool.kt` 类注释仍写 `4 MiB`，实际常量已是 `32 * 256 KiB = 8 MiB`。
3. **缺少远端文件变更主动推送 + `_dirCache` 无上限且固定 3s**
   - 位置：[WinFspDeviceVolume.cs](../apps/windows/Coval.Capabilities/WinFspDeviceVolume.cs#L11-L17)
   - 现状：`_dirCache` 没有 LRU/容量上限，手机上拍照或新建文件后 PC 依赖 3s 过期被动发现；浏览深层大目录时每 3s 就会重新全量枚举。
4. **缺少专用缩略图直读与批量删除通道**
   - 现状：资源管理器开启“大图标”预览远端照片时，必须通过普通 `READ_REQ` 拉取原图文件（动辄 3–10 MB），而 Smart Connect 用 `nfs_pread_thumb` 直接拉取缩略图并缓存。
5. **Android 端 `queryDocument` 存在同步回退风险**
   - 位置：[CovalDocumentsProvider.kt](../apps/android/app/src/main/kotlin/dev/coval/app/vfs/CovalDocumentsProvider.kt#L113-L140)
   - 现状：缓存未命中时用 `!displayName.contains('.')` 猜是否目录，对于无后缀文件或带点目录会误判。
6. **`OnCreate` / `OnRename` 漏标隐藏属性**
   - 位置：[WinFspDeviceVolume.cs](../apps/windows/Coval.Capabilities/WinFspDeviceVolume.cs#L226-L234)
   - 现状：`OnOpen`/`OnGetFileInfo` 会对 `.` 开头条目加 `FILE_ATTRIBUTE_HIDDEN`，但 `OnCreate` 返回的 `FillFileInfo` 未传 `IsHiddenDotName(winPath)`；`OnRename` 也未刷新原/新路径的隐藏状态语义。
7. **`OnCanDelete` 提前置位 `DeleteOnClose = true`**
   - 位置：[WinFspDeviceVolume.cs](../apps/windows/Coval.Capabilities/WinFspDeviceVolume.cs#L331-L332)
   - 现状：`OnCanDelete` 直接把 `ctx.DeleteOnClose = true`，严格 NT 语义下 `CanDelete` 仅做可行性检查，`SetDelete` 才打标、`Cleanup(FspCleanupDelete)` 才真正删除（需核对 `AGENTS.md` 红线：“`SetDelete` 仅打标、`Cleanup(FspCleanupDelete)` 才删远端”）。
8. **块缓存不支持部分命中 Gap 补读**
   - 现状：遇到跨块/部分有效数据时，目前以整块为粒度请求，无法像 Smart Connect 那样只拉缺失区间 `[first_miss, gap_len]`。

---

## 三、给 AI 直接施工的优化任务清单（按 ROI 排序）

> 执行约束：遵守仓库 [AGENTS.md](../AGENTS.md)（单文件 `<= 450` 行、Windows `PublishTrimmed` 零反射 + `--ci-smoke-test`、契约先行 `spec/` + 双端单测）。

### P0：立刻提升“像本地硬盘一样快与稳”

1. **~~修复 `OnCanDelete` / `OnCreate` 语义偏差 + 修正注释~~（PR 1 `fix/vfs-retry-and-semantics` 已完成）**
   - `WinFspDeviceVolume.cs`：`TransactTimeout` / `IrpTimeout` 提升至 `25000ms`；核验 `OnCanDelete` 仅做可行性校验返回 `STATUS_SUCCESS`（不再提前修改 `DeleteOnClose`）；`OnCreate`、`OnOverwrite`、`OnWrite`、`OnFlush`、`OnSetFileSize` 均透传 `WinFspNative.IsHiddenDotName(...)`，`OnRename` 后刷新隐藏属性语义。
   - `CvdtDataClientPool.cs` / `CvdtDataClientPool.kt`：补齐最多 3 次瞬态重连重试（`100ms / 300ms / 800ms` 退避、驱逐损坏连接重拨），仅在对端仍注册时重试；将 `CvdtDataClientPool.kt` 注释修正为 `16 MiB (64 * 256 KiB)`。
2. **落地写合并缓冲（Write Coalescing / Windowed Write）**
   - 在 `WinFspDeviceVolume` 的 `OpenFileCtx` 或 `CvdtDataClientPool` 增加每句柄 **256 KiB–1 MiB 顺序写合并缓冲**（满缓冲、`OnFlush`、`OnCleanup`、`OnSetFileSize`、非顺序写偏移跳转时自动刷盘）。
   - 目标：复制/解压/保存中大文件时，将小包同步 RTT 压降一个数量级。
3. **动态提升局域网块大小与预读深度**
   - 在 `DataTransportProfile.LanDefault` 中将 LAN 块大小评估从 `256 KiB` 提升至 **`512 KiB`**（与 Smart Connect Android 对齐，注意同步更新单测与 `DataChunkHeader.MaxChunkPayloadBytes`），并把预读深度提升至 `3`–`4` 块（仍保留 `64 KiB` 首块轻量读避免 EXIF 放大）。
   - 预读任务增加 **Rebase 去重**：跳过已命中内存/磁盘缓存的块，不重复发 `READ_REQ`。

### P1：补齐 Smart Connect 的核心本地盘体验护城河

4. **双层缓存：新增可配置磁盘 LRU 块缓存（DiskCache）**
   - 在 Windows（`%LOCALAPPDATA%\Coval\vfscache\`）与 Android（`cacheDir/vfscache/`）各增加按 `(peerId, path, size, mtimeMs, blockIndex)` 键控的 **定额磁盘缓存**（例如默认上限 Win 512 MiB / Android 128 MiB），退出或设备断开时支持单挂载点/单文件/单块精准清理，并支持总容量 LRU 淘汰。
   - 进阶：在内存与磁盘块条目中记录有效长度/位图，实现 **Gap（空洞）补读**。
5. **增加远端文件变更主动通知与精准缓存失效**
   - 在 `spec/protocol.md` 与双端控制帧新增 `vfs_notify`（`peerId`, `parentPosixPath`, `event: created|modified|deleted|renamed`）。
   - Android 端使用 `FileObserver`（覆盖常用目录如 `DCIM/Camera`、`Download`、`Pictures`），Windows 端使用 `FileSystemWatcher`；对端收到后精准调用 `InvalidateDirCache` + `InvalidatePathCache`。
   - 将 `_dirCache` 改为带容量上限（如 512 目录）的 LRU，并结合 `vfs_notify` 把被动 TTL 放宽至 `15s–30s`。
6. **新增专用缩略图直读（`CVDT_OP_READ_THUMB`）与 HEIC 按需转码**
   - 参考 Smart Connect `nfs_pread_thumb` + `nfs_transfer_heic`：在 `"CVDT"` 协议新增低带宽 `THUMB_REQ`（返回 `256px` / `512px` JPEG 缩略图），Android 端直接复用系统 `ContentResolver.loadThumbnail` / `ThumbnailUtils`，Windows 端接入 `Coval.ShellExt.dll` 缩略图缓存分支，彻底避免资源管理器大图标视图拉取原图。
   - 可选：对 HEIC/HEIF 增加按需转 JPEG 读取开关。

### P2：长期吞吐与多端体验打磨

7. **元数据通道与大流彻底解耦（优先级队列 / 独立连接）**
   - 当前 `CvdtDataClientPool` 所有请求共用 1–4 条 TCP 连接；可为 **小读/Stat/缩略图（`priority=0`）** 与 **大文件读写/预读（`priority>=100`）** 分设独立连接或严格优先级队列，彻底消除复制大文件时资源管理器卡顿。
   - 中长期（Phase 3 引入 `libdatachannel`/QUIC 后）可评估把 `"CVDT"` 迁移至多路复用不可阻塞传输层，消除 TCP 队头阻塞。
8. **批量删除（Batch Delete）与分类目录枚举**
   - 新增 `vfs_batch_delete`（一次请求删除多个选中文件），改善资源管理器框选删除数百张照片时的耗时。
9. **Android `CovalDocumentsProvider` 目录判定加固**
   - 移除 `!displayName.contains('.')` 的猜测回退，改用更可靠的缓存/父目录预取或显式返回 `FileNotFoundException`（防止第三方 App 打开无后缀文件时误判为目录）。

---

## 四、验收指标建议

- **小文件复制/解压（1,000 × 16 KiB）**：落地 P0 写合并后，耗时相比当前同步单写降低 ≥ 70%。
- **大视频拖动（1–2 GB MP4）**：首帧起播 < 500 ms，任意拖动后新位置出帧 < 300 ms，旧预读立即触发 `CANCEL_REQ`。
- **大照片目录浏览（1,700+ 张 `DCIM\Camera`）**：落地 P1 `THUMB_REQ` + `vfs_notify` 后，首屏缩略图流量降低 ≥ 90%，手机拍照后 PC 端 2 秒内自动可见无需手动 F5。
- **双端断网/休眠容错**：`8s` `IrpTimeout` 内平滑返回错误，不拖死资源管理器与 Android 系统「文件」应用。
