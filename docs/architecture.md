# Coval 跨设备协同套件 — v5.0 终极实施级架构与技术选型冻结稿

**项目名称**：Coval（`Aa-creat/coval`）  
**文档状态**：**Architecture Frozen v5.0（源码 API / 内核权限 / SELinux / 线程模型全核验 · 正式封板基线）**  
**核心原则**：无特权 Tier 1 永不断联底座 + 按需 Tier 2 UID 2000 深度控制 + 双端零 Fork 同栈轻量化（`libdatachannel + libopus`）+ 统一契约（[spec/](../spec/protocol.md)）与双端纯原生实现。

---

## 1. 架构核心锁定总览（v5.0 最终封板）

| 架构域 | 唯一锁定方案（v5.0） | 关键边界与保障 |
| :--- | :--- | :--- |
| **1. 跨模态统一会话与退让调度** | **`ISessionTransport` 统一抽象**：LAN/USB 映射为 `1 条 TCP_NODELAY TLS 控制流 + 1–4 条 256 KiB 抢占 TLS 数据池`；WAN 映射为 **`1 条 PeerConnection` 内的 `ctrl` + `data` 双可靠 SCTP DataChannel**；WAN 媒体活跃期 `data` 通道自动切换 **`<= 32 KiB` 低水位退让（`SRTT > minRTT + 25ms` 暂缓灌包）** | USB ↔ Wi-Fi ↔ 5G 三网 Make-Before-Break 热切换仅需 1 次 ICE 握手，上层文件续传、云盘、剪贴板、通知 100% 透明；杜绝跨网后台大文件挤爆共享 `cwnd` 拖垮投屏 |
| **2. 双端零 Fork 媒体与线程无关多网路由** | **Windows (`datachannel.dll` + `libopus`) ↔ Android (`libcoval_rtc.so`: `libdatachannel + MbedTLS 3.x + libopus`)**；Android 端采用 `bindAddress = localSessionIp` + 链接期 **`-Wl,--wrap=bind` 查 `ip -> net_handle_t` 表调 `android_setsocknetwork`** | **立省 ~41 MB**（淘汰 Go `tsnet` 与 12.1 MB `libwebrtc`）；**0 修改上游源码**；彻底脱离 `thread_local` 限制，无外网路由器/热点 + 5G 并存且 LAN/WAN 并发连接下 100% 精准绑网 |
| **3. 低尾延迟 SCTP 媒体与同步** | 进程初始化调用真实 API **`rtcSetSctpSettings`**（`congestionControlModule=3 (RTCC)`、`initialRTO=80ms`、`minRTO=40ms`、`maxRTO=1000ms`、`delayedSack=5ms`）；**视频**：`ordered=true, maxRetransmits=2` + `<=16 KiB` 分片 + 水位/SRTT ABR（1:1 锁分辨率、静止 0 fps）+ 超窗 `PLI/Epoch++`；**音频**：`unordered, maxRetransmits=0` + `20ms` Opus 带内 FEC/PLC；**同步**：min-RTT 偏置滤波 + WASAPI 主时钟 `±0.3%` 微重采样 | 彻底排空固定 35ms（5G 雪崩）、无限重传（阻塞共享 `a_rwnd`）与默认 1s `RTO.Min`（尾包卡顿）三大媒体雷；长时播放音画漂移 `< 15ms` |
| **4. 零驱动单一 SyncRoot 云盘与双隔离 COM** | **Win11 单一应用级 `cldapi.dll` SyncRoot（`%USERPROFILE%\Coval\`）**，已配对设备作为其下一级动态虚拟目录，`FileIdentity`（4 KB）存 `{ deviceId, posixPath }` + 搜索豁免 + 两个 `/MT` 静态 CRT、安装于 `%ProgramFiles%\Coval\` 的零 CLR 纯 C++ COM DLL：① **`Coval.ShellExt.dll`**（仅注册 `SyncRootManager\...\ThumbnailProvider` + `IInitializeWithItem`）；② **`Coval.VirtualCamSource.dll`**（经 `IMFVirtualCamera::AddProperty` 接收 `Nonce+UserSID`，FrameServer 创建带显式 SDDL 的 `Global\` 共享内存环并以 `SECURITY_ANONYMOUS` 管道握手） | 0 第三方内核驱动；**新设备配对/改名/解绑 0 次写 HKLM、0 次弹 UAC**；千图相册 **0 原图水合**；非提权用户稳定驱动 Session 0 虚拟摄像头且同时免疫 `CVE-2026-66804` 目录劫持与命名管道模拟提权；NSIS 原地重命名实现零重启热覆盖升级 |
| **5. 原子限流远场唤醒与即焚信令** | **UnifiedPush 由拨号端直推**（0 SSRF）；**`Coval Edge`** 统一采用 **两类零写盘 RAM-only Durable Object**：`WakeGateDO`（原子 15min 冷却 + Nonce 防重放 + `K_gw` 解密 `WakeTicket` 发 FCM）与 `SignalBoxDO`（30s Alarm 自毁即焚 E2EE ICE 信箱） | 零数据库完成原子冷却、防重放与全球唯一路由；0 SSRF；断外网静默退化局域网/BLE |
| **6. Android 14–16 合规双 FGS 与 SELinux IPC** | 单主进程分离 **`LinkForegroundService`（`connectedDevice`）** 与 **按需动态位掩码 `MediaCastForegroundService`**；Tier 1 投屏采用 `VirtualDisplay.resize()/setSurface()` 保活单次 `MediaProjection`；Tier 2 控制走 **Binder**、视频裸流走 **主进程 `createSocketPair()`（降级 `createPipe()`）经 Binder 传 FD**，多窗走 **`DisplayManager.createVirtualDisplay`** | 100% 满足 Android 14–16 FGS 与 `BOOT_COMPLETED` 策略；100% 绕开 SELinux `untrusted_app -> shell:unix_stream_socket { connectto }` 拦截；特权崩溃 100ms 清理孤儿虚拟屏并还原 DPI/输入法、3s 降级 Tier 1 |
| **7. `.NET 10 + WinUI 3` 防裁剪闪退** | `.NET 10 LTS` + WinUI 3 Unpackaged 自包含 + `PublishTrimmed` + Source-Gen JSON / `{x:Bind}` / `[GeneratedComInterface]` + **CI 发布产物 `--ci-smoke-test` 真启动校验** | 编译零告警 + 实测启动零 `0xc000027b` 闪退双门禁，自包含约 32–40 MB |

---

## 2. 全局系统架构拓扑（v5.0 封板图）

```mermaid
flowchart TB
    subgraph Win["Windows 11 桌面端 (.NET 10 LTS PublishTrimmed + WinUI 3 Unpackaged)"]
        WUI["Coval.App (极薄 WinUI 3 壳 · AppWindow.Hide 驻留 · SwapChainPanel · 拖出输入屏障)"]
        WCORE["Coval.Core (PeerManager · 正交裁决 · ISessionTransport · 256KiB 抢占与媒体期 32KiB 退让)"]
        WRTC["Coval.Transport.WebRtc (libdatachannel 1.8MB + rtcSetSctpSettings(RTCC): 跨网会话 + PR-SCTP 媒体)"]
        WMEDIA["Coval.Media (水位/SRTT ABR · maxRetransmits=2 + Epoch · Vortice MF LowLatency/D3D11 · MMCSS · libopus/WASAPI 同步)"]
        WVFS["Coval.Vfs (单一 SyncRoot %USERPROFILE%\\Coval\\ · 动态设备目录 · FileIdentity={devId,path} · 8s 超时 · 2GB LRU)"]
        WSYS["Coval.Platform (WinRT BLE 5s 熔断 · ADB 5037 原生协议 · AUMID Toast · 托盘/剪贴板)"]
        WSHELL["Coval.ShellExt.dll (%ProgramFiles% · /MT 零CLR · SyncRoot ThumbnailProvider + IInitializeWithItem)"]
        WVCAM["Coval.VirtualCamSource.dll (%ProgramFiles% · /MT 零CLR · 读 AddProperty Nonce/SID 建 DACL Global 环)"]

        WUI <--> WCORE
        WUI <--> WMEDIA
        WCORE <--> WRTC
        WMEDIA <--> WRTC
        WCORE <--> WVFS
        WCORE <--> WSYS
        WSHELL -. "读 FileIdentity → Named Pipe (15KB 缩略图 · 0 原图水合)" .-> WCORE
        WMEDIA -. "AddProperty 传 Nonce + SECURITY_ANONYMOUS 管道就绪 → 写 Global 环" .-> WVCAM
    end

    subgraph Edge["极简零写盘边缘层 (Cloudflare Workers + RAM-only DO / 单二进制自托管 · 离线可省)"]
        EWAKE["WakeGateDO (/v1/wake · RAM 15min 冷却 + 防重放 + K_gw 解密 WakeTicket → FCM)"]
        ESIG["SignalBoxDO (/v1/signal · RAM 30s Alarm 自毁 E2EE ICE 信箱)"]
    end

    subgraph Net["多模态物理链路 (ISessionTransport 透明 Make-Before-Break 热切换)"]
        LUSB["P0: USB 直连 (ADB 5037 动态 reverse + Shell UID 强校验 UsbBootstrap)"]
        LLAN["P1: 局域网 / 热点 / 白名单虚拟网卡 (TLS 1.3 控制+池化数据 · 媒体 bindAddress + __wrap_bind fwmark)"]
        LWAN["P2: 跨公网 P2P / TURN (双端同源 libdatachannel · 1 条 PC 承载 ctrl+data(32KiB退让)+media · 0 VPN 槽位)"]
        LBLE["近场门铃: BLE GATT (30min 轮换 nonceId + AES-256-GCM 密封邀请)"]
        LUP["自托管远场门铃: 拨号方直推对端 UnifiedPush HTTPS (0 SSRF)"]
    end

    subgraph And["Android 端 (纯 Kotlin + Jetpack Compose · 单主进程双 FGS)"]
        AMAIN["主进程: LinkForegroundService (connectedDevice) + 动态掩码 MediaCastForegroundService + UsbBootstrap"]
        ARTC["媒体与跨网核 (libcoval_rtc.so ~2.3MB: libdatachannel+MbedTLS+libopus + -Wl,--wrap=bind 线程无关绑网)"]
        AIME["按需 :ime 进程 (BridgeInputMethodService · 跨屏中文原生直输)"]
        ATIER2["Tier 2 UID 2000 (CovalAgentMain + CleanupWatchdogMain · DisplayManager.createVirtualDisplay)"]

        AMAIN <--> ARTC
        AMAIN <--> AIME
        ATIER2 -. "Binder 控制 + 主进程 socketpair FD 经 Binder 交付承载 H.264/HEVC 裸流 (100% SELinux 合规)" .-> AMAIN
    end

    WCORE <--> LUSB <--> AMAIN
    WCORE <--> LLAN <--> AMAIN
    WRTC <--> LWAN <--> ARTC
    WSYS -. "近场唤醒" .-> LBLE -. "0.3s 回拨" .-> AMAIN
    WCORE -. "E2EE 直推" .-> LUP -. "远场唤醒" .-> AMAIN
    WCORE -. "签名 WakeTicket + E2EE" .-> EWAKE -. "FCM" .-> AMAIN
    WRTC <--> ESIG <--> ARTC
```

---

## 3. 核心契约文档索引

- 线级身份、配对密码学、`ISessionTransport` 控制与 `256 KiB` 抢占数据帧、`FileIdentity` 编码：[spec/protocol.md](../spec/protocol.md)
- 低尾延迟 PR-SCTP 媒体分片、水位/SRTT ABR、晶振漂移同步与安全虚拟摄像头：[spec/media-sctp.md](../spec/media-sctp.md)
- `WakeGateDO` / `SignalBoxDO` 零写盘边缘唤醒与跨网 ICE 信令协议：[spec/edge-doorbell.md](../spec/edge-doorbell.md)
- 正交双重会话裁决、单循环重连、Android 双 FGS 与 Tier 2 热插拔降级状态机：[spec/state-machine.md](../spec/state-machine.md)
- 跨端共享黄金测试向量：[spec/test-vectors/golden-vectors.json](../spec/test-vectors/golden-vectors.json)
- 工程施工红线与阶段门禁：[AGENTS.md](../AGENTS.md)、[PROJECT_STATUS.md](../PROJECT_STATUS.md)

---

## 4. 分阶段交付路线与真机硬验收门禁

| 阶段 | 核心交付物 | 不可妥协的真机硬验收门禁 |
| :--- | :--- | :--- |
| **Phase 0：契约冻结与双端骨架** | `AGENTS.md`、`spec/` 完整契约与 Golden Test Vectors、双端骨架（含 Android NDK `libcoval_rtc.so` `-Wl,--wrap=bind` + `rtcSetSctpSettings` 编通、Windows `--ci-smoke-test` 与双 C++ `/MT` COM 构建）、`coval-edge` 双 DO 脚手架与 CI | `windows-latest` Release `PublishTrimmed` 零告警**且 `--ci-smoke-test` 退出码为 0**；Android Gradle/CMake 全绿；C# 与 Kotlin 跑通同一组黄金测试向量 |
| **Phase 1：永不断联多端底座** | mTLS（P-256）、版本协商、双配对、对称吊销、`ISessionTransport`（LAN/USB 控制+`256 KiB` 抢占池）、正交裁决、双 Android 权重拨号 + 20s 爆发、BLE（5s 熔断）+ UnifiedPush 直推 + `WakeGateDO` FCM、ADB `5037` + UID 强校验 USB 唤醒、双 FGS 合规拆分、国产 ROM 自启动深链、NSIS `Profile=Any` 与黑匣子 | OnePlus + Android 平板 + Win11 三端 24h 挂机零永久断联、零互踢、零 FGS 异常；连续 2 次 `/v1/wake` 必命中 `WakeGateDO` 15min 原子冷却；无 Wi-Fi 插 USB `< 3s` 自动建连；普通 UID 调 `UsbBootstrap` 必抛 `SecurityException` |
| **Phase 2：零驱动单一 SyncRoot 云盘、缩略图、剪贴板与通知** | `256 KiB` 抢占文件流（`.coval.part` + SHA-256 + 热切换续传）、Win11 单一 SyncRoot `%USERPROFILE%\Coval\`（动态设备子目录 + `{deviceId, posixPath}` `FileIdentity` + 8s 超时 + 2 GB LRU 脱水 + 搜索豁免）、SyncRoot 专属 `IInitializeWithItem` `/MT` `Coval.ShellExt.dll`、OLE `IStream` 拖出屏障、多端剪贴板、通知内联回复与桌面 Hub | **零第三方驱动**在资源管理器侧边栏挂载统一 Coval 云盘且**非提权新配对第 2 台手机/改名时 0 弹 UAC、实时出现独立子目录**；浏览 1000 张照片 `DCIM\Camera` 大图标视图**秒出缩略图且 0 张原图触发 `FETCH_DATA`**、不影响本机 `.jpg`；拔网线 8s 超时不卡死 Explorer；含 `: * ?` POSIX 文件名可读无乱码且回写无损；密码复制零泄漏 |
| **Phase 3：双端同栈 SCTP 音视频、安全虚拟摄像头与跨网 P2P** | 双端零 Fork `libdatachannel`（`rtcSetSctpSettings(RTCC)` + Android 线程无关 `__wrap_bind`）+ `libopus`、视频 `maxRetransmits=2` + 水位/SRTT ABR + `PLI/Epoch++`、音频无序 + Opus FEC、min-RTT 晶振同步、`Vortice` 低延迟硬解 + MMCSS、Tier 1 `VirtualDisplay.resize()` 保活、免提权 `AddProperty` + `SECURITY_ANONYMOUS` 管道 + FrameServer 建 `Global\` 环 `/MT` `Coval.VirtualCamSource.dll` + 手机麦克风、跨屏键鼠（`Ctrl+Alt+Esc` + 800ms 熔断）、Opt-in 通讯、`WanWebRtcSession`（媒体期 `32 KiB` 退让）+ `SignalBoxDO` | 1080p60 投屏 **1:1 文字锐利、静止屏 ~0 kbps**，旋转横竖屏不二次弹授权；65ms RTT + 2% 丢包 5G 模拟下零 IDR 雪崩、零 1s RTO 尾包冻结，**跨网边投屏边后台传大文件投屏不卡顿**，1h 播放音画漂移 `< 15ms`；**连无外网路由器 + 开 5G 且并发跨网连接时局域网投屏 100% 直连不走 5G**；非提权用户正常调用虚拟摄像头且覆盖升级零 DLL 锁死 |
| **Phase 4：Tier 2 单包三路特权增强** | 单包内置 `libadb.so` 无线调试自激活 + PC USB 一键激活 + 标准 Shizuku 三路拉起 UID 2000 `CovalAgentMain` + `CleanupWatchdogMain`、**Binder + 主进程 `socketpair` FD 视频通道**、`DisplayManager.createVirtualDisplay` 多应用小窗、按需 `:ime` 中文直输、无弹窗/熄屏投屏、真后台双向剪贴板 | 未 Root 机型 SELinux Enforcing 模式下零 `avc: denied`；无 PC 环境下单 APK 完成无线调试自激活；仅授投屏未授相机权限启动绝不触发 FGS 掩码崩溃；PC 并发打开 3 个独立手机 App 小窗流畅互不干扰；强杀 `CovalAgentMain` 或重启手机 3 秒内无感降级 Tier 1，系统显示密度、虚拟屏与默认输入法 100% 自动还原 |
