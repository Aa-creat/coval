# Coval

Coval 是一套面向个人多设备的原生跨平台协同套件，融合 **Tier 1（无特权常驻互联底座）** 与 **Tier 2（按需 UID 2000 特权深度控制）**，原生支持 **N-to-N 多设备协同拓扑**（Windows 11 ↔ Android、Android ↔ Android、Windows ↔ Windows 及 3+ 设备同时在线）。

> **当前阶段**：`Phase 3 — 双端同栈 SCTP 音视频与跨网（收尾中）`（含投屏窗口原生系统输入法双向中文输入与 P2P WebRTC/WSS 跨网闭环；架构冻结基线：[docs/architecture.md](docs/architecture.md)，阶段门禁与连续性追踪：[PROJECT_STATUS.md](PROJECT_STATUS.md)）。

---

## 核心技术选型（v5.0 冻结基线）

- **契约先行（Single Source of Truth）**：所有跨端帧格式、配对密码学、会话状态机、媒体分片与 Schema 统一定义于 [spec/](spec/)，双端共享同一组黄金测试向量 [spec/test-vectors/golden-vectors.json](spec/test-vectors/golden-vectors.json)。
- **Windows 11 桌面端（`apps/windows/`）**：
  - `C# .NET 10 LTS`（`PublishTrimmed` 自包含 + 编译期零反射红线）+ `WinUI 3`（Unpackaged 部署）；
  - WinFsp 单轨用户态虚拟盘（单设备独立可选盘符 `M:`–`Z:`，进程内零反射 `[LibraryImport]` 挂载，双向 LRU 路径映射杜绝乱码）；
  - 三个 `/MT` 静态 CRT、零 CLR 纯 C++ 隔离原生组件：`Coval.ShellExt.dll`（缩略图扩展）、`Coval.VirtualCamSource.dll`（Session 0 FrameServer 安全共享内存环虚拟摄像头）与 `Coval.ScreenEnc.dll`（DXGI Desktop Duplication + GPU NV12 硬件编码器）。
- **Android 端（`apps/android/`）**：
  - 纯 `Kotlin + Jetpack Compose`（单主进程双前台服务 `LinkForegroundService` + 动态掩码 `MediaCastForegroundService`，按需 `:ime` 跨屏输入法进程）；
  - 薄 NDK 媒体与跨网传输核 `libcoval_rtc.so`（零上游源码 Fork 静态集成 `libdatachannel + MbedTLS 4.3.0 + libopus`，链接期 `-Wl,--wrap=bind` 线程无关多网卡 `android_setsocknetwork` 绑定）；
  - Tier 2 单包三路激活（内置 `libadb.so` 无线调试 / PC USB / Shizuku）拉起 UID 2000 `CovalAgentMain` + `CleanupWatchdogMain`，走 SELinux 100% 合规的 `Binder + socketpair FD` 通道。
- **零写盘边缘辅助层（`infra/coval-edge/`）**：
  - Cloudflare Workers + 两类纯内存 RAM-only Durable Object（`WakeGateDO` 15 分钟原子冷却 FCM 唤醒 + `SignalBoxDO` 30 秒自毁端到端加密 ICE 信箱与 `/v1/relay/{roomId}` WSS 443 Hibernation 加密中继 + `/v1/turn-credentials`）；双端 `WanAutoDialCoordinator` 支持 P2P WebRTC（`WanBackoffScheduler` 32 KiB 退让）优先、对称 NAT/无原生库自动无缝降级 WSS 443、同 Wi-Fi 恢复自动回切 LAN；离线自动退化为局域网 + BLE/Wi-Fi Direct 门铃。

---

## 仓库目录结构

- [AGENTS.md](AGENTS.md) / [GEMINI.md](GEMINI.md)：跨 AI 工具架构红线与施工纪律
- [PROJECT_STATUS.md](PROJECT_STATUS.md)：里程碑门禁与项目连续性台账
- [docs/architecture.md](docs/architecture.md)：Coval v5.0 终极实施级架构与技术选型冻结稿
- [spec/](spec/)：线级协议、SCTP 媒体分片、边缘门铃、正交状态机、JSON Schema 与 Golden Test Vectors
- `infra/coval-edge/`：零写盘 `WakeGateDO` / `SignalBoxDO` 边缘网关脚手架
- `apps/windows/`：`.NET 10 LTS` 核心库、测试工程、WinUI 3 宿主与两个纯 C++ `/MT` COM DLL 工程
- `apps/android/`：Kotlin 多模块工程与 CMake NDK 零 Fork 媒体核骨架

---

## 近期重要变更

- **PR 8（`feat/vcam-standalone-and-backcam`）**：虚拟摄像头与屏幕共享彻底解耦（独立 `VirtualPeripheralCard` / `VirtualCamUiHelper` 与独立生命周期），移除未使用的虚拟麦克风采集与界面（保留投屏系统伴音），新增请求端→提供端显式授权确认对话框（`vcam_start` / `vcam_resp`），将前/后置镜头切换移至请求端（Windows，`vcam_switch_facing`），并修复 Android 后置主摄筛选（`BACKWARD_COMPATIBLE` + `LENS_FACING_BACK`）、动态 `YUV_420_888` 分辨率协商与 `onConfigureFailed` 错误回调。
