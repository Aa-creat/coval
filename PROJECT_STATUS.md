# Coval 项目状态与阶段门禁（PROJECT_STATUS.md）

> 本文件是跨会话连续性维护与阶段门禁的唯一事实源（Single Source of Truth）。

---

## 1. 项目目标与当前阶段

- **项目定位**：面向个人多设备的原生跨平台协同套件（N-to-N 拓扑：Windows 11 ↔ Android、Android ↔ Android、Windows ↔ Windows），融合无特权 Tier 1 常驻底座与按需 Tier 2 UID 2000 特权增强层。
- **架构基线**：**Coval v5.0 终极实施级冻结版**（详见 [docs/architecture.md](docs/architecture.md)）。
- **当前所处阶段**：**Phase 0 — 契约冻结与双端空骨架（Active / In Verification）**。

---

## 2. 核心结构与约定

- `AGENTS.md` / `GEMINI.md`：跨 AI 架构红线（单文件 `<= 450` 行、`.NET 10 PublishTrimmed` 零反射 + `--ci-smoke-test`、Android 单主进程双 FGS + `-Wl,--wrap=bind` 零 Fork NDK + SELinux `Binder+socketpair`）。
- `docs/architecture.md`：Coval v5.0 完整架构设计与技术选型冻结定稿。
- `spec/`：线级协议（[spec/protocol.md](spec/protocol.md)）、低延迟 PR-SCTP 媒体分片（[spec/media-sctp.md](spec/media-sctp.md)）、双 RAM-only DO 边缘唤醒与信令（[spec/edge-doorbell.md](spec/edge-doorbell.md)）、正交会话与生命周期状态机（[spec/state-machine.md](spec/state-machine.md)）、Draft 2020-12 JSON Schemas 及跨端黄金测试向量（[spec/test-vectors/golden-vectors.json](spec/test-vectors/golden-vectors.json)）。
- `infra/coval-edge/`：Cloudflare Workers + 零写盘 RAM-only `WakeGateDO` & `SignalBoxDO` 边缘网关脚手架。
- `apps/windows/`：`C# .NET 10 LTS`（`Coval.Core`、`Coval.Transport.WebRtc`、`Coval.Platform.Windows`、`Coval.Capabilities`、`Coval.App`、`Coval.Core.Tests`）及两个 `/MT` 零 CLR 纯 C++ COM 工程（`Coval.ShellExt`、`Coval.VirtualCamSource`）。
- `apps/android/`：Kotlin + Jetpack Compose 多模块工程（`:core-transport`、`:core-session`、`:core-media` [CMake NDK `libcoval_rtc.so`]、`:core-capabilities`、`:tier2-agent`、`:app`）。

---

## 3. 已完成与关键决策

| 阶段 | 状态 | 核心交付与架构锁定结论 |
| :--- | :--- | :--- |
| **Phase 0：契约冻结与双端骨架** | **Active** | 彻底清理历史原型并以孤儿根提交重开仓库；锁定 v5.0 架构、`spec/` 全套契约与跨端 `golden-vectors.json`；落地 Windows `.NET 10 PublishTrimmed` + 双 C++ `/MT` COM 骨架、Android 多模块 + `-Wl,--wrap=bind` NDK `libcoval_rtc.so` 骨架、`coval-edge` 双 DO 脚手架与全链路 CI |
| **Phase 1：永不断联多端底座** | **Locked** | mTLS（ECDSA P-256）、`Commit-then-Reveal` 与方向分离 `k_qr` 配对、双向吊销、`ISessionTransport`（LAN/USB 控制+`256 KiB` 抢占池）、正交裁决、双 Android 权重拨号 + 20s 爆发、BLE + UnifiedPush + `WakeGateDO` FCM、ADB `5037` + UID 强校验 USB 唤醒、双 FGS、NSIS `Profile=Any` 与 10 MB 黑匣子 |
| **Phase 2：单一 SyncRoot 云盘与日常协同** | **Locked** | `256 KiB` 抢占文件流、Win11 单一 `%USERPROFILE%\Coval\` `cldapi.dll` SyncRoot（动态设备目录 + `FileIdentity` 4 KB 无损路径 + 8s 超时 + 2 GB LRU 脱水 + 搜索豁免）、`Coval.ShellExt.dll` `IInitializeWithItem` 缩略图、OLE 拖出屏障、多端剪贴板（大图分流 + 密码拦截）、通知内联回复与桌面 Hub |
| **Phase 3：双端同栈 SCTP 音视频与跨网** | **Locked** | 双端零 Fork `libdatachannel`（`rtcSetSctpSettings(RTCC)` + `__wrap_bind`）+ `libopus`、视频 `maxRetransmits=2` + 水位/SRTT ABR + `PLI/Epoch++`、音频 Opus FEC、min-RTT 晶振同步、`Vortice` 低延迟硬解 + MMCSS、`Coval.VirtualCamSource.dll`（`AddProperty` + `SECURITY_ANONYMOUS` 管道 + `Global\` 环）、跨屏键鼠 800ms 熔断、`WanWebRtcSession`（32 KiB 退让）+ `SignalBoxDO` |
| **Phase 4：Tier 2 单包三路特权增强** | **Locked** | 单包内置 `libadb.so` / PC USB / Shizuku 三路拉起 UID 2000 `CovalAgentMain` + `CleanupWatchdogMain`、`Binder + socketpair FD` 合规视频通道、`DisplayManager.createVirtualDisplay` 多应用小窗、按需 `:ime` 中文直输、无弹窗/熄屏投屏、真后台双向剪贴板 |

---

## 4. 当前状态与待办（Next Steps）

**策略调整：本地编译迭代为主，CI 非强依赖**（`.github/workflows/` 暂未创建，`infra/coval-edge/` 留待 Phase 1 起再建）。

已落地（未本地编译验证）：`spec/` 全套契约 + `golden-vectors.json`；Windows 6 个 C# 工程 + 2 个 C++ COM 工程；Android 6 个 Gradle 模块 + NDK `libcoval_rtc.so`。

### 本机编译前置（当前机器缺失项）
- **.NET 10 SDK**：本机仅有 .NET 8 Runtime，无 SDK → 安装 .NET 10 SDK。
- **VS 2022 Build Tools**：勾选“使用 C++ 的桌面开发”（MSVC + Windows 11 SDK 22621 + CMake），用于两个 `/MT` COM DLL 与 WinUI 3。
- **JDK 17**：`Android Studio1\jbr\java.exe` 启动报 `NoClassDefFoundError: java/lang/Object`（JBR 损坏）→ 修复/重装 Android Studio 或单独装 Temurin 17。
- **Android SDK**（已有 `C:\Users\0\AppData\Local\Android\Sdk`）：经 SDK Manager 补装 `platforms;android-35`、`ndk;27.2.12479018`、`cmake;3.22.1`。
- **Gradle Wrapper**：旧 wrapper 已随旧仓删除 → 用 Android Studio 打开 `apps/android/` 自动生成，或 `gradle wrapper --gradle-version 8.11.1`。

### 本地验收命令（Phase 0 完成标准）
```pwsh
# Windows：黄金向量单测 + 裁剪发布 + 真启动冒烟
dotnet test apps/windows/Coval.Core.Tests
dotnet publish apps/windows/Coval.App -c Release -r win-x64 -p:TrimmerSingleWarn=false
& apps/windows/Coval.App/bin/Release/net10.0-windows10.0.22621.0/win-x64/publish/Coval.App.exe --ci-smoke-test; $LASTEXITCODE
# C++ COM（VS Developer PowerShell 中）
cmake -S apps/windows/native -B apps/windows/build-native -A x64; cmake --build apps/windows/build-native --config Release
# Android：三个模块黄金向量单测 + NDK 编译
cd apps/android; ./gradlew testDebugUnitTest assembleDebug
```

### 交给实现 AI 的待修项（预期首次编译会暴露）
1. Android `core-capabilities` / `core-session` 测试引用 `kotlinx.serialization.json`，需在其 `build.gradle.kts` 加 `testImplementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.3")`（`core-session` 经 `api` 已传递可用，`core-capabilities` 为 `implementation` 需显式补）。
2. `libdatachannel` 在 Android 上以 `USE_MBEDTLS` 构建时的 `find_package(MbedTLS)` 对接（已提供 `cmake/FindMbedTLS.cmake`），以及 `rtcSctpSettings` 字段名需与 `v0.22.x` 的 `rtc.h` 实际定义逐一核对。
3. Windows `RtcNative` 的 `RtcSctpSettings` 结构体字段顺序必须与 `rtc.h` 完全一致（P/Invoke 布局）。
4. WinUI 3 `Coval.App` 的 `Microsoft.WindowsAppSDK` 版本需与 .NET 10 / CsWinRT 兼容版本对齐。

全部本地命令通过后，由用户确认解锁 **Phase 1**。

---

## 5. 最近会话记录

- **2026-12-22**：历经五轮架构与内核/源码级对抗审计，正式拍板封板 **Coval v5.0 终极实施级架构与技术选型定稿**；按用户授权清空本地与远端旧版项目历史（本地仅保留 4 个逆向参考包并加入 `.gitignore`），从零落地 Phase 0 完整 `spec/` 契约、黄金测试向量、双端原生骨架、`coval-edge` 脚手架与 GitHub Actions CI。
