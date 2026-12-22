# Coval 项目状态与阶段门禁（PROJECT_STATUS.md）

> 本文件是跨会话连续性维护与阶段门禁的唯一事实源（Single Source of Truth）。

---

## 1. 项目目标与当前阶段

- **项目定位**：面向个人多设备的原生跨平台协同套件（N-to-N 拓扑：Windows 11 ↔ Android、Android ↔ Android、Windows ↔ Windows），融合无特权 Tier 1 常驻底座与按需 Tier 2 UID 2000 特权增强层。
- **架构基线**：**Coval v5.0 终极实施级冻结版**（详见 [docs/architecture.md](docs/architecture.md)）。
- **开发模式**：**本地编译迭代为主**（不强依赖云端 CI；`.github/workflows/` 与 `infra/coval-edge/` 留待后续按需引入）。
- **当前所处阶段**：**Phase 0 已完成本地双端全链路编译、裁剪冒烟与黄金测试向量验证（Done / Ready for Phase 1 Unlock）**。

---

## 2. 核心结构与约定

- [AGENTS.md](AGENTS.md) / [GEMINI.md](GEMINI.md)：跨 AI 架构红线（单文件 `<= 450` 行、`.NET 10 PublishTrimmed` 零反射 + `--ci-smoke-test`、Android 单主进程双 FGS + `-Wl,--wrap=bind` 零 Fork NDK + SELinux `Binder+socketpair`）。
- [docs/architecture.md](docs/architecture.md)：Coval v5.0 完整架构设计与技术选型冻结定稿。
- `spec/`：线级协议（[spec/protocol.md](spec/protocol.md)）、低延迟 PR-SCTP 媒体分片（[spec/media-sctp.md](spec/media-sctp.md)）、双 RAM-only DO 边缘唤醒与信令（[spec/edge-doorbell.md](spec/edge-doorbell.md)）、正交会话与生命周期状态机（[spec/state-machine.md](spec/state-machine.md)）、Draft 2020-12 JSON Schemas 及跨端黄金测试向量（[spec/test-vectors/golden-vectors.json](spec/test-vectors/golden-vectors.json)）。
- `apps/windows/`：`C# .NET 10 LTS`（`Coval.Core`、`Coval.Transport.WebRtc`、`Coval.Platform.Windows`、`Coval.Capabilities`、`Coval.App`、`Coval.Core.Tests`）及两个 `/MT` 零 CLR 纯 C++ COM 工程（`Coval.ShellExt`、`Coval.VirtualCamSource`）。
- `apps/android/`：Kotlin + Jetpack Compose 多模块工程（`:core-transport`、`:core-session`、`:core-media` [CMake NDK `libcoval_rtc.so`]、`:core-capabilities`、`:tier2-agent`、`:app`）及 Gradle 8.11.1 Wrapper。

---

## 3. 已完成与关键决策

| 阶段 | 状态 | 核心交付与本地实测结论 |
| :--- | :--- | :--- |
| **Phase 0：契约冻结与双端骨架** | **Done (Verified Locally)** | 1. 清空旧版项目历史并以孤儿提交重开 `main`（本地保留 4 个逆向参考包并由 `.gitignore` 排除）；<br/>2. Windows `.NET 10.0.405` `Coval.Core.Tests` **2/2 通过**、`Coval.App` `PublishTrimmed` 自包含发布成功且实跑 `Coval.App.exe --ci-smoke-test` 退出码 **`0`**；<br/>3. MSVC `/MT` 编通 `Coval.ShellExt.dll`（120 KB）与 `Coval.VirtualCamSource.dll`（104 KB）；<br/>4. Android `Gradle 8.11.1 + NDK 28.2 + CMake 3.22.1` 全部 4 个测试模块通过、`libcoval_rtc.so`（零 Fork `libdatachannel v0.22.4 + MbedTLS 3.6.2 + libopus 1.5.2 + -Wl,--wrap=bind + rtcSetSctpSettings`）编通、`app-debug.apk` 打包成功 |
| **Phase 1：永不断联多端底座** | **Ready to Unlock** | mTLS（ECDSA P-256）、`Commit-then-Reveal` 与方向分离 `k_qr` 配对、双向吊销、`ISessionTransport`（LAN/USB 控制+`256 KiB` 抢占池）、正交裁决、双 Android 权重拨号 + 20s 爆发、BLE + UnifiedPush + `WakeGateDO` FCM、ADB `5037` + UID 强校验 USB 唤醒、双 FGS、NSIS `Profile=Any` 与 10 MB 黑匣子 |
| **Phase 2：单一 SyncRoot 云盘与日常协同** | **Locked** | `256 KiB` 抢占文件流、Win11 单一 `%USERPROFILE%\Coval\` `cldapi.dll` SyncRoot（动态设备目录 + `FileIdentity` 4 KB 无损路径 + 8s 超时 + 2 GB LRU 脱水 + 搜索豁免）、`Coval.ShellExt.dll` `IInitializeWithItem` 缩略图、OLE 拖出屏障、多端剪贴板（大图分流 + 密码拦截）、通知内联回复与桌面 Hub |
| **Phase 3：双端同栈 SCTP 音视频与跨网** | **Locked** | 双端零 Fork `libdatachannel`（`rtcSetSctpSettings(RTCC)` + `__wrap_bind`）+ `libopus`、视频 `maxRetransmits=2` + 水位/SRTT ABR + `PLI/Epoch++`、音频 Opus FEC、min-RTT 晶振同步、`Vortice` 低延迟硬解 + MMCSS、`Coval.VirtualCamSource.dll`（`AddProperty` + `SECURITY_ANONYMOUS` 管道 + `Global\` 环）、跨屏键鼠 800ms 熔断、`WanWebRtcSession`（32 KiB 退让）+ `SignalBoxDO` |
| **Phase 4：Tier 2 单包三路特权增强** | **Locked** | 单包内置 `libadb.so` / PC USB / Shizuku 三路拉起 UID 2000 `CovalAgentMain` + `CleanupWatchdogMain`、`Binder + socketpair FD` 合规视频通道、`DisplayManager.createVirtualDisplay` 多应用小窗、按需 `:ime` 中文直输、无弹窗/熄屏投屏、真后台双向剪贴板 |

---

## 4. 本机验收命令与下一步（Next Steps）

### 本机验证过的工具链与命令
- **Windows `.NET 10` 单测与裁剪冒烟**：
  ```pwsh
  & "C:\Program Files\dotnet\dotnet.exe" test apps/windows/Coval.Core.Tests/Coval.Core.Tests.csproj
  & "C:\Program Files\dotnet\dotnet.exe" publish apps/windows/Coval.App/Coval.App.csproj -c Release -r win-x64 -p:Platform=x64 -p:TrimmerSingleWarn=false
  & apps/windows/Coval.App/bin/x64/Release/net10.0-windows10.0.22621.0/win-x64/publish/Coval.App.exe --ci-smoke-test
  ```
- **Windows 双 `/MT` 纯 C++ COM DLL（VS 18 `vcvars64.bat` 环境）**：
  ```pwsh
  cmd /c 'call "D:\Program Files\Microsoft Visual Studio\18\Insiders\VC\Auxiliary\Build\vcvars64.bat" && "D:\Program Files\Microsoft Visual Studio\18\Insiders\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe" -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=Release -S apps/windows/native -B apps/windows/build-native && "D:\Program Files\Microsoft Visual Studio\18\Insiders\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe" --build apps/windows/build-native'
  ```
- **Android 多模块单测 + NDK `libcoval_rtc.so` + Debug APK**：
  ```pwsh
  $env:JAVA_HOME = "D:\Program Files\Eclipse Adoptium\jdk-17.0.21.10002-hotspot"
  $env:ANDROID_HOME = "D:\Android\Sdk"
  Set-Location apps/android
  .\gradlew.bat --no-daemon testDebugUnitTest assembleDebug
  ```

### 下一步待办
- Phase 0 已全面收口，可直接交给实现 AI 按 [AGENTS.md](AGENTS.md) 与 `spec/` 推进 **Phase 1（永不断联多端底座）**。
- 注：Phase 3 接入 Windows 端真实 `datachannel.dll` 时，需核对 `Coval.Transport.WebRtc/RtcNative.cs` 的 `RtcSctpSettings` 字段顺序与 `libdatachannel v0.22.4` `rtc.h` 一致（Android 端 C++ 已实测编通）。

---

## 5. 最近会话记录

- **2026-12-22**：
  - 封板 Coval v5.0 架构并彻底清空本地/远端旧历史，以孤儿提交 `0c1857d` 重建仓库；
  - 完成本地双端 Phase 0 全链路实测修复与编通：修复 `Program.cs` lambda 参数冲突、`Coval.ShellExt` `<winternl.h>` 依赖、`Coval.App` 第三方 ILLink 告警分级、`core-capabilities` 测试依赖、Android `FindMbedTLS.cmake`（`MbedTLS::MbedTLS`）与 `MBEDTLS_SSL_DTLS_SRTP` 用户配置头，并补齐 Gradle 8.11.1 Wrapper；Windows 单测、裁剪真启动冒烟、双 `/MT` COM DLL 及 Android 单测 + NDK `libcoval_rtc.so` + Debug APK 全部本地验证通过。
