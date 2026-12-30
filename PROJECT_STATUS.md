# Coval 项目状态与阶段门禁（PROJECT_STATUS.md）

> 本文件是跨会话连续性维护与阶段门禁的唯一事实源（Single Source of Truth）。完整历史会话日志已归档至 [docs/PROJECT_HISTORY.md](docs/PROJECT_HISTORY.md)。

---

## 1. 项目目标与当前阶段

- **项目定位**：面向个人多设备的原生跨平台协同套件（N-to-N 拓扑：Windows 11 ↔ Android、Android ↔ Android、Windows ↔ Windows），融合无特权 Tier 1 常驻底座与按需 Tier 2 UID 2000 特权增强层。
- **架构基线**：**Coval v5.0 终极实施级冻结版**（详见 [docs/architecture.md](docs/architecture.md)）。
- **开发模式**：**本地编译迭代为主**（双端实机验收：Windows 11 + Android 平板 + Android 手机）。
- **当前所处阶段**：
  - **Phase 0（契约与骨架）**：`Done`
  - **Phase 1（永不断联多端底座）**：`Done (Verified on Real Devices)`
  - **Phase 2（WinFsp 单轨虚拟盘与日常协同）**：`Done (Verified on Real Devices)`
  - **Phase 3（双端同栈 SCTP 音视频与跨网）**：**`Active`（收尾中）**
  - **Phase 4（Tier 2 单包三路特权增强）**：`Locked`

---

## 2. 核心结构与约定

- [AGENTS.md](AGENTS.md) / [GEMINI.md](GEMINI.md)：跨 AI 架构红线（单文件 `<= 450` 行、`.NET 10 PublishTrimmed` 零反射 + `--ci-smoke-test`、Android 单主进程双 FGS + `-Wl,--wrap=bind` 零 Fork NDK + SELinux `Binder+socketpair`、维护无线 ADB 长连接并双机自动安装、Windows 发布回原默认目录并 `IsDaemon` 自动拉起）。
- `spec/`：线级协议（[spec/protocol.md](spec/protocol.md)）、PR-SCTP 媒体分片（[spec/media-sctp.md](spec/media-sctp.md)）、边缘唤醒与信令（[spec/edge-doorbell.md](spec/edge-doorbell.md)）、状态机（[spec/state-machine.md](spec/state-machine.md)）及黄金测试向量（[spec/test-vectors/golden-vectors.json](spec/test-vectors/golden-vectors.json)）。
- `apps/windows/`：`.NET 10 LTS` + WinUI 3（`Coval.Core`、`Coval.Transport.WebRtc`、`Coval.Platform.Windows`、`Coval.Capabilities`、`Coval.App`、`Coval.Core.Tests`）及 3 个 `/MT` 零 CLR 纯 C++ DLL（`Coval.ShellExt`、`Coval.VirtualCamSource`、`Coval.ScreenEnc`）。
- `apps/android/`：Kotlin + Jetpack Compose 多模块工程（`:core-transport`、`:core-session`、`:core-media` [NDK `libcoval_rtc.so`]、`:core-capabilities`、`:tier2-agent`、`:app`）+ Gradle 9.9.4 Wrapper。
- `infra/coval-edge/`：可选自托管 Cloudflare Workers（RAM-only `WakeGateDO` / `SignalBoxDO`，默认留空零外网依赖）。

---

## 3. 已完成里程碑与关键决策

| 阶段 | 状态 | 核心交付与实测结论 |
| :--- | :--- | :--- |
| **Phase 0：契约冻结与骨架** | **Done** | 双端契约与黄金向量对齐；Windows `.NET 10` + `PublishTrimmed` + `--ci-smoke-test` 退出码 `0`；MSVC `/MT` 纯 C++ DLL 编通；Android NDK `libcoval_rtc.so`（零 Fork `libdatachannel v0.25.0 + MbedTLS 4.3.0 + libopus 1.6.1 + -Wl,--wrap=bind + rtcSetSctpSettings`）编通 |
| **Phase 1：永不断联多端底座** | **Done** | mTLS（ECDSA P-256）、`Commit-then-Reveal` 双向 6 位 SAS 配对与吊销、三端 N-to-N 全互联、正交去重、USB `5037` + UID 校验唤醒、双 FGS、WinRT BLE GATT + Android BLE 外设攻克 ColorOS 锁屏保活、物理 Wi-Fi 网卡直绑防 VPN 断连、Windows 自动重连 |
| **Phase 2：WinFsp 虚拟盘与协同** | **Done** | `"CVDT"` 同端口纯二进制随机读写（Win 64 MiB / Android 16 MiB 缓存 + 6 并发池）、WinFsp 单设备独立盘符（`M:`–`Z:` + AppContainer ACL + FCB 引用计数 + 20s 断连宽限 + 过滤虚拟盘防回环）、Android SAF 4 线程池 + 原生缩略图、双端剪贴板（`> 256 KiB` 走 CVDT 分流 + 去重回声抑制 + Android `MediaStore` 截图自动同步）、通知实时互通与 `RemoteInput` 回复、时间轴相册（手机固定 2 列 / 大屏原比例卡片 / 加载更多保持原位）与跨应用拖拽 |
| **Phase 3：同栈音视频与跨网** | **Active** | 已落地：同端口 `"CVMD"` 实时硬解投屏（默认自动协商 **AV1 → HEVC → H.264**，支持原地无断流切分辨率/动态推荐码率、双端提供方快捷停止条、Android 无边框单窗全屏自动横屏 + 可滑动深色浮窗、发送端 64 帧防丢 P 帧根治 `DecodingError`）；已落地 **Gboard Synergy Bridge v5.1**（`ime_commit`/`ime_key`/`ime_action`/`ime_state`/`ime_reset`/`clipboard_ack` 6 类契约帧 + `gboardBridgeSas` 4 位 SAS 黄金向量、Android 单导出 `CovalGboardBridgeService` 实时单签名 SHA-256 证书钉扎与双点击配对 UI + API 36+ `FrozenStateTracker` + `ImeHideLeaseManager` + 4s 窗口 64-bit dHash `ImagePerceptualDedup` + `RemoteImeRouter` 三层输入路由、Windows 零反射 `[LibraryImport]`/`[UnmanagedCallersOnly]` TSF3 `WinCastImeSink` 与 `clipboard_ack`/Origin-Only 序列号）；已具备 `MediaPipelinePrimitives`、MMCSS、`WindowsInputInjector`、`AudioDriftResampler`、`VirtualCamSource.dll` + `VirtualCamHost`、`WanBackoffScheduler`、`SignalBoxDO` 客户端 |
| **Phase 4：Tier 2 特权增强** | **Locked** | 单包内置 `libadb.so` / PC USB / Shizuku 三路拉起 UID 2000 `CovalAgentMain` + `CleanupWatchdogMain`、`Binder + socketpair FD` 视频通道、`DisplayManager.createVirtualDisplay` 多应用小窗、免弹窗/熄屏投屏、按需 `:ime` 中文直输（或开源输入法 Mod 对接）与真后台双向剪贴板 |

---

## 4. 本机验收命令与下一步待办（Next Steps）

### 本机验收命令
- **Windows 单测、原生 DLL、裁剪发布与冒烟**：
  ```pwsh
  cmd /c 'call "D:\Program Files\Microsoft Visual Studio\18\Insiders\VC\Auxiliary\Build\vcvars64.bat" && "D:\Program Files\Microsoft Visual Studio\18\Insiders\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe" --build apps/windows/build-native --clean-first'
  & "C:\Program Files\dotnet\dotnet.exe" test apps/windows/Coval.Core.Tests/Coval.Core.Tests.csproj
  & "C:\Program Files\dotnet\dotnet.exe" publish apps/windows/Coval.App/Coval.App.csproj -c Release -r win-x64 -p:Platform=x64 -p:TrimmerSingleWarn=false
  & apps/windows/Coval.App/bin/x64/Release/net10.0-windows10.0.22621.0/win-x64/publish/Coval.App.exe --ci-smoke-test
  ```
- **Android 构建与无线 ADB 双机部署（必须启用 `ADB_MDNS_OPENSCREEN=1`）**：
  ```pwsh
  $env:JAVA_HOME = "D:\Program Files\Eclipse Adoptium\jdk-17.0.21.10002-hotspot"
  $env:ANDROID_HOME = "D:\Android\Sdk"
  Set-Location apps/android; .\gradlew.bat --no-daemon testDebugUnitTest assembleDebug
  $env:ADB_MDNS_OPENSCREEN = "1"; $adb = "D:\Android\Sdk\platform-tools\adb.exe"
  & $adb devices -l; & $adb mdns services   # 通过 mDNS 自动发现并连接无线 ADB 测试设备
  ```
- **GitHub Actions 自动发版（`.github/workflows/release.yml`）**：
  - 支持推送 `v*` tag 或手动 `workflow_dispatch`（传入 `tag`，如 `v0.2.0-pre.2`）；自动编通 Windows `/MT` 原生 DLL + `.NET 10 PublishTrimmed` 冒烟打包 `Coval-Windows-x64-<tag>.zip`，并通过仓库 Secrets（`ANDROID_KEYSTORE_BASE64`/`PASSWORD`/`ALIAS`/`KEY_PASSWORD`）构建并校验签名后的 `Coval-Android-<tag>.apk`，连同 `SHA256SUMS.txt` 自动发布 GitHub Release。

### 下一步待办（Phase 3 收尾与演进路线）
1. **Windows 发送端采集/硬编终极优化**（已完成）：`Coval.ScreenEnc.dll` 已升级为 **DXGI Desktop Duplication + D3D11 VideoProcessor GPU NV12 3-buffer 零拷贝直通硬件 AV1/HEVC/H.264 MFT**（保留 GDI `BitBlt` 兜底回退）。
2. **无共享局域网自动直连双轨**（已完成本地代码闭环，待 5G 跨网实机验收）：
   - **近场无网直连**：通过 BLE GATT 交换凭证（`0xC0FB` / `0xC0FC`）后拉起 **Wi-Fi Direct（`WifiP2pManager`）/ 临时热点**建立高速直连；
   - **跨网 P2P / 中继**：Windows 新增 [WanWebRtcSession.cs](apps/windows/Coval.App/WanWebRtcSession.cs)（`RtcPeerSession` + `SignalBoxDO` E2EE 信令 + `/v1/turn-credentials` ICE/STUN/TURN + `WanBackoffScheduler` 32 KiB 退让）与 Android 新增 [WanWebRtcSession.kt](apps/android/app/src/main/kotlin/dev/coval/app/network/WanWebRtcSession.kt) 均已接入双端 `WanAutoDialCoordinator`，在 `datachannel.dll` / `libcoval_rtc.so` 不可用或对称 NAT ICE 失败时无缝降级至 WSS 443 `/v1/relay/{roomId}`，并在同一 Wi-Fi 恢复时自动回切 LAN。
3. **投屏声音同步 & 跨屏键鼠反控**（已落地待实机验收）：
   - 同端口 `"CVMD"` 扩展 `FlagAudioPcm (0x80)` 音频帧复用（48 kHz 立体声 PCM16，视频解码器自动跳过不影响画质）；
   - Windows 新增零反射 WASAPI 系统声音环回采集 [WindowsAudioLoopbackCapture.cs](apps/windows/Coval.Platform.Windows/WindowsAudioLoopbackCapture.cs) 与带 `AudioDriftResampler`（`±0.3%` 晶振漂移微重采样）的 `waveOut` 播放引擎 [WindowsAudioPlaybackEngine.cs](apps/windows/Coval.Platform.Windows/WindowsAudioPlaybackEngine.cs)，接入 `WindowsScreenCastSender` 与 `Phase3MediaUiHelper`（含静音开关）；
   - Android 新增低延迟 `AudioTrack` 播放器 [AndroidAudioPlayer.kt](apps/android/app/src/main/kotlin/dev/coval/app/media/AndroidAudioPlayer.kt)、升级 [AndroidAudioCaptureEngine.kt](apps/android/app/src/main/kotlin/dev/coval/app/media/AndroidAudioCaptureEngine.kt) 支持 Android 10+ `AudioPlaybackCaptureConfiguration` 投屏伴音与 CVMD PCM16 回调，新增 [RemoteInputOverlay.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/RemoteInputOverlay.kt) 在 [ScreenCastWindowActivity.kt](apps/android/app/src/main/kotlin/dev/coval/app/ScreenCastWindowActivity.kt) 提供触控绝对坐标映射（`mouse_abs`/`mouse_btn`/`mouse_wheel`）、250ms 死人开关保活心跳、`release_all` 紧急释放、右键与 `Esc` 快捷操作，并修复 `Phase3MediaSessionHub` 收到 `release_all` / 熔断时同步触发 `DeadmanReleased` 释放卡键。
4. **手机虚拟摄像头 & 麦克风**（已落地待实机验收）：
   - 同端口 `"CVMD"` 扩展 `FlagVirtualCamNv12 (0x40)` 与 `FlagVirtualMicPcm (0x04)`；
   - Android 新增零外部依赖 Camera2 `ImageReader` YUV_420_888→NV12 + 48 kHz 单声道麦克风推流器 [AndroidVirtualCamStreamer.kt](apps/android/app/src/main/kotlin/dev/coval/app/media/AndroidVirtualCamStreamer.kt)，接入动态 `camera|microphone` FGS 掩码与 [ScreenCastCard.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/ScreenCastCard.kt) 前/后置切换与启停按钮；
   - Windows 升级 [VirtualCamHost.cs](apps/windows/Coval.Platform.Windows/VirtualCamHost.cs) 并新增 [VirtualCamSessionController.cs](apps/windows/Coval.App/VirtualCamSessionController.cs)，在 [Phase3MediaUiHelper.cs](apps/windows/Coval.App/Phase3MediaUiHelper.cs) 将入站 NV12 帧直接写入三槽共享内存环供 `Coval.VirtualCamSource.dll` 消费并提供一键开关。
5. **解锁 Phase 4（Tier 2）**：无弹窗/熄屏投屏、多应用独立小窗、以及按需 `:ime` / 开源输入法 Mod（中文直输 + 真后台文本剪贴板同步）。

---

## 5. 最近会话摘要（详细归档见 [docs/PROJECT_HISTORY.md](docs/PROJECT_HISTORY.md)）

- **2026-12-29（PR #112 — Windows 协同页刷新签名、滚动保留、Backdrop 生命周期与 Fluent `ThemeResource`：`fix/windows-ui-refresh-and-backdrop-lifecycle`，`#87` / `#88`）**：
  - **协同流单调版本号与滚动/托盘生命周期（`#87`）**：[Phase2SynergyHub.cs](apps/windows/Coval.App/Phase2SynergyHub.cs) 在 `_clipLock` 下维护单调递增 `_feedVersion` 并接入 [SynergyHubViewBuilder.cs](apps/windows/Coval.App/SynergyHubViewBuilder.cs) `ComputeSignature`，根治剪贴板与通知更新静默漏刷；[MainHubWindow.cs](apps/windows/Coval.App/MainHubWindow.cs) 新增 `SetContentPreservingScroll`、托盘隐藏释放 `_contentFrame.Content = null` 并在 `ActualThemeChanged` 中保留滚动位置且避免设置页切换主题时二次重建。
  - **Backdrop 生命周期、`ThemeDictionaries` 与中文文案（`#88`）**：[MainHubWindow.cs](apps/windows/Coval.App/MainHubWindow.cs) 延后首次 `ApplyBackdrop` 至 `Content = _navView` 之后并在 `Closed` 与托盘退出双路径释放 `_backdropHost`；[AppLocalState.cs](apps/windows/Coval.App/AppLocalState.cs) `TryThemeBrush` 按当前有效主题从 `ThemeDictionaries`（`HighContrast` / `Dark` → `Default` / `Light`）解析 Fluent 画刷，避免回退至不一致的应用级静态资源；[UiLayoutHelpers.cs](apps/windows/Coval.App/UiLayoutHelpers.cs)、[SynergyHubViewBuilder.cs](apps/windows/Coval.App/SynergyHubViewBuilder.cs) 与 [WindowsScreenCastWindow.cs](apps/windows/Coval.App/WindowsScreenCastWindow.cs) 移除英文 `(Tint)`/`(Luminosity)` 后缀与底层码率文案。

- **2026-12-28（PR 7：跨网 WAN / WebRTC P2P + WSS 443 回退闭环 — `feat/wan-webrtc-complete`）**：
  - **Windows P2P WebRTC + `SignalBoxDO` + 32 KiB 退让**：[RtcPeerSession.cs](apps/windows/Coval.Transport.WebRtc/RtcPeerSession.cs) 新增 `RtcPeerState` 常量、`GetControlBufferedBytes()` 与 `TrySendControlWithBackoff` / `TrySendVideoWithBackoff`；新增零反射 [WanWebRtcSession.cs](apps/windows/Coval.App/WanWebRtcSession.cs)（`WanSignalJsonContext`、mTLS `EdgeDoorbellClient.FetchTurnIceUrlsAsync`、`EdgeSignalBoxClient` 60s 时间桶+上一桶容错、`WanBackoffScheduler` 32 KiB 退让）；[WanAutoDialCoordinator.cs](apps/windows/Coval.App/WanAutoDialCoordinator.cs) 优先尝试 P2P WebRTC，若 `datachannel.dll` 缺失或 ICE 失败（对称 NAT）自动无缝回退 WSS 443 `/v1/relay/{roomId}`，LAN 恢复时统一关闭 P2P 与 WSS 会话。
  - **Android P2P WebRTC + 32 KiB 退让与回退**：新增 [WanWebRtcSession.kt](apps/android/app/src/main/kotlin/dev/coval/app/network/WanWebRtcSession.kt) 并在 [WanAutoDialCoordinator.kt](apps/android/app/src/main/kotlin/dev/coval/app/network/WanAutoDialCoordinator.kt) 接入 `SignalBoxDO` offer/answer/ICE、`WanBackoffScheduler` 32 KiB 退让、`closeRelay()` 双轨回收与 WSS 443 自动回退；`WifiDirectLinkManager.kt` + `BleDoorbellController.kt` 保持 BLE GATT `P2P!` / `0xC0FC` 近场直连握手闭环。
  - **测试覆盖**：新增 Windows [Phase3WanTransportTests.cs](apps/windows/Coval.Core.Tests/Phase3WanTransportTests.cs)，扩展 Android [Phase3WanTransportTest.kt](apps/android/core-transport/src/test/kotlin/dev/coval/core/transport/Phase3WanTransportTest.kt) 与 Edge Worker [index.test.ts](infra/coval-edge/src/index.test.ts)（覆盖 `/v1/turn-credentials` 与 `/v1/relay/{roomId}`）。

- **2026-12-28（PR 10 投屏窗口原生系统输入法唤起与双向中文提交修复 — `fix/screencast-native-ime`）**：
  - **Windows 查看 Android（原生 IMM32/TSF3 焦点与候选框修复）**：[WinCastImeSink.cs](apps/windows/Coval.App/WinCastImeSink.cs) 创建 `CovalImeSinkWnd` 时追加 `WS_CLIPSIBLINGS` 并显式调用 `ImmAssociateContextEx(..., 0, IACE_DEFAULT)` 关联默认输入上下文，处理 `WM_SETFOCUS`、`WM_IME_SETCONTEXT`（保留 `ISC_SHOWUIALL`）、`WM_IME_STARTCOMPOSITION`（同步 `ImmSetCompositionWindow`/`ImmSetCandidateWindow` 锚点）并放行全部修饰键/`VK_LWIN`/`VK_RWIN`/`VK_PROCESSKEY`（复用零反射 [Phase3Payloads.cs](apps/windows/Coval.Core/Protocol/Phase3Payloads.cs) `ImeKeyMap`）；新增 `ScheduleDeferredFocus()`（`DispatcherQueuePriority.Low`）配合 [WinCastInputForwarder.cs](apps/windows/Coval.App/WinCastInputForwarder.cs) 与 [WindowsScreenCastWindow.cs](apps/windows/Coval.App/WindowsScreenCastWindow.cs) 在点击/松开画面及收起左侧抽屉后夺回被 WinUI 3 `DesktopWindowXamlSource` 抢走的键盘焦点，避免重复 `SetFocus` 重置组合串。
  - **Android 查看 Windows（原生软键盘唤起与 UTF-8 双向注入）**：[AndroidMediaSessionHub.kt](apps/android/app/src/main/kotlin/dev/coval/app/media/AndroidMediaSessionHub.kt) 新增 `buildImeCommitEnvelope` / `buildImeKeyEnvelope`；[RemoteInputOverlay.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/RemoteInputOverlay.kt) 新增 `RemoteImeInputHost` 与纯逻辑 `RemoteImeInputBridge`（零宽哨兵 `\u200B` 处理退格、拼音组合态暂存不提前提交、提交后剥离哨兵直发中文/UTF-8）；[ScreenCastWindowActivity.kt](apps/android/app/src/main/kotlin/dev/coval/app/ScreenCastWindowActivity.kt) 在开启触控反控时提供右下角浮动键盘按钮及抽屉内「键盘」切换芯片；Windows [WindowsInputInjector.cs](apps/windows/Coval.Platform.Windows/WindowsInputInjector.cs) 新增 `SendUnicodeText`（`KEYEVENTF_UNICODE`）与 `SendKeyCombo`，并经 [WinCastImeBridgeHelper.cs](apps/windows/Coval.App/WinCastImeBridgeHelper.cs) 与 [Phase2SynergyHub.cs](apps/windows/Coval.App/Phase2SynergyHub.cs) 接通入站 `ime_commit`/`ime_key`。
  - **单测覆盖**：[Phase3AudioAndInputTests.cs](apps/windows/Coval.Core.Tests/Phase3AudioAndInputTests.cs) 新增 `ImeKeyMap` 与 `ImeCommitPayload` 源生成 JSON 中文往返单测；[GboardBridgeGuardsTest.kt](apps/android/app/src/test/kotlin/dev/coval/app/GboardBridgeGuardsTest.kt) 新增 `RemoteImeInputBridge` 组合态/退格/中文提交单测。

- **2026-12-28（PR 2 — VFS 高吞吐写合并缓冲与流水线并发读写：`feat/vfs-high-throughput`，基于 #27）**：
  - **512 KiB 顺序写合并缓冲**：新增零反射 [WinFspWriteBuffer.cs](apps/windows/Coval.Core/Vfs/WinFspWriteBuffer.cs) 并接入 [WinFspDeviceVolume.cs](apps/windows/Coval.Capabilities/WinFspDeviceVolume.cs)（覆盖 `OnWrite`、`OnFlush`、`OnCleanup`、`OnClose`、`OnRead`、`OnSetFileSize`、`OnRename`、`OnOverwrite`、`Dispose`），将 Explorer/WinFsp 高频小块顺序写合并为最高 `512 KiB` 连续段后批量下发。
  - **流水线分片写与 4 MiB 预读窗口**：[CvdtDataClientPool.cs](apps/windows/Coval.Capabilities/CvdtDataClientPool.cs) 对多片合并刷新并发下发（最多 4 路 `MaxParallelWriteChunks`，保持线级 `256 KiB` `DataChunkHeader` 兼容不破坏对端），并将 [CvdtProtocol.cs](apps/windows/Coval.Core/Vfs/CvdtProtocol.cs) `LanDefault.PrefetchBlocks` 由 `10` 提升至 `16`（`4 MiB` 顺序预读窗口）、放宽 `SeqTracker` 重叠容忍度至 `4` 块。
  - **单测补强**：在 [Phase2SynergyTests.cs](apps/windows/Coval.Core.Tests/Phase2SynergyTests.cs) 新增 `WinFspWriteBuffer` 阈值合并刷新、非连续写触发刷盘与丢弃断言（待 LocalMCP 恢复后执行 L1 `dotnet test` / `PublishTrimmed` 与三端真机吞吐验收）。

- **2026-12-28（PR 1 — VFS 传输瞬断透明重试与 NT 语义加固：`fix/vfs-retry-and-semantics`）**：
  - **WinFsp 超时放宽与隐藏属性/删除语义修正**：[WinFspDeviceVolume.cs](apps/windows/Coval.Capabilities/WinFspDeviceVolume.cs) 将 `TransactTimeout` 与 `IrpTimeout` 由 `8000ms` 提升至 `25000ms`（应对局域网瞬时抖动）；`OnCreate`、`OnOverwrite`、`OnWrite`、`OnFlush`、`OnSetFileSize` 统一向 `FillFileInfo` 透传 `WinFspNative.IsHiddenDotName(...)`，确保新建及重命名（`OnRename` 更新 FCB `WinPath`）后隐藏点文件属性一致刷新；核验 `OnCanDelete` 仅做可行性校验并返回 `STATUS_SUCCESS`（不提前置位 `DeleteOnClose`）。
  - **CVDT 双端透明重连重试**：[CvdtDataClientPool.cs](apps/windows/Coval.Capabilities/CvdtDataClientPool.cs) 与 [CvdtDataClientPool.kt](apps/android/app/src/main/kotlin/dev/coval/app/vfs/CvdtDataClientPool.kt) 新增最多 3 次指数退避重试（`100ms / 300ms / 800ms`），仅在对端端点仍已注册时针对瞬态错误（`ESTALE` / `ETIMEDOUT` / `EBUSY`）重试，遇 `ESTALE` / `ETIMEDOUT` 立即驱逐损坏连接并重拨，覆盖 Windows `ReadAsync` / `WriteAsync`（按分片）/ `TruncateAsync` / `FlushCloseAsync` 与 Android `readBlocking` / `writeBlocking`（按分片）/ `flushCloseBlocking`；同时修正 `CvdtDataClientPool.kt` 类注释为实际 `16 MiB (64 * 256 KiB)`。
  - **单测补强**：在 [Phase2SynergyTests.cs](apps/windows/Coval.Core.Tests/Phase2SynergyTests.cs) 与 [AppComplianceGuardsTest.kt](apps/android/app/src/test/kotlin/dev/coval/app/AppComplianceGuardsTest.kt) 补充严格 NT 删除/重命名语义、CVDT 写/截断/刷新帧头与重试退避分类断言。
- **2026-12-27（Phase 3 全量 PR 按架构层级合入、双端验收部署与文档脱敏）**：
  - **按层级顺序合入全部 7 个 Open PR 至 `main`**：安全底座 PR #13（TrustStore 门禁与吊销 fail-closed）→ WinFsp 底座 PR #14（原生回调保护与 FCB 句柄隔离）→ 连接层 PR #6（跨网 WSS 中继与 BLE 门铃稳定性）→ 媒体核心层 PR #8（并发/JNI 锁/分片重组加固）→ Windows 硬编采集层 PR #7（DXGI Desktop Duplication + GPU NV12 零拷贝）→ 投屏音频与反控层 PR #9 → 手机虚拟摄像头与麦克风 PR #10，全部冲突均逐一干净合并；
  - **补齐权限管理、反控、虚拟摄像头预览与横竖屏稳定修复（真机 ADB E2E 全通）**：
    - 在 Android [PermissionsSubPage.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/PermissionsSubPage.kt) 补齐「相机」「麦克风（投屏伴音与虚拟麦克风）」「无障碍服务（跨屏反控）」状态与一键授权，新增 [CovalAccessibilityService.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/CovalAccessibilityService.kt) 实现跨屏点击/拖拽/滚轮/返回；
    - Windows [WinCastInputForwarder.cs](apps/windows/Coval.App/WinCastInputForwarder.cs) 改用纯 Win32 `GetCursorPos` + `ScreenToClient` + `GetClientRect` + `GetAsyncKeyState`，根治 WinAppSDK 2.7 `PublishTrimmed` 裁剪 `PointerPointProperties`/`GetCurrentPoint` 导致的 `0xc000027b` 闪退；
    - Windows [Phase3MediaUiHelper.cs](apps/windows/Coval.App/Phase3MediaUiHelper.cs) 首页改为按设备 2 列等宽行布局杜绝按钮溢出；新增 [VirtualCamPreviewWindow.cs](apps/windows/Coval.App/VirtualCamPreviewWindow.cs) 实时预览手机前置/后置摄像头并支持后台自动响应 `vcam_start`（[AndroidVirtualCamStreamer.kt](apps/android/app/src/main/kotlin/dev/coval/app/media/AndroidVirtualCamStreamer.kt) 补齐自动曝光/对焦/白平衡）；
    - Windows [DxgiCapture.h](apps/windows/Coval.ScreenEnc/DxgiCapture.h) / [DxgiCapture.cpp](apps/windows/Coval.ScreenEnc/DxgiCapture.cpp) 将 NV12 环形池从 3 槽扩至 8 槽并在 `VideoProcessorBlt` 后立即 `_context->Flush()`，随后全量清编 `Coval.ScreenEnc.dll`（`--clean-first` 解决中文 MSVC `/showIncludes` 增量构建漏编 `ScreenEnc.cpp.obj` 引发的 ABI 错位与绿屏压扁）；Android [AndroidVideoDecoderView.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/AndroidVideoDecoderView.kt) 与 [CvmdMediaTransport.kt](apps/android/app/src/main/kotlin/dev/coval/app/media/CvmdMediaTransport.kt) 修复 `feedBufferLocked` 未先 drain 输出致 5ms 超时静默丢 P 帧、`KEY_MAX_INPUT_SIZE` 截断及过期 IDR 回放断链导致的偶发花屏；
    - Android [RemoteInputOverlay.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/RemoteInputOverlay.kt) 与 [ScreenCastWindowActivity.kt](apps/android/app/src/main/kotlin/dev/coval/app/ScreenCastWindowActivity.kt) 按实际居中视频画面比例扣除上下/左右黑边偏移，实现 16:10 平板与 20:9 手机触控反控与电脑画面 1:1 点对点对齐；
    - Android [AndroidScreenCastEngine.kt](apps/android/app/src/main/kotlin/dev/coval/app/media/AndroidScreenCastEngine.kt) 监听 `onCapturedContentResize` 并按 `surface=null → resize → newSurf` 复用 `VirtualDisplay`（API 34+ 停用 `onConfigurationChanged` 双源打架），真机 E2E 实测连续 4 次横竖屏切换无断流、`CovalA11y: dispatchTap` 鼠标反控命中、前置虚拟摄像头 300+ 帧并发推流且全程 0 崩溃；
  - **全量编译与真机部署验收**：全仓 179 个受控业务源码文件均 `<= 450` 行（0 违规）；Windows 3 个 `/MT` 原生 DLL 编通、`Coval.Core.Tests` **40/40**、`PublishTrimmed` + `--ci-smoke-test` 退出码 `0` 并拉起桌面端核验存活；Android `testDebugUnitTest assembleDebug` 全绿并完成双机无线 ADB 覆盖安装拉起；
  - **分支清理与隐私脱敏**：清理已合入的 9 个旧本地分支，移除文档与占位文案中的个人设备型号、内网 IP 与本机绝对路径。
- **2026-12-26（Windows 发送端 DXGI Desktop Duplication 零拷贝硬编升级 — `feat/win-dxgi-screen-capture`）**：
  - **DXGI 零拷贝采集与 GPU 色彩转换**：新增 [DxgiCapture.h](apps/windows/Coval.ScreenEnc/DxgiCapture.h) / [DxgiCapture.cpp](apps/windows/Coval.ScreenEnc/DxgiCapture.cpp)，采用 `IDXGIOutputDuplication` 零拷贝采集桌面纹理，经 `ID3D11VideoProcessor` 在 GPU 端完成缩放与 BGRA→NV12 转换并写入 3 缓冲 NV12 环形池；通过 `IMFDXGIDeviceManager`（`MFT_MESSAGE_SET_D3D_MANAGER` + `MFCreateDXGISurfaceBuffer`）零拷贝直喂硬件 AV1/HEVC/H.264 MFT；支持 `DXGI_ERROR_ACCESS_LOST`（切分辨率/锁屏/UAC）400ms 防抖自动重建、`DXGI_ERROR_WAIT_TIMEOUT` 复用最近帧零黑屏，以及非 D3D11/软编 MFT 的 Staging NV12 回退和抽离至 [GdiFallback.h](apps/windows/Coval.ScreenEnc/GdiFallback.h) 的 GDI `BitBlt` 兜底回退；
  - **清理 PR #4/#5 遗留 C++/C# 审查项**：[ScreenEnc.cpp](apps/windows/Coval.ScreenEnc/ScreenEnc.cpp) 改用 `ScopedComInit` RAII 保证 COM 初始化/反初始化同线程配对、补齐 `ProcessInput` 返回值校验与运行时 DXGI→CPU Staging 回退、`ProcessOutput` 驱动分配样本用 `ComPtr::Attach` 托管杜绝 COM 泄漏；[WindowsScreenCastSender.cs](apps/windows/Coval.Platform.Windows/WindowsScreenCastSender.cs) 引入 `ReaderWriterLockSlim` 保护 `_encHandle` 生命周期，消除 `UpdateBitrate`/`ReconfigureResolution` 与 `coval_enc_destroy` 的原生 UAF 竞态；
  - **L1/L2 验证**：MSVC `/MT` 零警告编通 `Coval.ScreenEnc.dll`，本机实测 1080p AV1 硬编 14 帧（386ms、含关键帧）+ 原地热切换 1280×720 AV1 + 动态改码率 9 帧全通并无崩溃释放；全仓业务文件 `<= 450` 行（0 违规），`Coval.Core.Tests` 30/30、`PublishTrimmed` 零警告 + `--ci-smoke-test` 退出码 `0`。
- **2026-12-26（WAN 跨网与 BLE 发现连接稳定性集中修复 — `fix/wan-and-ble-stability`）**：
  - **跨网中继 6 项根因修复**：
    1. **Windows 跨网消息全链路接通**：[Phase2SynergyHub.cs](apps/windows/Coval.App/Phase2SynergyHub.cs) 新增 `_wanSenders`（`RegisterWanSender` / `UnregisterWanSender` / `TrySendPeerControlAsync`）并将 `HandleIncomingControlAsync` 抽象为统一发送委托，[WanAutoDialCoordinator.cs](apps/windows/Coval.App/WanAutoDialCoordinator.cs) 建连注册、断连反注册并将非心跳控制帧路由至 `Phase2SynergyHub`，剪贴板/通知/VFS/媒体信令在无 LAN 时自动走 WSS 中继；
    2. **修复 Windows WSS 0ms 空转假超时**：`ConnectWssRelayAsync` 中当接收循环提前关闭导致 `peerReadyTcs` 以 `false` 完成时立即跳出重探循环，避免 8 次无间隔空转误报 `did not reply within 12s`，同时新增按 peer 粒度的 `PeerDialLocks` 防并发互踩，并消除接收循环空 `catch` 补齐关闭状态与异常日志；
    3. **修复 LAN 自动回切死锁与后台保底重连**：[LanHubEngine.cs](apps/windows/Coval.App/LanHubEngine.cs) 新增 `HasActiveLanLink` 替代 `IsPeerConnected` 供 `TryAutoDialTrustedPeer` 判断（跨网在线时回到同 Wi-Fi 可自动切回 LAN），新增 20s `StartWanGuardLoop` 后台重连未在线受信任设备，且 `OnNetworkAddressChanged` 立即调用 `WanAutoDialCoordinator.CloseAllWanSessions()` 清理死网卡上的旧 WSS；
    4. **修复 Android WSS 60s 自杀循环与切网僵尸连接**：[WanAutoDialCoordinator.kt](apps/android/app/src/main/kotlin/dev/coval/app/network/WanAutoDialCoordinator.kt) 每 16s 随应用层 ping 同步发送 RFC 6455 WS Ping（Cloudflare DO 立即回复 Pong 刷新读超时）并记录错误日志；[WifiLinkFlusher.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/WifiLinkFlusher.kt) 在 `wifi_ip_changed` / `wifi_lost` 时立即 `closeAllRelays()`；
    5. **修复 Android WSS 分片帧与控制帧处理**：[EdgeRelayWebSocketClient.kt](apps/android/core-transport/src/main/kotlin/dev/coval/core/transport/EdgeRelayWebSocketClient.kt) 补齐 RFC 6455 分片二进制帧重组（`fin == 0` / `opcode == 0x00`，4 MiB 上限）、Pong 帧透传与 `onError` 回调。
  - **BLE 发现与连接 4 项根因修复**：
    1. **RPA 地址轮换去重**：[WindowsBleDoorbellClient.cs](apps/windows/Coval.Platform.Windows/WindowsBleDoorbellClient.cs) 匹配到可信设备前缀时统一以 `peer:<prefix>` 为链接键，防止 Android BLE 随机地址轮换导致重复连接；
    2. **失败指数退避与 GATT 缓存优先**：为 `Unreachable`、`FromIdAsync == null` 与 GATT 特征不全引入按设备 `_failStreak` 指数退避（`15s → 30s → 60s → 120s → 300s`），`AttachDeviceAsync` 优先 `BluetoothCacheMode.Cached` 失败后延迟 300ms 再 `Uncached`，且全量受信任设备均已连上时跳过 `FindAllAsync(0xC0FA)`；
    3. **过滤门铃探针防唤醒风暴**：[BleDoorbellController.kt](apps/android/app/src/main/kotlin/dev/coval/app/network/BleDoorbellController.kt) 识别 4 字节 `"CV5\x01"` hello 探针直接返回不再全量触发 WAN 轮询，真唤醒时跳过已有 LAN 链路的设备。
  - **L1 验证状态**：全仓 166 个业务源码文件 `<= 450` 行（0 违规）；Windows `Coval.Core.Tests` 30/30 通过、`PublishTrimmed` 零裁剪警告 + `--ci-smoke-test` 退出码 `0`；Android `testDebugUnitTest assembleDebug` 构建全绿（当前无线 ADB 无在线设备，待实机部署复测）。
- **2026-12-26（投屏/相册/剪贴板全链路打磨与 ADB 实测闭环）**：
  - **无共享局域网自动直连双轨（优先级 1）落地与实机验证闭环**：
    - **轨道 1A（近场无网 Wi-Fi Direct 高速直连 + BLE GATT 优化）**：Android 新增 [WifiDirectLinkManager.kt](apps/android/app/src/main/kotlin/dev/coval/app/network/WifiDirectLinkManager.kt)（移除 `activeCreds` 僵尸缓存短路，每次 `P2P!` 先清缓存并实时 `requestGroupInfo` 核验/重建 GO，5s 轮询就绪）并在 [BleDoorbellController.kt](apps/android/app/src/main/kotlin/dev/coval/app/network/BleDoorbellController.kt) 新增 GATT 特征 `0xC0FC`、广播参数调优为 `ADVERTISE_MODE_BALANCED` + `TX_POWER_MEDIUM`；Windows [WindowsBleDoorbellClient.cs](apps/windows/Coval.Platform.Windows/WindowsBleDoorbellClient.cs) 改用 `Passive` 扫描、透传 `args.BluetoothAddressType`、先建 `GattSession(MaintainConnection=true)` 再发现 `0xC0FA/0xC0FB/0xC0FC` 并增加 15s 失败冷却退避；[WindowsWifiDirectConnector.cs](apps/windows/Coval.Platform.Windows/WindowsWifiDirectConnector.cs) 为 WLAN 配置补齐 `<nonBroadcast>true</nonBroadcast>` 主动探测、4s 自动补发连接、10s 动态轮询 `192.168.49.x` DHCP 租约并记录 `netsh` 输出；[WanAutoDialCoordinator.cs](apps/windows/Coval.App/WanAutoDialCoordinator.cs) 增加 8s 回退防抖、发 Offer 后二次 BLE 唤醒及 `[WAN]` 诊断日志，[LanHubEngine.cs](apps/windows/Coval.App/LanHubEngine.cs) 在异常断连重连时自动触发回退链；
    - **轨道 1B（彻底打通跨网：Cloudflare Durable Object WSS 443 E2EE 中继 + 双端会话桥接）**：实测验证 `libjuice` 不支持 TURN TCP/TLS 且对 `turn.cloudflare.com` UDP 返回 `STUN 400` 后，果断在 `coval-edge` Worker + `SignalBoxDO` 新增 `/v1/relay/{roomId}` WebSocket Hibernation 中继（同时保留 `/v1/turn-credentials`），直接以 Cloudflare Encrypted Secrets 注入 `CF_TURN_KEY_ID`/`CF_TURN_API_TOKEN` 并通过 Cloudflare MCP 部署，本机双 mTLS 客户端实测 WSS 443 二进制转发 **172ms 端到端通过**（100% 穿透对称 NAT、Clash TUN 与 5G）；Windows [WanAutoDialCoordinator.cs](apps/windows/Coval.App/WanAutoDialCoordinator.cs)（.NET 原生 `ClientWebSocket` + `edge-client.pfx` + AES-256-GCM 帧加密，严格不切电脑 Wi-Fi）与 Android 新增 [EdgeRelayWebSocketClient.kt](apps/android/core-transport/src/main/kotlin/dev/coval/core/transport/EdgeRelayWebSocketClient.kt) + [WanAutoDialCoordinator.kt](apps/android/app/src/main/kotlin/dev/coval/app/network/WanAutoDialCoordinator.kt)（零依赖标准 `SSLSocket` RFC 6455 + 8s 后台守护自动入房与加密心跳 + 接入 `AndroidSynergyHub.registerSender`）；随后修复切网假在线与“时断时续”问题：Windows [LanHubEngine.cs](apps/windows/Coval.App/LanHubEngine.cs) 心跳/超时收紧至 `10s/32s`、LAN 拨号超时缩至 `3.5s`、WSS 新增 `18s` 加密心跳 + `55s` 静默断线自动重连、LAN 恢复自动关 WAN；Android `EdgeRelayWebSocketClient` 读超时设为 `60s` 防切网死锁、`LivePeerRegistry` & [DevicesTab.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/DevicesTab.kt) 改为动态区分「Wi-Fi / 跨网直连」并防止旧 LAN 超时误清跨网在线态；[AppLocalState.cs](apps/windows/Coval.App/AppLocalState.cs) 徽章动态区分「Wi-Fi / 跨网直连 / 蓝牙网络 / 有线网络」。
  - **换网时断时续根因修复（2026-12-26 晚）**：平板换 Wi-Fi 后「连得上电脑、连不上手机」——手机为热点感知不到平板离开，安卓↔安卓仅靠 TCP KeepAlive（约 345s）导致僵尸 LAN 链路挡住跨网中继。修复：新增 [LinkHeartbeat.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/LinkHeartbeat.kt)（安卓互联 20s 应用层心跳 + 50s 读超时）、[WifiLinkFlusher.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/WifiLinkFlusher.kt)（本机 Wi-Fi 丢失/IP 变化立即清空 LAN 链路并触发重连）；[CovalForegroundServices.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/CovalForegroundServices.kt) 增加拨号失败指数退避（15s→300s）与「安卓互联仅高 deviceId 先拨、低 ID 等 6s」防同时互拨竞态。待用户实机换网复测。
  - **投屏稳定性与画质**：Windows `Coval.ScreenEnc.dll` 与 Android `AndroidScreenCastEngine` 升级为默认自动协商 **AV1 → HEVC → H.264**（修复 AV1 `MFSampleExtension_CleanPoint` 关键帧与 `0x20` 标志）；`CvmdMediaTransport` 发送队列扩至 `64` 帧且禁止丢弃单个 P 帧（彻底根治 Wi-Fi 抖动引发的 Windows `DecodingError` 卡死）；`MediaAndBootServices` 先停旧流再启新流并校验引擎身份防旧回调误杀新流；Windows 投屏窗修复关闭按钮无反应、切分辨率不乱放大、错误横幅误残留，并改用本机 `Stopwatch` 单调时钟；Android 投屏窗取消多开与强制小窗、去黑框、强制深色主题且左侧浮窗支持滚动；双端均新增「正在向 XXX 提供屏幕画面 + 停止共享」快捷条。
  - **相册、剪贴板与图标**：Windows 相册「加载更多」原地追加保持滚动位置；双端相册卡片贴合原图比例（手机固定 2 列、大屏防溢出、时间完整显示）；Windows 剪贴板图片增加 `1.5s` 回声抑制去重；新增 `AndroidScreenshotObserver` 自动监听 `MediaStore` 截图同步至剪贴板；Windows 图标保留原版造型仅抠除 `RGB(34, 45, 41)` 深色底板并裁紧输出多尺寸透明 ICO；`LanHubEngine` 补齐异常断连 2s 自动回连。
  - **验证状态**：全仓业务源码严格 `<= 450` 行（0 违规）；Windows `Coval.Core.Tests` **30/30**、`PublishTrimmed` + `--ci-smoke-test`（退出码 `0`）并自动拉起核验存活；Android `assembleDebug` 全绿并经无线 ADB 双机覆盖安装拉起与端到端实测通过。

## Power Optimization (Background & Foreground — `perf/power-optimization-bg-fg`)

- **Shared Adaptive Policy & Unit Tests**: Added `PowerAdaptivePolicy` + deterministic unit tests on both Android (`core-session`) and Windows (`Coval.Core` + `Coval.Core.Tests`).
- **Android Background**: Screen-off `WifiLock` release (re-acquired on screen-on / active cast), pre-allocated `PARTIAL_WAKE_LOCK` skipped while interactive, `LanBeaconDiscovery` infinite kernel-blocking `soTimeout=0` when backgrounded (with instant 1-byte loopback wake), event-driven `WanAutoDialCoordinator` `guardLock.wait()` with exponential backoff, `BleDoorbellController` `ADVERTISE_MODE_LOW_POWER` + `TX_POWER_LOW` on screen-off while preserving GATT wake server, adaptive `LinkHeartbeat` (20s/45s), in-memory `AndroidTrustStore` cache, and removal of per-heartbeat `BlackBoxLogger` flash writes.
- **Android Foreground**: `AndroidScreenCastEngine` output dequeue timeout raised `5ms -> 50ms` and `KEY_I_FRAME_INTERVAL 1s -> 4s`; `MainActivity` Compose state equality guards prevent redundant recompositions.
- **Windows Background**: Event-driven `Phase3MediaUiHelper` deadman loop (0 idle wakeups/hr when no remote input guard is active), adaptive LAN UDP broadcast (`2.5s / 10s / 60s`), relaxed LAN heartbeat (`25s / 70s` watchdog), adaptive WAN guard (`20s / 60s`), `WindowsBleDoorbellClient` auto-pause watcher when all trusted peers are GATT-linked + `60s` periodic check, and `COVAL_DIAG_LOG=1` opt-in gating for diagnostic SSD writes.
- **Windows Foreground**: `MainHubWindow` skips XAML visual-tree rebuilds while hidden in system tray; `WindowsScreenCastWindow` uses cancellation-driven `_frameSignal.WaitAsync(ct)` (0 static-frame polling); `WindowsScreenCastSender` uses adaptive VFR backoff (`16ms -> 33ms -> 50ms`, instant snap-back on first changed frame).

## Virtual Camera Standalone & Back Camera Fix (PR 8 — `feat/vcam-standalone-and-backcam`)

- **Removed Virtual Microphone**: Stripped unused virtual mic capture/toggle/ingestion from `AndroidVirtualCamStreamer.kt`, `VirtualCamRequestEffect.kt`, `ScreenCastCard.kt`, `AndroidMediaSessionHub.kt`, `VirtualCamSessionController.cs`, and `Phase3MediaUiHelper.cs` while keeping screen-cast system audio playback/loopback (`FLAG_AUDIO_PCM`) intact.
- **Decoupled UI & Lifecycle**: Extracted Android Virtual Camera into dedicated [VirtualPeripheralCard.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/VirtualPeripheralCard.kt) and Windows Virtual Camera into dedicated [VirtualCamUiHelper.cs](apps/windows/Coval.App/VirtualCamUiHelper.cs); fixed `Phase3MediaUiHelper.HandleIncomingCvmdStreamAsync` so ending a screen-cast stream never closes an active virtual camera session and vice versa.
- **Explicit Consent Flow & Requester-Side Lens Switching**: Updated [spec/protocol.md](spec/protocol.md) and zero-reflection `RtcSignalPayload` (`accepted`, `error`, `useFront`) on both ends; Android `vcam_start` now always shows an explicit Material 3 consent dialog (requester device name + Allow/Deny) and sends `vcam_resp`; Windows defaults to rear camera and sends `vcam_switch_facing` from `VirtualCamPreviewWindow` / `VirtualCamUiHelper` to restart Camera2 on the requested lens without a second consent prompt.
- **Android Rear Camera Fix**: Updated [AndroidVirtualCamStreamer.kt](apps/android/app/src/main/kotlin/dev/coval/app/media/AndroidVirtualCamStreamer.kt) to select `BACKWARD_COMPATIBLE` main rear camera (`LENS_FACING_BACK`, preferring ID `"0"`), pick the closest supported `YUV_420_888` resolution from `SCALER_STREAM_CONFIGURATION_MAP` (targeting ~720p), and report `onConfigureFailed` / camera errors clearly via logging and callback.

## Virtual Camera Windows Media Foundation Source (PR 9 — `feat/vcam-windows-mf-source`)

- **Native COM Source (`Coval.VirtualCamSource.dll`)**: Added [VirtualCamMediaSource.h](apps/windows/Coval.VirtualCamSource/VirtualCamMediaSource.h), [VirtualCamRingHelpers.cpp](apps/windows/Coval.VirtualCamSource/VirtualCamRingHelpers.cpp), and upgraded [VirtualCamSource.cpp](apps/windows/Coval.VirtualCamSource/VirtualCamSource.cpp) with full pure C++20 `/MT` Media Foundation `IClassFactory`, `IMFMediaSourceEx`, and `IMFMediaStream` (NV12 1280×720@30fps, `IMFMediaEventQueue`, Session 0 shared-memory ring consumption with neutral black NV12 fallback), plus `DllRegisterServer` / `DllUnregisterServer` exported in [Coval.VirtualCamSource.def](apps/windows/Coval.VirtualCamSource/Coval.VirtualCamSource.def) and updated [CMakeLists.txt](apps/windows/native/CMakeLists.txt) (linked `mf` and `propsys`).
- **OS Registration Wrapper (`VirtualCamRegistrar.cs`)**: Added zero-reflection [VirtualCamRegistrar.cs](apps/windows/Coval.Platform.Windows/VirtualCamRegistrar.cs) probing `mfsensorgroup.dll` `MFCreateVirtualCamera` and COM CLSID registration under `HKCR\CLSID\{7D814F10-5B6A-4E81-9F1E-32A90C7A2002}` with graceful fallback to local preview + shared ring mode; wired into [VirtualCamSessionController.cs](apps/windows/Coval.App/VirtualCamSessionController.cs).

## VFS Disk LRU Cache (PR 3 — `feat/vfs-disk-lru-cache`)

- **Persistent L2 Disk Block Cache**: Added zero-reflection [VfsDiskBlockCache.cs](apps/windows/Coval.Core/Vfs/VfsDiskBlockCache.cs) (default 512 MiB bounded LRU quota under `%LOCALAPPDATA%\Coval\vfs-cache`, atomic temp-file writes, versioned by `(peerId, posixPath, fileSize, mtimeMs, blockIndex)`) and extracted [VfsSeqTracker.cs](apps/windows/Coval.Core/Vfs/VfsSeqTracker.cs).
- **CVDT Integration**: Wired `VfsDiskBlockCache` into [CvdtDataClientPool.cs](apps/windows/Coval.Capabilities/CvdtDataClientPool.cs) behind the 64 MiB L1 RAM cache (promoting L2 hits to L1, persisting network hits, and invalidating on write/truncate with monotonic path version checks).
- **Unit Tests**: Added [VfsDiskCacheTests.cs](apps/windows/Coval.Core.Tests/VfsDiskCacheTests.cs) covering versioned hit/miss, `InvalidatePath`, restart recovery, and LRU quota eviction.

## VFS Remote Change Notification & Cache Coherence (PR 4 — `feat/vfs-change-notify`)

- **Coalesced Change Tracker**: Added zero-reflection [VfsChangeTracker.cs](apps/windows/Coval.Core/Vfs/VfsChangeTracker.cs) tracking per-peer path and parent-directory mutation epochs with 150ms burst coalescing and per-subscriber exception isolation.
- **WinFsp & Android Cache Coherence**: Added `InvalidateDirectory` to [WinFspPathMapper.cs](apps/windows/Coval.Capabilities/WinFspPathMapper.cs), `NotifyRemoteChange` / `NotifyRemoteDirectoryChanged` (with subtree directory cache invalidation) to [WinFspDeviceVolume.cs](apps/windows/Coval.Capabilities/WinFspDeviceVolume.cs), and trailing-slash-safe `changedParent` reporting on successful mutations in [AndroidLocalVfsHandler.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/AndroidLocalVfsHandler.kt).
- **Unit Tests**: Added [VfsChangeNotifyTests.cs](apps/windows/Coval.Core.Tests/VfsChangeNotifyTests.cs) verifying epoch bumps, burst coalescing, concurrency monotonicity, and subscriber exception isolation.

## VFS Thumbnail Direct Head-Read Optimization (PR 5 — `feat/vfs-thumb-direct-read`)

- **Zero-Reflection EXIF Thumbnail Extractor**: Added [VfsEmbeddedThumbnailExtractor.cs](apps/windows/Coval.Core/Vfs/VfsEmbeddedThumbnailExtractor.cs) to parse JPEG APP1/EXIF IFD1 embedded thumbnails (`0x0201`/`0x0202`, little/big endian) directly from a `<= 64 KiB` light head read with TIFF lower-bound and trailing EOI (`0xFF 0xD9`) validation.
- **Android SAF Fast-Path**: Updated [CovalSafThumbnailHelper.kt](apps/android/app/src/main/kotlin/dev/coval/app/vfs/CovalSafThumbnailHelper.kt) with 64-bit `Long` offset/length overflow guards, trailing EOI validation, and automatic full-image decode fallback when an embedded thumbnail is corrupted.
- **Unit Tests**: Added [VfsThumbnailDirectReadTests.cs](apps/windows/Coval.Core.Tests/VfsThumbnailDirectReadTests.cs) and Kotlin tests verifying LE/BE EXIF extraction, overflow rejection, and truncated-thumbnail fallback.

## VFS Batch Delete & Dual-Lane QoS Gate (PR 6 — `feat/vfs-batch-delete-and-qos`)

- **Dual-Lane CVDT QoS Gate**: Added zero-reflection [VfsQosGate.cs](apps/windows/Coval.Core/Vfs/VfsQosGate.cs) reserving 2 of 6 CVDT slots for interactive traffic (`priority < 100`) while capping bulk prefetch/copy traffic (`priority >= 100`) to 4 slots; wired into [CvdtDataClientPool.cs](apps/windows/Coval.Capabilities/CvdtDataClientPool.cs).
- **Android Batch Delete**: Added `batch_delete` op (rejecting requests > 256 paths, enforcing canonical root boundary and symlink-safe deletion, and reporting per-path failures) to [AndroidLocalVfsHandler.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/AndroidLocalVfsHandler.kt).
- **Unit Tests**: Added [VfsQosAndBatchTests.cs](apps/windows/Coval.Core.Tests/VfsQosAndBatchTests.cs) verifying bulk capping, interactive slot reservation, cancellation rollback, and concurrent disposal.

## Android MD3E Palette WCAG & UI Accessibility Fixes (PR #110 — `fix/android-theme-wcag-and-a11y`)

- **MD3E Tonal Palette & WCAG 2.1 AA (`#84`)**: Updated [CovalMd3ePalette.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/theme/CovalMd3ePalette.kt) sRGB threshold to `0.04045f`, quantized `fromHsl` to exact 8-bit sRGB channels with `roundToInt` hex export, added `ensureMinContrast` / `ensureMinContrastBoth` protection across all 30 M3E `On-` foreground/background pairs (including dark-mode `inversePrimary / inverseSurface`, `onSurface / surfaceContainerHighest`, `onSurfaceVariant / surfaceContainer`, and all 12 `*Fixed*` roles), exposed `bestOnColor(bg)` for adaptive swatch icons, and replaced hardcoded tints in [SettingsTab.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/SettingsTab.kt) and [FeaturesHubSections.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/FeaturesHubSections.kt). Added [CovalMd3ePaletteTest.kt](apps/android/app/src/test/kotlin/dev/coval/app/CovalMd3ePaletteTest.kt) asserting all 30 M3E pairs across 6 built-in + 4 extreme custom seeds in light/dark modes.
- **Interaction, Accessibility, Clipboard & Permissions (`#86`)**: Expanded seed swatch touch targets to `48.dp` with `Role.RadioButton` semantics and `ON_RESUME` permission count refresh in [SettingsTab.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/SettingsTab.kt); aligned [PermissionsSubPage.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/PermissionsSubPage.kt) 8 core permission cards 1:1 with `countGrantedPermissions` while separating background/autostart guidance into an uncounted tip card; unified text & image clipboard copy via `Dispatchers.IO` offloaded `copyClipboardStateToSystem` in [FeaturesSecondaryViews.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/FeaturesSecondaryViews.kt) and [FeaturesHubSections.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/FeaturesHubSections.kt); removed low-level technical jargon in [SeedColorPicker.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/theme/SeedColorPicker.kt) and [EdgeRelaySettingsCard.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/EdgeRelaySettingsCard.kt).
