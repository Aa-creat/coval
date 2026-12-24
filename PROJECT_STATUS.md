# Coval 项目状态与阶段门禁（PROJECT_STATUS.md）

> 本文件是跨会话连续性维护与阶段门禁的唯一事实源（Single Source of Truth）。

---

## 1. 项目目标与当前阶段

- **项目定位**：面向个人多设备的原生跨平台协同套件（N-to-N 拓扑：Windows 11 ↔ Android、Android ↔ Android、Windows ↔ Windows），融合无特权 Tier 1 常驻底座与按需 Tier 2 UID 2000 特权增强层。
- **架构基线**：**Coval v5.0 终极实施级冻结版**（详见 [docs/architecture.md](docs/architecture.md)）。
- **开发模式**：**本地编译迭代为主**（不强依赖云端 CI；`.github/workflows/` 与 `infra/coval-edge/` 留待后续按需引入）。
- **当前所处阶段**：**Phase 1（永不断联多端底座）— Done (Verified on Real Devices)**；**Phase 2（单一 SyncRoot 云盘与日常协同）— Active（已解锁）**。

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
| **Phase 0：契约冻结与双端骨架** | **Done (Verified Locally)** | 1. 清空旧版项目历史并以孤儿提交重开 `main`；<br/>2. Windows `.NET 10.0.405` `Coval.Core.Tests` **2/2 通过**、`Coval.App` `PublishTrimmed` 自包含发布成功且实跑 `Coval.App.exe --ci-smoke-test` 退出码 **`0`**；<br/>3. MSVC `/MT` 编通 `Coval.ShellExt.dll`（120 KB）与 `Coval.VirtualCamSource.dll`（104 KB）；<br/>4. Android `Gradle 8.11.1 + NDK 28.2 + CMake 3.22.1` 全部 4 个测试模块通过、`libcoval_rtc.so`（零 Fork `libdatachannel v0.22.4 + MbedTLS 3.6.2 + libopus 1.5.2 + -Wl,--wrap=bind + rtcSetSctpSettings`）编通、`app-debug.apk` 打包成功 |
| **Phase 1：永不断联多端底座** | **Done (Verified on Real Devices)** | mTLS（ECDSA P-256）、`Commit-then-Reveal` SAS/QR 配对、双向吊销/取消配对、三端 N-to-N 全互联（PC + 手机 + 平板）、正交去重裁决、有线 USB `5037` + UID 强校验唤醒、双 FGS、WinRT BLE GATT 客户端 + Android BLE 外设攻克 ColorOS 17 `StrictMode-1` 挂后台+锁屏 65s 零断连、10 MB 黑匣子、NSIS `Profile=Any`、可选自托管 `infra/coval-edge/`（RAM-only `WakeGateDO`/`SignalBoxDO`）及双端可选设置入口与 HTTPS 客户端全线闭环 |
| **Phase 2：单一 SyncRoot 云盘与日常协同** | **Active** | `256 KiB` 抢占文件流、Win11 单一 `%USERPROFILE%\Coval\` `cldapi.dll` SyncRoot（动态设备目录 + `FileIdentity` 4 KB 无损路径 + 8s 超时 + 2 GB LRU 脱水 + 搜索豁免）、`Coval.ShellExt.dll` `IInitializeWithItem` 缩略图、OLE 拖出屏障、多端剪贴板（大图分流 + 密码拦截）、通知内联回复与桌面 Hub |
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

### 下一步待办（Phase 1 已彻底收口，正式解锁 Phase 2）
- **Phase 1 验收归档**：
  - Windows：`Coval.Core.Tests` **12/12 通过**、`PublishTrimmed` 零裁剪告警自包含发布成功且 `Coval.App.exe --ci-smoke-test` 退出码 **`0`**；
  - Android：`:core-transport` / `:core-session` / `:core-capabilities` / `:app` 全量单测通过，`app-debug.apk` 打包成功并在手机 `PLF110` 与平板 `TB373FU` 无线 ADB 实机安装启动验收通过；
  - Edge：`infra/coval-edge/` 单元测试 **4/4 通过**（可选自托管，默认留空零外网依赖）；
  - 红线：全仓业务源码严格 `<= 450` 行 **0 违规**。
- **Phase 2 启动项**：
  1. 打通 `256 KiB` 抢占式文件数据流与目录枚举协议（双端契约 + 单测）；
  2. 落地 Windows 11 单一 `%USERPROFILE%\Coval\` `cldapi.dll` SyncRoot 与 `Coval.ShellExt.dll` `IInitializeWithItem` 缩略图；
  3. 落地多端剪贴板（含敏感内容拦截与大图分流）及通知互通。
- 注：Phase 3 接入 Windows 端真实 `datachannel.dll` 时，需核对 `Coval.Transport.WebRtc/RtcNative.cs` 的 `RtcSctpSettings` 字段顺序与 `libdatachannel v0.22.4` `rtc.h` 一致（Android 端 C++ 已实测编通）。

---

## 5. 最近会话记录

- **2026-12-24**：
  - **Phase 2 原生系统文件管理器根目录挂载（Windows `cldapi.dll` SyncRoot + Android SAF `DocumentsProvider`）+ Android 剪贴板自动推送 + 设置「权限管理」二级菜单落地**：
    - **完整根目录读写协议**：更新 [control-envelope.schema.json](spec/control-envelope.schema.json) 与 [Phase2Payloads.cs](apps/windows/Coval.Core/Protocol/Phase2Payloads.cs) 新增 `vfs_read`/`vfs_read_result`/`vfs_mutate`/`vfs_mutate_result`；Windows 暴露本机所有就绪根盘符（`/C`、`/D`…），Android 暴露 `/storage/emulated/0` 完整根目录；
    - **Windows 资源管理器原生挂载**：新增编译期零反射 `[LibraryImport]` 封装 [CldApiNative.cs](apps/windows/Coval.Capabilities/CldApiNative.cs) 与 [WindowsCloudSyncProvider.cs](apps/windows/Coval.Capabilities/WindowsCloudSyncProvider.cs)，在 `%USERPROFILE%\Coval\` 注册单一应用级 SyncRoot 并通过 HKCU Shell Namespace 挂载至资源管理器与「此电脑」同级导航栏，在线设备自动清理旧空目录并以 `FileIdentity` 占位符挂载完整根目录（`FETCH_PLACEHOLDERS` + `FETCH_DATA`）；
    - **Android 系统「文件」应用原生挂载 + 单色线性设备图标 + 剪贴板按设备防循环展示 + 通知使用权与权限管理二级菜单**：新增 [CovalDocumentsProvider.kt](apps/android/app/src/main/kotlin/dev/coval/app/vfs/CovalDocumentsProvider.kt)（单色线性图标 `ic_root_computer`/`ic_root_phone` + `MANAGE_EXTERNAL_STORAGE`）、[CovalNotificationListenerService.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/CovalNotificationListenerService.kt)（系统「通知使用权」可见）、双端剪贴板改为按设备展示当前内容（15s 换行归一化防回环），并新增 [PermissionsSubPage.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/PermissionsSubPage.kt)「设置 → 权限管理」二级菜单；
    - **双端验证全绿（132ms 实测拉取手机 25 个完整根目录项）**：用原生 `advapi32.dll` `[LibraryImport]` 替换 `Microsoft.Win32.Registry` 根治裁剪缺包 `0xc000027b` 闪退，修正 `CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS=3` 与 `CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS=4`，真机实测 `Get-ChildItem C:\Users\0\Coval\🌧️🌈🦈` 仅耗时 **`132 ms`** 即完整列出手机 `/storage/emulated/0` 全部 25 项（`CfExecute hr=0x00000000, processed=25`）；Android 端新增 [AndroidDeviceInfo.kt](apps/android/app/src/main/kotlin/dev/coval/app/security/AndroidDeviceInfo.kt) 读取系统真实设备名、新增横屏平板单色图标 [ic_root_tablet.xml](apps/android/app/src/main/res/drawable/ic_root_tablet.xml)、`CovalDocumentsProvider` 加 `FLAG_LOCAL_ONLY` 置顶侧边栏，双端剪贴板升级为全量按内容去重列表；Windows `Coval.Core.Tests` **16/16**、`PublishTrimmed` + `--ci-smoke-test` 退出码 **`0`**，Android 全模块单测 + `assembleDebug` 全绿并覆盖安装至手机与平板，全仓 `<= 450` 行 **0 违规**。
  - **`coval-edge` 安全审计全量修复 + 边缘 mTLS 双向认证与 WAF 纵深加固**：
    - 修复全部 6 项审计发现：① Worker 入口前置完成 `WakeTicket` 解封、`60s` 时间窗与 `HMAC-SHA256` 验签，未授权/非法请求 0 次触达 Durable Objects；② 全端点统一强制 `Authorization: Bearer` 鉴权，并将 `constantTimeEqualString` 升级为先 `SHA-256` 定长 32 字节再常量时间比对（消除长度侧信道）；③ `POST /v1/ticket/issue` 严格校验 `ttlSec` 为有限数字（防 `NaN`）；④ `WakeGateDO` 将 `lastWakeAtMs`（15 分钟冷却）与 `recentNonces`（60 秒防重放）持久化至 `state.storage` 并挂载到期 `deleteAll()` Alarm（跨 DO 休眠严格生效且过期零残留），且 FCM 502 失败不锁冷却；⑤ `SignalBoxDO` 读空最后一条信令时调用 `deleteAlarm()` 消除空唤醒；
    - 边缘零暴露防护：支持在个人 Cloudflare Zone 启用 **mTLS 客户端证书双向认证**（WAF Custom Rule 强制 `cf.tls_client_auth.cert_verified`，未持证请求直接边缘 403 Block，0 Worker 额度消耗）+ Zone 级 `20 req / 10s` WAF 限流；Windows（[EdgeDoorbellClient.cs](apps/windows/Coval.Core/Doorbell/EdgeDoorbellClient.cs) / [EdgeSettingsStore.cs](apps/windows/Coval.App/EdgeSettingsStore.cs)）与 Android（[EdgeDoorbellClient.kt](apps/android/core-transport/src/main/kotlin/dev/coval/core/transport/EdgeDoorbellClient.kt) / [EdgeRelaySettingsCard.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/EdgeRelaySettingsCard.kt)）均支持可选本地 `edge-client.pfx` 双向认证 + Bearer 鉴权（零硬编码证书/域名/密钥）。
  - **Phase 2（单一 SyncRoot 云盘与日常协同）首批核心能力落地（多端实时剪贴板 + 跨设备 VFS 目录浏览 + `%USERPROFILE%\Coval\` 云盘目录）**：
    - Windows：新增 [Phase2Payloads.cs](apps/windows/Coval.Core/Protocol/Phase2Payloads.cs)（`Phase2JsonContext` Source Generator 零反射 + `ClipboardGuard` 敏感私钥拦截与 POSIX 路径防穿越）、[Phase2SynergyTests.cs](apps/windows/Coval.Core.Tests/Phase2SynergyTests.cs)、[SingleSyncRootManager.cs](apps/windows/Coval.Capabilities/SingleSyncRootManager.cs)（`%USERPROFILE%\Coval\` 单一目录与动态设备虚拟目录 + 本机共享目录枚举）及 [Phase2SynergyHub.cs](apps/windows/Coval.App/Phase2SynergyHub.cs)（`Clipboard.ContentChanged` 自动双向同步防回环 + `vfs_list` 8 秒超时远端浏览 + Fluent 2「协同功能」页），接入 [LanHubEngine.cs](apps/windows/Coval.App/LanHubEngine.cs) 与 [MainHubWindow.cs](apps/windows/Coval.App/MainHubWindow.cs)；
    - Android：新增 [AndroidSynergyHub.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/AndroidSynergyHub.kt)（接收/发送 `clipboard_push` 含 `EXTRA_IS_SENSITIVE` 敏感拦截 + 响应/发起 `vfs_list` 跨设备目录浏览），接入 [UsbHandshakeRunner.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/UsbHandshakeRunner.kt) 与 [AndroidPeerServer.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/AndroidPeerServer.kt)，并将 [FeaturesTab.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/FeaturesTab.kt) 全面升级为 MD3 Expressive 真实多端剪贴板与跨设备文件浏览器；
    - 验证结论：Windows `Coval.Core.Tests` **16/16 通过**、`PublishTrimmed` + `--ci-smoke-test` 退出码 **`0`**；Android 全模块单测 + `assembleDebug` 全绿并经无线 ADB 覆盖安装至手机 `PLF110` 与平板 `TB373FU`。
  - **Phase 1（永不断联多端底座）彻底收口并正式解锁 Phase 2**：
    - 双端补齐**可选自托管远程唤醒服务**客户端与设置入口（默认留空即纯局域网/近场蓝牙零外网依赖，零硬编码私人域名/密钥）：
      - Windows：新增 [EdgeDoorbellClient.cs](apps/windows/Coval.Core/Doorbell/EdgeDoorbellClient.cs)（`System.Text.Json` Source Generator 零反射、强制 HTTPS、`HMAC-SHA256` 调用方证明）、[EdgeDoorbellClientTests.cs](apps/windows/Coval.Core.Tests/EdgeDoorbellClientTests.cs) 与 [EdgeSettingsStore.cs](apps/windows/Coval.App/EdgeSettingsStore.cs) 并接入 [AppLocalState.cs](apps/windows/Coval.App/AppLocalState.cs)「设置」页；
      - Android：新增 [EdgeDoorbellClient.kt](apps/android/core-transport/src/main/kotlin/dev/coval/core/transport/EdgeDoorbellClient.kt)、[EdgeDoorbellClientTest.kt](apps/android/core-transport/src/test/kotlin/dev/coval/core/transport/EdgeDoorbellClientTest.kt) 与 [EdgeRelaySettingsCard.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/EdgeRelaySettingsCard.kt) 并接入 [SettingsTab.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/SettingsTab.kt)；
    - 全量验收全绿：Windows `Coval.Core.Tests` **12/12** + `PublishTrimmed` + `--ci-smoke-test` 退出码 **`0`**；Android 全模块单测 + `assembleDebug` 全绿并经无线 ADB 覆盖安装启动至 `PLF110` 与 `TB373FU`；全仓业务源码 `<= 450` 行 **0 违规**。
  - **Cloudflare Workers + RAM-only Durable Objects 可选自托管边缘层（`infra/coval-edge/`）落地与安全加固（无需 VPS）**：
    - 依据 [spec/edge-doorbell.md](spec/edge-doorbell.md) 完成可由用户自行部署的 [infra/coval-edge/](infra/coval-edge/wrangler.toml)（支持一键部署至个人 Cloudflare Workers + 自定义域名，关闭 `workers.dev` 与 `previews_enabled: false`；客户端默认留空、纯局域网/BLE 零外网依赖运行，按需在设置中填写自托管地址与凭据）；
    - **安全加固**：AES-256-GCM 绑定 AAD（`coval-wake-ticket-v5`）、`/v1/ticket/issue` 强制常量时间 `Bearer` 鉴权（Fail-Closed）、请求体硬限流（`4/8/20 KiB` 防 OOM）、全响应强制安全头（`HSTS`/`CSP`/`no-store`/`nosniff`/`DENY`/`no-referrer`，零 CORS）、`WakeGateDO`（`MAX_RECENT_NONCES=1024` 防重放 + 15 分钟冷却 `429`）与 `SignalBoxDO`（`16 KiB` 读后即焚 + `30s` Alarm 自毁，零 `ctx.storage.put()`）；密钥 `K_GW_HEX` 与 `EDGE_ISSUE_TOKEN` 均通过 Cloudflare Encrypted Secrets 注入，永不写入代码或提交 Git；
    - 本地单元测试 [src/index.test.ts](infra/coval-edge/src/index.test.ts) **4/4 全部通过**。
  - **Windows WinRT BLE GATT 客户端落地，彻底攻克 ColorOS 17 `StrictMode-1` 挂后台 + 锁屏冻结（65 秒零断连实测通过！）**：
    - 新增 [WindowsBleDoorbellClient.cs](apps/windows/Coval.Platform.Windows/WindowsBleDoorbellClient.cs) 并接入 [LanHubEngine.cs](apps/windows/Coval.App/LanHubEngine.cs)：同时支持 `DeviceInformation.FindAllAsync(0xC0FA)` 已发现服务秒连与 `Active` BLE 广播扫描（匹配 8 字节 `shortTag`），通过 `GattSession.MaintainConnection = true` 与手机/平板的 `BleDoorbellController` 建立真实低功耗 BLE GATT 连接，并在已信任设备 TCP 断连时自动向 `0xC0FB` 特征写入硬件唤醒脉冲；
    - **双端对账与 65 秒挂后台 + 锁屏实测（`PLF110` + `TB373FU` + PC）**：Windows 同时与手机（`7D09D96F784A`）及平板（`7171B12F41BA`）建立 `BLE GATT connected (maintain=True)`，初始唤醒脉冲 `WriteValueAsync` 返回 `Success`，手机黑匣子精准收到 `ble_gatt_client_connected` 与 `ble_doorbell_wake_received`；随后手机按 Home 切回桌面挂后台并锁屏 65 秒，ColorOS 持续输出 `OplusHansManager: uid=10645, pkg=dev.coval.app cannot transition from R to M, importance=bt` 彻底拒绝冻结，手机（`:59722↔:47820`）与平板（`:47660↔:47820`）全程原端口 `Established` **零断连**，连续 8 轮 `15.0s` 心跳零丢失；
    - 全仓业务源码严格 `<= 450` 行；Windows `Coval.Core.Tests` 11/11、`PublishTrimmed`、`--ci-smoke-test` 退出码 `0`；Android 全模块单测 + `assembleDebug` 全绿。
- **2026-12-23**：
  - **mDNS/无线 ADB 三端（PC + 手机 `PLF110` + 平板 `TB373FU`）全互联多端配对与 65 秒息屏保活实测 + 取消配对重配 Bug 修复**：
    - **三端 N-to-N 全互联配对全线打通**：经 mDNS（`adb-HA241473-uRiRrS _adb._tcp`）接入平板 `TB373FU`（Android 16，`10.165.29.162`）并覆盖安装最新 APK，结合手机 `PLF110`（Android 17，`10.165.29.80`）与 Windows PC（`10.165.29.138`）完成全部 3 条边 TLS 1.3 mTLS + 6 位 SAS 配对（`手机↔PC` `455 548`、`手机↔平板` `894 028`、`平板↔PC` `522 150`），三端信任列表全部达到 `2/2` 且 3 条长连接均 `Established`，平板强杀重启后免 SAS 自动重连手机；
    - **修复 Windows 取消配对后同进程无法重新配对（P0）**：定位 [MainHubWindow.cs](apps/windows/Coval.App/MainHubWindow.cs) 取消配对误调 `TrustStore.Revoke()` 将设备永久加入 `_revoked` 导致重新配对在 TLS 阶段报 `0x10000418 (TLSV1_ALERT_UNKNOWN_CA)`，在 [DeviceIdentity.cs](apps/windows/Coval.Core/Security/DeviceIdentity.cs) 新增 `TrustStore.Unpair()` 保留 `Revoke()` 吊销语义并切换 UI 调用，通过 `Coval.Core.Tests` 11/11、`PublishTrimmed` 与 `--ci-smoke-test`（退出码 `0`）；
    - **65 秒三端同步切后台 + 息屏（`Dozing`）保活实测**：平板 `TB373FU` ↔ Windows PC 全程 68 秒原端口（`:35194↔:47820`）**零断连**且每 15.0s 精准回复 `pong`；手机 `PLF110` 在本次息屏期进入 ColorOS `OAppNetControlService` 冻结黑名单（`LinkForegroundService` 进程存活未杀），解冻回前台后 5 秒内自动免 SAS 恢复 PC 与平板全连接；
    - **根治 Windows 僵尸会话导致 `Expected pong` 断连死循环 + Windows 去闪烁 + 配对选择框 + 平板动态配色图标 + 手机底栏统一**：
      1. **根治 `Expected pong` 断连死循环**：定位 [PeerSessionManager.cs](apps/windows/Coval.Core/Session/PeerSessionManager.cs) `_sessions` 未清理已断开僵尸会话，导致手机重连被误判 `duplicate_close` 并触发 [UsbHandshakeRunner.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/UsbHandshakeRunner.kt) `Expected pong` 自杀（退避飙至 300s）。已新增 `RemoveSession` + `existing.Transport.IsConnected` 检查 + 首包 `ping/duplicate_close` 兼容，复测彻底消除 `Expected pong`，手机亮屏 `38 ms` 秒连 PC、`79 ms` 秒连平板；
      2. **消除 Windows 主界面闪烁 + 双端配对设备选择框**：[LanHubEngine.cs](apps/windows/Coval.App/LanHubEngine.cs) 拆分 `NearbyPeersChanged` 事件，收到局域网 UDP Beacon 不再触发 `StateChanged` 重建主页面；Windows（[MainHubWindow.cs](apps/windows/Coval.App/MainHubWindow.cs)）与 Android（[MainActivity.kt](apps/android/app/src/main/kotlin/dev/coval/app/MainActivity.kt)）的「添加设备」弹窗均升级为带圆角边框的设备选择容器；
      3. **平板动态配色应用图标 + 手机底栏统一**：[ExpressiveNavRail.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/ExpressiveNavRail.kt) 左上角替换为 `R.drawable.ic_launcher_monochrome` 跟随主题动态着色；[ExpressiveBottomBar.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/ExpressiveBottomBar.kt) 改为与平板同款的 MD3 `NavigationBar`（图标 + 文字 + 药丸高亮），已在手机 `PLF110` 与平板 `TB373FU` 截屏验收；
      4. **ColorOS 17 `StrictMode-1` 后台冻结深度定位**：实测确认即使已开 `RUN_ANY_IN_BACKGROUND: allow` 与 `deviceidle` 白名单，ColorOS 在切后台 3 秒后仍会触发 `OplusHansManager: freeze ... scene: |StrictMode-1|miniMultiWindow|LcdOff` 并由 `OAppNetControlService` 强杀 TCP socket（`Close socket: cause:App bg(IMMEDIATELY)`），后续需在 Windows 端补齐主动 BLE GATT 连接（使 ColorOS 持续判定 `importance=bt` 豁免）或结合系统「多任务锁定」。
    - **攻克 Windows 主动配对手机不弹弹窗 + 平板 MD3 大屏自适应布局 + 手机息屏 BLE 广播强制续期**：
      1. **Windows 主动发起配对手机 100% 打通（实测 `867 586` 双端一致弹窗并确认）**：定位两处根因——① [AndroidPeerServer.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/AndroidPeerServer.kt) 发回 `hello_ack` 缺失 `protocolVersion/minSupportedVersion/deviceId/bootId/connSeq/powerScore` 契约字段导致 Windows `PeerSessionManager` 抛出 `InvalidDataException`，且收到 `sas_commit` 时若本地残留旧信任记录会跳过弹窗；② [LanTlsSessionTransport.cs](apps/windows/Coval.Core/Transport/LanTlsSessionTransport.cs) `ConnectAsync` 补齐 `ClientCertificateContext` 与 `LocalCertificateSelectionCallback`。修复后 Windows 主动点击「配对」使手机秒弹 6 位安全码 `867 586`，双端一致确认入库；
      2. **平板 MD3 Expressive 大屏自适应布局（`TB373FU` 实机截屏验收）**：新增 [ExpressiveNavRail.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/ExpressiveNavRail.kt) 左侧导航栏（含顶部 `C` 标 + `+` 添加按钮 + 竖排导航项，彻底替代平板底栏）；升级 [DevicesTab.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/DevicesTab.kt) 为左右双栏宽屏仪表盘（左栏 2 列设备卡片网格 + 右栏本机状态卡片），[FeaturesTab.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/FeaturesTab.kt) 与 [SettingsTab.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/SettingsTab.kt) 居中限宽排版，手机端（`< 600dp`）保持原底栏布局不变；
      3. **手机息屏 BLE 广播强制续期**：定位 ColorOS 息屏后清空普通 `GATT Advertiser Map` 导致 `OplusHansManager` 冻结 UID `10645`（`Close socket: cause:App bg(IMMEDIATELY)`），在 [BleDoorbellController.kt](apps/android/app/src/main/kotlin/dev/coval/app/network/BleDoorbellController.kt) 设 `setTimeout(0)` 并新增 `refreshAdvertisingIfPermitted()` 于 `ACTION_SCREEN_OFF` 强制重挂 BLE 广播（同时建议 ColorOS 用户在「设置 → 前往系统后台运行设置 → 耗电管理」开启「允许完全后台行为」彻底豁免系统强杀）。
    - **修复「其他设备搜索不到手机」及全部 4 项实机暴露问题并三端复测全绿**：
      1. **Android 热点/VPN 子网定向广播 + 前台可被发现 + 稳定排序**：[LanBeaconDiscovery.kt](apps/android/app/src/main/kotlin/dev/coval/app/network/LanBeaconDiscovery.kt) 改为枚举所有物理/Wi-Fi/热点网卡（`ap*`/`wlan*`/`swlan*`/`eth*`，排除 `tun*`/`ccmni*`/`rmnet*`/`vgate*`）逐一定向发送至子网广播地址（如 `ap0` 的 `10.165.29.255`）并补发 `255.255.255.255`；[MainActivity.kt](apps/android/app/src/main/kotlin/dev/coval/app/MainActivity.kt) 在 `onResume/onPause` 维护 `appForegroundActive` 使前台停留即可被搜到；`LivePeerRegistry.snapshot()` 改为按 `deviceId` 固定排序消除列表跳动。**实测**：手机 `PLF110` 仅停留在主界面时，Windows「添加设备」弹窗 2 秒内即搜出 `PLF110 (Android 设备 · 10.165.29.80)`；
      2. **Windows 单实例互斥 + 入站 SAS 自动关闭「添加设备」弹窗**：[Program.cs](apps/windows/Coval.App/Program.cs) GUI 入口新增 `Global\CovalWindowsAppSingleInstance` 互斥锁（实测二次启动自动退出，仅保留唯一进程），[MainHubWindow.cs](apps/windows/Coval.App/MainHubWindow.cs) 弹出 SAS 前先自动 `Hide()` 已打开的「添加设备」对话框；
      3. **Android ↔ Android 双连接去重 + 重复拨号清理**：[AndroidPeerServer.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/AndroidPeerServer.kt) 与 [UsbHandshakeRunner.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/UsbHandshakeRunner.kt) 接入按 `deviceId` 字典序的正交去重裁决（大 ID 保出站、小 ID 保入站）及用户主动重拨时清理旧未信任连接，实测手机 ↔ 平板自动重连后严格收敛为唯一 1 条 `ESTAB`；
      4. **BLE 门铃防 `BLE_3` 重复启动 + 息屏续期**：[BleDoorbellController.kt](apps/android/app/src/main/kotlin/dev/coval/app/network/BleDoorbellController.kt) 增加 `isStarting` 并发保护并平滑处理 `ADVERTISE_FAILED_ALREADY_STARTED`，[CovalForegroundServices.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/CovalForegroundServices.kt) 监听 `ACTION_SCREEN_OFF` 补检续期，实测手机与平板 `BLE_3` 报错归零；
      5. **双端验收全绿**：全仓业务源码 `<= 450` 行 0 违规；Windows `Coval.Core.Tests` 11/11、`PublishTrimmed`、`--ci-smoke-test` 退出码 `0`；Android `testDebugUnitTest` + `assembleDebug` 全绿并覆盖安装至手机 `PLF110` 与平板 `TB373FU`。
  - **BLE GATT 门铃攻克 ColorOS 息屏冻结 + 全端双向配对 + Android ↔ Android 服务端 + 按需发现 + 图标修复**：
    - **攻克 ColorOS `OplusHansManager` 息屏冻结（`PLF110` 65 秒 `Dozing` 零断连实测通过）**：实装 Phase 1 [BleDoorbellController.kt](apps/android/app/src/main/kotlin/dev/coval/app/network/BleDoorbellController.kt)（低功耗 BLE GATT 外设广播 + 可写门铃特征），手机 `PLF110`（`10.165.29.80`）在开启蓝牙权限与后台运行后，连续 65 秒 `mWakefulness=Dozing` 期间于 `SM_EVENT_LCD_OFF_UNIFIED_FREEZE` 下持续获得 `OplusHansManager: cannot transition from M to F, importance=bt` 豁免，Windows 侧 TCP 全程 `Established` 且每 15.0s 精准完成 `heartbeat_pong_sent`，**零断连**；
    - **全端双向配对与「添加设备」按需发现**：Windows（[LanHubEngine.cs](apps/windows/Coval.App/LanHubEngine.cs) + [MainHubWindow.cs](apps/windows/Coval.App/MainHubWindow.cs)）新增 `DialPeerAsync` 主动发起 mTLS + SAS 配对与连接（支持 Windows ↔ Android 与 Windows ↔ Windows），双端默认主界面不再被动展示陌生设备，仅点击「添加设备」弹窗期间开启附近陌生设备搜索与广播；
    - **`Android ↔ Android` 全栈能力**：新增 [LanTlsServer.kt](apps/android/core-transport/src/main/kotlin/dev/coval/core/transport/LanTlsServer.kt) 与 [AndroidPeerServer.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/AndroidPeerServer.kt)（监听 `47820` 接收来自 PC 或另一台 Android 的入站配对与长连接），并在 `LanTlsClient.applyKernelTcpKeepAlive(285, 20, 3)` 落地内核态 TCP Keep-Alive 卸载；
    - **修复 Android 图标绿色圆环黑色椭圆**：移除 [ic_launcher_foreground.xml](apps/android/app/src/main/res/drawable/ic_launcher_foreground.xml) 交叠处多余的 `10.8dp` 深色 `#222D29` 圆角弧线，改为纯双环精准交叠；
    - **全仓红线与双端验收**：全部源码文件严格 `<= 450` 行；Windows `Coval.Core.Tests` 11/11 通过、`PublishTrimmed` + `--ci-smoke-test` 退出码 `0`；Android 全模块单测 + `assembleDebug` 全绿并覆盖安装至手机 `PLF110`。
  - **彻底修复挂后台/息屏断连与断连失联根因**：
    - 定位 Coval 挂后台/息屏断连五大根因：① Android 端用 `Thread.sleep(3000)` 发起心跳在 CPU 休眠/Doze 时冻结，PC 侧 25s 读超时直接掐断且从不主动发包唤醒手机 Wi-Fi 芯片；② Android `SSLSocket.soTimeout=10s` 过短自杀；③ 断连后 `UsbHandshakeRunner` 直接退出且息屏 Wi-Fi 丢弃 UDP 广播导致永不重连；④ Windows 端缺 OS 级 TCP Keep-Alive 与网络地址变更刷新；⑤ 缺少 `BOOT_COMPLETED` / `onTaskRemoved` / 亮屏解锁强推机制；
    - **Windows 端改造**：拆出 [LanHubEngine.cs](apps/windows/Coval.App/LanHubEngine.cs)（将 [MainHubWindow.cs](apps/windows/Coval.App/MainHubWindow.cs) 瘦身至 267 行，全仓严格 `<= 450` 行），改由始终通电的 PC 端在首轮握手后每 **15s** 主动下发 `ping`（避开 SAS 竞态并通过 WoWLAN 唤醒休眠手机）、接收读超时放宽至 **70s**，在 [LanTlsSessionTransport.cs](apps/windows/Coval.Core/Transport/LanTlsSessionTransport.cs) 启用底层 TCP Keep-Alive（`15s/5s/3`），并监听 `NetworkChange.NetworkAddressChanged` 刷新局域网 IP；
    - **Android 端改造**：[LanTlsClient.kt](apps/android/core-transport/src/main/kotlin/dev/coval/core/transport/LanTlsClient.kt) 分离握手超时与长连接读超时（`setReadTimeout(70_000)`）并加写锁；[UsbHandshakeRunner.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/UsbHandshakeRunner.kt) 彻底移除 `Thread.sleep`，改为事件驱动阻塞读循环，收到 PC `ping` 时借 5s 短时 `PARTIAL_WAKE_LOCK` 秒回 `pong` 后即刻放锁休眠，断连时回调通知重连调度并支持用户主动断开防打架；[CovalForegroundServices.kt](apps/android/app/src/main/kotlin/dev/coval/app/service/CovalForegroundServices.kt) 接入 `ReconnectStateMachine` + `AlarmManager.setAndAllowWhileIdle(ELAPSED_REALTIME_WAKEUP)` 抗 Doze 单播退避重连、动态注册 `SCREEN_ON / USER_PRESENT / POWER_CONNECTED` 强推、动态更新前台通知、`onTaskRemoved` 划卡自恢复，以及 [AndroidManifest.xml](apps/android/app/src/main/AndroidManifest.xml) `BootCompletedReceiver`；[SettingsTab.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/SettingsTab.kt) 新增「前往系统后台运行设置」直达 ColorOS/MIUI 耗电管理；
    - **双端验证全绿 + 手机 `PLF110`（`10.165.29.80`）实测定位 ColorOS Hans 墓碑根因**：Windows `Coval.Core.Tests` **11/11 通过**、`PublishTrimmed` 裁剪发布成功且 `Coval.App.exe --ci-smoke-test` 退出码 **`0`**；Android 全模块 `testDebugUnitTest` + `assembleDebug` **BUILD SUCCESSFUL**；手机 `PLF110` 实测抓到 ColorOS 系统日志 `OAppNetControlService: Close socket:[10645] cause:App bg(IMMEDIATELY)`，确认仅加 AOSP `deviceidle` 白名单无法豁免 ColorOS Hans 墓碑强杀，需配合 BLE GATT 保活与系统后台设置；同时为 `Android ↔ Android` 链路落地内核 `TCP_KEEPIDLE=285s / TCP_KEEPINTVL=20s / TCP_KEEPCNT=3` 低功耗保活策略。
  - **方案 B（鼠尾草绿共价双环）双端正式图标实装 + 真机锁屏 18 秒保活实测通过**：
    - Windows（`coval.ico` / `coval.png`）与 Android（`ic_launcher_*` + Android 13+ `<monochrome>` 主题图标）统一实装方案 B（`#222D29` + `#8ECDB0` + `#DFC89E`，`66dp` 安全区无切割）；
    - `LinkForegroundService` 新增 `WifiManager.WifiLock`（`WIFI_MODE_FULL_LOW_LATENCY`），Windows 服务端读超时调至 `25s`、Android `soTimeout` 调至 `10s` 容忍锁屏微抖动；
    - **Windows 最小窗口尺寸与窄屏自动减栏**：`AppWindow.Changed` 增加 `680×520` 最小尺寸约束，窗口宽 `< 920px` 时自动将双列切换为单列（右侧「本机状态 / 附近设备」自动移至主栏下方，防止卡片文字挤压裁切）；
    - **修复 Windows 连接切换状态闪断竞态**：将 `_connectedPeerIds` 升级为带连接代际令牌的 `_activePeerConnTokens`（旧连接退出不误删新连接在线态），并将 Android 自动重连收口至 `LinkForegroundService` 单一入口消除双拨号；
    - **真机 `PLF110` 熄屏锁屏实测（`KEYCODE_SLEEP` → `mWakefulness=Dozing`）**：连续锁屏 18 秒期间，新 IP 秒连（`143 ms`、零旧 IP 超时）后连续 5 次 3 秒心跳全部 `heartbeat_ok`（RTT `10 / 42 / 76 / 61 ms`），**零断连**。
  - **共价双环柔和 MD3 图标样图、固定底栏、Windows 防截断与 Android 后台抗杀保活**：
    - 重新设计 3 套低眩光 **MD3 Tonal 共价双环（N-to-N 互联）**图标样图（方案 A 雾霭靛蓝 / B 鼠尾草绿 / C 柔米陶土），严格收进 Android `66dp` 安全区并规划 Android 13+ `<monochrome>` 主题图标自动取色；
    - 修复 Windows `CreateMetricTile` 右侧文字截断（开启 `TextWrapping` + 精简为「Wi-Fi 直连」）；
    - 重构 [ExpressiveBottomBar.kt](apps/android/app/src/main/kotlin/dev/coval/app/ui/ExpressiveBottomBar.kt) 为固定等宽等高底栏，彻底消除切页跳动；
    - 增强 Android 长时间保活与抗杀后台：`LinkForegroundService` 独立接管后台自动重连与 DHCP 新 IP 回写、`LanTlsClient` 开启 TCP `keepAlive`、新增 `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` 权限与「设置 → 放行后台电池优化」入口，实机已加入 `deviceidle` 白名单。
  - **全状态持久化、真实长连接心跳断连检测、双端动效与 3 色图标样图**：
    - Windows 持久化窗口坐标/尺寸/边栏展开状态/上次页面/材质/明暗外观（加 `_isInitialized` 防初始 `0×0` 覆写），并增加 Fluent `EntranceThemeTransition` 页面入场动效与服务端 10s 读超时断连即时感知；
    - Android 持久化上次标签页，新增 MD3E `AnimatedContent` 切页过渡、`spring` 弹簧底栏/卡片状态动效，并升级为真实 `TLSv1.3` 长连接 3s 心跳循环；
    - **真机稳定性与性能实测（`PLF110` ↔ PC `10.7.197.132`）**：跨 Wi-Fi 换 IP 自动发现恢复、`TLSv1.3` 握手 `124 ms`、首包 RTT `4 ms`、连续 16 次心跳 0 丢包（常态 RTT `12–30 ms`）、强杀 PC 端后 **`3.0 s`** 精准触发 `link_disconnected` 实时回落 UI 状态；
    - 生成 3 套三色图标对比样图（方案 A/B/C，含 Android `66dp` 安全区无切割预览）。
  - **已配对设备开屏零点击自动连接 + Windows 外观主题联动修复**：Android 启动及局域网发现时自动免 SAS 直连已配对设备（`adb` 强杀重启实测零点击 `56 ms` 自动重连 `live_lan_reconnect_ok`）；修复 Windows 外观切换后卡片底色滞留旧主题与标题栏按钮前景色未同步的问题；
  - **双端统一纯蓝图标与 Stitch 卡片式界面精修**：统一 Windows（`coval.ico` + 侧边栏 `coval.png`）与 Android（`ic_launcher`）为纯钴蓝底色 + 白色电脑/手机叠合剪影（去除蓝紫拼色与中间亮蓝点）；Windows 边栏配置 `ExpandedModeThresholdWidth = 800` 宽屏常驻展开（非覆盖）、顶部新增应用图标品牌头，主页面改用双列仪表盘 + 3 列状态子卡片；Android 改为选中底栏仅显示放大图标（`30.dp` + 圆角方形高亮块）、未选中底栏显示文字标签，已配对设备采用饱满 MD3E 大卡片式布局，ADB 实机截屏验收通过；
  - **跨机 mTLS 证书解析根因修复与双端新图标落地**：修复 Windows 计算机名为 emoji（`😎`）时写入 X.509 `CN` 导致 Android Conscrypt 报 `OpenSSLX509CertificateFactory$ParsingException` 的真机 Bug（`DeviceIdentity.Generate` 过滤 `CN` 为安全 ASCII，界面仍保留原名）；修复 `MainHubWindow.cs` 监听循环外层 `try/catch` 导致单次握手失败关停 `47820` 监听及弹窗等待 `ping` 阻塞的问题；开启 `ExtendsContentIntoTitleBar = true` 消除顶部白条，并统一设计落地 Windows `coval.ico` 与 Android 自适应矢量启动图标（电脑 + 手机叠合互联标识）；
  - **双端持久化、连接/配对分离与 MD3E / Fluent 2 精简改造（ADB 真机实测闭环）**：
    - Windows 拆出 [AppLocalState.cs](apps/windows/Coval.App/AppLocalState.cs)（保证所有文件严格 `<= 450` 行），实现证书（`identity.pfx`）、信任列表（`trust-store.txt`）及背景材质/明暗外观（`settings.txt`）全持久化，删除冗余「添加设备」页并移除底层技术文案；
    - Android 新增 [AndroidTrustStore.kt](apps/android/app/src/main/kotlin/dev/coval/app/security/AndroidTrustStore.kt) 持久化信任设备，支持已配对设备免 SAS 直连（`live_lan_reconnect_ok`，实测 `TLSv1.3` 耗时 `60 ms`），关闭系统默认 ActionBar（`themes.xml`），顶部栏仅显示当前标签页名（`设备 / 功能 / 设置`），底栏去除文字并改为放大图标（`30.dp`）+ 圆角方形高亮块，精简全部非必要技术信息；
    - 验证结论：Windows `Coval.Core.Tests` **11/11 通过**、`PublishTrimmed` + `--ci-smoke-test` 退出码 `0`；Android `testDebugUnitTest` 全部通过并覆盖安装至 `PLF110`，`adb` 实机截屏与点击重连验证全绿。
- **2026-12-22**：
  - **Windows 原生 WinUI 3 体验与局域网物理网卡修复**：过滤 WSL/Hyper-V/虚拟网卡（修复误报 `172.18.0.1` 导致手机配对超时的问题）并增加物理子网定向广播；收窄 `NavigationView` 左栏至 `210px` 且支持折叠/展开；「设置」页改为 Windows 11 原生 **云母（Mica）/ 云母增强（Mica Alt）/ 亚克力（Desktop Acrylic）** 材质与浅深色即时切换；
  - **双端实机 GUI 交互与高分屏锐利度修复**：Windows 端新增 `app.manifest`（`PerMonitorV2` DPI 感知彻底消除模糊）并在 `MainHubWindow.cs` 接入后台实时 `LanBeaconDiscovery` + `LanTlsListener` + 真实 WinUI 3 6 位核对码 `ContentDialog` 信任入库与主题换色；Android 端 `MainActivity.kt` 启动自动开启局域网扫描、补齐「配对新设备」手动/自动 IP 核对弹窗与 `SnackbarHost` 即时按钮反馈；
  - **纯 Wi-Fi 局域网跨机 TLS 1.3 mTLS + SAS 实机打通（无 `adb reverse` 隧道）**：补齐 Android `LanBeaconScanner` / `LivePeerRegistry`（页内附近设备实时卡片 + MD3 Expressive 6 位安全码核对弹窗）与 Windows `--lan-host` 局域网广播监听，实测 Android 17 真机 `PLF110`（`10.165.29.80`）直连 Windows PC（`10.165.29.138:47820`）完成 `TLSv1.3` 双向 mTLS + `hello`/`hello_ack`（`v=5`）+ 4 步 `Commit-then-Reveal` SAS（双端逐位一致 `005306`）+ `ping`/`pong`，耗时仅 `421 ms`；
  - **双端前端设计范式定稿并落地（Stitch `coval` 项目 `9661319185002535500`）**：
    - Android 落地 **Material Design 3 Expressive** 主题与三栏架构（`CovalTheme.kt` 支持系统自动取色 Dynamic Color + 6 组自选种子色实时生成全应用明暗配色、`DevicesTab.kt` 含页内「发现附近设备」与大图文设备卡片、`FeaturesTab.kt` 协同枢纽布局、`SettingsTab.kt` 主题与通知设置），编译测试通过并已安装至 Android 17 真机 `PLF110`；
    - Windows 落地原生 **WinUI 3 / Fluent 2** 主窗（`MainHubWindow.cs` 采用 `NavigationView` + `MicaBackdrop` + 成品精简导航「我的设备 / 协同功能 / 添加设备 / 设置」+ 主题色切换），`PublishTrimmed` 裁剪发布与 `--ci-smoke-test` 冒烟通过；
  - **Windows 11（.NET 10 SChannel）↔ Android 17 真机 `PLF110`（Conscrypt + AndroidKeyStore P-256）跨机实测全线打通**：解决 SChannel↔Conscrypt 自签 mTLS 两大真机深坑（① Windows `SslStreamCertificateContext` 设 `sendTrustInHandshake: false` + Android 自定义 `X509ExtendedKeyManager` 忽略服务端 CA 列表；② `AndroidKeyStore` EC P-256 密钥显式声明 `KeyProperties.DIGEST_NONE` 以支持 BoringSSL TLS 1.3 `NONEwithECDSA` `CertificateVerify`），实测经 `adb reverse tcp:47820` 完成 `TLSv1.3` 双向 mTLS + `hello`/`hello_ack`（`v=5`）+ 4 步 `Commit-then-Reveal` SAS（双端逐位一致 `787889`）+ `ping`/`pong`，全程 `483 ms`；
  - Android 17（API 37，真机 `PLF110`）实机验证通过：修复 Android 15–17 Edge-to-Edge 安全区裁切（`enableEdgeToEdge()` + `Scaffold` + `verticalScroll`）及 `POST_NOTIFICATIONS` 运行时权限申请；实测单主进程 `dev.coval.app`、`LinkForegroundService`（`isForeground=true, types=0x10 [connectedDevice]`）、`adb reverse tcp:47820` + `UsbBootstrapProvider`（返回 `accepted=true, serviceStarted=true`，非法端口 `0` 拦截）及 `files/blackbox/coval-blackbox.current.jsonl` 单调时钟事件落盘全部通过；
  - Phase 1 推进至实机测试节点：补齐 Windows 真实 mTLS 1.3 传输（`LanTlsSessionTransport`）、`PeerSessionManager`（正交裁决 + `hello`/`hello_ack` + `unpair`）、SAS/QR 配对引擎、10 MB 脱敏黑匣子、UnifiedPush AES-GCM 门铃、ADB `5037` 唤醒客户端、UDP 信标发现与 NSIS `Profile=Any` 防火墙脚本；补齐 Android `ControlFrameCodec`/`PairingEngine`/`DoorbellCrypto`/`TrustStore`/`WeightedDialPolicy`/`BlackBoxLogger`、API 34–36 双 FGS、`UsbBootstrapProvider` 唤醒总线与 `MainActivity`。双端全量单测、Windows `PublishTrimmed --ci-smoke-test` 及 Android `app-debug.apk` 打包全部本地验证通过；
  - 封板 Coval v5.0 架构并彻底清空本地/远端旧历史，以孤儿提交 `0c1857d` 重建仓库；
  - 完成本地双端 Phase 0 全链路实测修复与编通：修复 `Program.cs` lambda 参数冲突、`Coval.ShellExt` `<winternl.h>` 依赖、`Coval.App` 第三方 ILLink 告警分级、`core-capabilities` 测试依赖、Android `FindMbedTLS.cmake`（`MbedTLS::MbedTLS`）与 `MBEDTLS_SSL_DTLS_SRTP` 用户配置头，并补齐 Gradle 8.11.1 Wrapper；Windows 单测、裁剪真启动冒烟、双 `/MT` COM DLL 及 Android 单测 + NDK `libcoval_rtc.so` + Debug APK 全部本地验证通过。
