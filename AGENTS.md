# Coval v5.0 跨 AI 架构红线与施工规范（AGENTS.md）

本文件是所有编码与审查 AI（Codex、Claude、Antigravity、Cursor 等）在本仓库工作的强制最高准则。任何代码提交在动笔前必须先核对 [PROJECT_STATUS.md](PROJECT_STATUS.md) 当前活跃阶段（Active Phase）与 [docs/architecture.md](docs/architecture.md) v5.0 冻结方案。

---

## 1. 阶段门禁与反越界铁律（Phase Gate）

1. **严禁跨阶段抢跑**：未在 [PROJECT_STATUS.md](PROJECT_STATUS.md) 标为 `Active` 的后续阶段能力，严禁提前合入业务代码、假按钮或占位模拟逻辑。
2. **契约先行（Contract-First）**：任何涉及跨端帧头、JSON 控制载荷、密码学派生或状态迁移的变更，必须先更新 `spec/` 与 [spec/test-vectors/golden-vectors.json](spec/test-vectors/golden-vectors.json)，并确保 C# 与 Kotlin 双端黄金测试向量单测同时通过。
3. **零假代码（Zero Fake/Simulated Code）**：严禁编写 `simulate_*`、`mockConnect`、伪造心跳 RTT、假盘符挂载或吞掉底层错误的空 `catch` 块。
4. **单文件行数硬上限**：所有业务源码文件（`.cs`、`.kt`、`.cpp`、`.h`、`.ts`）严格 **`<= 450` 行**；UI 层严禁直接触碰 Socket、重连定时器、加密原语或字节拼装，且用户可见文案严禁暴露 `mTLS`、`SCTP`、`TSN`、`FileIdentity`、`Durable Object` 等底层协议术语。

---

## 2. Windows 端（`.NET 10 LTS + WinUI 3 + C++ COM`）不可妥协红线

1. **`PublishTrimmed` 零反射 + 真启动冒烟双门禁**：
   - 所有 JSON 序列化 **100% 强制使用 `System.Text.Json` Source Generator（`[JsonSerializable]` `JsonSerializerContext`）**，严禁调用反射版 `JsonSerializer`；
   - WinUI 3 XAML 全面**禁用动态 `{Binding}`，100% 强制编译期 `{x:Bind}`**；
   - 托管层 COM 互操作统一采用 **`[GeneratedComInterface]` / `StrategyBasedComWrappers`**，禁用传统反射式 `[ComImport]`；
   - CI 必须执行 `dotnet publish -c Release -r win-x64 -p:TrimmerSingleWarn=false` 并**真实运行发布产物 `Coval.App.exe --ci-smoke-test`** 验证退出码为 `0`（防 `0xc000027b` 静默裁剪闪退）。
2. **WinFsp 单轨虚拟盘与纯 C++ `/MT` COM 隔离**：
   - Windows 主虚拟盘采用 **WinFsp 用户态文件系统驱动（单设备独立可选盘符 `M:`–`Z:`，由非提权 `Coval.App.exe` 进程内经 `NativeLibrary.SetDllImportResolver` 动态定位注册表 `InstallDir\bin\winfsp-x64.dll` / `winfsp-a64.dll` 并用 `[LibraryImport]` 零反射调用，严禁使用 Session 0 `WinFsp.Launcher`）**；
   - 严禁使用 `U+F000` PUA 私有区乱码文件名，POSIX 特殊字符统一采用可读清洗 + 会话级独立双向 LRU 映射表（撞名追加 4 位确定性哈希后缀 + 冷路径回源补建）；
   - WinFsp 卷强制配置 `8s` `IrpTimeout`、细粒度并发锁、系统噪声路径短路（`$RECYCLE.BIN`/`desktop.ini`/`System Volume Information`）及严格 NT 删除语义（`SetDelete` 仅打标、`Cleanup(FspCleanupDelete)` 才删远端）；原 `WindowsCloudSyncProvider.cs` 暂保留为只读冻结安全垫，待 WinFsp 真机压测稳固后统一移除；
   - `Coval.VirtualCamSource.dll` 必须为**零 CLR 纯 C++、`/MT` 静态链接 CRT**，仅部署于 `%ProgramFiles%\Coval\`，经 8 参数 `MFCreateVirtualCamera` + `IMFVirtualCamera::AddProperty` 读取 `SessionNonce` 与 `UserSID`，由 Session 0 `FrameServer` 创建显式 SDDL 的 `Global\CovalVCam_<Nonce>` 并以 `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` 连接就绪管道（严防管道模拟令牌提权）。
3. **驻留、防火墙与子进程规范**：
   - 关闭主窗必须拦截 `AppWindow.Closing` 执行 `Hide()` 并释放 D3D 显存资源，严禁裸调最后一个 `Window.Close()`；
   - 外部 `adb.exe` 仅在 `127.0.0.1:5037` 未监听时以 `CreateNoWindow = true` 执行 `start-server`，**严禁调用 `adb kill-server`**。

---

## 3. Android 端（`Kotlin + Compose + 薄 NDK`）不可妥协红线

1. **单主进程双前台服务（API 34–36 合规）**：
   - 日常仅驻留 **1 个主进程**（严禁拆分 `:webusb` 等无谓常驻子进程），内设常驻 `LinkForegroundService`（`connectedDevice`，由 `CHANGE_NETWORK_STATE` 兜底）与按需 `MediaCastForegroundService`（**运行时仅传入当前已获用户授权且激活的精确类型位掩码**）；仅 `:ime` 输入法进程按需独立。
2. **零 Fork `libcoval_rtc.so` 与线程无关绑网**：
   - CMake 静态集成上游原版 `libdatachannel + MbedTLS 4.3.0 + libopus`（零 Fork 上游源码），启用链接期 **`-Wl,--wrap=bind`** 按 `sockaddr` 查进程内 `ip -> net_handle_t` 表调 `android_setsocknetwork`，并统一通过真实 C API **`rtcSetSctpSettings`** 配置 `RTCC` 与低延迟 RTO（`80/40/1000ms`、`delayedSack=5ms`）。
3. **安全与 SELinux 边界**：
   - `UsbBootstrapProvider.call()` 首行强制校验 `Binder.getCallingUid() in {SHELL_UID(2000), ROOT_UID(0), myUid()}`，非法调用直接抛 `SecurityException`；
   - Tier 2 UID 2000 `CovalAgentMain` 与主进程严禁跨 SELinux 域直连 `LocalSocket`，控制面走 **Binder**，高吞吐编码裸流走 **主进程 `ParcelFileDescriptor.createSocketPair()`（降级 `createPipe()`）经 Binder 传递 FD**。

---

## 4. 环境、保密与连续性规范

- **Windows 终端强制使用 `pwsh`（PowerShell 7）**，严禁使用旧版 `powershell.exe` 防止 UTF-8 编码损坏。
- **严禁擅自添加开源许可证（`LICENSE`）**，严禁硬编码或提交任何私钥、Token、证书或 `.env`。
- 所有计时器（心跳、超时、退避、媒体采集戳）**强制使用单调时钟**（Windows `Environment.TickCount64` / `Stopwatch.GetTimestamp`；Android `SystemClock.elapsedRealtime()` / `elapsedRealtimeNanos()`），严禁使用墙钟时间。
- 每轮实质变更结束前必须同步更新 [PROJECT_STATUS.md](PROJECT_STATUS.md)。
