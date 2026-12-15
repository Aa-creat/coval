# Coval 项目状态与连续性文档 (PROJECT_STATUS.md)

## 1. 项目目标与当前阶段
- **项目定位**：无特权优先（Tier 1）、后量子加密（X25519MLKEM768 + ML-DSA-65 / Ed25519）的 Android ↔ Windows 跨端协同套件。
- **当前阶段**：**最小连接闭环已打通**（双向 mDNS + 蓝牙 RFCOMM 发现与备用通道 + QR 扫码配对 + 手动 IP:端口直连 + 6 位 SAS 首次配对确认 + 系统剪贴板同步 + 文件互传 + 盘符/WebDAV 挂载代理）。

## 2. 核心结构与约定
- `crates/core-crypto`：混合后量子身份持久化 (`HybridIdentity::load_or_generate`)、信任库 (`TrustedDeviceStore`)。
- `crates/core-transport`：PQ QUIC 节点 (`CovalNode`)、双向 mDNS (`LanDiscovery`)、TLS-exporter 6 位 SAS 校验、`VfsRequest`/`VfsResponse` RPC 关联。
- `crates/core-vfs`：`VfsBackend` trait、`LocalRootVfs`、`LoopbackWebDavServer`、`MountOrchestrator`。
- `crates/core-ffi`：Android JNI (`android_jni.rs`)，编译为 `arm64-v8a/libcoval_ffi.so` 打包进 APK。
- `apps/windows/src-tauri`：Tauri v2 桌面端，含 `net.rs`、`vfs_proxy.rs` (`SwitchableVfs`)、`bluetooth.rs` (Win32 RFCOMM)、`arboard` 系统剪贴板监听、`rfd` 文件选择器。
- `apps/shared-ui`：React 19 + TypeScript UI，含内联 QR SVG 展示、SAS 配对确认、手动 IP 直连与轮询刷新。
- `apps/android`：Kotlin + Compose，`CovalNative` JNI 桥接、`BluetoothFallbackManager`、`CovalForegroundService` (NSD 双向注册/发现 + `MulticastLock`)、ZXing 扫码配对。

## 3. 已完成与关键决策
- 决定使用 `cargo-ndk` 将 `core-ffi` 编译为 `arm64-v8a` `.so` 供 Android 端直接复用同一套后量子 QUIC 协议。
- 蓝牙采用 Classic RFCOMM (`UUID: b82ab3fc-1595-4f6a-80f0-fe094cc218f9`) 做无感 IP/端口发现与离线剪贴板备用通道，拿到 IP 后自动升级到 Wi-Fi/热点 PQ QUIC。
- QR SVG 在 Windows Rust 端直接生成，避免前端新增 npm 依赖破坏 `--frozen-lockfile`。

## 4. 当前状态与待办 (Next Steps)
- **待真机实测**：从 GitHub Actions 下载最新编译的 Android APK 与 Windows 安装包，在手机热点 + 蓝牙配对环境下验证扫码/发现/SAS 配对/剪贴板/文件互传/盘符挂载。
- **后续扩展**：Phase 2 虚拟摄像头 (`MFCreateVirtualCamera`)、Phase 3 投屏镜像与键鼠跨屏、Phase 4 USB/Shizuku Tier 2 `:shell-agent`。

## 5. 最近会话记录
- **2026-12-15**：完成端到端最小连接闭环（Rust 持久化与 SAS/VFS trait、Android JNI、Windows 蓝牙 RFCOMM + 剪贴板监听 + 文件选择 + VFS 代理、Android 双向 NSD + MulticastLock + ZXing 扫码 + 蓝牙备用、CI/CD `cargo-ndk` 集成），并配置 Android Release 签名密钥（GitHub Secrets + `apksigner verify`）。
