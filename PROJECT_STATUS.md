# Coval 项目状态与连续性文档 (PROJECT_STATUS.md)

## 1. 项目目标与当前阶段
- **项目定位**：无特权优先（Tier 1）、后量子加密（X25519MLKEM768 + ML-DSA-65 / Ed25519）的 Android（含平板）↔ Windows 跨端协同套件。
- **当前阶段**：**设计文档重构与 Phase 1.5 稳定化准备阶段**。
  - 已完成基础闭环原型（双向 mDNS + 蓝牙 RFCOMM + QR 扫码 + 6 位 SAS 配对 + 剪贴板同步 + 文件互传 + 盘符/WebDAV 挂载 + 通知/短信/通话原型）。
  - **真机实测暴露出的阻塞性问题**：
    1. **默认场景（手机热点 / 家庭 Wi-Fi）无法建连**：Windows 多网卡/虚拟网卡（WSL/Hyper-V/VMware/TUN）污染 QR 首选 IP、Windows 防火墙拦截 Public 网络入站 UDP 47890、Android `NsdManager.resolveService` 并发冲突及无双向建连回退。
    2. **Android 扫码强制横屏**：ZXing 默认 `CaptureActivity` 锁定横屏。
    3. **跨端 UI 设计简陋**：Android/平板端未遵循 **Material Design 3 Expressive (MD3E)**；Windows 端未遵循 **WinUI 3 / Fluent Design 2**。

## 2. 设计与架构文档体系
- [`docs/architecture.md`](docs/architecture.md)：系统总体架构、3 通道传输、零内核驱动策略与跨端 UI 架构总览。
- [`docs/connectivity-and-discovery.md`](docs/connectivity-and-discovery.md)：**（新增）** 手机热点与家庭 Wi-Fi 默认场景连接专项设计（多网卡筛选、`QrPairingPayload` v2 多 IP 竞速、Windows 防火墙检测与双向建连、Android NSD 串行队列、竖屏扫码规范）。
- [`docs/ui-design-system.md`](docs/ui-design-system.md)：**（新增）** Android/平板 **MD3E** 与 Windows **WinUI 3 / Fluent 2** 完整视觉与交互规范。
- [`docs/security-pqc.md`](docs/security-pqc.md)：后量子密码套件（NIST FIPS 203/204）与威胁模型。
- [`docs/roadmap.md`](docs/roadmap.md)：分阶段路线图（含新增 **Phase 1.5** 优先级里程碑）。

## 3. 核心代码结构
- `crates/core-crypto`：混合后量子身份持久化 (`HybridIdentity::load_or_generate`)、信任库 (`TrustedDeviceStore`)、`QrPairingPayload`。
- `crates/core-transport`：PQ QUIC 节点 (`CovalNode`)、双向 mDNS (`LanDiscovery`)、TLS-exporter 6 位 SAS 校验、`VfsRequest`/`VfsResponse` RPC。
- `crates/core-vfs`：`VfsBackend` trait、`LocalRootVfs`、`LoopbackWebDavServer`、`MountOrchestrator`。
- `crates/core-ffi`：Android JNI (`android_jni.rs`)，编译为 `arm64-v8a/libcoval_ffi.so`。
- `apps/windows/src-tauri`：Tauri v2 桌面端，含 `net.rs`、`vfs_proxy.rs`、`bluetooth.rs`、`arboard`、`rfd`。
- `apps/shared-ui`：React 19 + TypeScript UI（待按 WinUI 3 / Fluent 2 重构）。
- `apps/android`：Kotlin + Compose 应用（待按 MD3E + 平板自适应 + 竖屏扫码重构）。

## 4. 下一步行动 (Next Steps — Phase 1.5)
1. **修复连接与扫码阻塞**：
   - 实现 `net.rs` 虚拟网卡过滤 + `QrPairingPayload` v2 多候选 IP + Android Happy Eyeballs 竞速建连 + Windows 双向主动回连与防火墙自检。
   - 修复 Android `PortraitCaptureActivity` 竖屏锁定与 `NsdManager` 串行解析队列。
2. **UI/UX 全面升级**：
   - Android/平板端按 `docs/ui-design-system.md` 重构为 MD3E（支持动态取色与平板双栏）。
   - Windows 桌面端按 `docs/ui-design-system.md` 重构为 WinUI 3 / Fluent 2（Mica 材质、`NavigationView`、`InfoBar`、Bento 总览）。
3. **验证与发布**：本地测试 + PR/CI 全量通过后，在真实手机热点与家庭 Wi-Fi 环境下完成端到端验收，再推进 Phase 2 虚拟摄像头与 Phase 3/4。

## 5. 最近会话记录
- **2026-12-16**：基于真机反馈全面审计代码与设计差距，完成默认场景（热点/家庭 Wi-Fi）连接专项设计（`docs/connectivity-and-discovery.md`）、MD3E & WinUI 3 跨端设计系统规范（`docs/ui-design-system.md`），并更新 `docs/architecture.md`、`docs/roadmap.md` 与 `PROJECT_STATUS.md`。
- **2026-12-15**：完成端到端最小连接闭环原型与 Android Release 签名 CI 配置。
