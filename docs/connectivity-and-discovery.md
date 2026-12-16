# Coval 默认网络场景连接与发现专项设计（手机热点 / 家庭 Wi-Fi）

本文档针对 Coval 最核心的默认使用场景——**Windows 电脑与 Android 手机/平板连接同一手机热点或家庭 Wi-Fi**——系统性定义网络发现、多网卡筛选、QR 扫码配对、防火墙穿透与双向竞速建连的工程规范，解决当前版本中“扫码横屏”与“热点/Wi-Fi 下无法建连”的根因问题。

---

## 1. 现存问题根因诊断

经对当前代码库（`apps/windows`、`apps/android`、`crates/core-transport`、`crates/core-ffi`）的逐行审计，总结出导致默认场景无法连接的 5 类根因：

| 问题现象 | 所在模块 | 根因分析 |
| :--- | :--- | :--- |
| **扫码强制横屏** | `MainActivity.kt` / `AndroidManifest.xml` | ZXing Embedded 库默认 `CaptureActivity` 声明了 `screenOrientation="sensorLandscape"`，未覆盖为竖屏或锁定竖屏，导致手机竖屏使用时相机画面旋转 90°。 |
| **QR 码内嵌不可达 IP** | `apps/windows/src-tauri/src/net.rs` & `commands.rs` | `local_ipv4_addresses()` 枚举所有非回环私有 IPv4 后直接取 `ips.first()`。Windows 上常存在 WSL2 (`172.x`)、Hyper-V、VMware (`192.168.184.1`)、Docker、代理 TUN (`198.18.x`) 等虚拟网卡排在真实 Wi-Fi 网卡之前，导致二维码里写入了手机根本无法路由的虚拟 IP。 |
| **Windows 防火墙静默丢包** | Windows 操作系统网络配置 | 手机热点或新接入的家庭 Wi-Fi 在 Windows 中常被归类为 **Public（公用网络）**。Windows Defender 防火墙默认阻止 Public 配置下的入站 UDP 47890 (QUIC) 与 UDP 5353 (mDNS)，造成手机发起的所有连接超时。 |
| **Android NSD 并发解析失败** | `CovalForegroundService.kt` | `NsdManager.resolveService` 在 Android 上同一时刻只能执行一个解析请求，并发调用会静默触发 `FAILURE_ALREADY_ACTIVE (3)`；同时未过滤本机自注册服务、IPv6 链路本地地址及 API 34+ 弃用回调差异。 |
| **单向建连无双向回退** | `CovalNode` / `CovalForegroundService` | 当前仅由扫码方（Android）单向发起 QUIC `connect`。若 Windows 侧入站受阻而 Android 侧可被 Windows 主动连接（或通过蓝牙 RFCOMM 交换可达地址），缺乏“PC 反向主动建连”与多 IP 并行竞速（Happy Eyeballs）。 |

---

## 2. 多网卡筛选与优先级排序规范

Windows 与 Android 枚举本地接口时，必须按以下优先级过滤和排序，**严禁将虚拟网卡或 TUN 网卡作为首选地址**：

1. **硬排除列表（Exclude）**：
   - 回环地址 (`127.0.0.0/8`, `::1`)、链路本地地址 (`169.254.0.0/16`, `fe80::/10`)、未指定地址 (`0.0.0.0`)。
   - 已知虚拟/隧道网卡名称或网段特征：
     - 适配器描述/名称匹配（不区分大小写）：`vEthernet`、`WSL`、`Hyper-V`、`VMware`、`VirtualBox`、`Docker`、`Tailscale`、`ZeroTier`、`WireGuard`、`Clash`、`Mihomo`、`Sing-box`、`TAP-Windows`、`Wintun`、`Loopback`。
     - 基准保留网段：`198.18.0.0/15`（常见代理 Fake-IP / TUN 网段）、`100.64.0.0/10`（CGNAT / Overlay VPN）。
2. **优先排序（Priority）**：
   - **P0（最高）**：活跃物理无线网卡（`WLAN` / `Wi-Fi`）或以太网网卡（且存在默认网关）的 `192.168.x.x`、`172.16-31.x.x`、`10.x.x.x` IPv4 地址。
   - **P1**：手机热点典型网关网段（Android 热点 `192.168.43.x` / `192.168.x.x`，iOS/Android USB/Wi-Fi 共享 `172.20.10.x`）。
   - **P2**：其他具备有效默认路由的私有 IPv4。
3. **跨端同网段匹配**：
   - 当存在多个候选 IP 时，连接方应优先尝试与**本机当前 Wi-Fi IP 处于同一 `/24` 子网**的目标 IP。

---

## 3. QR 配对载荷升级（`QrPairingPayload` v2）

为保持向后兼容同时解决多网卡问题，QR 码 URI (`coval://pair/<base64url>`) 的 JSON 载荷扩展为：

```json
{
  "ver": 2,
  "fp": "<64-char-hex-sha3-256-fingerprint>",
  "nonce": "<64-char-hex-random-nonce>",
  "host": "192.168.1.105",
  "ips": ["192.168.1.105", "192.168.43.12"],
  "port": 47890,
  "device_name": "Windows Workstation"
}
```

- `host` 保留为过滤后的最高优先级真实局域网 IP（兼容 `ver: 1` 解析器）。
- `ips` 携带最多 **4 个** 经过过滤排序的候选可达 IPv4 地址。
- 客户端解析后，按“同子网优先 → 列表顺序”并发或错峰（50ms 间隔，Happy Eyeballs）发起 QUIC 握手，首个完成 TLS 1.3 (`X25519MLKEM768`) 握手的连接胜出并取消其余探测。

---

## 4. 手机热点与家庭 Wi-Fi 连接状态机

```mermaid
flowchart TD
    Start["Android 扫码 / 点击发现设备"] --> Parse["解析 QrPairingPayload (提取 ips[], port, fp)"]
    Parse --> Sort["按本机 Wi-Fi 子网匹配度排序候选 IP"]
    Sort --> Race["Happy Eyeballs 并行/错峰发起 PQ QUIC 握手 (超时 3s/路)"]
    Race -->|成功| SasCheck{"是否已在 TrustStore?"}
    SasCheck -->|是| Connected["自动互信完成，进入协同会话"]
    SasCheck -->|否| SasConfirm["弹出 6 位 SAS 验证码确认框"]

    Race -->|全部超时| Diagnose["自动诊断 & 容错回退"]
    Diagnose --> BtCheck{"蓝牙 RFCOMM 是否已连接?"}
    BtCheck -->|是| BtExchange["通过蓝牙交换双方最新可达 IP/端口，触发 PC 反向直连手机"]
    BtCheck -->|否| NetCheck["检查：1) 是否在同一热点/Wi-Fi  2) Windows 防火墙 UDP 47890 状态"]
    BtExchange -->|PC 反向连接成功| SasCheck
    BtExchange -->|仍失败| ActionGuide["展示可操作诊断卡片（一键复制手动 IP / 防火墙放行指引）"]
```

### 关键工程约束
1. **双向建连能力**：
   - Windows 桌面端与 Android 端均作为完整的 QUIC Server + Client 运行。
   - 若手机连 PC 失败（常见于 Windows 防火墙拦截入站），一旦双方通过 mDNS 或蓝牙 RFCOMM 获知对方 IP，Windows 端立即尝试向手机的 `ip:port` 发起出站 QUIC 连接（出站连接通常不被 Windows 防火墙拦截，且 Android 端非 root 应用监听高端口 `47890` 入站通常放行）。
2. **Windows 防火墙自检与一键放行**：
   - Windows 端启动时检测当前网络配置文件（Private vs Public）及入站防火墙规则状态。
   - 若检测到无 Coval UDP 放行规则，在 UI 顶部 `InfoBar` 提示用户，并提供“一键添加防火墙入站规则（UAC 提权一次）”或展示当前监听端口与网卡信息。
3. **Android `NsdManager` 队列化与现代 API 适配**：
   - 使用单线程串行队列处理 `resolveService`，彻底消除 `FAILURE_ALREADY_ACTIVE` 错误。
   - 过滤 `serviceName` 与本机一致的广播，避免“自己发现自己”。
   - 对 Android 14 (API 34+) 优先使用 `registerServiceInfoCallback` 监听地址动态变化，低版本回退至队列化 `resolveService`。
   - 仅提取 IPv4 地址及可路由的非链路本地地址。
4. **Android 状态单一事实源与事件推送**：
   - `CovalForegroundService` 不在 Kotlin 层另建独立连接状态机，NSD 与蓝牙 RFCOMM 发现结果统一注入 Rust 核心由 `CovalNode` 决策重连与竞速。
   - 使用 JNI 主动回调替代 `500ms` `nativePollEvents()` 定时轮询，消除状态不同步与无效唤醒。
5. **蓝牙配对状态独立性**：
   - 蓝牙 RFCOMM 仅作为无感发现与离线剪贴板备用通道；Wi-Fi/热点下的发现与连接不依赖蓝牙开启。

---

## 5. Android 竖屏扫码规范

1. **Manifest 与 Activity 声明**：
   - 在 `apps/android/app/src/main/AndroidManifest.xml` 中显式声明竖屏扫码 Activity（或自定义继承 `CaptureActivity` 的 `PortraitCaptureActivity`），设置 `android:screenOrientation="portrait"` 与 `tools:replace="android:screenOrientation"`，并支持平板自适应或锁定当前自然方向。
   - 长期演进（阶段 B）：使用 **CameraX (`PreviewView`) + ML Kit / ZXing-cpp** 将扫码器直接内嵌为 Compose 模态页（MD3E 风格），支持手电筒切换、相册选图识别二维码、捏合变焦与实时对焦框动画，彻底摆脱第三方 `CaptureActivity` 的横屏与老旧界面问题。
