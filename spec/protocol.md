# Coval v5.0 线级身份、配对与统一会话传输规范（Protocol v5.0）

> 本文件是 Windows（`.NET 10`）与 Android（`Kotlin`）双端线级协议的唯一事实源。对应机器校验 Schema 见 [control-envelope.schema.json](./control-envelope.schema.json)、[capability-manifest.schema.json](./capability-manifest.schema.json) 与 [diagnostic-event.schema.json](./diagnostic-event.schema.json)；跨端黄金测试向量见 [test-vectors/golden-vectors.json](./test-vectors/golden-vectors.json)。

---

## 1. 密码学根身份与版本协商

### 1.1 持久化 mTLS 身份
- **密钥算法**：强制使用 **ECDSA P-256 (`secp256r1`)** 生成长期非对称密钥对与 X.509v3 自签证书（禁用 Ed25519 以规避 Windows SChannel 兼容故障）。
- **设备标识与公钥指纹**：
  - 取证书 `SubjectPublicKeyInfo`（DER 编码字节流 `spki_der`）计算 `fp_bytes = SHA-256(spki_der)`（32 字节原始二进制）；
  - `deviceId` 定义为 `fp_bytes` 的 **64 字符全小写十六进制字符串**（`lowercase hex`）。
- **双向校验**：所有已互信会话必须在 TLS 1.3 握手期间互验客户端与服务端证书，计算对端 `SHA-256(SPKI)` 并命中本地 `TrustStore` 且未命中 `RevocationList`。

### 1.2 首帧 `HELLO` 版本与能力协商
mTLS 握手建立后，拨号方（Initiator）与监听方（Responder）首帧必须交换 `hello` / `hello_ack` 控制包：
- 载荷包含：`protocolVersion`（当前为 `5`）、`minSupportedVersion`（当前为 `5`）、`deviceId`、`bootId`（每次进程启动生成的随机 UUID 字符串）、`connSeq`（进程内单调递增 `uint64`，从 `1` 开始）、`powerScore`（`0..100` 供电权重）及 `capabilityManifest`。
- **兼容判定**：`effectiveVersion = min(localMax, remoteMax)`；若 `effectiveVersion < max(localMin, remoteMin)`，立即回发 `error { code: "ERR_PROTOCOL_VERSION" }` 并断开连接。

---

## 2. 防中间人首次配对协议

### 2.1 手动 / USB 配对：`Commit-then-Reveal` 6 位 SAS
为彻底锁死 20-bit 核对码的 2ms 随机数穷举碰撞攻击（Nonce Grinding），且不依赖双端底层 TLS 栈差异化的 `ExportKeyingMaterial` 接口，所有手动/局域网发现/USB 首次配对严格执行以下 4 步：

1. **Step 1（Initiator → Responder 哈希承诺）**：
   Initiator 生成 32 字节密码学安全随机数 `N_init`，计算并发送 `commitHex`（64 字符小写 hex）：
   `Commit = SHA-256(ASCII("coval-sas-commit-v1") || fp_init_32B || fp_resp_32B || N_init_32B)`
2. **Step 2（Responder → Initiator 随机应答）**：
   Responder 缓存 `Commit` 后，生成并明文发送自己的 32 字节密码学安全随机数 `N_resp_32B`。
3. **Step 3（Initiator → Responder 揭晓）**：
   Initiator 收到 `N_resp_32B` 后，发送明文 `N_init_32B`。
4. **Step 4（验算与固定角色序 6 位码派生）**：
   Responder 重新计算 `Commit` 并使用常量时间比较核验一致（不一致立即报 `ERR_SAS_COMMIT_MISMATCH` 断连）；随后双端按**严格固定角色序（Initiator 在前、Responder 在后，严禁对指纹或随机数重排序）**计算：
   - `digest = SHA-256(ASCII("coval-sas-v1") || fp_init_32B || fp_resp_32B || N_init_32B || N_resp_32B)`
   - `u31 = BigEndianUInt32(digest[0..4]) & 0x7FFFFFFF`
   - `sasCode = Format6DigitsZeroPadded(u31 % 1000000)`
   双端各自收到本地用户点击确认**且**收到对端 `pairing_confirm { sasCode }` 前，连接锁定在 `PairingPending` 门禁态，拒绝一切业务消息。

### 2.2 扫码配对：方向分离双向 HMAC（防反射且免核对 6 位码）
- 展码方（Host）生成 60 秒有效的一次性 32 字节密钥 `k_qr`（**绝不在网络上明文传输**），编码进二维码：`coval://pair/v5/<base64url-json>`（含 `v: 5`, `fpHost`, `kQrHex`, `ips`, `port`, `expMs`）。
- 扫码方（Scanner）建立 mTLS 并校验服务端 `fp_host` 与二维码严格一致后，双方交换各自 16 字节随机会话盐拼接为 `session_nonce_32B = nonce_scanner_16B || nonce_host_16B`，并按**发送方角色域分离**互发 32 字节 HMAC 标签：
  - **Scanner → Host**：`Tag_scanner = HMAC-SHA256(key = k_qr_32B, msg = ASCII("coval-qr-scanner-v1") || fp_scanner_32B || fp_host_32B || session_nonce_32B)`
  - **Host → Scanner**：`Tag_host = HMAC-SHA256(key = k_qr_32B, msg = ASCII("coval-qr-host-v1") || fp_scanner_32B || fp_host_32B || session_nonce_32B)`
- 双向验签通过后，Host 端一键确认即完成绑定入库。

### 2.3 对称双向吊销（`UNPAIR`）
任一端移除互信设备时：在线立即发送 `unpair { targetDeviceId, reason }`，同时将该 `deviceId` 写入本地持久化 `RevocationList`；对端收到 `unpair` 或后续重连收到 `error { code: "ERR_AUTH_REVOKED" }` 后，立即销毁信任记录并永久终止自动重连与门铃广播。

---

## 3. `ISessionTransport` 帧格式与抢占数据池

### 3.1 控制帧（Control Frame）
- **LAN / USB 承载**：1 条专用 `TCP_NODELAY = true` 的 TLS 1.3 长连接，采用 **4 字节大端无符号长度前缀 + UTF-8 JSON（`ControlEnvelope`）**：
  `[0..4: payloadLen (uint32 BE, max 65536 + headerAllowance)][4..4+payloadLen: UTF-8 JSON]`
- **WAN 承载**：`PeerConnection` 内名为 `ctrl` 的可靠有序 SCTP DataChannel（每条 SCTP 消息直接对应 1 个 UTF-8 JSON `ControlEnvelope`）。
- **承载范围**：`hello`/`hello_ack`、配对帧、`ping`/`pong`、能力清单、通知事件、WebRTC 信令、VFS 元数据（`vfs_list`/`vfs_stat`/`vfs_mkdir`/`vfs_rename`/`vfs_delete`）及 `<= 64 KiB` 的纯文本剪贴板。

### 3.2 `256 KiB` 优先级抢占数据分片（Data Chunk Frame）
大文件传输、`> 64 KiB` 富媒体/截图剪贴板、云盘 `FETCH_DATA` 水合与 `15 KB` 相册缩略图统一封装为 **20 字节固定大端二进制头 + 原始负载块**：

| 字节偏移 | 字段名 | 类型 | 约束与语义 |
| :--- | :--- | :--- | :--- |
| `0..4` | `streamId` | `uint32 BE` | 逻辑数据流 ID（奇数为 Initiator 发起，偶数为 Responder 发起，防冲突） |
| `4..12` | `offset` | `uint64 BE` | 该分片在逻辑流/文件中的起始字节偏移量（天然支持跨链路块级断点续传） |
| `12..14` | `priority` | `uint16 BE` | `0 = HIGH`（相册缩略图、前景水合、截图剪贴板），`100 = NORMAL`，`200 = BULK`（后台大文件） |
| `14..16` | `flags` | `uint16 BE` | 位掩码：`0x0001 = FIN`（流结束），`0x0002 = RST_CANCEL`（流取消），`0x0004 = RESUME` |
| `16..20` | `payloadLen` | `uint32 BE` | 紧随其后的负载字节数，硬上限 **`262144`（`256 KiB`）** |

- **抢占与退让规则**：
  1. 发送调度器在每发完一个 `256 KiB` 分片后重新按 `priority` 升序出队，`HIGH` 请求可在任意分片边界无损插队 `BULK` 流；
  2. **LAN / USB 模式**：由当前会话 `Dialer` 持控制面签发的一次性 `streamTicket` 向 `Anchor` 建立 `1..4` 条启用 TLS 1.3 Session Ticket 的温热数据连接（空闲 60 秒自动回收）；
  3. **WAN 模式**：复用同一条 `PeerConnection` 内的可靠 `data` DataChannel；当该连接存在活跃音视频投屏流时，强制切换为**低水位退让模式（限制 `data.bufferedAmount <= 32768` [`32 KiB`]，且当 `SRTT > minRTT + 25ms` 时暂停发送 `BULK` 分片）**。

---

## 4. 单一 SyncRoot `FileIdentity` 无损编码规范

Windows 11 `cldapi.dll` 单一应用级 SyncRoot（`%USERPROFILE%\Coval\`）下，所有设备目录及文件占位符的 `CF_PLACEHOLDER_CREATE_INFO.FileIdentity` 统一采用以下紧凑二进制编码（总长严格 `<= 4096` 字节）：

| 字节偏移 | 字段名 | 类型 | 说明 |
| :--- | :--- | :--- | :--- |
| `0..4` | `magic` | `4B ASCII` | 固定为 `"CVFI"`（`0x43 0x56 0x46 0x49`） |
| `4..5` | `version` | `uint8` | 固定为 `1`（`0x01`） |
| `5..6` | `deviceIdLen` | `uint8` | `deviceId` UTF-8 字节长度（`1..128`） |
| `6..6+D` | `deviceId` | `UTF-8 bytes` | 目标设备唯一 `deviceId` |
| `6+D..8+D` | `posixPathLen` | `uint16 BE` | Android 原始 POSIX UTF-8 路径字节长度（`1..3950`） |
| `8+D..8+D+P` | `posixPath` | `UTF-8 bytes` | 100% 原始 Android POSIX 路径（必以 `/` 开头，原样保留 `: * ? " < > \|` 与大小写） |

- **本地可读展示名清洗（`SanitizeNtfsDisplayName`）**：仅用于生成 Windows 本地占位符展示文件名（回写/水合/缩略图一律读 `FileIdentity`），将 `< > : " / \ | ? *` 及 ASCII `0x00..0x1F` 控制字符替换为 `_`，并将末尾空格或句点 `.` 替换为 `_`（严禁映射到 `U+F000` 私有区导致资源管理器显示乱码方框）。
