# Coval v5.0 线级身份、配对与统一会话传输规范（Protocol v5.0）

> 本文件是 Windows（`.NET 10`）与 Android（`Kotlin`）双端线级协议的唯一事实源。对应机器校验 Schema 见 [control-envelope.schema.json](./control-envelope.schema.json)、[capability-manifest.schema.json](./capability-manifest.schema.json) 与 [diagnostic-event.schema.json](./diagnostic-event.schema.json)；跨端黄金测试向量见 [test-vectors/golden-vectors.json](./test-vectors/golden-vectors.json)。

---

## 1. 密码学根身份与版本协商

### 1.1 持久化 mTLS 身份与后量子密码敏捷性（Crypto Agility）
- **基线密钥算法（2026–2030 过渡期）**：默认使用 **ECDSA P-256 (`secp256r1`, `alg = "ES256"`)** 生成长期非对称密钥对与 X.509v3 自签证书（禁用 Ed25519 以规避 Windows SChannel 兼容故障），以保证 Android `minSdk = 31` 硬件 KeyStore 与存量 Windows 兼容。
- **后量子算法预留（NIST IR 8547 路线）**：协议不得硬编码定长 64 字节签名或单一曲线假设；所有身份与签名载荷均支持可选 `alg` 字段（`ES256`、`ML-DSA-65`、`ML-DSA-87`，缺省视为 `ES256`）及变长公钥/签名承载。`deviceId = SHA-256(spki_der)` 与底层算法解耦；未来向 `ML-DSA` 迁移时通过 `identity_rotate`（旧私钥对新公钥与算法背书）实现零重配平滑轮换。
- **传输层强制 TLS 1.3 与混合密钥交换**：LAN / USB mTLS 严禁降级至 TLS 1.2；双端在平台能力允许时优先协商 TLS 1.3 后量子混合密钥交换组（如 `X25519MLKEM768`），并在脱敏诊断日志中记录实际协商协议版本与密钥交换组。
- **设备标识与公钥指纹**：
  - 取证书 `SubjectPublicKeyInfo`（DER 编码字节流 `spki_der`）计算 `fp_bytes = SHA-256(spki_der)`（32 字节原始二进制）；
  - `deviceId` 定义为 `fp_bytes` 的 **64 字符全小写十六进制字符串**（`lowercase hex`）。
- **双向校验**：所有已互信会话必须在 TLS 1.3 握手期间互验客户端与服务端证书，计算对端 `SHA-256(SPKI)` 并命中本地 `TrustStore` 且未命中 `RevocationList`。

### 1.2 首帧 `HELLO` 版本与能力协商
mTLS 握手建立后，拨号方（Initiator）与监听方（Responder）首帧必须交换 `hello` / `hello_ack` 控制包：
- 载荷包含：`protocolVersion`（当前为 `5`）、`minSupportedVersion`（当前为 `5`）、`deviceId`、`bootId`（每次进程启动生成的随机 UUID 字符串）、`connSeq`（进程内单调递增 `uint64`，从 `1` 开始）、`powerScore`（`0..100` 供电权重）及 `capabilityManifest`（其中可选 `identityAlg` 与 `supportedKeyAlgs` 声明本机当前及支持的身份签名算法，缺省为 `ES256`）。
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
   - **高熵共享配对密钥（`pairSecretHex`，32 字节小写 hex）**：
     - `salt = SHA-256(UTF8("coval-sas-secret-v5|" || hex(fp_init_32B) || "|" || hex(fp_resp_32B)))`
     - `ikm = N_init_32B || N_resp_32B`（64 字节）
     - `pairSecret = HKDF-SHA256(ikm, salt, info = UTF8("coval-pair-secret-v5"), len = 32)`
   双端各自收到本地用户点击确认**且**收到对端 `pairing_confirm { sasCode }` 后，才将信任记录与 `pairSecretHex` 写入 `TrustStore`；此前连接锁定在 `PairingPending` 门禁态，拒绝一切业务消息。WAN 中继、BLE 门铃与跨网唤醒密钥必须由已持久化的 32 字节 `pairSecret` 经 HKDF 派生，严禁回退至可公开观测的设备指纹哈希。

### 2.2 扫码配对：方向分离双向 HMAC（防反射且免核对 6 位码）
- 展码方（Host）生成 60 秒有效的一次性 32 字节密钥 `k_qr`（**绝不在网络上明文传输**），编码进二维码：`coval://pair/v5/<base64url-json>`（含 `v: 5`, `fpHost`, `kQrHex`, `ips`, `port`, `expMs`）。
- 扫码方（Scanner）建立 mTLS 并校验服务端 `fp_host` 与二维码严格一致后，双方交换各自 16 字节随机会话盐拼接为 `session_nonce_32B = nonce_scanner_16B || nonce_host_16B`，并按**发送方角色域分离**互发 32 字节 HMAC 标签：
  - **Scanner → Host**：`Tag_scanner = HMAC-SHA256(key = k_qr_32B, msg = ASCII("coval-qr-scanner-v1") || fp_scanner_32B || fp_host_32B || session_nonce_32B)`
  - **Host → Scanner**：`Tag_host = HMAC-SHA256(key = k_qr_32B, msg = ASCII("coval-qr-host-v1") || fp_scanner_32B || fp_host_32B || session_nonce_32B)`
- 双向验签通过后，Host 端一键确认即完成绑定入库。

### 2.3 对称双向吊销（`UNPAIR`）
任一端移除互信设备时：在线立即发送 `unpair { targetDeviceId, reason }`，同时将该 `deviceId` 写入本地持久化 `RevocationList` 并立即销毁本地 `TrustStore` 记录与旧 `pairSecretHex`；对端收到 `unpair` 或后续重连收到 `error { code: "ERR_AUTH_REVOKED" }` 后，立即销毁信任记录并永久终止自动重连与门铃广播。即使对端当时离线未收到 `unpair`，后续凭旧密钥发起的重连仍会被本地 `RevocationList` 直接拒绝。

### 2.4 同账号跨网快捷配对与异地重配（单步同意）
当两台设备均已独立完成 Cloudflare Access `/v1/enroll` 注册并归属同一账号的 `AccountDirectoryDO` 设备目录时，支持在非局域网环境下发起快捷配对：
- **严禁自动配对**：同账号下新注册或已取消配对的设备默认处于「未配对」状态，绝不自动建立连接或同步任何业务数据；快捷配对亦不向未授权设备传递或代签 Edge 授权。
- **单步同意（区别于局域网 6 位 SAS）**：局域网/非同账号首次配对继续强制执行 §2.1 的 6 位 SAS 核对；同账号跨网快捷配对因双端已受同一账号与公钥目录背书，接收方仅需单步确认（「同意 / 拒绝」，可选小字展示设备指纹供参考），发起方在等待期间可随时「取消」。
- **端到端协商全新 `pairSecretHex`（Worker 零知情）**：接收方点击「同意」后，双端通过 `edge-doorbell.md` §2.7 的短时信令交换临时密钥（`alg` 支持 `X25519` 并预留 `X25519MLKEM768` 混合后量子密钥交换），在端到端层经 HKDF-SHA256 派生出全新 32 字节 `pairSecretHex` 后写入 `TrustStore`；任一方拒绝或取消时双方均不入库。
- **单方取消后可异地重配**：单方「取消配对」仅解除本地设备间信任，不将设备移出账号目录；后续不在局域网时，任一端可再次发起同账号快捷配对，仅在本次显式「同意」并完成全新密钥协商后，双方才解除本地旧吊销标记并恢复互信。

---

## 3. `ISessionTransport` 帧格式与抢占数据池

### 3.1 控制帧（Control Frame）
- **LAN / USB 承载**：1 条专用 `TCP_NODELAY = true` 的 TLS 1.3 长连接，采用 **4 字节大端无符号长度前缀 + UTF-8 JSON（`ControlEnvelope`）**：
  `[0..4: payloadLen (uint32 BE, max 8 MiB)][4..4+payloadLen: UTF-8 JSON]`
- **WAN 承载**：`PeerConnection` 内名为 `ctrl` 的可靠有序 SCTP DataChannel（每条 SCTP 消息直接对应 1 个 UTF-8 JSON `ControlEnvelope`）。
- **承载范围**：`hello`/`hello_ack`、配对帧、`ping`/`pong`、能力清单、通知事件、WebRTC 信令、VFS 元数据（`vfs_list`/`vfs_stat`/`vfs_mkdir`/`vfs_rename`/`vfs_delete`）及 `<= 64 KiB` 的纯文本剪贴板。

### 3.2 `256 KiB` 优先级抢占数据分片（Data Chunk Frame）
大文件传输、`> 64 KiB` 富媒体/截图剪贴板、云盘 `FETCH_DATA` 水合与 `15 KB` 相册缩略图统一封装为 **20 字节固定大端二进制头 + 原始负载块**：

| 字节偏移 | 字段名 | 类型 | 约束与语义 |
| :--- | :--- | :--- | :--- |
| `0..4` | `streamId` | `uint32 BE` | 逻辑数据流 ID（奇数为 Initiator 发起，偶数为 Responder 发起，防冲突） |
| `4..12` | `offset` | `uint64 BE` | 该分片在逻辑流/文件中的起始字节偏移量（天然支持跨链路块级断点续传） |
| `12..14` | `priority` | `uint16 BE` | `0 = HIGH`（相册缩略图、前景水合、截图剪贴板），`100 = NORMAL`，`200 = BULK`（后台大文件） |
| `14..16` | `flags` | `uint16 BE` | 位掩码：`0x0001 = FIN`（流结束），`0x0002 = RST_CANCEL`（流取消），`0x0004 = ERR`（错误码载荷），`0x0008 = RESUME`（断点续传），`0x0010 = EOF`（文件尾） |
| `16..20` | `payloadLen` | `uint32 BE` | 紧随其后的负载字节数，硬上限 **`262144`（`256 KiB`）** |

- **抢占与退让规则**：
  1. 发送调度器在每发完一个 `256 KiB` 分片后重新按 `priority` 升序出队，`HIGH` 请求可在任意分片边界无损插队 `BULK` 流；
  2. **LAN / USB 模式**：复用 `47820` mTLS 端口建立 `1..4` 条温热二进制数据连接（空闲 60 秒自动回收），首帧采用魔数分流；
  3. **WAN 模式**：复用同一条 `PeerConnection` 内的可靠 `data` DataChannel；当该连接存在活跃音视频投屏流时，强制切换为**低水位退让模式（限制 `data.bufferedAmount <= 32768` [`32 KiB`]，且当 `SRTT > minRTT + 25ms` 时暂停发送 `BULK` 分片）**。

### 3.3 同端口 `"CVDT"` 纯二进制随机读写子协议（Zero JSON / Zero Base64）
为避免大文件随机读、100 MB ZIP 预览与 1 GB 视频拖动受控制面 JSON+Base64 队头阻塞影响，LAN/USB 数据连接复用 `47820` mTLS 端口，通过首 4 字节区分连接角色：
- **控制连接**：首 4 字节为大端 `uint32 payloadLen`（上限 `8 MiB`，最高字节恒为 `0x00`）。
- **数据连接首帧握手（Client → Server，固定 53 字节）**：
  `[Magic "CVDT"(4B: 0x43564454)][ProtoVer(1B: 0x01)][SessionId(16B)][PoolToken(32B)]`
  - `SessionId` = `SHA-256("coval-session-id-v1" || min(fpA, fpB) || max(fpA, fpB) || min(bootIdA, bootIdB) || ":" || max(bootIdA, bootIdB))[0..16]`（双端规范化字典序，角色无关，同进程内闪断重连零额外协商 RTT）；
  - `PoolToken` = `HMAC-SHA256(key = sessionKey, msg = "coval-data-pool-v1" || SessionId_16B)`，其中 `sessionKey = SHA-256("coval-session-key-v1" || min(fpA, fpB) || max(fpA, fpB) || min(bootIdA, bootIdB) || ":" || max(bootIdA, bootIdB))`。
  - **Server → Client 握手确认（4 字节）**：`[Status(1B): 0x00=OK, 0x01=ERR_AUTH, 0x02=ERR_STALE_SESSION, 0x03=ERR_VER][Reserved(3B: 0x000000)]`。
- **请求帧（Client → Server，全双工复用，统一前缀 `[Op(1B)][StreamId(4B BE)]`）**：
  - `0x01 READ_REQ`：`[Priority(2B BE)][Offset(8B BE)][Length(4B BE)][PathLen(2B BE)][PosixPath UTF-8]`（`Length <= 65536` 为轻量头块读，不触发预读放大）；
  - `0x02 CANCEL_REQ`：无后续载荷（共 5B，毫秒级中止服务端在途读流）；
  - `0x03 WRITE_REQ`：`[Flags(2B BE: 0x01=CREATE_TRUNCATE, 0x02=FLUSH)][Offset(8B BE)][DataLen(4B BE <= 262144)][PathLen(2B BE)][PosixPath UTF-8][RawBytes]`；
  - `0x04 TRUNCATE_REQ`：`[NewSize(8B BE)][PathLen(2B BE)][PosixPath UTF-8]`；
  - `0x05 FLUSH_CLOSE_REQ`：`[PathLen(2B BE)][PosixPath UTF-8]`（刷盘并释放服务端可写 FD）。
- **响应帧（Server → Client，复用 20 字节 `DataChunkHeader`）**：
  - `Flags` 位定义：`0x0001 = FIN`（本次请求结束）、`0x0002 = RST_CANCEL`、`0x0004 = ERR`（`PayloadLen=4`，携带 4B BE `CovalFsError`）、`0x0008 = RESUME`、`0x0010 = EOF`（真正触达文件尾，与 `FIN` 解耦）。
  - **边界与并发安全**：所有请求 `1 <= PathLen <= 4096`、`WRITE_REQ` `offset >= 0 && 0 <= DataLen <= 262144`、`READ_REQ` `1 <= Length <= 16 MiB`；服务端主读循环采用非阻塞并发准入（满载回 `EBUSY` 绝不阻塞 `CANCEL_REQ`）并对只读 FD 池采用引用计数防淘汰竞态。
  - **标准 `CovalFsError`（`uint32 BE`）**：`0=OK, 1=ENOENT, 2=EACCES, 3=EIO, 4=ESTALE, 5=ENOSPC, 6=EBUSY, 7=EEXIST, 8=EISDIR, 9=ENOTDIR, 10=ENOTEMPTY, 11=EINVAL, 12=ETIMEDOUT`。
  - **帧边界与句柄安全铁律**：客户端收到已取消或未知 `streamId` 的残留块必须完整读完并静默丢弃 `payloadLen`；服务端会话断开时必须立即关闭并释放所有已打开的可写 FD。

### 3.4 同端口 `"CVMD"` 纯二进制实时媒体子协议
LAN/USB 投屏、系统伴音与虚拟摄像头复用 `47820` mTLS 端口，通过首 4 字节魔数 `"CVMD"`（`0x43564D44`）与控制流/CVDT 数据流区分：
- **握手（4 字节）**：发送端在 mTLS 握手后首帧发送 ASCII `"CVMD"`；服务端校验对端 `TrustStore` 与吊销状态后进入媒体帧循环。
- **帧格式（17 字节固定大端头 + 原始媒体载荷，`payloadLen <= 4 MiB`）**：
  `[PayloadLen(4B BE)][Flags(1B)][Width(2B BE)][Height(2B BE)][CaptureMonoUs(8B BE)] + Payload`
- **标志位掩码（`Flags`）**：`0x01 = KEYFRAME_IDR`、`0x02 = CODEC_CSD`、`0x04 = VIRTUAL_MIC_PCM`、编码掩码 `0x30`（`0x00 = H.264`、`0x10 = HEVC`、`0x20 = AV1`）、`0x40 = VIRTUAL_CAM_NV12`、`0x80 = AUDIO_PCM16`（48 kHz 立体声 PCM16 系统伴音，视频解码器自动跳过）。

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

---

## 5. 屏幕共享与虚拟摄像头授权控制信令（`rtc_signal` 子类型）

屏幕共享授权与虚拟摄像头完全解耦，均通过 `ControlEnvelope { type: "rtc_signal", payload: RtcSignalPayload }` 携带显式授权控制信令。**任意平台（Windows / Android）收到入站媒体采集请求时，严禁静默开启抓屏、系统内录或相机采集**：

| `kind` | 方向 | 关键字段 | 语义与约束 |
| :--- | :--- | :--- | :--- |
| `cast_request` | 请求端 → 提供端 | `sessionId` | 请求对端共享屏幕画面与系统伴音。**提供端必须在前台弹出显式授权确认对话框**（展示请求方设备名并提供「允许共享 / 拒绝」操作，超时默认拒绝），推流期间必须在屏幕显眼位置与系统托盘/通知栏展示常驻“正在共享屏幕与声音 + 一键停止”指示器。 |
| `cast_resp` | 提供端 → 请求端 | `sessionId`, `accepted` (`bool`), `error` (`string?`) | 提供端对 `cast_request` 的显式应答：`accepted=true` 表示用户已允许并开始推流；`accepted=false` 表示拒绝、超时、请求冲突或对端不可达（如 `user_denied`、`consent_timeout`、`consent_busy`、`untrusted_peer`、`peer_offline`）。 |
| `vcam_start` | 请求端 → 提供端 | `sessionId`, `windowId` (`"back"` \| `"front"`), `useFront` (`bool?`) | 请求对端开启虚拟摄像头（视频流独立，不包含虚拟麦克风音频通道）。**提供端严禁静默自动拉起摄像头**，必须弹出显式授权确认对话框展示请求方设备名并提供「允许 / 拒绝」操作。 |
| `vcam_resp` | 提供端 → 请求端 | `sessionId`, `accepted` (`bool`), `error` (`string?`) | 提供端对 `vcam_start` 的显式应答：`accepted=true` 表示用户已允许并具备权限开始推流；`accepted=false` 表示拒绝或权限不足（如 `user_denied`、`camera_permission_denied`、`camera_unavailable`）。 |
| `vcam_switch_facing` | 请求端 → 提供端 | `sessionId`, `useFront` (`bool`), `windowId` (`"front"` \| `"back"`) | 仅在活跃虚拟摄像头会话期间由请求端发起前/后置镜头切换；提供端无须再次弹出授权框，直接清理并重启目标镜头的 Camera2 采集会话。 |
| `vcam_stop` | 任一端 → 对端 | `sessionId` | 停止虚拟摄像头推流与预览，绝不影响同设备正在进行的屏幕共享会话。 |
