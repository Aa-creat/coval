# Coval v5.0 零写盘边缘唤醒与跨网即焚信令规范（Edge Doorbell & Signal）

> 本文件定义 `infra/coval-edge/` 边缘辅助层的安全边界与 API 契约。该服务在断外网或纯局域网环境下完全可省（客户端静默退化为局域网 mDNS/UDP + 近场 BLE GATT 门铃，零报错）。

---

## 1. 安全设计铁律

1. **UnifiedPush 零中转（0 SSRF）**：当目标 Android 设备配置了自托管 `UnifiedPush`（如 `ntfy`）HTTPS 端点时，**由拨号端直接向该 HTTPS URL 发起端到端加密 POST 请求**，官方 `Coval Edge` 绝不接受或代发任意外部 URL，从根源杜绝公网 SSRF 开放代理漏洞。
2. **持久目录与零落盘数据面严格分离**：
   - **数据面（RAM-only Durable Objects）**：**`WakeGateDO`**、**`SignalBoxDO`** 与同账号短时配对信令中转均保持纯内存态，不向磁盘持久化业务数据、信令密文或配对密钥，并由 Alarm 在超时或消费完成后即时清空与回收（`deleteAll()`）；
   - **账户设备目录（`DeviceRegistryDO` / `AccountDirectoryDO`，按账号 `sub` 隔离的 SQLite DO）**：仅保存极简设备元数据（`deviceId`、设备名 `label`、平台、公钥与 `alg`、状态 `active`/`revoked`、注册与最近活跃时间），**严禁存储密码、配对关系表、`pairSecretHex` 或任何业务载荷**。
3. **端到端载荷盲化**：唤醒正文与 WebRTC SDP/ICE 候选均由互信配对期派生的每对设备独立 32 字节密钥 `pairKey` 进行 **AES-256-GCM** 端到端加密，边缘节点仅见到不可解的密文 Blob。

---

## 2. 接口契约

### 2.1 `POST /v1/ticket/issue` — 签发无状态加密 `WakeTicket`
手机端更新自身 `fcmToken` 时调用，为每个已配对的 `callerDeviceId` 申请绑定凭据：
- **请求体**：`{ "fcmToken": "<token>", "targetDeviceId": "<64-hex>", "callerAuthPubHash": "<64-hex>", "ttlSec": 2592000 }`
- **网关处理**：使用网关环境变量持有的 256-bit 主密钥 `K_gw`，以 AES-256-GCM 封装 `{ fcmToken, targetDeviceId, callerAuthPubHash, expMs }` 输出不透明 `wakeTicket` 字符串返回给手机（手机再经 mTLS 安全同步给对应互信对端，**对端永不接触明文 `fcmToken`**）。

### 2.2 `POST /v1/wake` — 路由至 `WakeGateDO(SHA256(targetDeviceId))`
当用户显式发起跨房间/跨网操作且局域网与近场 BLE（5s 超时）均未响应时触发（**严禁在后台空闲重连循环中自动调用**）：
- **请求体**：
  ```json
  {
    "targetDeviceId": "<64-hex>",
    "wakeTicket": "<base64url-aead-blob>",
    "timestampMs": 1797998400000,
    "nonceHex": "<32-hex>",
    "alg": "HMAC-SHA256 | ES256 | ML-DSA-65 | ML-DSA-87 (optional, default HMAC-SHA256)",
    "callerPubKeyB64": "<base64-or-base64url-spki-public-key (required when alg != HMAC-SHA256)>",
    "callerProofHex": "<lowercase-hex>",
    "e2eeDoorbellB64": "<max-512B-aes-gcm-ciphertext>"
  }
  ```
- **`WakeGateDO` 内存态原子校验**：
  1. 用 `K_gw` 解密 `wakeTicket`，校验 `expMs > now` 且内部 `targetDeviceId` 与请求一致（单请求体上限 `24 KiB` 以兼容 `ML-DSA-87` 签名与 SPKI 公钥）；
  2. 校验 `|now - timestampMs| <= 60_000`，核查内存 `recentNonces` 集合未重放，并按 `alg`（统一使用小写十六进制编码解码 `callerProofHex`：`HMAC-SHA256` 为 64-hex 对 `coval-wake-v5|{targetDeviceId}|{timestampMs}|{nonceHex}`；`ES256` 为 128-hex 原始 `r||s`、`ML-DSA-65` 为 6618-hex、`ML-DSA-87` 为 9254-hex，均对 `coval-wake-v5|{targetDeviceId}|{timestampMs}|{nonceHex}|{alg}` 签名，且必须校验 `SHA-256(spkiBytes) == callerAuthPubHash`）验证与 `callerAuthPubHash` 匹配；
  3. **15 分钟原子冷却**：检查内存 `lastWakeAtMs`；若 `now - lastWakeAtMs < 900_000`（15 分钟），返回 HTTP `429 Too Many Requests`（保护目标手机不被 Android 14–16 系统判定滥用高优 FCM 而静默降级）；
  4. 调用 FCM HTTP v1 API 下发 `android.priority = "HIGH"` 的纯 Data Message（不含 `notification` 字段），并更新 `lastWakeAtMs = now`。

### 2.3 `POST /v1/signal/{rendezvousId}` & `GET /v1/signal/{rendezvousId}`（含 WebSocket 即时推送）— 路由至 `SignalBoxDO`
- `rendezvousId` 由互信双方按 `SHA-256("coval-rv-v5" || pairKey || timeBucket)` 派生。
- `SignalBoxDO` 暂存 `offerBlob` 与 `answerBlob`（单条上限 `16 KiB` 密文），首次写入时注册 **`30 秒` Durable Object Alarm**；双方取走信令或满 30 秒 Alarm 触发时，立即清空存储自毁（`deleteAll()`）。
- **WebSocket 信令即时推送（零轮询）**：客户端可携带 `Upgrade: websocket` 发起 `GET /v1/signal/{rendezvousId}?role=offer|answer` 订阅目标角色信令。若目标信令已存在，服务端立即通过 WebSocket 推送 `{"role","blob"}`、删除密文并以 `1000 (signal_delivered)` 关闭；否则挂起等待，待对端 `POST /v1/signal/{rendezvousId}` 写入同角色信令时直接实时推送并返回 `200 {"status":"pushed","role"}`（若推送失败则自动回退暂存，30 秒超时则以 `1001 (signal_timeout)` 关闭并回收）。同时保持传统 HTTP `GET` 轮询 100% 向下兼容。

### 2.4 `GET /health`、`GET/POST /v1/turn-credentials` 与 `GET /v1/relay/{roomId}`（WSS 443 中继）
- **`GET /health`**：需携带 `Authorization: Bearer <EDGE_ISSUE_TOKEN>`，返回 `200 OK` JSON 健康状态（无持久化读取）。
- **`GET/POST /v1/turn-credentials`**：需 Bearer 鉴权，向 Cloudflare Calls TURN API 申请短期 STUN/TURN 凭据（未配置 `CF_TURN_KEY_ID` / `CF_TURN_API_TOKEN` 时返回 `503`），格式化输出 `iceUrls` 与 `ttlSec`。
- **`GET /v1/relay/{roomId}`**：需 Bearer 鉴权且必须携带 `Upgrade: websocket`（否则返回 `426`），`roomId` 须为 64 位小写 hex（否则返回 `400`）；路由至 `SignalBoxDO("relay:" + roomId)` 使用 WebSocket Hibernation 在对端之间透明转发端到端加密二进制帧（单帧上限 `4 MiB`，单房间连接数受限）。

### 2.5 `POST /v1/enroll` — Cloudflare Access 设备独立注册与算法敏捷性（规划/过渡）
- 仅 `/v1/enroll` 路径受 **Cloudflare Access**（邮箱验证码 / GitHub 一次性浏览器登录）保护；后台 `/v1/relay/{roomId}`、`/v1/signal`、`/v1/wake` 不挂交互式浏览器登录，改为校验设备绑定凭证。
- 每台设备须各自独立完成一次登录注册（**严禁**通过局域网配对向未授权设备传递或代签 Edge 授权），请求体须包含持有证明（PoP）字段：
  ```json
  {
    "deviceId": "<64-lowercase-hex-sha256-of-spki>",
    "alg": "ES256 | ML-DSA-65 | ML-DSA-87 (default ES256)",
    "devicePubKeyB64": "<base64url-spki-public-key>",
    "timestampMs": 1797998400000,
    "nonceHex": "<32-lowercase-hex>",
    "popSignatureB64Url": "<base64url-signature-over-enroll-transcript>"
  }
  ```
- **PoP 签名原文与服务端校验**：
  - 签名原文（UTF-8）：`coval-enroll-v5|{deviceId}|{alg}|{timestampMs}|{nonceHex}|{sha256Hex(spkiBytes)}`；
  - 服务端按 `alg` 使用 `devicePubKeyB64` 解码后的 SPKI 公钥验证 `popSignatureB64Url`（不假设固定 64 字节签名长度），并核对 `deviceId == sha256Hex(spkiBytes)`、`|now - timestampMs| <= 60_000` 及 `nonceHex` 未重放；
  - **后量子 FIPS 204（ML-DSA-65 / ML-DSA-87）RFC 9881 SPKI 规范**：`DeviceRegistryDO` 生产默认内置 FIPS 204 验签器（`pqc-ml-dsa.ts`），严格校验无参数 DER `AlgorithmIdentifier` 与零未用位 `BIT STRING`：`ML-DSA-65`（OID `2.16.840.1.101.3.4.3.18`，SPKI 1974 字节、原始公钥 1952 字节、签名 3309 字节）与 `ML-DSA-87`（OID `2.16.840.1.101.3.4.3.19`，SPKI 2614 字节、原始公钥 2592 字节、签名 4627 字节），与 Windows `.NET 10 MLDsa` 及 Android JCA 逐字节对齐；
  - **错误码语义**：`401`（缺少或无效 Cloudflare Access JWT）、`400`（请求体畸形、字段缺失或不支持的 `alg`）、`403`（PoP 验签失败或 `deviceId` 与公钥指纹不匹配）、`409`（`nonceHex` 重放或时间戳超窗）。
- 校验通过后由 Edge 签发可按 `deviceId` 独立吊销的 `DeviceEdgeCert`（含 `alg`、变长公钥与签发方签名）。

### 2.6 `GET /v1/devices` 与 `POST /v1/devices/revoke` — 同账号永久设备目录（#173）
- **访问控制**：均须通过同账号已注册且未吊销设备的 `coval-edge-req-v1` PoP 鉴权（或同账号 Cloudflare Access JWT），严格按账号 `sub` 隔离，禁止跨账号枚举或吊销。
- **`GET /v1/devices`**：返回当前账号下的设备目录列表（`deviceId`、`label`、`platform`、`alg`、`devicePubKeyB64`、`status`、`enrolledAtMs`、`lastSeenAtMs`），供客户端「远程连接与账号」设置页与「同账号设备」分组展示。
- **`POST /v1/devices/revoke`**：按 `deviceId` 将设备标记为 `revoked`（用于「退出此设备」或设备丢失时「从此账号移除」）；被吊销设备后续所有 PoP 请求立即返回 `401`，不影响同账号其他设备。

### 2.7 同账号跨网快捷配对信令（`/v1/pair/*`，RAM-only，#173）
- **安全前提**：账户绑定绝不等于自动配对；同账号新设备或已取消配对设备默认均为「未配对」态，必须由用户显式发起并经对端单步同意后方可协商新密钥；Worker 全程不接触明文 `pairSecretHex`。
- **端点与生命周期（最长 TTL `180 秒`）**：
  - `POST /v1/pair/request`：发起方（已通过 `coval-edge-req-v1` PoP 鉴权）向同账号 `targetDeviceId` 提交短时配对请求，携带 `requestId`、`callerEphemeralPubKeyB64` 与密钥协商算法 `alg`（`X25519` 或 `X25519MLKEM768`，预留 #133 PQC 敏捷性）；
  - `GET /v1/pair/pending`：目标设备拉取当前账号下指向自己的待处理请求（仅返回同 `sub` 且 `targetDeviceId == caller` 的未过期请求）；
  - `POST /v1/pair/accept`：仅目标设备可调用，携带 `responderEphemeralPubKeyB64`、确认 `alg` 及可选 `kemCiphertextB64`（当 `alg` 为 `X25519MLKEM768` 等混合 KEM 时携带封装密文供发起方解封装）将状态推进为 `accepted`，并立即擦除服务端缓存的发起方临时公钥；
  - `GET /v1/pair/status?requestId=<id>`：仅同 `sub` 且 `callerDeviceId == caller`（或目标设备查询状态）可调用，返回当前状态（`pending` / `accepted` / `rejected` / `cancelled`，超时或不存在返回 `404`）及 `accepted` 时的响应方临时公钥与可选 `kemCiphertextB64`；发起方读取一次 `accepted` 或 `rejected` 后，服务端立即从内存删除该记录及全部临时密钥材料（读取即焚）；
  - `POST /v1/pair/reject` 与 `POST /v1/pair/cancel`：目标设备可随时拒绝、发起方可随时取消；触发后立即销毁临时公钥，双方均不得写入本地 `TrustStore`；
  - **超时自毁**：满 180 秒未完成或全部会话结束时由 Alarm 清空内存并调用 `deleteAll()`。

### 2.8 `POST /v1/devices/rotate` — 零中断双签名设备密钥轮换（#133 / #116）
- **定位**：支持已注册设备在不重新执行 Cloudflare Access 浏览器登录的前提下，原子轮换设备身份公钥（如 `ES256 → ES256` 定期轮换或 `ES256 → ML-DSA-65/87` 后量子平滑迁移），且不增加账号下活跃设备配额计数。
- **鉴权门禁**：**严格要求**携带当前（旧）设备密钥的 `coval-edge-req-v1` PoP 请求头（不接受仅 Bearer Token，缺少 PoP 头返回 `401 device_pop_required`），Worker 校验通过后剥离外部头并以受信任内部头转发至 `DeviceRegistryDO(/internal/devices/rotate)`。
- **请求体（双持有证明 Dual-PoP）**：
  ```json
  {
    "oldDeviceId": "<64-lowercase-hex-matching-authenticated-device>",
    "newDeviceId": "<64-lowercase-hex-sha256-of-new-spki>",
    "newAlg": "ES256 | ML-DSA-65 | ML-DSA-87",
    "newDevicePubKeyB64": "<standard-base64-new-spki>",
    "timestampMs": 1797998400000,
    "nonceHex": "<32-lowercase-hex>",
    "oldPopSignatureB64Url": "<base64url-signature-by-old-key>",
    "newPopSignatureB64Url": "<base64url-signature-by-new-key>",
    "label": "optional updated label (default preserves old label)",
    "reason": "optional revoke reason for old key (default key_rotated)"
  }
  ```
- **双签名原文（UTF-8）**：`coval-device-rotate-v1|{oldDeviceId}|{newDeviceId}|{newAlg}|{timestampMs}|{nonceHex}|{newDeviceId}`。
- **原子状态迁移与失败语义**：
  1. 校验 `oldDeviceId == 已鉴权设备`、`oldDeviceId != newDeviceId`、`newDeviceId == sha256Hex(newSpkiBytes)`、`|now - timestampMs| <= 60_000` 及 `newDeviceId` 未被占用；
  2. 分别使用旧公钥与新公钥验证 `oldPopSignatureB64Url` 与 `newPopSignatureB64Url`（支持 `ES256` 原生 WebCrypto 及 `ML-DSA-65`/`ML-DSA-87` 生产默认 FIPS 204 验签器，测试可注入覆盖或显式 `null` 禁用）；
  3. 在单次 `enqueueMutation` 事务中将旧设备标记为 `revoked`（保留审计记录且永不复活）并写入新设备记录（继承原 `subject` 与默认 `label`）；持久化失败时内存态完整回滚并返回 `500 storage_persist_failed`；成功后旧密钥立即失效（后续 PoP 请求返回 `403 device_revoked`），新密钥立即可用于全部 Edge 端点。

### 2.9 浏览器一键登录 PKCE 回调注册（`GET /v1/auth/enroll/start` & `POST /v1/auth/enroll/complete`，#116）
- **定位**：实现 Windows 与 Android 全程免粘贴令牌的 Cloudflare Access 浏览器登录注册闭环。
- **`GET /v1/auth/enroll/start`**（由 Cloudflare Access 保护）：
  - 查询参数：`response_type=code`、`redirect_uri`（严格白名单：`http://127.0.0.1:<port>/cb` 或 `coval://edge-enroll`，禁止外域、路径穿越、查询串与片段）、`state`、`code_challenge`（43–128 位 Base64Url）、`code_challenge_method=S256`、可选 `device_id`（64 位十六进制）。
  - 鉴权：优先读取 `Cf-Access-Jwt-Assertion` 请求头，回退读取浏览器自动携带的 `CF_Authorization` Cookie，并执行完整 JWKS 验签。
  - 签发：在 `DeviceRegistryDO` 内存态生成 32 字节随机一次性 `code`（仅保存 SHA-256 哈希、120s TTL、永不落盘），返回 `302 Found` 跳转至 `<redirect_uri>?code=<code>&state=<state>`（附 `Cache-Control: no-store` 与 `Referrer-Policy: no-referrer`）。
- **`POST /v1/auth/enroll/complete`**（无需 Access JWT 请求头，凭 PKCE + 硬件私钥 PoP 证明）：
  - 请求体：`{ code, codeVerifier, redirectUri, deviceId, alg, devicePubKeyB64, timestampMs, nonceHex, popSignatureB64Url, label? }`。
  - 校验：首次查询即原子烧毁 `code`（防重放与暴力猜测），校验未过期、`redirectUri` 完全匹配、`S256(codeVerifier) == codeChallenge`（恒定时间）、可选 `device_id` 绑定以及 `coval-enroll-v5` 硬件私钥持有证明，通过后原子写入 `DeviceRegistryDO`。
