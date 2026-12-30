# Coval v5.0 零写盘边缘唤醒与跨网即焚信令规范（Edge Doorbell & Signal）

> 本文件定义 `infra/coval-edge/` 边缘辅助层的安全边界与 API 契约。该服务在断外网或纯局域网环境下完全可省（客户端静默退化为局域网 mDNS/UDP + 近场 BLE GATT 门铃，零报错）。

---

## 1. 安全设计铁律

1. **UnifiedPush 零中转（0 SSRF）**：当目标 Android 设备配置了自托管 `UnifiedPush`（如 `ntfy`）HTTPS 端点时，**由拨号端直接向该 HTTPS URL 发起端到端加密 POST 请求**，官方 `Coval Edge` 绝不接受或代发任意外部 URL，从根源杜绝公网 SSRF 开放代理漏洞。
2. **零数据库、零磁盘持久化（RAM-only Durable Objects）**：
   - `Coval Edge` 不挂载任何 SQL/KV 持久化存储，不在 Durable Object 中调用 `ctx.storage.put()`；
   - 仅使用两个按确定性哈希路由的纯内存 Durable Object 类：**`WakeGateDO`** 与 **`SignalBoxDO`**。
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
    "callerProofHex": "<lowercase-hex>",
    "e2eeDoorbellB64": "<max-512B-aes-gcm-ciphertext>"
  }
  ```
- **`WakeGateDO` 内存态原子校验**：
  1. 用 `K_gw` 解密 `wakeTicket`，校验 `expMs > now` 且内部 `targetDeviceId` 与请求一致；
  2. 校验 `|now - timestampMs| <= 60_000`，核查内存 `recentNonces` 集合未重放，并按 `alg`（统一使用小写十六进制编码解码 `callerProofHex`：`HMAC-SHA256` 为 64-hex、`ES256` 为 128-hex 原始 `r||s`、`ML-DSA-65`/`ML-DSA-87` 为变长小写 hex 签名）验证与 `callerAuthPubHash` 匹配；
  3. **15 分钟原子冷却**：检查内存 `lastWakeAtMs`；若 `now - lastWakeAtMs < 900_000`（15 分钟），返回 HTTP `429 Too Many Requests`（保护目标手机不被 Android 14–16 系统判定滥用高优 FCM 而静默降级）；
  4. 调用 FCM HTTP v1 API 下发 `android.priority = "HIGH"` 的纯 Data Message（不含 `notification` 字段），并更新 `lastWakeAtMs = now`。

### 2.3 `POST /v1/signal/{rendezvousId}` & `GET /v1/signal/{rendezvousId}` — 路由至 `SignalBoxDO`
- `rendezvousId` 由互信双方按 `SHA-256("coval-rv-v5" || pairKey || timeBucket)` 派生。
- `SignalBoxDO` 仅在纯内存字典中暂存 `offerBlob` 与 `answerBlob`（单条上限 `16 KiB` 密文），首次写入时注册 **`30 秒` Durable Object Alarm**；双方取走信令或满 30 秒 Alarm 触发时，立即清空内存引用自毁。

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
  - **错误码语义**：`401`（缺少或无效 Cloudflare Access JWT）、`400`（请求体畸形、字段缺失或不支持的 `alg`）、`403`（PoP 验签失败或 `deviceId` 与公钥指纹不匹配）、`409`（`nonceHex` 重放或时间戳超窗）。
- 校验通过后由 Edge 签发可按 `deviceId` 独立吊销的 `DeviceEdgeCert`（含 `alg`、变长公钥与签发方签名）。
