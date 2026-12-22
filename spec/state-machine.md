# Coval v5.0 核心状态机与正交裁决规范

> 本文件定义跨端一致的四个正交状态机：**会话裁决状态机**、**单循环重连与门铃状态机**、**Android 双生命周期前台服务状态机**、**Tier 2 SELinux 合规热插拔降级状态机**。

---

## 1. 正交双重会话裁决状态机（杜绝互踢与重启死锁）

每台设备进程启动时生成唯一随机 UUID `bootId`，并在每次新建连接时递增 `connSeq`（`1, 2, 3...`）。当收到通过 mTLS 双向验签的新连接 `HELLO` 时，严格按**方向正交**执行两条互不交叉的规则：

### 1.1 规则 A：同向新旧连接顶替（仅比较相同 `(dialerDeviceId, listenerDeviceId)` 方向）
若本地已存在与该对端**同方向**（即同为该对端入站，或同为向该对端出站）的旧连接 `oldConn`：
1. 若 `incoming.remoteBootId != oldConn.remoteBootId`（说明对端进程重启过，`connSeq` 已归零）：**无条件接受新连接**，立即强制 `Close/Dispose` `oldConn`（彻底消除 70 秒看门狗窗口内的重启归零死锁）；
2. 若 `incoming.remoteBootId == oldConn.remoteBootId`：
   - 当 `incoming.connSeq > oldConn.connSeq` 时，**接受新连接并销毁 `oldConn`**；
   - 当 `incoming.connSeq <= oldConn.connSeq` 时，判定为网络延迟乱序晚到的旧握手，**拒绝新连接（保留 `oldConn`）**。

### 1.2 规则 B：异向并发互拨破平局（仅当同一 `peerDeviceId` 同时存在入站与出站两条连接时触发）
当双端在 20 秒入网爆发窗同时向对方发起拨号，导致节点同时持有一条 `Outbound (dialer = local, listener = peer)` 与一条 `Inbound (dialer = peer, listener = local)` 活跃连接时：
- **严禁跨方向比较 `connSeq`**；
- 双端独立执行完全相同的确定性字典序比较：**统一保留 `dialerDeviceId < listenerDeviceId`（ASCII 小写十六进制字典序）的那一条连接**，在落败连接上发送 `duplicate_close` 后优雅关闭 Socket。

---

## 2. 单循环重连、双层超时与入网爆发状态机

```mermaid
stateDiagram-v2
    [*] --> Disconnected
    Disconnected --> Connecting : 启动 / 入网 20s 爆发 / 门铃或 USB Notify
    Connecting --> PairingPending : mTLS 握手成功且尚未互信
    Connecting --> Connected : mTLS 握手成功且已在 TrustStore
    Connecting --> BackoffWait : 握手超时或网络不可达
    PairingPending --> Connected : 双端完成 SAS 或 k_qr 双向确认
    PairingPending --> Disconnected : 拒绝配对或 60s 超时
    Connected --> BackoffWait : 70s 空闲看门狗超时 或 3-5s 主动 RPC 超时探测失败
    BackoffWait --> Connecting : 退避计时到期 [2,5,15,30,60,300]s 或 外部事件 Notify 立即打断
    Connected --> Disconnected : 用户主动断开 或 收到 UNPAIR / REVOKED
```

- **单调时钟强制约束**：所有超时与退避计算严禁读取系统墙钟时间，必须使用单调时钟。
- **离线防死锁权重拨号**：双 Android 尚未建连时，在 20s 入网爆发窗（挂钩 `onAvailable` 与首获有效局域网 IPv4 的 `onLinkPropertiesChanged`）内均开启监听并在信标中广播 `{ powerScore, deviceId }`；收到对端信标后，由 `powerScore` 较低方（相等时 `deviceId` 字典序较小方）发起单向拨号。

---

## 3. Android 单主进程双前台服务（API 34–36）状态机

1. **`LinkForegroundService`（常驻连接底座）**：
   - Manifest 固定声明 `foregroundServiceType="connectedDevice"` 并申请普通安装期权限 `android.permission.CHANGE_NETWORK_STATE`，确保在用户拒绝蓝牙权限或 `BOOT_COMPLETED` 开机广播下均能 100% 合法启动而不抛异常。
   - 收到高优 FCM `onMessageReceived` 时，必须在执行任何网络 I/O **之前**先在 `try/catch (ForegroundServiceStartNotAllowedException)` 中请求拉起该服务；若遇系统配额降级拦截，则在回调 8 秒窗口内直接执行异步回拨。
2. **`MediaCastForegroundService`（按需媒体采集服务）**：
   - Manifest 声明 `foregroundServiceType="mediaProjection|camera|microphone"`，**禁止在 `BOOT_COMPLETED` 或后台无授权态启动**；
   - 运行时调用 `ServiceCompat.startForeground` 时，**必须动态计算当前已获用户授权且正在使用的精确子集位掩码**（例如仅获得 `MediaProjection` 令牌但未授相机权限时，只传 `FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION`，严禁静态传入全掩码引发 `SecurityException`）；
   - Tier 1 投屏期间旋转屏幕或调整码率/尺寸一律调用现有 `VirtualDisplay.resize()` + `setSurface()`，严禁销毁重建消耗 Android 14+ 单次授权令牌。

---

## 4. Tier 2 SELinux 合规热插拔与 3 秒降级状态机

```mermaid
stateDiagram-v2
    [*] --> Tier1Only
    Tier1Only --> Tier2Activating : 内置 libadb.so 无线调试 / PC USB / Shizuku 触发
    Tier2Activating --> Tier2Active : CovalAgentMain 经 ContentProvider.call 递交 AgentBinder 且主进程 socketpair FD 就绪
    Tier2Activating --> Tier1Only : 激活超时 (5s) 或权限取消
    Tier2Active --> CleanupAndDegrade : AgentBinder linkToDeath 触发 或 手机重启
    CleanupAndDegrade --> Tier1Only : CleanupWatchdogMain 100ms 内销毁孤儿 VirtualDisplay 并还原 DPI 与默认输入法
```

- **正交不变量**：`Tier2Active -> CleanupAndDegrade -> Tier1Only` 降级全过程在 3 秒内收敛，仅关闭依赖 Tier 2 的多应用小窗并广播 `capability_delta (tier = 1)`，**严禁断开或重置 `ISessionTransport` Tier 1 主连接与正在传输的数据流**。
