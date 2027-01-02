# Coval v5.0 低尾延迟 PR-SCTP 媒体、同步与安全虚拟摄像头规范

> 本文件定义 Windows（`datachannel.dll` + `Vortice.MediaFoundation/D3D11`）与 Android（`libcoval_rtc.so` + `MediaCodec`）双端零 Fork 同栈媒体传输、音画同步与 Session 0 虚拟摄像头安全握手契约。

---

## 1. `libdatachannel` 全局低延迟初始化与多网绑定

### 1.1 `rtcSetSctpSettings` 强制启动参数
双端在进程初始化、创建任何 `PeerConnection` 之前，必须调用 `rtc.h` 标准导出函数 `rtcSetSctpSettings(const rtcSctpSettings*)` 写入以下低尾延迟参数：

| `rtcSctpSettings` 字段 | 锁定值 | 工程目的 |
| :--- | :--- | :--- |
| `congestionControlModule` | `3` (`RTCC`) | 启用面向实时媒体的拥塞控制算法 |
| `initialRetransmitTimeoutMs` | `80` | 降低首轮丢包检测等待（替代默认 1000ms） |
| `minRetransmitTimeoutMs` | `40` | 根除单帧尾包无后续包触发 3-SACK 时的 1 秒级 RTO 冻结 |
| `maxRetransmitTimeoutMs` | `1000` | 限制极端断流下的指数退避上限 |
| `delayedSackTimeMs` | `5` | 将默认 20–200ms 延迟确认压缩至 5ms，加速 `SRTT` 测量与快重传 |

### 1.2 Android `-Wl,--wrap=bind` 线程无关零 Fork 绑网
- `libcoval_rtc.so` 由 CMake 静态链接上游原版 `libdatachannel + MbedTLS 4.3.0 + libopus` 编译，链接参数强制包含 `-Wl,--wrap=bind`。
- Kotlin 层维护活跃局域网 `ipString -> network.networkHandle` 映射表并通过 JNI 同步至 C++ `RwLock` 字典；当 `libjuice` 任意内部工作线程调用 `bind(fd, addr, len)` 且 `addr` 命中登记的局域网 IP 时，`__wrap_bind` 先调用 `<android/multinetwork.h>` `android_setsocknetwork(netHandle, fd)` 注入内核 `fwmark`，再调用 `__real_bind(fd, addr, len)`。
- 局域网/无外网热点媒体实例配置 `rtcConfiguration.bindAddress = localSessionIp`；跨公网实例配置 `bindAddress = NULL` 走系统默认有网路由（5G / 外网 Wi-Fi）。

---

## 2. SCTP 通道划分与 `16 KiB` 媒体分片头

### 2.1 通道可靠性矩阵
| DataChannel Label | `ordered` | 可靠性配置 (`rtcReliability`) | 承载流与纠错机制 |
| :--- | :---: | :--- | :--- |
| `media-ctrl` / `input` | `true` | 完全可靠（默认） | 键鼠触控轨迹（含 `Ctrl+Alt+Esc` 与 **800ms 心跳熔断**）、`PLI_REQ`、码率/SRTT 遥测 |
| `video-<windowId>` | `true` | **`maxRetransmits = 2`**（PR-SCTP 按次数重传，严禁设固定毫秒超时） | 主屏投屏、摄像头或 Tier 2 独立应用小窗 H.264/HEVC 分片（自动随实测 `SRTT` 伸缩重传预算） |
| `audio-main` | `false` | **`unordered = true, maxRetransmits = 0`** | `20ms` 48kHz 立体声 **Opus 带内 FEC（In-band FEC）** 独立音频包 |

### 2.2 媒体分片二进制头（18 字节，Big-Endian）
所有视频帧（含大体积 IDR 关键帧）与音频帧在送入 DataChannel 前，按单分片有效负载 **`<= 16384` 字节（`16 KiB`）** 切分，前置 18 字节固定大端头：

| 字节偏移 | 字段名 | 类型 | 语义 |
| :--- | :--- | :--- | :--- |
| `0..1` | `streamEpoch` | `uint8` | 流代际号（发生超窗丢包重置并补发 IDR 时递增 `epoch + 1`，接收端立即丢弃旧代际残片） |
| `1..5` | `frameId` | `uint32 BE` | 单调递增帧序号 |
| `5..7` | `fragIdx` | `uint16 BE` | 当前分片索引（`0 .. fragTotal - 1`） |
| `7..9` | `fragTotal` | `uint16 BE` | 当前帧总分片数（`>= 1`） |
| `9..10` | `flags` | `uint8` | `0x01 = KEYFRAME_IDR`，`0x02 = CODEC_CSD`（SPS/PPS/VPS），`0x04 = OPUS_FEC`，`0x08 = EOS` |
| `10..18` | `captureMonoUs` | `int64 BE` | 采集端单调时钟微秒戳（`SystemClock.elapsedRealtimeNanos() / 1000`） |

### 2.3 水位/SRTT 纯码率自适应与晶振漂移同步
1. **1:1 锁分辨率纯码率调节**：发送端锁死物理屏/虚拟屏原始像素分辨率（严禁模仿视频会议引擎自动降采样糊字），静止画面由 `MediaCodec` Surface 自动停帧（`0 fps`）。动态调节 `PARAMETER_KEY_VIDEO_BITRATE`（`1.5 Mbps .. 16 Mbps`）；当 `bufferedAmount > max(131072, bitrateBps * 0.06 / 8)` 时主动在编码入队前丢弃新 P 帧；接收端检测到 `FORWARD-TSN` 缺片或单帧组装超 `max(80ms, 2.5 * SRTT)` 时立即发送 `PLI_REQ(windowId)` 触发 `streamEpoch++` 与 `REQUEST_SYNC_FRAME`。
2. **晶振频偏同步**：接收端使用滑动窗口 `min-RTT` 滤波器追踪双端单调时钟偏置 `offsetUs`，以 **WASAPI 硬件音频消费时钟为主时钟**，通过 `±0.3%` 无感线性/立方微重采样吸收双端 20–100 ppm 晶振漂移；解码线程开启 `CODECAPI_AVLowLatencyMode = TRUE` 并挂载 `AvSetMmThreadCharacteristicsW("Games")`。

### 2.4 统一跨端输入事件契约（`input_event`）
Windows 与 Android 双端发送器与注入器必须严格遵循以下单一 `InputEventPayload` 语义（兼容 Windows↔Android、Android↔Android、Windows↔Windows 全 N-to-N 拓扑）：

| `kind` | 必填/有效字段 | 语义规范 |
| :--- | :--- | :--- |
| `mouse_abs` | `x`, `y`, `coordSpace` | 绝对定位坐标必须写入 `x` / `y`（严禁再写入 `dx` / `dy`）；`coordSpace` 显式标注 `"norm"`（`[0.0, 1.0]`，默认推荐）或 `"u16"`（`[0, 65535]`）。接收端在缺少 `coordSpace` 时兼容旧版回退（`x > 1 \|\| y > 1` 视为 `u16`，否则视为 `norm`；若 `x == 0 && y == 0 && (dx != 0 \|\| dy != 0)` 兼容旧版 `dx`/`dy`） |
| `mouse_move` | `dx`, `dy` | 相对鼠标位移增量（像素） |
| `mouse_btn` | `code`, `down`（可选 `x`, `y`, `coordSpace`） | 鼠标按键统一枚举：**`1` = 左键（Left）**、**`2` = 右键（Right / Android 系统返回）**、**`3` = 中键（Middle）**；携带坐标时接收端先定位再执行按/抬 |
| `mouse_wheel` | `dy`（可选 `x`, `y`, `coordSpace`） | 纵向滚轮增量（标准 `WHEEL_DELTA = 120` 单位，正值向上滚动） |
| `key_down` / `key_up` | `code`, `down` | 虚拟键码（如 `0x1B` = Esc/Back、`0x24` = Home） |
| `heartbeat` | — | 按键或拖拽按住期间每 `250ms` 发送一次保活心跳；接收端 `800ms` 超时触发死人开关自动释放 |
| `release_all` | — | 紧急释放所有按住的按键与鼠标按钮 |

### 2.5 同端口 `"CVMD"` 二进制媒体流帧格式（含 Opus 音频复用）
局域网/USB mTLS（端口 `47820`）复用同端口 `"CVMD"` 魔数头后的连续定长帧头 `[4B payloadLen BE][1B flags][2B width BE][2B height BE][8B captureMonoUs BE][payload]`：

| `flags` 位掩码 | 语义 | `width` / `height` 约定 |
| :--- | :--- | :--- |
| `0x30` (`CodecMask`) | 视频编码器：`0x00` H.264、`0x10` HEVC、`0x20` AV1（配合 `0x01` IDR / `0x02` CSD） | 视频宽 / 高（像素） |
| `0x40` (`FlagVirtualCamNv12`) | 手机虚拟摄像头 NV12 原始帧 | 宽 / 高（像素） |
| `0x08` (`FlagAudioOpus`) | **20 ms 48 kHz 立体声 Opus 压缩音频帧**（`OPUS_APPLICATION_RESTRICTED_LOWDELAY`，64 kbps，启用带内 FEC 与 5% 丢包预期；相比裸 PCM16 节省约 24 倍带宽） | `width = sampleRate`（默认 `48000`），`height = channels`（`1` 或 `2`） |
| `0x80` (`FlagAudioPcm`) | 兼容/兜底未压缩 16-bit 小端交错 PCM 音频帧（仅在原生 `libopus` 不可用或旧端通信时使用） | `width = sampleRate`，`height = channels` |

接收端必须同时支持解码 `FlagAudioOpus`（`0x08`，经本机 `libopus` 解码为 PCM16 后送入 `AudioDriftResampler` 晶振漂移同步播放）与回退 `FlagAudioPcm`（`0x80`）。

---

## 3. 免提权双防 LPE 虚拟摄像头握手协议（`Coval.VirtualCamSource.dll`）

1. **部署与编译基线**：纯 C++ `/MT` 静态链接 CRT、零 CLR 依赖，固定安装于受管理员保护的 `%ProgramFiles%\Coval\Coval.VirtualCamSource.dll`。
2. **Session 1（非提权 `Coval.App`）启动序列**：
   - 生成 128-bit 随机十六进制 `SessionNonce` 并获取当前进程 `UserSID` 字符串；
   - 创建单实例就绪命名管道 `\\.\pipe\CovalVCam_<SessionNonce>`，强制带 `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS` 与显式 SDDL `D:P(A;;GA;;;OW)(A;;GRGW;;;LS)`；
   - 调用 8 参数 `MFCreateVirtualCamera(MFVirtualCameraType_SoftwareCameraSource, MFVirtualCameraLifetime_Session, MFVirtualCameraAccess_CurrentUser, ...)`；
   - 在 `Start()` 之前调用 `IMFVirtualCamera::AddProperty`（自定义私有 `DEVPROPKEY`）写入 `SessionNonce` 与 `UserSID`，随后调用 `Start()`。
3. **Session 0（`FrameServer` / `LOCAL SERVICE`）激活与反模拟握手**：
   - `Coval.VirtualCamSource.dll` 通过设备接口符号链接调用 `CM_Get_Device_Interface_PropertyW`（`Cfgmgr32.lib`）读出 `SessionNonce` 与 `UserSID`，校验 `UserSID` 为合法非系统特权交互用户 SID；
   - 利用 `LOCAL SERVICE` 自带的 `SeCreateGlobalPrivilege` 创建 `Global\CovalVCam_<SessionNonce>` 共享内存环（显式 SDDL `D:P(A;;GA;;;LS)(A;;GRGW;;;<UserSID>)`，若返回 `ERROR_ALREADY_EXISTS` 立即拒绝并中止以防名称抢注）；
   - 调用 `CreateFileW(L"\\\\.\\pipe\\CovalVCam_<SessionNonce>", GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr)` 写入 1 字节就绪信号后关闭管道（`SECURITY_ANONYMOUS` 彻底阻断恶意客户端 `ImpersonateNamedPipeClient` 窃取 `LOCAL SERVICE` 令牌）；
   - `Coval.App` 收到信号后调用 `OpenFileMappingW(FILE_MAP_WRITE, FALSE, L"Global\\CovalVCam_<SessionNonce>")` 零拷贝写入 `NV12` 视频帧。
