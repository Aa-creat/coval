import React, { useEffect, useMemo, useState } from "react";
import { createCovalBridge } from "./bridge";
import type { CovalBridge, CovalStatusSnapshot, IdentityInfo } from "./bridge/types";
import { CommsTab } from "./components/CommsTab";
import { DriveTab } from "./components/DriveTab";

type NavTab =
  | "overview"
  | "drive"
  | "sharehub"
  | "clipboard"
  | "notifications"
  | "comms"
  | "capabilities";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export interface AppProps {
  bridge?: CovalBridge;
}

export function App({ bridge: customBridge }: AppProps) {
  const bridge = useMemo(() => customBridge ?? createCovalBridge(), [customBridge]);
  const [tab, setTab] = useState<NavTab>("overview");
  const [identity, setIdentity] = useState<IdentityInfo | null>(null);
  const [snapshot, setSnapshot] = useState<CovalStatusSnapshot | null>(null);
  const [clipInput, setClipInput] = useState("");
  const [hubTitle, setHubTitle] = useState("");
  const [hubText, setHubText] = useState("");
  const [replyDrafts, setReplyDrafts] = useState<Record<string, string>>({});
  const [manualHost, setManualHost] = useState("");
  const [manualPort, setManualPort] = useState("47890");
  const [connectError, setConnectError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.all([bridge.getIdentity(), bridge.getSnapshot()]).then(([id, snap]) => {
      if (!active) return;
      setIdentity(id);
      setSnapshot(snap);
    });
    return () => {
      active = false;
    };
  }, [bridge]);

  useEffect(() => {
    if (snapshot?.runtimeMode !== "tauri") return;
    const timer = window.setInterval(() => {
      bridge.getSnapshot().then(setSnapshot).catch(() => {});
    }, 1500);
    return () => window.clearInterval(timer);
  }, [bridge, snapshot?.runtimeMode]);

  if (!identity || !snapshot) {
    return <div className="main-area muted">正在初始化 Coval 后量子安全核心…</div>;
  }

  const isTier2 = snapshot.capabilities.tier === "TIER_2_PRIVILEGED_AGENT";

  const handleSendClipboard = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!clipInput.trim()) return;
    const next = await bridge.sendClipboard(clipInput);
    setSnapshot(next);
    setClipInput("");
  };

  const handleStageShareHub = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hubText.trim()) return;
    const next = await bridge.stageShareHubText(hubTitle || "快速文本.txt", hubText);
    setSnapshot(next);
    setHubTitle("");
    setHubText("");
  };

  const handleReplyNotification = async (key: string) => {
    const draft = (replyDrafts[key] ?? "").trim();
    if (!draft) return;
    const next = await bridge.replyNotification(key, draft);
    setSnapshot(next);
    setReplyDrafts((prev) => ({ ...prev, [key]: "" }));
  };

  return (
    <div className="coval-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">Cv</div>
          <div>
            <div className="brand-name">Coval</div>
            <div className="brand-sub">无特权优先 · 跨端协同</div>
          </div>
        </div>

        <nav className="nav-list" aria-label="主导航">
          <button
            type="button"
            className={`nav-btn ${tab === "overview" ? "active" : ""}`}
            onClick={() => setTab("overview")}
          >
            <span>设备互联与配对</span>
            <span>{snapshot.peers.length}</span>
          </button>
          <button
            type="button"
            className={`nav-btn ${tab === "drive" ? "active" : ""}`}
            onClick={() => setTab("drive")}
          >
            <span>手机文件 / 盘符</span>
            <span>{snapshot.vfsMount.active ? "已挂" : "P:"}</span>
          </button>
          <button
            type="button"
            className={`nav-btn ${tab === "sharehub" ? "active" : ""}`}
            onClick={() => setTab("sharehub")}
          >
            <span>文件中转站 Share Hub</span>
            <span>{snapshot.shareHub.length}</span>
          </button>
          <button
            type="button"
            className={`nav-btn ${tab === "clipboard" ? "active" : ""}`}
            onClick={() => setTab("clipboard")}
          >
            <span>剪贴板与截图</span>
            <span>{snapshot.clipboard.length}</span>
          </button>
          <button
            type="button"
            className={`nav-btn ${tab === "notifications" ? "active" : ""}`}
            onClick={() => setTab("notifications")}
          >
            <span>手机通知中心</span>
            <span>{snapshot.notifications.length}</span>
          </button>
          <button
            type="button"
            className={`nav-btn ${tab === "comms" ? "active" : ""}`}
            onClick={() => setTab("comms")}
          >
            <span>短信与来电</span>
            <span>{snapshot.smsMessages.length}</span>
          </button>
          <button
            type="button"
            className={`nav-btn ${tab === "capabilities" ? "active" : ""}`}
            onClick={() => setTab("capabilities")}
          >
            <span>能力分层矩阵</span>
            <span>{isTier2 ? "T2" : "T1"}</span>
          </button>
        </nav>

        <div className="sidebar-footer">
          <div>
            运行模式：
            <strong>{snapshot.runtimeMode === "tauri" ? "Windows 原生" : "Web 预览"}</strong>
          </div>
          <div>传输加密：X25519MLKEM768</div>
          <div>身份签名：ML-DSA-65 + Ed25519</div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div>
            <h1>{snapshot.activePeerName ?? "等待配对 Android 设备"}</h1>
            <div className="muted">
              LAN QUIC 监听端口 :{snapshot.lanListeningPort} · 零 ADB 日常免重启维护
            </div>
          </div>
          <div className="badges">
            <span className={`pill ${isTier2 ? "accent" : "good"}`}>
              {isTier2 ? "Tier 2 · USB/Shell 增强已激活" : "Tier 1 · 无特权常驻"}
            </span>
            <span className="pill accent">{identity.pqcSuite}</span>
            <button
              type="button"
              className="btn"
              onClick={async () => {
                const next = await bridge.simulateTierToggle(
                  isTier2 ? "TIER_1_UNPRIVILEGED" : "TIER_2_PRIVILEGED_AGENT",
                );
                setSnapshot(next);
              }}
            >
              {isTier2 ? "模拟拔出 USB（回退 Tier 1）" : "模拟插线热升级 Tier 2"}
            </button>
          </div>
        </header>

        {snapshot.activeCall && snapshot.activeCall.state === "ringing" && (
          <div className="call-banner" role="alert">
            <div>
              <strong>
                手机来电：{snapshot.activeCall.contactName} ({snapshot.activeCall.phoneNumber})
              </strong>
              <div className="muted">{snapshot.activeCall.timestampLabel} · 可一键快速短信回复或关闭桌面提醒</div>
            </div>
            <div className="badges">
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  if (!snapshot.activeCall) return;
                  const afterSms = await bridge.sendSms(
                    snapshot.activeCall.phoneNumber,
                    "我现在不方便接听，稍后回电。",
                  );
                  const afterDismiss = await bridge.dismissCallAlert(snapshot.activeCall.callId);
                  setSnapshot({ ...afterDismiss, smsMessages: afterSms.smsMessages });
                }}
              >
                短信回复稍后回电
              </button>
              <button
                type="button"
                className="btn danger"
                onClick={async () => {
                  if (!snapshot.activeCall) return;
                  setSnapshot(await bridge.dismissCallAlert(snapshot.activeCall.callId));
                }}
              >
                关闭来电提醒
              </button>
            </div>
          </div>
        )}

        {tab === "overview" && (
          <section className="grid-2">
            <div className="card">
              <div className="card-title">
                <span>本机后量子身份</span>
                <span className="pill good">{identity.shortId}</span>
              </div>
              <div className="muted">
                {identity.deviceName} · {identity.osName}
              </div>
              <div className="muted">
                本机 IP：{snapshot.localIps?.length ? snapshot.localIps.join(", ") : "检测中"} · 端口{" "}
                {snapshot.lanListeningPort} ·{" "}
                {snapshot.transportMode === "quic"
                  ? "PQ QUIC 已连接"
                  : snapshot.bluetoothConnected
                    ? "蓝牙备用在线"
                    : "未连接"}
              </div>
              {identity.qrSvg && (
                <div
                  style={{ background: "#fff", padding: 8, borderRadius: 8, width: "fit-content" }}
                  dangerouslySetInnerHTML={{ __html: identity.qrSvg }}
                />
              )}
              <div className="mono">{identity.fingerprintHex}</div>
              <div className="muted">6 位 SAS 校验码（防中间人攻击）：</div>
              <div className="sas-box">{snapshot.sasCodePreview}</div>
              <div className="muted">紧凑型配对 URI（仅含 SHA3-256 指纹）：</div>
              <div className="mono">{identity.qrUri}</div>
            </div>

            <div className="card">
              {snapshot.pendingPairing && (
                <div className="row-item" style={{ marginBottom: 12, border: "1px solid #3b82f6" }}>
                  <div className="row-between">
                    <strong>请求配对：{snapshot.pendingPairing.deviceName}</strong>
                    <span className="pill accent">SAS: {snapshot.pendingPairing.sasCode}</span>
                  </div>
                  <div className="muted">请核对手机端显示的 6 位校验码是否一致</div>
                  <div className="badges" style={{ marginTop: 8 }}>
                    <button
                      type="button"
                      className="btn"
                      onClick={async () =>
                        setSnapshot(await bridge.approvePairing(snapshot.pendingPairing!.fingerprint))
                      }
                    >
                      确认信任
                    </button>
                    <button
                      type="button"
                      className="btn danger"
                      onClick={async () =>
                        setSnapshot(await bridge.rejectPairing(snapshot.pendingPairing!.fingerprint))
                      }
                    >
                      拒绝
                    </button>
                  </div>
                </div>
              )}

              <div className="card-title">
                <span>局域网 / 蓝牙发现设备</span>
              </div>
              <div className="row-list">
                {snapshot.peers.map((p) => (
                  <div key={p.instanceName} className="row-item">
                    <div className="row-between">
                      <strong>{p.deviceName}</strong>
                      <div className="badges">
                        <span className="pill good">
                          {p.instanceName.startsWith("bt-") ? "蓝牙" : "mDNS"} · Tier {p.tier}
                        </span>
                        {p.addresses.length > 0 && (
                          <button
                            type="button"
                            className="btn"
                            onClick={async () => {
                              setConnectError(null);
                              try {
                                setSnapshot(await bridge.connectPeer(p.addresses[0], p.port));
                              } catch (err) {
                                setConnectError(String(err));
                              }
                            }}
                          >
                            连接
                          </button>
                        )}
                      </div>
                    </div>
                    <div className="muted">
                      {p.osName} · {p.addresses.join(", ")}:{p.port}
                    </div>
                  </div>
                ))}
              </div>

              <div className="card-title" style={{ marginTop: 12 }}>
                <span>手动 IP:端口 直连（热点兜底）</span>
              </div>
              <form
                className="badges"
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!manualHost.trim()) return;
                  setConnectError(null);
                  try {
                    setSnapshot(
                      await bridge.connectPeer(manualHost.trim(), Number(manualPort) || 47890),
                    );
                  } catch (err) {
                    setConnectError(String(err));
                  }
                }}
              >
                <input
                  className="input"
                  placeholder="手机 IP（如 192.168.43.1）"
                  value={manualHost}
                  onChange={(e) => setManualHost(e.target.value)}
                />
                <input
                  className="input"
                  style={{ width: 90 }}
                  placeholder="端口"
                  value={manualPort}
                  onChange={(e) => setManualPort(e.target.value)}
                />
                <button type="submit" className="btn">
                  直连
                </button>
              </form>
              {connectError && <div className="muted" style={{ color: "#ef4444" }}>{connectError}</div>}
              <div className="card-title">已信任设备</div>
              <div className="row-list">
                {snapshot.trustedDevices.map((d) => (
                  <div key={d.fingerprint} className="row-item">
                    <div className="row-between">
                      <div>
                        <strong>{d.deviceName}</strong>{" "}
                        <span className="muted">({d.osName})</span>
                      </div>
                      <button
                        type="button"
                        className="btn danger"
                        onClick={async () =>
                          setSnapshot(await bridge.revokeTrustedDevice(d.fingerprint))
                        }
                      >
                        移除信任
                      </button>
                    </div>
                    <div className="mono">{d.fingerprint}</div>
                  </div>
                ))}
              </div>
            </div>
          </section>
        )}

        {tab === "drive" && (
          <DriveTab
            bridge={bridge}
            snapshot={snapshot}
            onSnapshotChange={setSnapshot}
            formatBytes={formatBytes}
          />
        )}

        {tab === "sharehub" && (
          <section className="grid-2">
            <div className="card">
              <div className="card-title">投入 Share Hub / 发送文件</div>
              <form className="row-list" onSubmit={handleStageShareHub}>
                <input
                  className="input"
                  placeholder="标题 / 文件名（例如：网址.txt）"
                  value={hubTitle}
                  onChange={(e) => setHubTitle(e.target.value)}
                />
                <textarea
                  className="textarea"
                  rows={3}
                  placeholder="粘贴要跨端共享的文本、链接或备注…"
                  value={hubText}
                  onChange={(e) => setHubText(e.target.value)}
                />
                <div className="row-between">
                  <button type="submit" className="btn primary">
                    放入中转站
                  </button>
                  <button
                    type="button"
                    className="btn primary"
                    onClick={async () => setSnapshot(await bridge.pickAndSendFile())}
                  >
                    选择文件发送到手机
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={async () =>
                      setSnapshot(await bridge.sendDemoFile("release_notes.pdf", 2_450_000))
                    }
                  >
                    模拟 QUIC 发送示例文件
                  </button>
                </div>
              </form>

              <div className="card-title">传输队列 (QUIC 独立流防阻塞)</div>
              <div className="row-list">
                {snapshot.transfers.map((tx) => (
                  <div key={tx.id} className="row-item">
                    <div className="row-between">
                      <strong>{tx.fileName}</strong>
                      <span className="pill good">{tx.progressPct}%</span>
                    </div>
                    <div className="muted">
                      {formatBytes(tx.sizeBytes)} · SHA-256: {tx.sha256Short}…
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="card">
              <div className="card-title">中转站项目 ({snapshot.shareHub.length})</div>
              <div className="row-list">
                {snapshot.shareHub.map((item) => (
                  <div key={item.id} className="row-item">
                    <div className="row-between">
                      <strong>{item.name}</strong>
                      <span className="pill">
                        {item.direction === "phone_to_pc" ? "手机 → PC" : "PC → 手机"}
                      </span>
                    </div>
                    <div className="muted">{item.preview}</div>
                    <div className="muted">
                      {item.mimeType} · {formatBytes(item.sizeBytes)} · {item.createdAtLabel}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </section>
        )}

        {tab === "clipboard" && (
          <section className="card">
            <div className="card-title">
              <span>跨设备剪贴板与截图自动同步</span>
              <div className="badges">
                <button
                  type="button"
                  className="btn"
                  onClick={async () => setSnapshot(await bridge.toggleScreenshotAutoSync())}
                >
                  {snapshot.screenshotAutoSync ? "截图自动推 PC：开" : "截图自动推 PC：关"}
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={async () => setSnapshot(await bridge.toggleClipboardPaused())}
                >
                  {snapshot.clipboardPaused ? "恢复同步" : "暂停剪贴板"}
                </button>
              </div>
            </div>
            <div className="muted">
              Tier 1 下：Windows → 手机实时静默写入；手机 → Windows 可通过 Share Hub、快捷设置磁贴、桥接输入法或 Android `MediaStore` 截图监听自动零点击推送。
            </div>
            <form className="row-between" onSubmit={handleSendClipboard}>
              <input
                className="input"
                placeholder="输入要推送到手机剪贴板的内容…"
                value={clipInput}
                onChange={(e) => setClipInput(e.target.value)}
              />
              <button type="submit" className="btn primary">
                推送到手机
              </button>
            </form>
            <div className="row-list">
              {snapshot.clipboard.map((c) => (
                <div key={c.id} className="row-item">
                  <div className="row-between">
                    <span className="pill accent">{c.source}</span>
                    <span className="muted">{c.timestampLabel}</span>
                  </div>
                  <div>{c.text}</div>
                </div>
              ))}
            </div>
          </section>
        )}

        {tab === "notifications" && (
          <section className="card">
            <div className="card-title">手机实时通知与快捷回复</div>
            <div className="row-list">
              {snapshot.notifications.map((n) => (
                <div key={n.key} className="row-item">
                  <div className="row-between">
                    <div>
                      <strong>{n.title}</strong> · <span className="muted">{n.appName}</span>
                    </div>
                    <div className="badges">
                      <span className="muted">{n.timestampLabel}</span>
                      <button
                        type="button"
                        className="btn"
                        onClick={async () =>
                          setSnapshot(await bridge.dismissNotification(n.key))
                        }
                      >
                        消除
                      </button>
                    </div>
                  </div>
                  <div>{n.body}</div>
                  {n.repliedText && (
                    <div className="pill good">已从 Windows 回复：{n.repliedText}</div>
                  )}
                  {n.supportsInlineReply && (
                    <div className="row-between">
                      <input
                        className="input"
                        aria-label={`回复 ${n.title}`}
                        placeholder={`直接回复 ${n.title}…`}
                        value={replyDrafts[n.key] ?? ""}
                        onChange={(e) =>
                          setReplyDrafts((prev) => ({ ...prev, [n.key]: e.target.value }))
                        }
                      />
                      <button
                        type="button"
                        className="btn primary"
                        onClick={() => handleReplyNotification(n.key)}
                      >
                        发送回复
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </section>
        )}

        {tab === "comms" && (
          <CommsTab bridge={bridge} snapshot={snapshot} onSnapshotChange={setSnapshot} />
        )}

        {tab === "capabilities" && (
          <section className="card">
            <div className="card-title">
              <span>当前会话动态能力矩阵</span>
              <span className={`pill ${isTier2 ? "accent" : "good"}`}>
                {isTier2 ? "Tier 2 增强模式" : "Tier 1 无特权模式"}
              </span>
            </div>
            <table className="cap-table">
              <thead>
                <tr>
                  <th>能力域</th>
                  <th>当前状态</th>
                  <th>实现机制说明</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>手机文件盘符 (VFS)</td>
                  <td>{snapshot.capabilities.vfs ? "Phase 2 已就绪" : "关闭"}</td>
                  <td>`core-vfs` 128 KiB 预读 + 冲突安全写，WinFsp `P:\` 优先 / 环回 WebDAV 零驱动回退</td>
                </tr>
                <tr>
                  <td>Share Hub & 截图监听</td>
                  <td>{snapshot.capabilities.shareHub ? "完整可用" : "关闭"}</td>
                  <td>QUIC 独立流防阻塞 + Android `MediaStore` ContentObserver 零点击推 PC</td>
                </tr>
                <tr>
                  <td>短信 / 验证码 / 来电提醒</td>
                  <td>{snapshot.capabilities.smsCalls ? "已开启 (Opt-in)" : "未开启"}</td>
                  <td>通知流零权限提取验证码；短信收发/联系人/来电提醒采用显式 Opt-in 权限</td>
                </tr>
                <tr>
                  <td>通知同步与回复</td>
                  <td>{snapshot.capabilities.notifications ? "完整可用" : "关闭"}</td>
                  <td>标准 `NotificationListenerService`，重启不失效</td>
                </tr>
                <tr>
                  <td>剪贴板读取策略</td>
                  <td>
                    {snapshot.capabilities.clipboardBgRead
                      ? "全后台静默 (Tier 2)"
                      : "快捷磁贴 / 悬浮条 / 桥接输入法 (Tier 1)"}
                  </td>
                  <td>遵守 Android 10+ 后台剪贴板沙盒约束</td>
                </tr>
                <tr>
                  <td>屏幕镜像 / 应用跨屏</td>
                  <td>{snapshot.capabilities.screenMode}</td>
                  <td>Tier 1 走 `MediaProjection`；插 USB 自动升级 Tier 2 独立虚拟屏</td>
                </tr>
                <tr>
                  <td>Cross Control 与反控注入</td>
                  <td>{snapshot.capabilities.inputMode}</td>
                  <td>Tier 1 走 `AccessibilityService` + `BridgeIME`；Tier 2 走 `injectInputEvent`</td>
                </tr>
                <tr>
                  <td>桌面微件与热点控制</td>
                  <td>
                    {snapshot.capabilities.widgetsMode} / {snapshot.capabilities.tetheringMode}
                  </td>
                  <td>Tier 1 卡片与系统设置跳转；Tier 2 解锁 `AppWidgetHost` 与直接开关热点</td>
                </tr>
              </tbody>
            </table>
          </section>
        )}
      </main>
    </div>
  );
}

export default App;
