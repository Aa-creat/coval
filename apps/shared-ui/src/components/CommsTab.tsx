import React, { useMemo, useState } from "react";
import type { CovalBridge, CovalStatusSnapshot } from "../bridge/types";

interface CommsTabProps {
  bridge: CovalBridge;
  snapshot: CovalStatusSnapshot;
  onSnapshotChange: (next: CovalStatusSnapshot) => void;
}

export function CommsTab({ bridge, snapshot, onSnapshotChange }: CommsTabProps) {
  const [contactQuery, setContactQuery] = useState("");
  const [smsAddress, setSmsAddress] = useState("");
  const [smsBody, setSmsBody] = useState("");
  const [copiedOtp, setCopiedOtp] = useState<string | null>(null);

  const otpMessages = useMemo(
    () => snapshot.smsMessages.filter((m) => Boolean(m.otpCode)),
    [snapshot.smsMessages],
  );

  const filteredContacts = useMemo(() => {
    const q = contactQuery.trim().toLowerCase();
    if (!q) return snapshot.contacts;
    return snapshot.contacts.filter(
      (c) =>
        c.displayName.toLowerCase().includes(q) ||
        c.phoneNumbers.some((p) => p.toLowerCase().includes(q)),
    );
  }, [snapshot.contacts, contactQuery]);

  const handleCopyOtp = async (code: string) => {
    const next = await bridge.copyOtpCode(code);
    onSnapshotChange(next);
    setCopiedOtp(code);
  };

  const handleSendSms = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!smsAddress.trim() || !smsBody.trim()) return;
    const next = await bridge.sendSms(smsAddress, smsBody);
    onSnapshotChange(next);
    setSmsBody("");
  };

  return (
    <section className="row-list">
      <div className="card">
        <div className="card-title">
          <span>验证码一键提取（支持通知流零短信权限提取 & 可选短信模块）</span>
          {copiedOtp && <span className="pill good">已复制验证码 {copiedOtp} 到剪贴板</span>}
        </div>
        {otpMessages.length === 0 ? (
          <div className="muted">暂未检测到近期验证码短信或通知</div>
        ) : (
          <div className="grid-2">
            {otpMessages.map((msg) => (
              <div key={msg.id} className="row-item">
                <div className="row-between">
                  <div>
                    <strong>{msg.contactName}</strong>{" "}
                    <span className="muted">({msg.address})</span>
                  </div>
                  <span className="otp-code">{msg.otpCode}</span>
                </div>
                <div className="muted">{msg.body}</div>
                <div className="row-between">
                  <span className="muted">{msg.timestampLabel}</span>
                  <button
                    type="button"
                    className="btn primary"
                    onClick={() => msg.otpCode && void handleCopyOtp(msg.otpCode)}
                  >
                    一键复制验证码 {msg.otpCode}
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-title">
            <span>联系人搜索与来电提醒</span>
            <button
              type="button"
              className="btn"
              onClick={async () =>
                onSnapshotChange(await bridge.simulateIncomingCall("周屿", "+8613911223344"))
              }
            >
              模拟来电提醒
            </button>
          </div>
          <input
            className="input"
            aria-label="搜索联系人"
            placeholder="按姓名或号码搜索联系人…"
            value={contactQuery}
            onChange={(e) => setContactQuery(e.target.value)}
          />
          <div className="row-list">
            {filteredContacts.map((c) => (
              <div key={c.id} className="row-item">
                <div className="row-between">
                  <div>
                    <strong>{c.displayName}</strong>
                    <div className="muted">{c.phoneNumbers.join(" · ")}</div>
                  </div>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => setSmsAddress(c.phoneNumbers[0] ?? "")}
                  >
                    发短信
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="card">
          <div className="card-title">短信收发（显式 Opt-in 权限模块）</div>
          <form className="row-list" onSubmit={handleSendSms}>
            <input
              className="input"
              aria-label="收件人号码"
              placeholder="收件人手机号（可从左侧联系人点选）"
              value={smsAddress}
              onChange={(e) => setSmsAddress(e.target.value)}
            />
            <textarea
              className="textarea"
              aria-label="短信正文"
              rows={2}
              placeholder="输入短信内容，通过手机发送…"
              value={smsBody}
              onChange={(e) => setSmsBody(e.target.value)}
            />
            <div className="row-between">
              <span className="muted">通过加密控制流转发至 Android 端发送</span>
              <button type="submit" className="btn primary">
                发送短信
              </button>
            </div>
          </form>

          <div className="row-list">
            {snapshot.smsMessages.map((m) => (
              <div key={m.id} className="row-item">
                <div className="row-between">
                  <strong>
                    {m.contactName} <span className="muted">({m.address})</span>
                  </strong>
                  <span className={`pill ${m.incoming ? "accent" : "good"}`}>
                    {m.incoming ? "收到" : "已发"} · {m.timestampLabel}
                  </span>
                </div>
                <div>{m.body}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
