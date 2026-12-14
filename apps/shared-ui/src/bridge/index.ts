import type {
  CapabilityManifest,
  CapabilityTier,
  CovalBridge,
  CovalStatusSnapshot,
  IdentityInfo,
} from "./types";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: {
      invoke<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T>;
    };
  }
}

export function createTier1Manifest(deviceName = "Pixel 9", osName = "Android 15"): CapabilityManifest {
  return {
    tier: "TIER_1_UNPRIVILEGED",
    vfs: true,
    shareHub: true,
    clipboardWrite: true,
    clipboardBgRead: false,
    notifications: true,
    screenMode: "SCREEN_MEDIA_PROJECTION",
    inputMode: "INPUT_A11Y_IME",
    webcam: true,
    smsCalls: true,
    widgetsMode: "WIDGETS_BUILT_IN_CARDS",
    tetheringMode: "TETHERING_SETTINGS_SHORTCUT",
    deviceName,
    osName,
  };
}

export function createTier2Manifest(deviceName = "Pixel 9", osName = "Android 15"): CapabilityManifest {
  return {
    tier: "TIER_2_PRIVILEGED_AGENT",
    vfs: true,
    shareHub: true,
    clipboardWrite: true,
    clipboardBgRead: true,
    notifications: true,
    screenMode: "SCREEN_SHELL_VIRTUAL_DISPLAY",
    inputMode: "INPUT_SHELL_INJECT",
    webcam: true,
    smsCalls: true,
    widgetsMode: "WIDGETS_HOST_STREAMING",
    tetheringMode: "TETHERING_SHELL_DIRECT",
    deviceName,
    osName,
  };
}

class TauriBridge implements CovalBridge {
  private async invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    if (!window.__TAURI_INTERNALS__) {
      throw new Error("Tauri runtime unavailable");
    }
    return window.__TAURI_INTERNALS__.invoke<T>(cmd, args);
  }

  getIdentity(): Promise<IdentityInfo> {
    return this.invoke<IdentityInfo>("get_identity");
  }

  getSnapshot(): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("get_status");
  }

  sendClipboard(text: string): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("send_clipboard", { text });
  }

  toggleClipboardPaused(): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("toggle_clipboard_paused");
  }

  stageShareHubText(name: string, text: string): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("stage_share_hub_text", { name, text });
  }

  sendDemoFile(fileName: string, sizeBytes: number): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("send_file", { fileName, sizeBytes });
  }

  replyNotification(key: string, replyText: string): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("reply_notification", { key, replyText });
  }

  dismissNotification(key: string): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("dismiss_notification", { key });
  }

  revokeTrustedDevice(fingerprint: string): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("revoke_device", { fingerprint });
  }

  simulateTierToggle(targetTier: CapabilityTier): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("simulate_tier_toggle", { targetTier });
  }
}

export class DemoWebBridge implements CovalBridge {
  private identity: IdentityInfo = {
    fingerprintHex: "9b4f8c12a0e3d74b5c62a19d8e44f21c7b8812d0a34c95f1e2b3a4c5d6e7f809",
    shortId: "9B4F8C12A0E3",
    deviceName: "Windows Workstation",
    osName: "Windows 11 24H2",
    pqcSuite: "X25519MLKEM768 + ML-DSA-65 / Ed25519",
    qrUri: "coval://pair/eyJ2ZXIiOjEsImZwIjoiOWI0ZjhjMTJhMGUzZDc0YiIsInBvcnQiOjQ3ODkwfQ",
  };

  private state: CovalStatusSnapshot = {
    runtimeMode: "web-demo",
    connected: true,
    lanListeningPort: 47890,
    activePeerName: "Pixel 9 (Tier 1 无特权常驻)",
    capabilities: createTier1Manifest("Pixel 9", "Android 15"),
    peers: [
      {
        instanceName: "coval-pixel9._coval._udp.local.",
        deviceName: "Pixel 9",
        osName: "Android 15",
        fingerprint: "41c7d890e21b",
        tier: 1,
        addresses: ["192.168.1.48"],
        port: 47890,
      },
    ],
    trustedDevices: [
      {
        fingerprint: "41c7d890e21b33f4a1990182736455aabbccddeeff00112233445566778899aa",
        deviceName: "Pixel 9",
        osName: "Android 15",
        pairedAtMs: 1765610000000,
      },
    ],
    shareHub: [
      {
        id: "hub-1",
        kind: "image",
        name: "Screenshot_20261213_1045.png",
        mimeType: "image/png",
        sizeBytes: 1_248_900,
        preview: "自动同步来自 MediaStore 截图监听器",
        direction: "phone_to_pc",
        createdAtLabel: "刚刚",
      },
      {
        id: "hub-2",
        kind: "text",
        name: "会议纪要片段.txt",
        mimeType: "text/plain",
        sizeBytes: 312,
        preview: "https://github.com/Aa-creat/coval — 下一步 Phase 2 接 WinFsp P:\\",
        direction: "pc_to_phone",
        createdAtLabel: "3 分钟前",
      },
    ],
    clipboard: [
      {
        id: "clip-1",
        text: "验证码 639204（请勿泄露给他人）",
        source: "Android · Tile",
        timestampLabel: "10:42",
      },
      {
        id: "clip-2",
        text: "cargo test --workspace",
        source: "Windows",
        timestampLabel: "10:39",
      },
    ],
    clipboardPaused: false,
    notifications: [
      {
        key: "notif-wechat-1",
        appName: "微信",
        packageName: "com.tencent.mm",
        title: "林然",
        body: "文档发我一下，或者直接丢进 Share Hub",
        timestampLabel: "10:44",
        supportsInlineReply: true,
      },
      {
        key: "notif-sms-2",
        appName: "信息",
        packageName: "com.google.android.apps.messaging",
        title: "验证码通知",
        body: "【Coval】本次配对安全码校验已通过",
        timestampLabel: "10:36",
        supportsInlineReply: false,
      },
    ],
    transfers: [
      {
        id: "tx-1",
        fileName: "design_export.zip",
        sizeBytes: 18_432_000,
        progressPct: 100,
        sha256Short: "8e21a9c4",
        status: "completed",
      },
    ],
    sasCodePreview: "482 917",
  };

  async getIdentity(): Promise<IdentityInfo> {
    return structuredClone(this.identity);
  }

  async getSnapshot(): Promise<CovalStatusSnapshot> {
    return structuredClone(this.state);
  }

  async sendClipboard(text: string): Promise<CovalStatusSnapshot> {
    const trimmed = text.trim();
    if (trimmed) {
      this.state.clipboard = [
        {
          id: `clip-${Date.now()}`,
          text: trimmed,
          source: "Windows",
          timestampLabel: "刚刚",
        },
        ...this.state.clipboard,
      ];
    }
    return this.getSnapshot();
  }

  async toggleClipboardPaused(): Promise<CovalStatusSnapshot> {
    this.state.clipboardPaused = !this.state.clipboardPaused;
    return this.getSnapshot();
  }

  async stageShareHubText(name: string, text: string): Promise<CovalStatusSnapshot> {
    this.state.shareHub = [
      {
        id: `hub-${Date.now()}`,
        kind: "text",
        name: name || "便签片段.txt",
        mimeType: "text/plain",
        sizeBytes: text.length,
        preview: text,
        direction: "pc_to_phone",
        createdAtLabel: "刚刚",
      },
      ...this.state.shareHub,
    ];
    return this.getSnapshot();
  }

  async sendDemoFile(fileName: string, sizeBytes: number): Promise<CovalStatusSnapshot> {
    const id = `tx-${Date.now()}`;
    this.state.transfers = [
      {
        id,
        fileName,
        sizeBytes,
        progressPct: 100,
        sha256Short: "f3a1c09d",
        status: "completed",
      },
      ...this.state.transfers,
    ];
    this.state.shareHub = [
      {
        id: `hub-${Date.now()}`,
        kind: "file",
        name: fileName,
        mimeType: "application/octet-stream",
        sizeBytes,
        preview: "已通过 QUIC 独立流端到端校验并送达手机",
        direction: "pc_to_phone",
        createdAtLabel: "刚刚",
      },
      ...this.state.shareHub,
    ];
    return this.getSnapshot();
  }

  async replyNotification(key: string, replyText: string): Promise<CovalStatusSnapshot> {
    this.state.notifications = this.state.notifications.map((n) =>
      n.key === key ? { ...n, repliedText: replyText } : n,
    );
    return this.getSnapshot();
  }

  async dismissNotification(key: string): Promise<CovalStatusSnapshot> {
    this.state.notifications = this.state.notifications.filter((n) => n.key !== key);
    return this.getSnapshot();
  }

  async revokeTrustedDevice(fingerprint: string): Promise<CovalStatusSnapshot> {
    this.state.trustedDevices = this.state.trustedDevices.filter(
      (d) => d.fingerprint !== fingerprint,
    );
    return this.getSnapshot();
  }

  async simulateTierToggle(targetTier: CapabilityTier): Promise<CovalStatusSnapshot> {
    if (targetTier === "TIER_2_PRIVILEGED_AGENT") {
      this.state.capabilities = createTier2Manifest("Pixel 9", "Android 15");
      this.state.activePeerName = "Pixel 9 (Tier 2 USB 热插拔已激活)";
    } else {
      this.state.capabilities = createTier1Manifest("Pixel 9", "Android 15");
      this.state.activePeerName = "Pixel 9 (Tier 1 无特权常驻)";
    }
    return this.getSnapshot();
  }
}

export function createCovalBridge(): CovalBridge {
  if (typeof window !== "undefined" && window.__TAURI_INTERNALS__) {
    return new TauriBridge();
  }
  return new DemoWebBridge();
}
