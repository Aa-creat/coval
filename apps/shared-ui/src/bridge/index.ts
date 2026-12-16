import type {
  CapabilityManifest,
  CapabilityTier,
  CovalBridge,
  CovalStatusSnapshot,
  IdentityInfo,
  VfsConflictPolicy,
  VfsEntry,
  VfsReadTextResult,
  VfsWriteResult,
} from "./types";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: {
      invoke<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T>;
    };
  }
}

export function createTier1Manifest(
  deviceName = "Pixel 9",
  osName = "Android 15",
): CapabilityManifest {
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

export function createTier2Manifest(
  deviceName = "Pixel 9",
  osName = "Android 15",
): CapabilityManifest {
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

  connectPeer(
    host: string,
    port: number,
    expectedFingerprint?: string,
  ): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("connect_peer", {
      host,
      port,
      expectedFingerprint: expectedFingerprint ?? null,
    });
  }

  approvePairing(fingerprint: string): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("approve_pairing", { fingerprint });
  }

  rejectPairing(fingerprint: string): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("reject_pairing", { fingerprint });
  }

  pickAndSendFile(): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("pick_and_send_file");
  }

  sendClipboard(text: string): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("send_clipboard", { text });
  }

  toggleClipboardPaused(): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("toggle_clipboard_paused");
  }

  toggleScreenshotAutoSync(): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("toggle_screenshot_auto_sync");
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

  vfsListDir(path: string): Promise<VfsEntry[]> {
    return this.invoke<VfsEntry[]>("vfs_list_dir", { path });
  }

  vfsCreateDir(path: string): Promise<VfsEntry> {
    return this.invoke<VfsEntry>("vfs_create_dir", { path });
  }

  vfsReadText(path: string): Promise<VfsReadTextResult> {
    return this.invoke<VfsReadTextResult>("vfs_read_text", { path });
  }

  vfsWriteText(
    path: string,
    content: string,
    expectedEtag: string | null,
    conflictPolicy: VfsConflictPolicy,
  ): Promise<VfsWriteResult> {
    return this.invoke<VfsWriteResult>("vfs_write_text", {
      path,
      content,
      expectedEtag,
      conflictPolicy,
    });
  }

  vfsDelete(path: string): Promise<void> {
    return this.invoke<void>("vfs_delete", { path });
  }

  vfsToggleMount(preferWinfsp: boolean): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("vfs_toggle_mount", { preferWinfsp });
  }

  sendSms(address: string, body: string): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("send_sms", { address, body });
  }

  copyOtpCode(code: string): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("copy_otp_code", { code });
  }

  dismissCallAlert(callId: string): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("dismiss_call_alert", { callId });
  }

  simulateIncomingCall(contactName: string, phoneNumber: string): Promise<CovalStatusSnapshot> {
    return this.invoke<CovalStatusSnapshot>("simulate_incoming_call", {
      contactName,
      phoneNumber,
    });
  }
}

interface DemoVfsNode {
  path: string;
  isDir: boolean;
  content: string;
  mimeType: string;
  modifiedAtMs: number;
  etag: string;
}

function normalizeDemoPath(raw: string): string {
  const cleaned = raw.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
  if (!cleaned) return "";
  const parts = cleaned.split("/");
  if (parts.some((p) => !p || p === "." || p === ".." || p.includes(":"))) {
    throw new Error(`非法路径：${raw}`);
  }
  return parts.join("/");
}

function parentPath(norm: string): string {
  const idx = norm.lastIndexOf("/");
  return idx < 0 ? "" : norm.slice(0, idx);
}

function baseName(norm: string): string {
  if (!norm) return "/";
  const idx = norm.lastIndexOf("/");
  return idx < 0 ? norm : norm.slice(idx + 1);
}

function conflictRename(norm: string, attempt: number): string {
  const parent = parentPath(norm);
  const name = baseName(norm);
  const dot = name.lastIndexOf(".");
  const renamed =
    dot > 0
      ? `${name.slice(0, dot)} (conflict ${attempt})${name.slice(dot)}`
      : `${name} (conflict ${attempt})`;
  return parent ? `${parent}/${renamed}` : renamed;
}

function guessMime(path: string, isDir: boolean): string {
  if (isDir) return "inode/directory";
  const lower = path.toLowerCase();
  if (lower.endsWith(".png")) return "image/png";
  if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
  if (lower.endsWith(".md")) return "text/markdown";
  if (lower.endsWith(".json")) return "application/json";
  if (lower.endsWith(".pdf")) return "application/pdf";
  return "text/plain";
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

  private vfsNodes: Map<string, DemoVfsNode> = new Map([
    [
      "DCIM",
      {
        path: "DCIM",
        isDir: true,
        content: "",
        mimeType: "inode/directory",
        modifiedAtMs: 1765610000000,
        etag: "v1-0-1765610000000",
      },
    ],
    [
      "DCIM/Screenshots",
      {
        path: "DCIM/Screenshots",
        isDir: true,
        content: "",
        mimeType: "inode/directory",
        modifiedAtMs: 1765610100000,
        etag: "v1-0-1765610100000",
      },
    ],
    [
      "DCIM/Screenshots/Screenshot_20261213_1045.png",
      {
        path: "DCIM/Screenshots/Screenshot_20261213_1045.png",
        isDir: false,
        content: "[PNG 二进制截图预览 · 来自 Android MediaStore 实时监听]",
        mimeType: "image/png",
        modifiedAtMs: 1765610200000,
        etag: "v1-1248900-1765610200000",
      },
    ],
    [
      "Documents",
      {
        path: "Documents",
        isDir: true,
        content: "",
        mimeType: "inode/directory",
        modifiedAtMs: 1765610000000,
        etag: "v1-0-1765610000000",
      },
    ],
    [
      "Documents/phase2-notes.md",
      {
        path: "Documents/phase2-notes.md",
        isDir: false,
        content: "# Coval Phase 2\n- core-vfs 128KiB 预读与冲突安全写\n- WinFsp P:\\ 与本地 WebDAV 自动回退\n",
        mimeType: "text/markdown",
        modifiedAtMs: 1765610300000,
        etag: "v1-92-1765610300000",
      },
    ],
    [
      "Download",
      {
        path: "Download",
        isDir: true,
        content: "",
        mimeType: "inode/directory",
        modifiedAtMs: 1765610000000,
        etag: "v1-0-1765610000000",
      },
    ],
  ]);

  private state: CovalStatusSnapshot = {
    runtimeMode: "web-demo",
    connected: true,
    lanListeningPort: 47890,
    localIps: ["192.168.1.105", "192.168.137.1"],
    localInterfaces: [
      { name: "WLAN", ip: "192.168.1.105", kind: "wifi", recommended: true },
      { name: "本地连接* 10", ip: "192.168.137.1", kind: "hotspot", recommended: false },
    ],
    selectedIp: "192.168.1.105",
    firewallStatus: {
      rulePresent: false,
      detail: "未检测到 Coval UDP 47890 入站放行规则（演示模式可一键配置）",
    },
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
        preview: "https://github.com/Aa-creat/coval — Phase 2 已接入 core-vfs 与 WebDAV 回退",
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
    vfsMount: {
      active: false,
      backend: "in_app_only",
      driveLetter: "P:",
      mountPoint: "P:\\",
      webdavUrl: null,
      winfspRuntimeDetected: false,
      fallbackReason: "未检测到 WinFsp 运行时，挂载时将自动回退到本地环回 WebDAV（零内核驱动）",
    },
    vfsCacheStats: {
      metadataHits: 4,
      metadataMisses: 2,
      readAheadHits: 3,
      readAheadMisses: 1,
    },
    screenshotAutoSync: true,
    smsMessages: [
      {
        id: "sms-1",
        address: "10690999",
        contactName: "云服务安全中心",
        body: "【云服务】您的登录验证码为 849201，5分钟内有效，请勿泄露。",
        timestampLabel: "10:45",
        incoming: true,
        otpCode: "849201",
      },
      {
        id: "sms-2",
        address: "+8613800138000",
        contactName: "林然",
        body: "刚截了一张原型图，Coval 已经自动推到你电脑中转站了吧？",
        timestampLabel: "10:41",
        incoming: true,
        otpCode: null,
      },
    ],
    contacts: [
      { id: "c-1", displayName: "林然", phoneNumbers: ["+8613800138000"] },
      { id: "c-2", displayName: "周屿", phoneNumbers: ["+8613911223344"] },
      { id: "c-3", displayName: "产品设计组", phoneNumbers: ["+8613666778899"] },
    ],
    activeCall: {
      callId: "call-1",
      phoneNumber: "+8613800138000",
      contactName: "林然",
      state: "ringing",
      timestampLabel: "响铃中",
    },
  };

  async getIdentity(): Promise<IdentityInfo> {
    return structuredClone(this.identity);
  }

  async setPreferredIp(ip: string): Promise<IdentityInfo> {
    this.state.selectedIp = ip;
    this.identity = { ...this.identity, qrUri: `coval://pair/demo-preview-${ip}` };
    return this.getIdentity();
  }

  async fixFirewallRule(): Promise<CovalStatusSnapshot> {
    this.state.firewallStatus = {
      rulePresent: true,
      detail: "已配置 Coval UDP 入站放行规则",
    };
    return this.getSnapshot();
  }

  async getSnapshot(): Promise<CovalStatusSnapshot> {
    return structuredClone(this.state);
  }

  async connectPeer(
    _host: string,
    _port: number,
    _expectedFingerprint?: string,
  ): Promise<CovalStatusSnapshot> {
    this.state.connected = true;
    return this.getSnapshot();
  }

  async approvePairing(_fingerprint: string): Promise<CovalStatusSnapshot> {
    this.state.pendingPairing = null;
    return this.getSnapshot();
  }

  async rejectPairing(_fingerprint: string): Promise<CovalStatusSnapshot> {
    this.state.pendingPairing = null;
    return this.getSnapshot();
  }

  async pickAndSendFile(): Promise<CovalStatusSnapshot> {
    return this.sendDemoFile("demo-picked-file.txt", 2048);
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

  async toggleScreenshotAutoSync(): Promise<CovalStatusSnapshot> {
    this.state.screenshotAutoSync = !this.state.screenshotAutoSync;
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

  private toVfsEntry(node: DemoVfsNode): VfsEntry {
    return {
      path: node.path,
      name: baseName(node.path),
      isDir: node.isDir,
      sizeBytes: node.isDir ? 0 : node.content.length,
      modifiedAtMs: node.modifiedAtMs,
      mimeType: node.mimeType,
      etag: node.etag,
    };
  }

  async vfsListDir(path: string): Promise<VfsEntry[]> {
    const norm = normalizeDemoPath(path);
    this.state.vfsCacheStats.metadataHits += 1;
    const entries: VfsEntry[] = [];
    for (const node of this.vfsNodes.values()) {
      if (parentPath(node.path) === norm) {
        entries.push(this.toVfsEntry(node));
      }
    }
    entries.sort((a, b) => Number(b.isDir) - Number(a.isDir) || a.name.localeCompare(b.name));
    return entries;
  }

  async vfsCreateDir(path: string): Promise<VfsEntry> {
    const norm = normalizeDemoPath(path);
    if (!norm) throw new Error("目录名不能为空");
    if (this.vfsNodes.has(norm)) throw new Error(`目录已存在：${norm}`);
    const now = Date.now();
    const node: DemoVfsNode = {
      path: norm,
      isDir: true,
      content: "",
      mimeType: "inode/directory",
      modifiedAtMs: now,
      etag: `v1-0-${now}`,
    };
    this.vfsNodes.set(norm, node);
    return this.toVfsEntry(node);
  }

  async vfsReadText(path: string): Promise<VfsReadTextResult> {
    const norm = normalizeDemoPath(path);
    const node = this.vfsNodes.get(norm);
    if (!node || node.isDir) {
      throw new Error(`未找到文件：${norm}`);
    }
    this.state.vfsCacheStats.readAheadHits += 1;
    return {
      path: node.path,
      content: node.content,
      sizeBytes: node.content.length,
      etag: node.etag,
      cacheStats: structuredClone(this.state.vfsCacheStats),
    };
  }

  async vfsWriteText(
    path: string,
    content: string,
    expectedEtag: string | null,
    conflictPolicy: VfsConflictPolicy,
  ): Promise<VfsWriteResult> {
    const norm = normalizeDemoPath(path);
    if (!norm) throw new Error("文件路径不能为空");

    let targetPath = norm;
    const existing = this.vfsNodes.get(norm);
    if (existing) {
      const hasConflict =
        expectedEtag !== null ? expectedEtag !== existing.etag : conflictPolicy !== "overwrite";
      if (hasConflict) {
        if (conflictPolicy === "fail") {
          throw new Error(`写入冲突：${norm} 已被修改`);
        }
        if (conflictPolicy === "rename") {
          let attempt = 1;
          while (this.vfsNodes.has(conflictRename(norm, attempt))) {
            attempt += 1;
          }
          targetPath = conflictRename(norm, attempt);
        }
      }
    }

    // Ensure parent directories exist
    const segments = parentPath(targetPath).split("/").filter(Boolean);
    let acc = "";
    for (const seg of segments) {
      acc = acc ? `${acc}/${seg}` : seg;
      if (!this.vfsNodes.has(acc)) {
        const ts = Date.now();
        this.vfsNodes.set(acc, {
          path: acc,
          isDir: true,
          content: "",
          mimeType: "inode/directory",
          modifiedAtMs: ts,
          etag: `v1-0-${ts}`,
        });
      }
    }

    const now = Date.now();
    const node: DemoVfsNode = {
      path: targetPath,
      isDir: false,
      content,
      mimeType: guessMime(targetPath, false),
      modifiedAtMs: now,
      etag: `v1-${content.length}-${now}`,
    };
    this.vfsNodes.set(targetPath, node);
    this.state.vfsCacheStats.metadataMisses += 1;

    return {
      entry: this.toVfsEntry(node),
      resolvedPath: targetPath,
      conflictRenamed: targetPath !== norm,
      cacheStats: structuredClone(this.state.vfsCacheStats),
    };
  }

  async vfsDelete(path: string): Promise<void> {
    const norm = normalizeDemoPath(path);
    if (!norm) throw new Error("不能删除根目录");
    const prefix = `${norm}/`;
    for (const key of Array.from(this.vfsNodes.keys())) {
      if (key === norm || key.startsWith(prefix)) {
        this.vfsNodes.delete(key);
      }
    }
  }

  async vfsToggleMount(preferWinfsp: boolean): Promise<CovalStatusSnapshot> {
    if (this.state.vfsMount.active) {
      this.state.vfsMount = {
        ...this.state.vfsMount,
        active: false,
        webdavUrl: null,
      };
    } else {
      const url = "http://127.0.0.1:47912/";
      this.state.vfsMount = {
        active: true,
        backend: "loopback_web_dav",
        driveLetter: "P:",
        mountPoint: url,
        webdavUrl: url,
        winfspRuntimeDetected: false,
        fallbackReason: preferWinfsp
          ? "未检测到 WinFsp 运行时，已自动回退到带鉴权的本地环回 WebDAV"
          : "已按用户选择启用本地环回 WebDAV（零内核驱动）",
      };
    }
    return this.getSnapshot();
  }

  async sendSms(address: string, body: string): Promise<CovalStatusSnapshot> {
    const trimmedAddr = address.trim();
    const trimmedBody = body.trim();
    if (!trimmedAddr || !trimmedBody) {
      return this.getSnapshot();
    }
    const matched = this.state.contacts.find((c) => c.phoneNumbers.includes(trimmedAddr));
    this.state.smsMessages = [
      {
        id: `sms-${Date.now()}`,
        address: trimmedAddr,
        contactName: matched?.displayName ?? trimmedAddr,
        body: trimmedBody,
        timestampLabel: "刚刚",
        incoming: false,
        otpCode: null,
      },
      ...this.state.smsMessages,
    ];
    return this.getSnapshot();
  }

  async copyOtpCode(code: string): Promise<CovalStatusSnapshot> {
    this.state.clipboard = [
      {
        id: `clip-otp-${Date.now()}`,
        text: code,
        source: "验证码一键提取",
        timestampLabel: "刚刚",
      },
      ...this.state.clipboard,
    ];
    return this.getSnapshot();
  }

  async dismissCallAlert(callId: string): Promise<CovalStatusSnapshot> {
    if (this.state.activeCall?.callId === callId) {
      this.state.activeCall = null;
    }
    return this.getSnapshot();
  }

  async simulateIncomingCall(
    contactName: string,
    phoneNumber: string,
  ): Promise<CovalStatusSnapshot> {
    this.state.activeCall = {
      callId: `call-${Date.now()}`,
      phoneNumber,
      contactName,
      state: "ringing",
      timestampLabel: "响铃中",
    };
    return this.getSnapshot();
  }
}

export function createCovalBridge(): CovalBridge {
  if (typeof window !== "undefined" && window.__TAURI_INTERNALS__) {
    return new TauriBridge();
  }
  return new DemoWebBridge();
}
