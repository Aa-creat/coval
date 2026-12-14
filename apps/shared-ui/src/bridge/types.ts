export type CapabilityTier = "TIER_1_UNPRIVILEGED" | "TIER_2_PRIVILEGED_AGENT";

export interface CapabilityManifest {
  tier: CapabilityTier;
  vfs: boolean;
  shareHub: boolean;
  clipboardWrite: boolean;
  clipboardBgRead: boolean;
  notifications: boolean;
  screenMode: "SCREEN_NONE" | "SCREEN_MEDIA_PROJECTION" | "SCREEN_SHELL_VIRTUAL_DISPLAY";
  inputMode: "INPUT_NONE" | "INPUT_A11Y_IME" | "INPUT_SHELL_INJECT";
  webcam: boolean;
  smsCalls: boolean;
  widgetsMode: "WIDGETS_BUILT_IN_CARDS" | "WIDGETS_HOST_STREAMING";
  tetheringMode: "TETHERING_SETTINGS_SHORTCUT" | "TETHERING_SHELL_DIRECT";
  deviceName: string;
  osName: string;
}

export interface IdentityInfo {
  fingerprintHex: string;
  shortId: string;
  deviceName: string;
  osName: string;
  pqcSuite: string;
  qrUri: string;
}

export interface DiscoveredPeer {
  instanceName: string;
  deviceName: string;
  osName: string;
  fingerprint: string;
  tier: number;
  addresses: string[];
  port: number;
}

export interface TrustedDevice {
  fingerprint: string;
  deviceName: string;
  osName: string;
  pairedAtMs: number;
}

export interface ShareHubItem {
  id: string;
  kind: "file" | "image" | "text";
  name: string;
  mimeType: string;
  sizeBytes: number;
  preview: string;
  direction: "phone_to_pc" | "pc_to_phone";
  createdAtLabel: string;
}

export interface ClipboardEntry {
  id: string;
  text: string;
  source: "Windows" | "Android · Tile" | "Android · ShareHub" | "Android · Tier 2";
  timestampLabel: string;
}

export interface PhoneNotification {
  key: string;
  appName: string;
  packageName: string;
  title: string;
  body: string;
  timestampLabel: string;
  supportsInlineReply: boolean;
  repliedText?: string;
}

export interface TransferProgress {
  id: string;
  fileName: string;
  sizeBytes: number;
  progressPct: number;
  sha256Short: string;
  status: "completed" | "transferring" | "failed";
}

export interface CovalStatusSnapshot {
  runtimeMode: "tauri" | "web-demo";
  connected: boolean;
  lanListeningPort: number;
  activePeerName: string | null;
  capabilities: CapabilityManifest;
  peers: DiscoveredPeer[];
  trustedDevices: TrustedDevice[];
  shareHub: ShareHubItem[];
  clipboard: ClipboardEntry[];
  clipboardPaused: boolean;
  notifications: PhoneNotification[];
  transfers: TransferProgress[];
  sasCodePreview: string;
}

export interface CovalBridge {
  getIdentity(): Promise<IdentityInfo>;
  getSnapshot(): Promise<CovalStatusSnapshot>;
  sendClipboard(text: string): Promise<CovalStatusSnapshot>;
  toggleClipboardPaused(): Promise<CovalStatusSnapshot>;
  stageShareHubText(name: string, text: string): Promise<CovalStatusSnapshot>;
  sendDemoFile(fileName: string, sizeBytes: number): Promise<CovalStatusSnapshot>;
  replyNotification(key: string, replyText: string): Promise<CovalStatusSnapshot>;
  dismissNotification(key: string): Promise<CovalStatusSnapshot>;
  revokeTrustedDevice(fingerprint: string): Promise<CovalStatusSnapshot>;
  simulateTierToggle(targetTier: CapabilityTier): Promise<CovalStatusSnapshot>;
}
