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
  qrSvg?: string;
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
  source:
    | "Windows"
    | "Android · Tile"
    | "Android · ShareHub"
    | "Android · Tier 2"
    | "验证码一键提取";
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

export type VfsConflictPolicy = "fail" | "rename" | "overwrite";
export type MountBackendKind = "win_fsp" | "loopback_web_dav" | "in_app_only";

export interface VfsMountStatus {
  active: boolean;
  backend: MountBackendKind;
  driveLetter: string;
  mountPoint: string;
  webdavUrl: string | null;
  winfspRuntimeDetected: boolean;
  fallbackReason: string | null;
}

export interface VfsCacheStats {
  metadataHits: number;
  metadataMisses: number;
  readAheadHits: number;
  readAheadMisses: number;
}

export interface VfsEntry {
  path: string;
  name: string;
  isDir: boolean;
  sizeBytes: number;
  modifiedAtMs: number;
  mimeType: string;
  etag: string;
}

export interface VfsReadTextResult {
  path: string;
  content: string;
  sizeBytes: number;
  etag: string;
  cacheStats: VfsCacheStats;
}

export interface VfsWriteResult {
  entry: VfsEntry;
  resolvedPath: string;
  conflictRenamed: boolean;
  cacheStats: VfsCacheStats;
}

export interface SmsMessage {
  id: string;
  address: string;
  contactName: string;
  body: string;
  timestampLabel: string;
  incoming: boolean;
  otpCode?: string | null;
}

export interface ContactSummary {
  id: string;
  displayName: string;
  phoneNumbers: string[];
}

export interface CallAlert {
  callId: string;
  phoneNumber: string;
  contactName: string;
  state: "ringing" | "answered" | "ended";
  timestampLabel: string;
}

export interface PendingPairing {
  fingerprint: string;
  deviceName: string;
  osName: string;
  sasCode: string;
}

export interface LocalInterface {
  name: string;
  ip: string;
  kind: string;
  recommended: boolean;
}

export interface FirewallStatus {
  rulePresent: boolean;
  detail: string;
}

export interface CovalStatusSnapshot {
  runtimeMode: "tauri" | "web-demo";
  connected: boolean;
  transportMode?: "quic" | "bluetooth" | "offline";
  bluetoothConnected?: boolean;
  localIps?: string[];
  localInterfaces?: LocalInterface[];
  selectedIp?: string | null;
  firewallStatus?: FirewallStatus;
  lanListeningPort: number;
  activePeerName: string | null;
  pendingPairing?: PendingPairing | null;
  capabilities: CapabilityManifest;
  peers: DiscoveredPeer[];
  trustedDevices: TrustedDevice[];
  shareHub: ShareHubItem[];
  clipboard: ClipboardEntry[];
  clipboardPaused: boolean;
  notifications: PhoneNotification[];
  transfers: TransferProgress[];
  sasCodePreview: string;
  vfsMount: VfsMountStatus;
  vfsCacheStats: VfsCacheStats;
  screenshotAutoSync: boolean;
  smsMessages: SmsMessage[];
  contacts: ContactSummary[];
  activeCall: CallAlert | null;
}

export interface CovalBridge {
  getIdentity(): Promise<IdentityInfo>;
  setPreferredIp?(ip: string): Promise<IdentityInfo>;
  fixFirewallRule?(): Promise<CovalStatusSnapshot>;
  getSnapshot(): Promise<CovalStatusSnapshot>;
  connectPeer(
    host: string,
    port: number,
    expectedFingerprint?: string,
  ): Promise<CovalStatusSnapshot>;
  approvePairing(fingerprint: string): Promise<CovalStatusSnapshot>;
  rejectPairing(fingerprint: string): Promise<CovalStatusSnapshot>;
  pickAndSendFile(): Promise<CovalStatusSnapshot>;
  sendClipboard(text: string): Promise<CovalStatusSnapshot>;
  toggleClipboardPaused(): Promise<CovalStatusSnapshot>;
  toggleScreenshotAutoSync(): Promise<CovalStatusSnapshot>;
  stageShareHubText(name: string, text: string): Promise<CovalStatusSnapshot>;
  sendDemoFile(fileName: string, sizeBytes: number): Promise<CovalStatusSnapshot>;
  replyNotification(key: string, replyText: string): Promise<CovalStatusSnapshot>;
  dismissNotification(key: string): Promise<CovalStatusSnapshot>;
  revokeTrustedDevice(fingerprint: string): Promise<CovalStatusSnapshot>;
  simulateTierToggle(targetTier: CapabilityTier): Promise<CovalStatusSnapshot>;
  vfsListDir(path: string): Promise<VfsEntry[]>;
  vfsCreateDir(path: string): Promise<VfsEntry>;
  vfsReadText(path: string): Promise<VfsReadTextResult>;
  vfsWriteText(
    path: string,
    content: string,
    expectedEtag: string | null,
    conflictPolicy: VfsConflictPolicy,
  ): Promise<VfsWriteResult>;
  vfsDelete(path: string): Promise<void>;
  vfsToggleMount(preferWinfsp: boolean): Promise<CovalStatusSnapshot>;
  sendSms(address: string, body: string): Promise<CovalStatusSnapshot>;
  copyOtpCode(code: string): Promise<CovalStatusSnapshot>;
  dismissCallAlert(callId: string): Promise<CovalStatusSnapshot>;
  simulateIncomingCall(contactName: string, phoneNumber: string): Promise<CovalStatusSnapshot>;
}
