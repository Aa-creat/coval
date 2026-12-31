import {
  decodeBase64Url,
  decodeStandardBase64,
  sha256Hex,
  SUPPORTED_ENROLL_ALGS,
  type PqcPopVerifier,
} from "./access-jwt.ts";

export const EDGE_REQ_TRANSCRIPT_PREFIX = "coval-edge-req-v1";
export const DEFAULT_REQ_SKEW_MS = 300_000;
export const DEFAULT_NONCE_TTL_MS = 600_000;
export const DEFAULT_MAX_DEVICES_PER_SUBJECT = 32;
export const DEFAULT_MAX_NONCE_ENTRIES = 4096;

const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "DELETE", "PATCH"]);
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX32_RE = /^[0-9a-f]{32}$/;

export interface EnrolledDeviceRecord {
  deviceId: string;
  alg: string;
  spkiBase64: string;
  subject: string;
  enrolledAtMs: number;
  revokedAtMs?: number;
  revokeReason?: string;
  label?: string;
}

export interface DeviceEnrollInput {
  deviceId: string;
  alg: string;
  spkiBase64: string;
  subject: string;
  enrolledAtMs: number;
  label?: string;
}

export interface DeviceEnrollResult {
  ok: boolean;
  status: number;
  error?: string;
  record?: EnrolledDeviceRecord;
}

export interface DeviceRevokeResult {
  ok: boolean;
  status: number;
  error?: string;
  record?: EnrolledDeviceRecord;
}

export interface EdgeDeviceRequestInput {
  method: string;
  path: string;
  body: Uint8Array<ArrayBuffer>;
  deviceId: string;
  alg: string;
  timestampMs: number;
  nonceHex: string;
  signatureB64Url: string;
}

export interface EdgeDeviceVerifyOptions {
  nowMs?: number;
  maxClockSkewMs?: number;
  nonceTtlMs?: number;
  pqcVerifier?: PqcPopVerifier;
}

export interface EdgeDeviceVerifyResult {
  ok: boolean;
  status: number;
  error?: string;
  deviceId?: string;
  subject?: string;
  alg?: string;
}

export interface DeviceRegistryOptions {
  maxDevicesPerSubject?: number;
  maxNonceEntries?: number;
}

function hexDigitValue(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  return -1;
}

export function isValidEdgeMethod(method: string): boolean {
  return ALLOWED_METHODS.has(method);
}

export function isValidEdgePath(path: string): boolean {
  if (!path || path.charCodeAt(0) !== 0x2f) return false;
  if (path.includes("..")) return false;
  for (let i = 0; i < path.length; i++) {
    const c = path.charCodeAt(i);
    if (c <= 0x20 || c >= 0x7f || c === 0x3f || c === 0x23 || c === 0x5c) return false;
    if (c === 0x25) {
      if (i + 2 >= path.length) return false;
      const hi = hexDigitValue(path.charCodeAt(i + 1));
      const lo = hexDigitValue(path.charCodeAt(i + 2));
      if (hi < 0 || lo < 0) return false;
      const decoded = (hi << 4) | lo;
      if (
        decoded <= 0x20 || decoded >= 0x7f ||
        decoded === 0x2e || decoded === 0x2f || decoded === 0x5c ||
        decoded === 0x3f || decoded === 0x23 || decoded === 0x25
      ) {
        return false;
      }
      i += 2;
    }
  }
  return true;
}

export function buildEdgeRequestCanonicalString(
  method: string,
  path: string,
  deviceId: string,
  alg: string,
  timestampMs: number,
  nonceHex: string,
  bodyHashHex: string,
): string {
  return `${EDGE_REQ_TRANSCRIPT_PREFIX}\n${method}\n${path}\n${deviceId}\n${alg}\n${timestampMs}\n${nonceHex}\n${bodyHashHex}`;
}

export class DeviceRegistryStore {
  private readonly devices = new Map<string, EnrolledDeviceRecord>();
  private readonly seenNonces = new Map<string, number>();
  private readonly maxDevicesPerSubject: number;
  private readonly maxNonceEntries: number;

  constructor(options: DeviceRegistryOptions = {}) {
    this.maxDevicesPerSubject =
      typeof options.maxDevicesPerSubject === "number" &&
      Number.isInteger(options.maxDevicesPerSubject) &&
      options.maxDevicesPerSubject > 0
        ? options.maxDevicesPerSubject
        : DEFAULT_MAX_DEVICES_PER_SUBJECT;
    this.maxNonceEntries =
      typeof options.maxNonceEntries === "number" &&
      Number.isInteger(options.maxNonceEntries) &&
      options.maxNonceEntries > 0
        ? options.maxNonceEntries
        : DEFAULT_MAX_NONCE_ENTRIES;
  }

  async enrollDevice(input: DeviceEnrollInput): Promise<DeviceEnrollResult> {
    if (!HEX64_RE.test(input.deviceId)) {
      return { ok: false, status: 400, error: "invalid_device_id" };
    }
    if (!SUPPORTED_ENROLL_ALGS.has(input.alg)) {
      return { ok: false, status: 400, error: "unsupported_algorithm" };
    }
    if (!input.subject || input.subject.trim().length === 0) {
      return { ok: false, status: 400, error: "invalid_subject" };
    }
    if (!Number.isFinite(input.enrolledAtMs) || input.enrolledAtMs <= 0) {
      return { ok: false, status: 400, error: "invalid_timestamp" };
    }
    const spkiBytes = decodeStandardBase64(input.spkiBase64);
    if (!spkiBytes || spkiBytes.byteLength === 0) {
      return { ok: false, status: 400, error: "invalid_spki" };
    }
    const computedId = await sha256Hex(spkiBytes);
    if (computedId !== input.deviceId) {
      return { ok: false, status: 400, error: "device_id_mismatch" };
    }

    const existing = this.devices.get(input.deviceId);
    if (existing) {
      if (existing.revokedAtMs !== undefined) {
        return { ok: false, status: 403, error: "device_revoked" };
      }
      if (existing.subject !== input.subject) {
        return { ok: false, status: 409, error: "device_id_conflict" };
      }
      if (existing.alg !== input.alg || existing.spkiBase64 !== input.spkiBase64) {
        return { ok: false, status: 409, error: "device_key_immutable" };
      }
      if (input.label !== undefined) {
        existing.label = input.label.slice(0, 64);
      }
      return { ok: true, status: 200, record: { ...existing } };
    }

    let activeCount = 0;
    for (const rec of this.devices.values()) {
      if (rec.subject === input.subject && rec.revokedAtMs === undefined) activeCount++;
    }
    if (activeCount >= this.maxDevicesPerSubject) {
      return { ok: false, status: 429, error: "max_devices_exceeded" };
    }

    const record: EnrolledDeviceRecord = {
      deviceId: input.deviceId,
      alg: input.alg,
      spkiBase64: input.spkiBase64,
      subject: input.subject,
      enrolledAtMs: input.enrolledAtMs,
      ...(input.label ? { label: input.label.slice(0, 64) } : {}),
    };
    this.devices.set(input.deviceId, record);
    return { ok: true, status: 201, record: { ...record } };
  }

  revokeDevice(
    deviceId: string,
    subject: string,
    revokedAtMs: number,
    reason?: string,
  ): DeviceRevokeResult {
    if (!HEX64_RE.test(deviceId)) {
      return { ok: false, status: 400, error: "invalid_device_id" };
    }
    if (!Number.isFinite(revokedAtMs) || revokedAtMs <= 0) {
      return { ok: false, status: 400, error: "invalid_timestamp" };
    }
    const existing = this.devices.get(deviceId);
    if (!existing) return { ok: false, status: 404, error: "device_not_found" };
    if (existing.subject !== subject) return { ok: false, status: 403, error: "forbidden_subject" };
    if (existing.revokedAtMs === undefined) {
      existing.revokedAtMs = revokedAtMs;
      if (reason) existing.revokeReason = reason.slice(0, 128);
    }
    return { ok: true, status: 200, record: { ...existing } };
  }

  getDevice(deviceId: string): EnrolledDeviceRecord | undefined {
    const rec = this.devices.get(deviceId);
    return rec ? { ...rec } : undefined;
  }

  listDevicesBySubject(subject: string): EnrolledDeviceRecord[] {
    const out: EnrolledDeviceRecord[] = [];
    for (const rec of this.devices.values()) {
      if (rec.subject === subject) out.push({ ...rec });
    }
    return out;
  }

  exportSnapshot(): EnrolledDeviceRecord[] {
    return Array.from(this.devices.values(), (r) => ({ ...r }));
  }

  importSnapshot(records: readonly EnrolledDeviceRecord[]): void {
    if (!Array.isArray(records)) {
      throw new TypeError("Snapshot records must be an array.");
    }
    const next = new Map<string, EnrolledDeviceRecord>();
    const activeBySubject = new Map<string, number>();

    for (const rec of records) {
      if (rec === null || typeof rec !== "object") continue;
      if (typeof rec.deviceId !== "string" || !HEX64_RE.test(rec.deviceId)) continue;
      if (typeof rec.alg !== "string" || !SUPPORTED_ENROLL_ALGS.has(rec.alg)) continue;
      if (typeof rec.subject !== "string" || rec.subject.trim().length === 0) continue;
      if (typeof rec.spkiBase64 !== "string") continue;
      const spkiBytes = decodeStandardBase64(rec.spkiBase64);
      if (!spkiBytes || spkiBytes.byteLength === 0) continue;
      if (typeof rec.enrolledAtMs !== "number" || !Number.isFinite(rec.enrolledAtMs) || rec.enrolledAtMs <= 0) {
        continue;
      }
      if (
        rec.revokedAtMs !== undefined &&
        (typeof rec.revokedAtMs !== "number" || !Number.isFinite(rec.revokedAtMs) || rec.revokedAtMs <= 0)
      ) {
        continue;
      }

      const prev = next.get(rec.deviceId);
      if (prev) {
        // Never resurrect a revoked device; if a duplicate marks an active device revoked, preserve revocation.
        if (prev.revokedAtMs === undefined && rec.revokedAtMs !== undefined) {
          prev.revokedAtMs = rec.revokedAtMs;
          if (typeof rec.revokeReason === "string" && rec.revokeReason.length > 0) {
            prev.revokeReason = rec.revokeReason.slice(0, 128);
          }
          activeBySubject.set(prev.subject, Math.max(0, (activeBySubject.get(prev.subject) ?? 1) - 1));
        }
        continue;
      }

      if (rec.revokedAtMs === undefined) {
        const count = activeBySubject.get(rec.subject) ?? 0;
        if (count >= this.maxDevicesPerSubject) continue;
        activeBySubject.set(rec.subject, count + 1);
      }

      const clean: EnrolledDeviceRecord = {
        deviceId: rec.deviceId,
        alg: rec.alg,
        spkiBase64: rec.spkiBase64,
        subject: rec.subject,
        enrolledAtMs: rec.enrolledAtMs,
        ...(rec.revokedAtMs !== undefined ? { revokedAtMs: rec.revokedAtMs } : {}),
        ...(typeof rec.revokeReason === "string" && rec.revokeReason.length > 0
          ? { revokeReason: rec.revokeReason.slice(0, 128) }
          : {}),
        ...(typeof rec.label === "string" && rec.label.length > 0
          ? { label: rec.label.slice(0, 64) }
          : {}),
      };
      next.set(clean.deviceId, clean);
    }

    this.devices.clear();
    for (const [k, v] of next) {
      this.devices.set(k, v);
    }
  }

  async verifyRequest(
    req: EdgeDeviceRequestInput,
    options: EdgeDeviceVerifyOptions = {},
  ): Promise<EdgeDeviceVerifyResult> {
    if (!isValidEdgeMethod(req.method)) return { ok: false, status: 400, error: "invalid_method" };
    if (!isValidEdgePath(req.path)) return { ok: false, status: 400, error: "invalid_path" };
    if (!HEX64_RE.test(req.deviceId)) return { ok: false, status: 401, error: "invalid_device_id" };
    if (!SUPPORTED_ENROLL_ALGS.has(req.alg)) return { ok: false, status: 400, error: "unsupported_algorithm" };
    if (!HEX32_RE.test(req.nonceHex)) return { ok: false, status: 401, error: "invalid_nonce" };

    const nowMs = options.nowMs ?? Date.now();
    const maxSkewMs = options.maxClockSkewMs ?? DEFAULT_REQ_SKEW_MS;
    const nonceTtlMs = options.nonceTtlMs ?? DEFAULT_NONCE_TTL_MS;
    if (
      !Number.isFinite(nowMs) || nowMs < 0 ||
      !Number.isFinite(maxSkewMs) || maxSkewMs < 0 ||
      !Number.isFinite(nonceTtlMs) || nonceTtlMs <= 0
    ) {
      return { ok: false, status: 400, error: "invalid_verifier_options" };
    }
    if (
      !Number.isSafeInteger(req.timestampMs) ||
      req.timestampMs <= 0 ||
      Math.abs(nowMs - req.timestampMs) > maxSkewMs
    ) {
      return { ok: false, status: 409, error: "timestamp_out_of_window" };
    }

    const record = this.devices.get(req.deviceId);
    if (!record) return { ok: false, status: 401, error: "device_not_enrolled" };
    if (record.revokedAtMs !== undefined) return { ok: false, status: 403, error: "device_revoked" };
    if (record.alg !== req.alg) return { ok: false, status: 401, error: "algorithm_mismatch" };

    this.pruneExpiredNonces(nowMs);
    const nonceKey = `${req.deviceId}:${req.nonceHex}`;
    const existingExpiry = this.seenNonces.get(nonceKey);
    if (existingExpiry !== undefined && existingExpiry > nowMs) {
      return { ok: false, status: 409, error: "nonce_replayed" };
    }

    const spkiBytes = decodeStandardBase64(record.spkiBase64);
    if (!spkiBytes) return { ok: false, status: 500, error: "corrupted_device_record" };
    const sigBytes = decodeBase64Url(req.signatureB64Url);
    if (!sigBytes || sigBytes.byteLength === 0) {
      return { ok: false, status: 401, error: "invalid_signature_encoding" };
    }

    const bodyHashHex = await sha256Hex(req.body);
    const canonical = buildEdgeRequestCanonicalString(
      req.method, req.path, req.deviceId, req.alg, req.timestampMs, req.nonceHex, bodyHashHex,
    );
    const canonicalBytes = new TextEncoder().encode(canonical) as Uint8Array<ArrayBuffer>;

    if (req.alg === "ES256") {
      if (sigBytes.byteLength !== 64) {
        return { ok: false, status: 401, error: "invalid_es256_signature_length" };
      }
      try {
        const pubKey = await crypto.subtle.importKey(
          "spki", spkiBytes, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"],
        );
        const valid = await crypto.subtle.verify(
          { name: "ECDSA", hash: "SHA-256" }, pubKey, sigBytes, canonicalBytes,
        );
        if (!valid) return { ok: false, status: 401, error: "invalid_signature" };
      } catch {
        return { ok: false, status: 401, error: "invalid_public_key" };
      }
    } else {
      if (!options.pqcVerifier) return { ok: false, status: 501, error: "pqc_verifier_unavailable" };
      const valid = await options.pqcVerifier(req.alg, spkiBytes, canonicalBytes, sigBytes);
      if (!valid) return { ok: false, status: 401, error: "invalid_signature" };
    }

    // Re-check nonce synchronously after async verification to close concurrent TOCTOU replay races.
    const currentExpiry = this.seenNonces.get(nonceKey);
    if (currentExpiry !== undefined && currentExpiry > nowMs) {
      return { ok: false, status: 409, error: "nonce_replayed" };
    }

    // Record nonce only after cryptographic signature verification succeeds to prevent cache poisoning.
    this.recordNonce(nonceKey, nowMs + nonceTtlMs);
    return { ok: true, status: 200, deviceId: record.deviceId, subject: record.subject, alg: record.alg };
  }

  private pruneExpiredNonces(nowMs: number): void {
    for (const [k, exp] of this.seenNonces) {
      if (exp <= nowMs) this.seenNonces.delete(k);
    }
  }

  private recordNonce(key: string, expiresAtMs: number): void {
    if (this.seenNonces.size >= this.maxNonceEntries && !this.seenNonces.has(key)) {
      const oldestKey = this.seenNonces.keys().next().value;
      if (oldestKey !== undefined) this.seenNonces.delete(oldestKey);
    }
    this.seenNonces.set(key, expiresAtMs);
  }
}
