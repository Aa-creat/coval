import {
  type AccessJwtConfig,
  type FetchLike,
  type JwksCache,
  type PqcPopVerifier,
  decodeStandardBase64,
  verifyCloudflareAccessJwt,
} from "./access-jwt.ts";
import { handleAccessEnrollmentRequest } from "./access-enrollment-handler.ts";
import { secureJson } from "./crypto.ts";
import {
  DeviceRegistryStore,
  type DeviceRegistryOptions,
  type EnrolledDeviceRecord,
} from "./device-registry.ts";
import {
  FixedWindowRateLimiter,
  type FixedWindowRateLimiterOptions,
} from "./replay-and-rate-guard.ts";

export interface DeviceRegistryEnv {
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
}

export interface DeviceRegistryStorageLike {
  get<T = unknown>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
}

export interface DeviceRegistryStateLike {
  storage: DeviceRegistryStorageLike;
}

export interface DeviceRegistryDOOptions {
  nowMs?: () => number;
  jwksCache?: JwksCache;
  fetcher?: FetchLike;
  pqcVerifier?: PqcPopVerifier;
  storeOptions?: DeviceRegistryOptions;
  enrollRateLimit?: FixedWindowRateLimiterOptions;
  verifyRateLimit?: FixedWindowRateLimiterOptions;
  adminRateLimit?: FixedWindowRateLimiterOptions;
  maxBodyBytes?: number;
}

const STORAGE_KEY_DEVICES = "devices_v1";
const DEFAULT_MAX_BODY_BYTES = 32 * 1024;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

function isJsonContentType(raw: string | null): boolean {
  if (!raw) return false;
  const mediaType = raw.split(";", 1)[0]?.trim().toLowerCase();
  return mediaType === "application/json";
}

function sanitizeRateKey(raw: string, fallback: string): string {
  const cleaned = raw.trim().replace(/[^A-Za-z0-9._:@/-]/g, "_").slice(0, 120);
  return cleaned.length > 0 ? cleaned : fallback;
}

function extractClientKey(request: Request): string {
  const cfIp = request.headers.get("cf-connecting-ip");
  if (cfIp && cfIp.trim().length > 0) return sanitizeRateKey(cfIp, "unknown");
  const xff = request.headers.get("x-forwarded-for");
  if (xff && xff.trim().length > 0) {
    const first = xff.split(",", 1)[0] ?? "";
    return sanitizeRateKey(first, "unknown");
  }
  return "anonymous";
}

async function readBoundedJsonObject(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; obj: Record<string, unknown> } | { ok: false; status: number; error: string }> {
  if (!isJsonContentType(request.headers.get("content-type"))) {
    return { ok: false, status: 415, error: "unsupported_media_type" };
  }
  const declared = request.headers.get("content-length")?.trim();
  if (declared && /^\d+$/.test(declared) && Number(declared) > maxBytes) {
    return { ok: false, status: 413, error: "payload_too_large" };
  }
  if (!request.body) {
    return { ok: false, status: 400, error: "empty_body" };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel("payload_too_large").catch(() => undefined);
        return { ok: false, status: 413, error: "payload_too_large" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, status: 400, error: "body_read_failed" };
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  let text: string;
  try {
    text = TEXT_DECODER.decode(merged);
  } catch {
    return { ok: false, status: 400, error: "invalid_utf8" };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, status: 400, error: "invalid_json" };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { ok: false, status: 400, error: "invalid_json_object" };
  }
  return { ok: true, obj: parsed as Record<string, unknown> };
}

/**
 * Durable Object storing per-user enrolled device public keys (ES256 / PQC ML-DSA)
 * and enforcing atomic revocation, replay protection, and per-route rate limits.
 */
export class DeviceRegistryDO {
  private readonly state: DeviceRegistryStateLike;
  private readonly env: DeviceRegistryEnv;
  private readonly store: DeviceRegistryStore;
  private readonly nowMs: () => number;
  private readonly jwksCache?: JwksCache;
  private readonly fetcher?: FetchLike;
  private readonly pqcVerifier?: PqcPopVerifier;
  private readonly enrollLimiter: FixedWindowRateLimiter;
  private readonly verifyLimiter: FixedWindowRateLimiter;
  private readonly adminLimiter: FixedWindowRateLimiter;
  private readonly maxBodyBytes: number;
  private loaded = false;
  private loadPromise: Promise<void> | null = null;
  private mutationQueue: Promise<void> = Promise.resolve();

  constructor(
    state: DeviceRegistryStateLike,
    env: DeviceRegistryEnv,
    options: DeviceRegistryDOOptions = {},
  ) {
    this.state = state;
    this.env = env;
    this.store = new DeviceRegistryStore(options.storeOptions);
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.jwksCache = options.jwksCache;
    this.fetcher = options.fetcher;
    this.pqcVerifier = options.pqcVerifier;
    this.enrollLimiter = new FixedWindowRateLimiter(
      options.enrollRateLimit ?? { windowMs: 60_000, maxRequests: 20, maxKeys: 2048 },
    );
    this.verifyLimiter = new FixedWindowRateLimiter(
      options.verifyRateLimit ?? { windowMs: 60_000, maxRequests: 120, maxKeys: 4096 },
    );
    this.adminLimiter = new FixedWindowRateLimiter(
      options.adminRateLimit ?? { windowMs: 60_000, maxRequests: 30, maxKeys: 2048 },
    );
    this.maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  }

  async fetch(request: Request): Promise<Response> {
    const path = new URL(request.url).pathname;
    const method = request.method.toUpperCase();
    if (path === "/v1/enroll") {
      return method === "POST"
        ? this.handleEnroll(request)
        : secureJson({ ok: false, error: "method_not_allowed" }, 405, { Allow: "POST" });
    }
    if (path === "/v1/devices/verify") {
      return method === "POST"
        ? this.handleVerifyDeviceRequest(request)
        : secureJson({ ok: false, error: "method_not_allowed" }, 405, { Allow: "POST" });
    }
    if (path === "/v1/devices") {
      return method === "GET"
        ? this.handleListDevices(request)
        : secureJson({ ok: false, error: "method_not_allowed" }, 405, { Allow: "GET" });
    }
    if (path === "/v1/devices/revoke") {
      return method === "POST"
        ? this.handleRevokeDevice(request)
        : secureJson({ ok: false, error: "method_not_allowed" }, 405, { Allow: "POST" });
    }
    return secureJson({ ok: false, error: "not_found" }, 404);
  }

  private getAccessConfig(): AccessJwtConfig | null {
    const teamDomain = this.env.CF_ACCESS_TEAM_DOMAIN?.trim() ?? "";
    const audience = this.env.CF_ACCESS_AUD?.trim() ?? "";
    if (!teamDomain || !audience) return null;
    return { teamDomain, audience };
  }

  private async ensureLoaded(): Promise<void> {
    if (this.loaded) return;
    if (!this.loadPromise) {
      this.loadPromise = (async () => {
        const stored = await this.state.storage.get<EnrolledDeviceRecord[]>(STORAGE_KEY_DEVICES);
        if (Array.isArray(stored)) {
          this.store.importSnapshot(stored);
        }
        this.loaded = true;
      })().finally(() => {
        this.loadPromise = null;
      });
    }
    await this.loadPromise;
  }

  private enqueueMutation<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.mutationQueue.then(fn, fn);
    this.mutationQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private async authenticateAccessSubject(
    request: Request,
    nowMs: number,
  ): Promise<{ ok: true; subject: string } | { ok: false; response: Response }> {
    const config = this.getAccessConfig();
    if (!config) {
      return { ok: false, response: secureJson({ ok: false, error: "access_not_configured" }, 503) };
    }
    const jwt = request.headers.get("cf-access-jwt-assertion")?.trim() ?? "";
    if (!jwt) {
      return { ok: false, response: secureJson({ ok: false, error: "missing_access_jwt" }, 401) };
    }
    const verified = await verifyCloudflareAccessJwt(jwt, config, {
      nowMs,
      cache: this.jwksCache,
      fetcher: this.fetcher,
    });
    if (!verified.ok || !verified.claims) {
      return {
        ok: false,
        response: secureJson({ ok: false, error: verified.error ?? "access_jwt_rejected" }, verified.status),
      };
    }
    const subject = verified.claims.sub ?? verified.claims.email ?? "";
    if (!subject) {
      return { ok: false, response: secureJson({ ok: false, error: "jwt_subject_missing" }, 401) };
    }
    return { ok: true, subject };
  }

  private async handleEnroll(request: Request): Promise<Response> {
    const config = this.getAccessConfig();
    if (!config) {
      return secureJson({ ok: false, error: "access_not_configured" }, 503);
    }

    const nowMs = this.nowMs();
    const rate = this.enrollLimiter.check(`enroll:${extractClientKey(request)}`, nowMs);
    if (!rate.allowed) {
      return secureJson(
        { ok: false, error: rate.error ?? "rate_limited", retryAfterSec: rate.retryAfterSec },
        429,
        { "Retry-After": String(rate.retryAfterSec) },
      );
    }

    return handleAccessEnrollmentRequest(request, {
      config,
      nowMs: () => nowMs,
      cache: this.jwksCache,
      fetcher: this.fetcher,
      pqcVerifier: this.pqcVerifier,
      sink: async (record) => {
        const subject = record.enrolledBySub ?? record.enrolledByEmail ?? "";
        if (!subject) {
          return { ok: false, status: 401, error: "jwt_subject_missing" };
        }
        return this.enqueueMutation(async () => {
          await this.ensureLoaded();
          const before = this.store.exportSnapshot();
          const res = await this.store.enrollDevice({
            deviceId: record.deviceId,
            alg: record.alg,
            spkiBase64: record.devicePubKeyB64,
            subject,
            enrolledAtMs: record.enrolledAtMs,
            label: record.label,
          });
          if (!res.ok) {
            return { ok: false, status: res.status, error: res.error ?? "enroll_failed" };
          }
          try {
            await this.state.storage.put(STORAGE_KEY_DEVICES, this.store.exportSnapshot());
          } catch {
            this.store.importSnapshot(before);
            return { ok: false, status: 500, error: "storage_persist_failed" };
          }
          return { ok: true, created: res.status === 201 };
        });
      },
    });
  }

  private async handleVerifyDeviceRequest(request: Request): Promise<Response> {
    const bodyRes = await readBoundedJsonObject(request, this.maxBodyBytes);
    if (!bodyRes.ok) {
      return secureJson({ ok: false, error: bodyRes.error }, bodyRes.status);
    }
    const obj = bodyRes.obj;
    if (
      typeof obj.method !== "string" ||
      typeof obj.path !== "string" ||
      typeof obj.deviceId !== "string" ||
      typeof obj.alg !== "string" ||
      typeof obj.timestampMs !== "number" ||
      typeof obj.nonceHex !== "string" ||
      typeof obj.signatureB64Url !== "string" ||
      (obj.bodyB64 !== undefined && typeof obj.bodyB64 !== "string")
    ) {
      return secureJson({ ok: false, error: "missing_or_invalid_fields" }, 400);
    }

    const nowMs = this.nowMs();
    const rateKey = `verify:${sanitizeRateKey(obj.deviceId, "anon")}`;
    const rate = this.verifyLimiter.check(rateKey, nowMs);
    if (!rate.allowed) {
      return secureJson(
        { ok: false, error: rate.error ?? "rate_limited", retryAfterSec: rate.retryAfterSec },
        429,
        { "Retry-After": String(rate.retryAfterSec) },
      );
    }

    let bodyBytes: Uint8Array<ArrayBuffer>;
    if (!obj.bodyB64) {
      bodyBytes = new Uint8Array(new ArrayBuffer(0));
    } else {
      const decoded = decodeStandardBase64(obj.bodyB64);
      if (!decoded) {
        return secureJson({ ok: false, error: "invalid_body_base64" }, 400);
      }
      bodyBytes = decoded;
    }

    await this.ensureLoaded();
    const result = await this.store.verifyRequest(
      {
        method: obj.method,
        path: obj.path,
        body: bodyBytes,
        deviceId: obj.deviceId,
        alg: obj.alg,
        timestampMs: obj.timestampMs,
        nonceHex: obj.nonceHex,
        signatureB64Url: obj.signatureB64Url,
      },
      { nowMs, pqcVerifier: this.pqcVerifier },
    );

    if (!result.ok) {
      return secureJson({ ok: false, error: result.error ?? "unauthorized" }, result.status);
    }
    return secureJson(
      { ok: true, deviceId: result.deviceId, subject: result.subject, alg: result.alg },
      200,
    );
  }

  private async handleListDevices(request: Request): Promise<Response> {
    const nowMs = this.nowMs();
    const auth = await this.authenticateAccessSubject(request, nowMs);
    if (!auth.ok) return auth.response;

    const rate = this.adminLimiter.check(`list:${sanitizeRateKey(auth.subject, "user")}`, nowMs);
    if (!rate.allowed) {
      return secureJson(
        { ok: false, error: rate.error ?? "rate_limited", retryAfterSec: rate.retryAfterSec },
        429,
        { "Retry-After": String(rate.retryAfterSec) },
      );
    }

    await this.ensureLoaded();
    const devices = this.store.listDevicesBySubject(auth.subject);
    return secureJson({ ok: true, subject: auth.subject, devices }, 200);
  }

  private async handleRevokeDevice(request: Request): Promise<Response> {
    const nowMs = this.nowMs();
    const auth = await this.authenticateAccessSubject(request, nowMs);
    if (!auth.ok) return auth.response;

    const rate = this.adminLimiter.check(`revoke:${sanitizeRateKey(auth.subject, "user")}`, nowMs);
    if (!rate.allowed) {
      return secureJson(
        { ok: false, error: rate.error ?? "rate_limited", retryAfterSec: rate.retryAfterSec },
        429,
        { "Retry-After": String(rate.retryAfterSec) },
      );
    }

    const bodyRes = await readBoundedJsonObject(request, this.maxBodyBytes);
    if (!bodyRes.ok) {
      return secureJson({ ok: false, error: bodyRes.error }, bodyRes.status);
    }
    const { deviceId, reason } = bodyRes.obj;
    if (typeof deviceId !== "string") {
      return secureJson({ ok: false, error: "missing_device_id" }, 400);
    }
    if (reason !== undefined && (typeof reason !== "string" || CONTROL_CHAR_RE.test(reason))) {
      return secureJson({ ok: false, error: "invalid_reason" }, 400);
    }

    return this.enqueueMutation(async () => {
      await this.ensureLoaded();
      const before = this.store.exportSnapshot();
      const res = this.store.revokeDevice(deviceId, auth.subject, nowMs, reason);
      if (!res.ok) {
        return secureJson({ ok: false, error: res.error ?? "revoke_failed" }, res.status);
      }
      try {
        await this.state.storage.put(STORAGE_KEY_DEVICES, this.store.exportSnapshot());
      } catch {
        this.store.importSnapshot(before);
        return secureJson({ ok: false, error: "storage_persist_failed" }, 500);
      }
      return secureJson({ ok: true, record: res.record }, 200);
    });
  }
}
