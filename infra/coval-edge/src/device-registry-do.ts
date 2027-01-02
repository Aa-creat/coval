import { DurableObject } from "cloudflare:workers";
import {
  type AccessJwtConfig,
  type FetchLike,
  type JwksCache,
  type PqcPopVerifier,
  verifyCloudflareAccessJwt,
} from "./access-jwt.ts";
import {
  type EnrollmentRecord,
  type EnrollmentSinkResult,
  handleAccessEnrollmentRequest,
} from "./access-enrollment-handler.ts";
import {
  BROWSER_ENROLL_COMPLETE_PATH,
  BROWSER_ENROLL_START_PATH,
  BrowserEnrollGrantStore,
  handleBrowserEnrollComplete,
  handleBrowserEnrollStart,
} from "./auth-enroll-pkce.ts";
import { secureJson } from "./crypto.ts";
import {
  DeviceRegistryStore,
  type DeviceRegistryOptions,
  type EnrolledDeviceRecord,
} from "./device-registry.ts";
import {
  extractClientKey,
  parseRevokeDevicePayload,
  parseVerifyDevicePayload,
  readBoundedJsonObject,
  sanitizeRateKey,
} from "./device-registry-http.ts";
import {
  executeDeviceRotation,
  parseRotateDevicePayload,
} from "./device-rotation.ts";
import { verifyMlDsaSpkiSignature } from "./pqc-ml-dsa.ts";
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
  pqcVerifier?: PqcPopVerifier | null;
  storeOptions?: DeviceRegistryOptions;
  enrollRateLimit?: FixedWindowRateLimiterOptions;
  verifyRateLimit?: FixedWindowRateLimiterOptions;
  adminRateLimit?: FixedWindowRateLimiterOptions;
  maxBodyBytes?: number;
}

const STORAGE_KEY_DEVICES = "devices_v1";
const DEFAULT_MAX_BODY_BYTES = 64 * 1024;

/**
 * Durable Object storing per-user enrolled device public keys (ES256 / PQC ML-DSA)
 * and enforcing atomic revocation, replay protection, and per-route rate limits.
 */
export class DeviceRegistryDO extends DurableObject<DeviceRegistryEnv> {
  private readonly state: DeviceRegistryStateLike;
  private readonly storeOptions?: DeviceRegistryOptions;
  private readonly store: DeviceRegistryStore;
  private readonly nowMs: () => number;
  private readonly jwksCache?: JwksCache;
  private readonly fetcher?: FetchLike;
  private readonly pqcVerifier?: PqcPopVerifier;
  private readonly enrollLimiter: FixedWindowRateLimiter;
  private readonly verifyLimiter: FixedWindowRateLimiter;
  private readonly verifyDeviceLimiter: FixedWindowRateLimiter;
  private readonly adminLimiter: FixedWindowRateLimiter;
  private readonly browserGrants = new BrowserEnrollGrantStore();
  private readonly maxBodyBytes: number;
  private loaded = false;
  private loadPromise: Promise<boolean> | null = null;
  private mutationQueue: Promise<void> = Promise.resolve();

  constructor(
    state: DeviceRegistryStateLike | DurableObjectState,
    env: DeviceRegistryEnv,
    options: DeviceRegistryDOOptions = {},
  ) {
    super(state as DurableObjectState, env);
    this.state = state as DeviceRegistryStateLike;
    this.storeOptions = options.storeOptions;
    this.store = new DeviceRegistryStore(options.storeOptions);
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.jwksCache = options.jwksCache;
    this.fetcher = options.fetcher;
    this.pqcVerifier = options.pqcVerifier === undefined ? verifyMlDsaSpkiSignature : (options.pqcVerifier ?? undefined);
    const verifyOpts = options.verifyRateLimit ?? { windowMs: 60_000, maxRequests: 120, maxKeys: 4096 };
    this.enrollLimiter = new FixedWindowRateLimiter(
      options.enrollRateLimit ?? { windowMs: 60_000, maxRequests: 20, maxKeys: 2048 },
    );
    this.verifyLimiter = new FixedWindowRateLimiter(verifyOpts);
    this.verifyDeviceLimiter = new FixedWindowRateLimiter(verifyOpts);
    this.adminLimiter = new FixedWindowRateLimiter(
      options.adminRateLimit ?? { windowMs: 60_000, maxRequests: 30, maxKeys: 2048 },
    );
    this.maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  }

  async fetch(request: Request): Promise<Response> {
    const path = new URL(request.url).pathname;
    const method = request.method.toUpperCase();
    const denyMethod = (allow: string) => secureJson({ ok: false, error: "method_not_allowed" }, 405, { Allow: allow });
    if (path === "/v1/enroll") return method === "POST" ? this.handleEnroll(request) : denyMethod("POST");
    if (path === BROWSER_ENROLL_START_PATH) return this.handleBrowserEnrollStartRoute(request);
    if (path === BROWSER_ENROLL_COMPLETE_PATH) return this.handleBrowserEnrollCompleteRoute(request);
    if (path === "/v1/devices/verify") return method === "POST" ? this.handleVerifyDeviceRequest(request) : denyMethod("POST");
    if (path === "/v1/devices" || path === "/internal/devices") {
      return method === "GET" ? this.handleListDevices(request, path === "/internal/devices") : denyMethod("GET");
    }
    if (path === "/v1/devices/revoke" || path === "/internal/devices/revoke") {
      return method === "POST" ? this.handleRevokeDevice(request, path === "/internal/devices/revoke") : denyMethod("POST");
    }
    if (path === "/internal/devices/rotate") return method === "POST" ? this.handleRotateDevice(request) : denyMethod("POST");
    return secureJson({ ok: false, error: "not_found" }, 404);
  }

  private getAccessConfig(): AccessJwtConfig | null {
    const teamDomain = this.env.CF_ACCESS_TEAM_DOMAIN?.trim() ?? "";
    const audience = this.env.CF_ACCESS_AUD?.trim() ?? "";
    if (!teamDomain || !audience) return null;
    return { teamDomain, audience };
  }

  private async ensureLoaded(): Promise<boolean> {
    if (this.loaded) return true;
    if (!this.loadPromise) {
      this.loadPromise = (async () => {
        try {
          const stored = await this.state.storage.get<EnrolledDeviceRecord[]>(STORAGE_KEY_DEVICES);
          if (Array.isArray(stored)) this.store.importSnapshot(stored);
          this.loaded = true;
          return true;
        } catch {
          return false;
        }
      })().finally(() => {
        this.loadPromise = null;
      });
    }
    return this.loadPromise;
  }

  private createStagedStore(): DeviceRegistryStore {
    const staged = new DeviceRegistryStore(this.storeOptions);
    staged.importSnapshot(this.store.exportSnapshot());
    return staged;
  }

  private rateLimited(retryAfterSec: number, error?: string): Response {
    return secureJson(
      { ok: false, error: error ?? "rate_limited", retryAfterSec },
      429,
      { "Retry-After": String(retryAfterSec) },
    );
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

  private persistEnrollmentRecord(record: EnrollmentRecord): Promise<EnrollmentSinkResult> {
    const subject = record.enrolledBySub ?? record.enrolledByEmail ?? "";
    if (!subject) return Promise.resolve({ ok: false, status: 401, error: "jwt_subject_missing" });
    return this.enqueueMutation(async () => {
      if (!(await this.ensureLoaded())) {
        return { ok: false, status: 500, error: "storage_load_failed" };
      }
      const staged = this.createStagedStore();
      const res = await staged.enrollDevice({
        deviceId: record.deviceId,
        alg: record.alg,
        spkiBase64: record.devicePubKeyB64,
        subject,
        enrolledAtMs: record.enrolledAtMs,
        label: record.label,
      });
      if (!res.ok) return { ok: false, status: res.status, error: res.error ?? "enroll_failed" };
      const nextSnapshot = staged.exportSnapshot();
      try {
        await this.state.storage.put(STORAGE_KEY_DEVICES, nextSnapshot);
      } catch {
        return { ok: false, status: 500, error: "storage_persist_failed" };
      }
      this.store.importSnapshot(nextSnapshot);
      return { ok: true, created: res.status === 201 };
    });
  }

  private async handleBrowserEnrollStartRoute(request: Request): Promise<Response> {
    const config = this.getAccessConfig();
    if (!config) {
      return secureJson({ ok: false, error: "access_not_configured" }, 503);
    }
    const nowMs = this.nowMs();
    const rate = this.enrollLimiter.check(`enroll-start:${extractClientKey(request)}`, nowMs);
    if (!rate.allowed) return this.rateLimited(rate.retryAfterSec, rate.error);
    return handleBrowserEnrollStart(request, {
      config,
      grantStore: this.browserGrants,
      nowMs: () => nowMs,
      cache: this.jwksCache,
      fetcher: this.fetcher,
    });
  }

  private async handleBrowserEnrollCompleteRoute(request: Request): Promise<Response> {
    const nowMs = this.nowMs();
    const rate = this.enrollLimiter.check(`enroll-complete:${extractClientKey(request)}`, nowMs);
    if (!rate.allowed) return this.rateLimited(rate.retryAfterSec, rate.error);
    return handleBrowserEnrollComplete(request, {
      grantStore: this.browserGrants,
      nowMs: () => nowMs,
      pqcVerifier: this.pqcVerifier,
      sink: (record) => this.persistEnrollmentRecord(record),
    });
  }

  private async handleEnroll(request: Request): Promise<Response> {
    const config = this.getAccessConfig();
    if (!config) {
      return secureJson({ ok: false, error: "access_not_configured" }, 503);
    }

    const nowMs = this.nowMs();
    const rate = this.enrollLimiter.check(`enroll:${extractClientKey(request)}`, nowMs);
    if (!rate.allowed) return this.rateLimited(rate.retryAfterSec, rate.error);

    return handleAccessEnrollmentRequest(request, {
      config,
      nowMs: () => nowMs,
      cache: this.jwksCache,
      fetcher: this.fetcher,
      pqcVerifier: this.pqcVerifier,
      sink: (record) => this.persistEnrollmentRecord(record),
    });
  }

  private async handleVerifyDeviceRequest(request: Request): Promise<Response> {
    const nowMs = this.nowMs();
    const srcRate = this.verifyLimiter.check(`verify-src:${extractClientKey(request)}`, nowMs);
    if (!srcRate.allowed) return this.rateLimited(srcRate.retryAfterSec, srcRate.error);

    const bodyRes = await readBoundedJsonObject(request, this.maxBodyBytes);
    if (!bodyRes.ok) return secureJson({ ok: false, error: bodyRes.error }, bodyRes.status);
    const parsed = parseVerifyDevicePayload(bodyRes.obj);
    if (!parsed.ok) return secureJson({ ok: false, error: parsed.error }, parsed.status);

    if (!(await this.ensureLoaded())) {
      return secureJson({ ok: false, error: "storage_load_failed" }, 500);
    }
    const result = await this.store.verifyRequest(parsed.payload, {
      nowMs,
      pqcVerifier: this.pqcVerifier,
    });

    if (!result.ok || !result.deviceId) {
      return secureJson({ ok: false, error: result.error ?? "unauthorized" }, result.status);
    }
    const devRate = this.verifyDeviceLimiter.check(
      `verify-dev:${sanitizeRateKey(result.deviceId, "dev")}`,
      nowMs,
    );
    if (!devRate.allowed) return this.rateLimited(devRate.retryAfterSec, devRate.error);

    return secureJson(
      { ok: true, deviceId: result.deviceId, subject: result.subject, alg: result.alg },
      200,
    );
  }

  private resolveAdminSubject(
    request: Request,
    nowMs: number,
    isInternalVerified: boolean,
  ): Promise<{ ok: true; subject: string } | { ok: false; response: Response }> {
    if (!isInternalVerified) return this.authenticateAccessSubject(request, nowMs);
    const subject = request.headers.get("x-coval-subject")?.trim() ?? "";
    return Promise.resolve(
      subject
        ? { ok: true, subject }
        : { ok: false, response: secureJson({ ok: false, error: "missing_verified_identity" }, 401) },
    );
  }

  private async handleListDevices(request: Request, isInternalVerified = false): Promise<Response> {
    const nowMs = this.nowMs();
    const auth = await this.resolveAdminSubject(request, nowMs, isInternalVerified);
    if (!auth.ok) return auth.response;

    const rate = this.adminLimiter.check(`list:${sanitizeRateKey(auth.subject, "user")}`, nowMs);
    if (!rate.allowed) return this.rateLimited(rate.retryAfterSec, rate.error);

    if (!(await this.ensureLoaded())) {
      return secureJson({ ok: false, error: "storage_load_failed" }, 500);
    }
    const devices = this.store.listDevicesBySubject(auth.subject);
    return secureJson({ ok: true, subject: auth.subject, devices }, 200);
  }

  private async handleRevokeDevice(request: Request, isInternalVerified = false): Promise<Response> {
    const nowMs = this.nowMs();
    const auth = await this.resolveAdminSubject(request, nowMs, isInternalVerified);
    if (!auth.ok) return auth.response;

    const rate = this.adminLimiter.check(`revoke:${sanitizeRateKey(auth.subject, "user")}`, nowMs);
    if (!rate.allowed) return this.rateLimited(rate.retryAfterSec, rate.error);

    const bodyRes = await readBoundedJsonObject(request, this.maxBodyBytes);
    if (!bodyRes.ok) return secureJson({ ok: false, error: bodyRes.error }, bodyRes.status);
    const parsed = parseRevokeDevicePayload(bodyRes.obj);
    if (!parsed.ok) return secureJson({ ok: false, error: parsed.error }, parsed.status);

    return this.enqueueMutation(async () => {
      if (!(await this.ensureLoaded())) {
        return secureJson({ ok: false, error: "storage_load_failed" }, 500);
      }
      const staged = this.createStagedStore();
      const res = staged.revokeDevice(parsed.payload.deviceId, auth.subject, nowMs, parsed.payload.reason);
      if (!res.ok) return secureJson({ ok: false, error: res.error ?? "revoke_failed" }, res.status);
      const nextSnapshot = staged.exportSnapshot();
      try {
        await this.state.storage.put(STORAGE_KEY_DEVICES, nextSnapshot);
      } catch {
        return secureJson({ ok: false, error: "storage_persist_failed" }, 500);
      }
      this.store.importSnapshot(nextSnapshot);
      return secureJson({ ok: true, record: res.record }, 200);
    });
  }

  private async handleRotateDevice(request: Request): Promise<Response> {
    const nowMs = this.nowMs();
    const subject = request.headers.get("x-coval-subject")?.trim() ?? "";
    const deviceId = request.headers.get("x-coval-device-id")?.trim().toLowerCase() ?? "";
    if (!subject || !deviceId) {
      return secureJson({ ok: false, error: "missing_verified_identity" }, 401);
    }

    const rate = this.adminLimiter.check(`rotate:${sanitizeRateKey(subject, "user")}`, nowMs);
    if (!rate.allowed) return this.rateLimited(rate.retryAfterSec, rate.error);

    const bodyRes = await readBoundedJsonObject(request, this.maxBodyBytes);
    if (!bodyRes.ok) return secureJson({ ok: false, error: bodyRes.error }, bodyRes.status);
    const parsed = parseRotateDevicePayload(bodyRes.obj);
    if (!parsed.ok) return secureJson({ ok: false, error: parsed.error }, parsed.status);

    return this.enqueueMutation(async () => {
      if (!(await this.ensureLoaded())) {
        return secureJson({ ok: false, error: "storage_load_failed" }, 500);
      }
      const res = await executeDeviceRotation(
        this.store.exportSnapshot(),
        deviceId,
        subject,
        parsed.payload,
        { nowMs, pqcVerifier: this.pqcVerifier },
      );
      if (!res.ok) return secureJson({ ok: false, error: res.error }, res.status);

      const staged = new DeviceRegistryStore(this.storeOptions);
      staged.importSnapshot(res.nextSnapshot);
      if (!staged.getDevice(res.newRecord.deviceId)) {
        return secureJson({ ok: false, error: "rotation_commit_failed" }, 500);
      }
      const nextSnapshot = staged.exportSnapshot();
      try {
        await this.state.storage.put(STORAGE_KEY_DEVICES, nextSnapshot);
      } catch {
        return secureJson({ ok: false, error: "storage_persist_failed" }, 500);
      }
      this.store.importSnapshot(nextSnapshot);
      return secureJson(
        {
          ok: true,
          oldDeviceId: res.oldRecord.deviceId,
          newDeviceId: res.newRecord.deviceId,
          alg: res.newRecord.alg,
          rotatedAtMs: nowMs,
          record: res.newRecord,
        },
        200,
      );
    });
  }
}
