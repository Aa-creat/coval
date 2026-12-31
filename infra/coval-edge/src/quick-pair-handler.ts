import { secureJson } from "./crypto.ts";
import { QuickPairStore } from "./quick-pair-store.ts";
import {
  FixedWindowRateLimiter,
  type FixedWindowRateLimiterOptions,
} from "./replay-and-rate-guard.ts";

export const QUICK_PAIR_REQUEST_PATH = "/v1/pair/request";
export const QUICK_PAIR_PENDING_PATH = "/v1/pair/pending";
export const QUICK_PAIR_ACCEPT_PATH = "/v1/pair/accept";
export const QUICK_PAIR_REJECT_PATH = "/v1/pair/reject";
export const QUICK_PAIR_CANCEL_PATH = "/v1/pair/cancel";
export const QUICK_PAIR_STATUS_PATH = "/v1/pair/status";

const QUICK_PAIR_PATH_SET = new Set([
  QUICK_PAIR_REQUEST_PATH,
  QUICK_PAIR_PENDING_PATH,
  QUICK_PAIR_ACCEPT_PATH,
  QUICK_PAIR_REJECT_PATH,
  QUICK_PAIR_CANCEL_PATH,
  QUICK_PAIR_STATUS_PATH,
]);

const DEFAULT_MAX_BODY_BYTES = 8_192;
const HEX_64_RE = /^[0-9a-f]{64}$/;
const REQUEST_ID_RE = /^[0-9a-f]{32,64}$/;
const DECIMAL_INT_RE = /^\d+$/;
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

export function isQuickPairPath(pathname: string): boolean {
  return QUICK_PAIR_PATH_SET.has(pathname);
}

export interface QuickPairAuthContext {
  subjectHash: string;
  deviceId: string;
}

export interface QuickPairHandlerOptions {
  store?: QuickPairStore;
  nowMs?: () => number;
  rateLimit?: FixedWindowRateLimiterOptions;
  maxBodyBytes?: number;
  /**
   * Optional active-device check against DeviceRegistryStore.
   * When provided, revoked/unknown callers receive 401 and inactive/cross-account targets receive 404.
   */
  isDeviceActive?: (subjectHash: string, deviceId: string) => boolean | Promise<boolean>;
}

function sanitizeRateKey(value: string, fallback: string): string {
  const cleaned = value.replace(/[^\x21-\x7e]/g, "_").slice(0, 80);
  return cleaned.length > 0 ? cleaned : fallback;
}

async function readBoundedJsonObject(
  request: Request,
  maxBytes: number,
): Promise<
  | { ok: true; obj: Record<string, unknown> }
  | { ok: false; status: number; error: string }
> {
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const trimmedLen = contentLength.trim();
    if (!DECIMAL_INT_RE.test(trimmedLen)) {
      return { ok: false, status: 400, error: "invalid_content_length" };
    }
    const parsedLen = Number(trimmedLen);
    if (!Number.isSafeInteger(parsedLen)) {
      return { ok: false, status: 400, error: "invalid_content_length" };
    }
    if (parsedLen > maxBytes) {
      return { ok: false, status: 413, error: "payload_too_large" };
    }
  }
  const reader = request.body?.getReader();
  if (!reader) {
    return { ok: false, status: 400, error: "empty_body" };
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          return { ok: false, status: 413, error: "payload_too_large" };
        }
        chunks.push(value);
      }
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
    text = UTF8_DECODER.decode(merged);
  } catch {
    return { ok: false, status: 400, error: "invalid_utf8" };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, status: 400, error: "invalid_json" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, status: 400, error: "invalid_json_object" };
  }
  return { ok: true, obj: parsed as Record<string, unknown> };
}

/**
 * HTTP route handler for RAM-only same-account Quick Pairing endpoints
 * (`spec/edge-doorbell.md` §2.7, Issues #173 & #133).
 */
export class QuickPairHandler {
  private readonly store: QuickPairStore;
  private readonly nowMs: () => number;
  private readonly rateLimiter: FixedWindowRateLimiter;
  private readonly maxBodyBytes: number;
  private readonly isDeviceActive?: (subjectHash: string, deviceId: string) => boolean | Promise<boolean>;

  constructor(options: QuickPairHandlerOptions = {}) {
    this.store = options.store ?? new QuickPairStore();
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.rateLimiter = new FixedWindowRateLimiter(
      options.rateLimit ?? { windowMs: 60_000, maxRequests: 60, maxKeys: 4096 },
    );
    this.maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
    this.isDeviceActive = options.isDeviceActive;
  }

  pruneExpired(nowMs = this.nowMs()): number {
    return this.store.pruneExpired(nowMs);
  }

  nextAlarmMs(): number | null {
    return this.store.nextAlarmMs();
  }

  async handle(request: Request, auth: QuickPairAuthContext): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();
    const nowMs = this.nowMs();

    if (!isQuickPairPath(path)) {
      return secureJson({ ok: false, error: "not_found" }, 404);
    }

    const expectedMethod =
      path === QUICK_PAIR_PENDING_PATH || path === QUICK_PAIR_STATUS_PATH ? "GET" : "POST";
    if (method !== expectedMethod) {
      return secureJson({ ok: false, error: "method_not_allowed" }, 405, { Allow: expectedMethod });
    }

    const subjectHash = auth.subjectHash.trim();
    const callerDeviceId = auth.deviceId.trim().toLowerCase();
    if (!subjectHash || !HEX_64_RE.test(callerDeviceId)) {
      return secureJson({ ok: false, error: "unauthorized" }, 401);
    }

    if (this.isDeviceActive) {
      const callerActive = await this.isDeviceActive(subjectHash, callerDeviceId);
      if (!callerActive) {
        return secureJson({ ok: false, error: "device_revoked_or_unknown" }, 401);
      }
    }

    const rate = this.rateLimiter.check(
      `qp:${sanitizeRateKey(callerDeviceId, "dev")}`,
      nowMs,
    );
    if (!rate.allowed) {
      return secureJson(
        { ok: false, error: rate.error ?? "rate_limited", retryAfterSec: rate.retryAfterSec },
        429,
        { "Retry-After": String(rate.retryAfterSec) },
      );
    }

    if (path === QUICK_PAIR_PENDING_PATH) {
      const pending = this.store.listPendingForTarget(subjectHash, callerDeviceId, nowMs);
      return secureJson({ ok: true, requests: pending }, 200);
    }

    if (path === QUICK_PAIR_STATUS_PATH) {
      const requestId = url.searchParams.get("requestId")?.trim().toLowerCase() ?? "";
      if (!requestId) {
        return secureJson({ ok: false, error: "missing_request_id" }, 400);
      }
      if (!REQUEST_ID_RE.test(requestId)) {
        return secureJson({ ok: false, error: "invalid_request_id" }, 400);
      }
      const res = this.store.getStatus(subjectHash, requestId, callerDeviceId, nowMs);
      if (!res.ok) return secureJson({ ok: false, error: res.error }, res.status);
      return secureJson({ ok: true, status: res.data.status, request: res.data }, 200);
    }

    const bodyRes = await readBoundedJsonObject(request, this.maxBodyBytes);
    if (!bodyRes.ok) {
      return secureJson({ ok: false, error: bodyRes.error }, bodyRes.status);
    }
    const body = bodyRes.obj;

    if (path === QUICK_PAIR_REQUEST_PATH) {
      const requestId = typeof body.requestId === "string" ? body.requestId.trim().toLowerCase() : "";
      const targetDeviceId =
        typeof body.targetDeviceId === "string" ? body.targetDeviceId.trim().toLowerCase() : "";
      const callerEphemeralPubKeyB64 =
        typeof body.callerEphemeralPubKeyB64 === "string" ? body.callerEphemeralPubKeyB64.trim() : "";
      const alg = typeof body.alg === "string" ? body.alg : undefined;
      const callerLabel = typeof body.callerLabel === "string" ? body.callerLabel : undefined;
      const ttlMs = typeof body.ttlMs === "number" ? body.ttlMs : undefined;

      if (body.alg !== undefined && typeof body.alg !== "string") {
        return secureJson({ ok: false, error: "unsupported_alg" }, 400);
      }
      if (body.callerLabel !== undefined && typeof body.callerLabel !== "string") {
        return secureJson({ ok: false, error: "invalid_caller_label" }, 400);
      }
      if (body.ttlMs !== undefined && typeof body.ttlMs !== "number") {
        return secureJson({ ok: false, error: "invalid_ttl" }, 400);
      }

      if (this.isDeviceActive && HEX_64_RE.test(targetDeviceId)) {
        const targetActive = await this.isDeviceActive(subjectHash, targetDeviceId);
        if (!targetActive) {
          return secureJson({ ok: false, error: "target_device_not_found" }, 404);
        }
      }

      const res = this.store.createRequest(
        {
          requestId,
          subjectHash,
          callerDeviceId,
          targetDeviceId,
          alg,
          callerEphemeralPubKeyB64,
          callerLabel,
          ttlMs,
        },
        nowMs,
      );
      if (!res.ok) return secureJson({ ok: false, error: res.error }, res.status);
      return secureJson(
        {
          ok: true,
          requestId: res.data.requestId,
          expiresAtMs: res.data.expiresAtMs,
          request: res.data,
        },
        201,
      );
    }

    if (path === QUICK_PAIR_ACCEPT_PATH) {
      const requestId = typeof body.requestId === "string" ? body.requestId.trim().toLowerCase() : "";
      const responderEphemeralPubKeyB64 =
        typeof body.responderEphemeralPubKeyB64 === "string"
          ? body.responderEphemeralPubKeyB64.trim()
          : "";
      const alg = typeof body.alg === "string" ? body.alg : undefined;
      const kemCiphertextB64 =
        typeof body.kemCiphertextB64 === "string" ? body.kemCiphertextB64.trim() : undefined;

      if (body.alg !== undefined && typeof body.alg !== "string") {
        return secureJson({ ok: false, error: "alg_mismatch" }, 400);
      }
      if (body.kemCiphertextB64 !== undefined && typeof body.kemCiphertextB64 !== "string") {
        return secureJson({ ok: false, error: "invalid_kem_ciphertext" }, 400);
      }

      const res = this.store.acceptRequest(
        {
          requestId,
          subjectHash,
          targetDeviceId: callerDeviceId,
          alg,
          responderEphemeralPubKeyB64,
          kemCiphertextB64,
        },
        nowMs,
      );
      if (!res.ok) return secureJson({ ok: false, error: res.error }, res.status);
      return secureJson({ ok: true, status: res.data.status, request: res.data }, 200);
    }

    const requestId = typeof body.requestId === "string" ? body.requestId.trim().toLowerCase() : "";
    const action = path === QUICK_PAIR_REJECT_PATH ? "reject" : "cancel";
    const res = this.store.rejectOrCancel(subjectHash, requestId, callerDeviceId, action, nowMs);
    if (!res.ok) return secureJson({ ok: false, error: res.error }, res.status);
    return secureJson({ ok: true, status: res.data.status, request: res.data }, 200);
  }
}
