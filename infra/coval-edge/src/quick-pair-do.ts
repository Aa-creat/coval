import { DurableObject } from "cloudflare:workers";
import { secureJson } from "./crypto.ts";
import {
  QuickPairStore,
  type QuickPairAlg,
} from "./quick-pair-store.ts";

export interface QuickPairDoStorageLike {
  setAlarm(scheduledTime: number): Promise<void>;
  deleteAlarm?: () => Promise<void>;
  deleteAll?: () => Promise<void>;
}

export interface QuickPairDoStateLike {
  storage: QuickPairDoStorageLike;
}

export interface QuickPairEnv {}

export interface QuickPairDoOptions {
  nowMs?: () => number;
  maxBodyBytes?: number;
}

const DEFAULT_MAX_BODY_BYTES = 16_384;
const HEADER_SUBJECT = "X-Coval-Subject";
const HEADER_DEVICE_ID = "X-Coval-Device-Id";
const DECIMAL_INT_RE = /^\d+$/;
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

/**
 * Strictly RAM-only Durable Object for same-account cross-network quick-pairing rendezvous
 * (spec/edge-doorbell.md §1.2 & §2.7, Issues #173, #133, #126).
 * Ephemeral pairing keys are NEVER persisted to DO storage and are swept via alarm() + deleteAll().
 */
export class QuickPairDurableObject extends DurableObject<QuickPairEnv> {
  private readonly state: QuickPairDoStateLike;
  private readonly store = new QuickPairStore();
  private readonly nowMs: () => number;
  private readonly maxBodyBytes: number;
  private alarmAtMs = 0;

  constructor(
    state: QuickPairDoStateLike | DurableObjectState,
    envOrOptions: QuickPairEnv | QuickPairDoOptions = {},
    maybeOptions?: QuickPairDoOptions,
  ) {
    const isOptionsArg =
      maybeOptions === undefined &&
      envOrOptions !== null &&
      typeof envOrOptions === "object" &&
      ("nowMs" in envOrOptions || "maxBodyBytes" in envOrOptions);
    const options: QuickPairDoOptions =
      maybeOptions ?? (isOptionsArg ? (envOrOptions as QuickPairDoOptions) : {});
    super(state as DurableObjectState, (isOptionsArg ? {} : envOrOptions) as QuickPairEnv);
    this.state = state as QuickPairDoStateLike;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  }

  async fetch(request: Request): Promise<Response> {
    const subjectHash = request.headers.get(HEADER_SUBJECT)?.trim() ?? "";
    const deviceId = request.headers.get(HEADER_DEVICE_ID)?.trim().toLowerCase() ?? "";
    if (!subjectHash || !deviceId) {
      return secureJson({ ok: false, error: "missing_verified_identity" }, 401);
    }

    const url = new URL(request.url);
    const now = this.nowMs();

    switch (url.pathname) {
      case "/internal/pair/request":
        if (request.method !== "POST") return this.methodNotAllowed("POST");
        return this.handleCreate(request, subjectHash, deviceId, now);

      case "/internal/pair/pending": {
        if (request.method !== "GET") return this.methodNotAllowed("GET");
        const pending = this.store.listPendingForTarget(subjectHash, deviceId, now);
        await this.syncAlarm();
        return secureJson({ ok: true, requests: pending }, 200);
      }

      case "/internal/pair/accept":
        if (request.method !== "POST") return this.methodNotAllowed("POST");
        return this.handleAccept(request, subjectHash, deviceId, now);

      case "/internal/pair/reject":
        if (request.method !== "POST") return this.methodNotAllowed("POST");
        return this.handleRejectOrCancel(request, subjectHash, deviceId, "reject", now);

      case "/internal/pair/cancel":
        if (request.method !== "POST") return this.methodNotAllowed("POST");
        return this.handleRejectOrCancel(request, subjectHash, deviceId, "cancel", now);

      case "/internal/pair/status":
        if (request.method !== "GET") return this.methodNotAllowed("GET");
        return this.handleStatus(url, subjectHash, deviceId, now);

      default:
        return secureJson({ ok: false, error: "not_found" }, 404);
    }
  }

  async alarm(): Promise<void> {
    const now = this.nowMs();
    this.store.pruneExpired(now);
    const next = this.store.nextAlarmMs();
    if (next === null) {
      await this.state.storage.deleteAlarm?.();
      await this.state.storage.deleteAll?.();
      this.alarmAtMs = 0;
      return;
    }
    await this.state.storage.setAlarm(next);
    this.alarmAtMs = next;
  }

  private async handleCreate(
    request: Request,
    subjectHash: string,
    callerDeviceId: string,
    now: number,
  ): Promise<Response> {
    const parsed = await this.readJsonBody(request);
    if (!parsed.ok) return parsed.response;
    const body = parsed.data;

    const res = this.store.createRequest(
      {
        requestId: typeof body.requestId === "string" ? body.requestId : "",
        subjectHash,
        callerDeviceId,
        targetDeviceId: typeof body.targetDeviceId === "string" ? body.targetDeviceId : "",
        alg: (typeof body.alg === "string" ? body.alg : "X25519") as QuickPairAlg,
        callerEphemeralPubKeyB64:
          typeof body.callerEphemeralPubKeyB64 === "string" ? body.callerEphemeralPubKeyB64 : "",
        callerLabel: typeof body.callerLabel === "string" ? body.callerLabel : undefined,
        ttlMs: typeof body.ttlMs === "number" ? body.ttlMs : undefined,
      },
      now,
    );
    await this.syncAlarm();
    if (!res.ok) return secureJson({ ok: false, error: res.error }, res.status);
    return secureJson(
      {
        ok: true,
        requestId: res.data.requestId,
        expiresAtMs: res.data.expiresAtMs,
        request: res.data,
      },
      res.status,
    );
  }

  private async handleAccept(
    request: Request,
    subjectHash: string,
    targetDeviceId: string,
    now: number,
  ): Promise<Response> {
    const parsed = await this.readJsonBody(request);
    if (!parsed.ok) return parsed.response;
    const body = parsed.data;

    const res = this.store.acceptRequest(
      {
        requestId: typeof body.requestId === "string" ? body.requestId : "",
        subjectHash,
        targetDeviceId,
        responderEphemeralPubKeyB64:
          typeof body.responderEphemeralPubKeyB64 === "string" ? body.responderEphemeralPubKeyB64 : "",
        alg: typeof body.alg === "string" ? (body.alg as QuickPairAlg) : undefined,
        kemCiphertextB64: typeof body.kemCiphertextB64 === "string" ? body.kemCiphertextB64 : undefined,
      },
      now,
    );
    await this.syncAlarm();
    if (!res.ok) return secureJson({ ok: false, error: res.error }, res.status);
    return secureJson({ ok: true, status: res.data.status, request: res.data }, 200);
  }

  private async handleRejectOrCancel(
    request: Request,
    subjectHash: string,
    actorDeviceId: string,
    action: "reject" | "cancel",
    now: number,
  ): Promise<Response> {
    const parsed = await this.readJsonBody(request);
    if (!parsed.ok) return parsed.response;
    const requestId = typeof parsed.data.requestId === "string" ? parsed.data.requestId : "";

    const res = this.store.rejectOrCancel(subjectHash, requestId, actorDeviceId, action, now);
    await this.syncAlarm();
    if (!res.ok) return secureJson({ ok: false, error: res.error }, res.status);
    return secureJson({ ok: true, status: res.data.status, request: res.data }, 200);
  }

  private async handleStatus(
    url: URL,
    subjectHash: string,
    actorDeviceId: string,
    now: number,
  ): Promise<Response> {
    const requestId = url.searchParams.get("requestId")?.trim() ?? "";
    if (!requestId) {
      return secureJson({ ok: false, error: "missing_request_id" }, 400);
    }

    const res = this.store.getStatus(subjectHash, requestId, actorDeviceId, now);
    await this.syncAlarm();
    if (!res.ok) return secureJson({ ok: false, error: res.error }, res.status);
    return secureJson({ ok: true, status: res.data.status, request: res.data }, 200);
  }

  private async syncAlarm(): Promise<void> {
    const next = this.store.nextAlarmMs();
    if (next === null) {
      if (this.alarmAtMs !== 0) {
        await this.state.storage.deleteAlarm?.();
        await this.state.storage.deleteAll?.();
        this.alarmAtMs = 0;
      }
      return;
    }
    if (this.alarmAtMs === 0 || next < this.alarmAtMs) {
      await this.state.storage.setAlarm(next);
      this.alarmAtMs = next;
    }
  }

  private async readJsonBody(
    request: Request,
  ): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; response: Response }> {
    const contentLength = request.headers.get("content-length");
    if (contentLength !== null) {
      const trimmedLen = contentLength.trim();
      if (!DECIMAL_INT_RE.test(trimmedLen)) {
        return { ok: false, response: secureJson({ ok: false, error: "invalid_content_length" }, 400) };
      }
      const parsedLen = Number(trimmedLen);
      if (!Number.isSafeInteger(parsedLen)) {
        return { ok: false, response: secureJson({ ok: false, error: "invalid_content_length" }, 400) };
      }
      if (parsedLen > this.maxBodyBytes) {
        return { ok: false, response: secureJson({ ok: false, error: "payload_too_large" }, 413) };
      }
    }

    const reader = request.body?.getReader();
    if (!reader) {
      return { ok: false, response: secureJson({ ok: false, error: "empty_body" }, 400) };
    }
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > this.maxBodyBytes) {
            await reader.cancel().catch(() => undefined);
            return { ok: false, response: secureJson({ ok: false, error: "payload_too_large" }, 413) };
          }
          chunks.push(value);
        }
      }
    } catch {
      return { ok: false, response: secureJson({ ok: false, error: "body_read_failed" }, 400) };
    }

    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }

    let raw: string;
    try {
      raw = UTF8_DECODER.decode(merged);
    } catch {
      return { ok: false, response: secureJson({ ok: false, error: "invalid_utf8" }, 400) };
    }

    try {
      const parsed: unknown = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return { ok: false, response: secureJson({ ok: false, error: "invalid_json_object" }, 400) };
      }
      return { ok: true, data: parsed as Record<string, unknown> };
    } catch {
      return { ok: false, response: secureJson({ ok: false, error: "invalid_json" }, 400) };
    }
  }

  private methodNotAllowed(allow: string): Response {
    return secureJson({ ok: false, error: "method_not_allowed" }, 405, { Allow: allow });
  }
}
