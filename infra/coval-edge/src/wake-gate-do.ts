import {
  isHexString,
  openWakeTicket,
  secureJson,
  verifyCallerProofHex,
} from "./crypto.ts";

export interface WakeGateEnv {
  K_GW_HEX?: string;
  FCM_PROJECT_ID?: string;
  FCM_ACCESS_TOKEN?: string;
}

export interface WakeRequestBody {
  targetDeviceId: string;
  wakeTicket: string;
  timestampMs: number;
  nonceHex: string;
  callerProofHex: string;
  e2eeDoorbellB64: string;
}

const COOLDOWN_MS = 900_000; // 15 minutes
const SKEW_WINDOW_MS = 60_000;
const MAX_DOORBELL_B64_LEN = 768; // ~512B raw ciphertext
const MAX_TICKET_LEN = 2048;
const MAX_RECENT_NONCES = 1024;
const BASE64_RE = /^[A-Za-z0-9+/_-]+={0,2}$/;

export class WakeGateDO {
  private readonly env: WakeGateEnv;
  private lastWakeAtMs = 0;
  private readonly recentNonces = new Map<string, number>();

  constructor(_state: unknown, env: WakeGateEnv) {
    this.env = env;
  }

  async fetch(request: Request): Promise<Response> {
    if (request.method !== "POST") {
      return secureJson({ error: "method_not_allowed" }, 405);
    }
    if (!this.env.K_GW_HEX) {
      return secureJson({ error: "service_unavailable" }, 503);
    }

    let body: Partial<WakeRequestBody>;
    try {
      body = (await request.json()) as Partial<WakeRequestBody>;
    } catch {
      return secureJson({ error: "invalid_json" }, 400);
    }

    if (
      typeof body.targetDeviceId !== "string" ||
      !isHexString(body.targetDeviceId, 64) ||
      typeof body.wakeTicket !== "string" ||
      body.wakeTicket.length === 0 ||
      body.wakeTicket.length > MAX_TICKET_LEN ||
      typeof body.timestampMs !== "number" ||
      !Number.isFinite(body.timestampMs) ||
      typeof body.nonceHex !== "string" ||
      !isHexString(body.nonceHex, 32) ||
      typeof body.callerProofHex !== "string" ||
      typeof body.e2eeDoorbellB64 !== "string" ||
      body.e2eeDoorbellB64.length === 0 ||
      body.e2eeDoorbellB64.length > MAX_DOORBELL_B64_LEN ||
      !BASE64_RE.test(body.e2eeDoorbellB64)
    ) {
      return secureJson({ error: "invalid_request_fields" }, 400);
    }

    const now = Date.now();
    if (Math.abs(now - body.timestampMs) > SKEW_WINDOW_MS) {
      return secureJson({ error: "timestamp_out_of_window" }, 401);
    }

    this.pruneExpiredNonces(now);
    if (this.recentNonces.has(body.nonceHex)) {
      return secureJson({ error: "nonce_replayed" }, 409);
    }

    let ticket;
    try {
      ticket = await openWakeTicket(this.env.K_GW_HEX, body.wakeTicket);
    } catch {
      return secureJson({ error: "unauthorized" }, 401);
    }

    if (ticket.expMs <= now) {
      return secureJson({ error: "wake_ticket_expired" }, 401);
    }
    if (ticket.targetDeviceId.toLowerCase() !== body.targetDeviceId.toLowerCase()) {
      return secureJson({ error: "forbidden" }, 403);
    }

    const proofOk = await verifyCallerProofHex(
      ticket.callerAuthPubHash,
      body.targetDeviceId,
      body.timestampMs,
      body.nonceHex,
      body.callerProofHex,
    );
    if (!proofOk) {
      return secureJson({ error: "forbidden" }, 403);
    }

    if (this.recentNonces.size >= MAX_RECENT_NONCES) {
      const oldestKey = this.recentNonces.keys().next().value;
      if (oldestKey !== undefined) {
        this.recentNonces.delete(oldestKey);
      }
    }
    this.recentNonces.set(body.nonceHex, now + SKEW_WINDOW_MS);

    if (this.lastWakeAtMs > 0 && now - this.lastWakeAtMs < COOLDOWN_MS) {
      const retryAfterSec = Math.ceil((COOLDOWN_MS - (now - this.lastWakeAtMs)) / 1000);
      return secureJson(
        { error: "wake_cooldown_active", retryAfterSec },
        429,
        { "Retry-After": String(retryAfterSec) },
      );
    }

    this.lastWakeAtMs = now;

    if (!this.env.FCM_PROJECT_ID || !this.env.FCM_ACCESS_TOKEN) {
      return secureJson({ status: "accepted", fcmDispatched: false, cooldownSec: 900 }, 202);
    }

    const fcmRes = await fetch(
      `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(this.env.FCM_PROJECT_ID)}/messages:send`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.env.FCM_ACCESS_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          message: {
            token: ticket.fcmToken,
            android: { priority: "HIGH" },
            data: {
              type: "coval_wake_v5",
              e2eeDoorbellB64: body.e2eeDoorbellB64,
              tsMs: String(now),
            },
          },
        }),
      },
    );

    if (!fcmRes.ok) {
      return secureJson({ error: "fcm_delivery_failed" }, 502);
    }

    return secureJson({ status: "dispatched", fcmDispatched: true, cooldownSec: 900 }, 200);
  }

  private pruneExpiredNonces(now: number): void {
    for (const [nonce, exp] of this.recentNonces.entries()) {
      if (exp <= now) {
        this.recentNonces.delete(nonce);
      }
    }
  }
}
