import {
  isHexString,
  openWakeTicket,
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

export class WakeGateDO {
  private readonly env: WakeGateEnv;
  private lastWakeAtMs = 0;
  private readonly recentNonces = new Map<string, number>();

  constructor(_state: unknown, env: WakeGateEnv) {
    this.env = env;
  }

  async fetch(request: Request): Promise<Response> {
    if (request.method !== "POST") {
      return json({ error: "method_not_allowed" }, 405);
    }
    if (!this.env.K_GW_HEX) {
      return json({ error: "gateway_key_not_configured" }, 503);
    }

    let body: Partial<WakeRequestBody>;
    try {
      body = (await request.json()) as Partial<WakeRequestBody>;
    } catch {
      return json({ error: "invalid_json" }, 400);
    }

    if (
      typeof body.targetDeviceId !== "string" ||
      !isHexString(body.targetDeviceId, 64) ||
      typeof body.wakeTicket !== "string" ||
      typeof body.timestampMs !== "number" ||
      typeof body.nonceHex !== "string" ||
      !isHexString(body.nonceHex, 32) ||
      typeof body.callerProofHex !== "string" ||
      typeof body.e2eeDoorbellB64 !== "string" ||
      body.e2eeDoorbellB64.length === 0 ||
      body.e2eeDoorbellB64.length > MAX_DOORBELL_B64_LEN
    ) {
      return json({ error: "invalid_request_fields" }, 400);
    }

    const now = Date.now();
    if (Math.abs(now - body.timestampMs) > SKEW_WINDOW_MS) {
      return json({ error: "timestamp_out_of_window" }, 401);
    }

    this.pruneExpiredNonces(now);
    if (this.recentNonces.has(body.nonceHex)) {
      return json({ error: "nonce_replayed" }, 409);
    }

    let ticket;
    try {
      ticket = await openWakeTicket(this.env.K_GW_HEX, body.wakeTicket);
    } catch {
      return json({ error: "invalid_wake_ticket" }, 401);
    }

    if (ticket.expMs <= now) {
      return json({ error: "wake_ticket_expired" }, 401);
    }
    if (ticket.targetDeviceId !== body.targetDeviceId) {
      return json({ error: "target_device_mismatch" }, 403);
    }

    const proofOk = await verifyCallerProofHex(
      ticket.callerAuthPubHash,
      body.targetDeviceId,
      body.timestampMs,
      body.nonceHex,
      body.callerProofHex,
    );
    if (!proofOk) {
      return json({ error: "invalid_caller_proof" }, 403);
    }

    this.recentNonces.set(body.nonceHex, now + SKEW_WINDOW_MS);

    if (this.lastWakeAtMs > 0 && now - this.lastWakeAtMs < COOLDOWN_MS) {
      const retryAfterSec = Math.ceil((COOLDOWN_MS - (now - this.lastWakeAtMs)) / 1000);
      return json(
        { error: "wake_cooldown_active", retryAfterSec },
        429,
        { "Retry-After": String(retryAfterSec) },
      );
    }

    this.lastWakeAtMs = now;

    if (!this.env.FCM_PROJECT_ID || !this.env.FCM_ACCESS_TOKEN) {
      return json({ status: "accepted", fcmDispatched: false, cooldownSec: 900 }, 202);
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
      return json({ error: "fcm_delivery_failed", upstreamStatus: fcmRes.status }, 502);
    }

    return json({ status: "dispatched", fcmDispatched: true, cooldownSec: 900 }, 200);
  }

  private pruneExpiredNonces(now: number): void {
    for (const [nonce, exp] of this.recentNonces.entries()) {
      if (exp <= now) {
        this.recentNonces.delete(nonce);
      }
    }
  }
}

function json(body: unknown, status: number, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
  });
}
