import { secureJson } from "./crypto.ts";

export interface WakeGateEnv {
  FCM_PROJECT_ID?: string;
  FCM_ACCESS_TOKEN?: string;
}

export interface VerifiedWakeDispatchBody {
  fcmToken: string;
  nonceHex: string;
  e2eeDoorbellB64: string;
}

export interface WakeGateStorageLike {
  get<T = unknown>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  deleteAll(): Promise<void>;
  setAlarm(scheduledTime: number): Promise<void>;
}

export interface WakeGateStateLike {
  storage: WakeGateStorageLike;
}

const COOLDOWN_MS = 900_000; // 15 minutes
const SKEW_WINDOW_MS = 60_000;
const MAX_RECENT_NONCES = 1024;
const KEY_LAST_WAKE = "lastWakeAtMs";
const KEY_NONCES = "recentNonces";

export class WakeGateDO {
  private readonly state: WakeGateStateLike;
  private readonly env: WakeGateEnv;
  private inFlight = false;

  constructor(state: WakeGateStateLike, env: WakeGateEnv) {
    this.state = state;
    this.env = env;
  }

  async fetch(request: Request): Promise<Response> {
    if (request.method !== "POST") {
      return secureJson({ error: "method_not_allowed" }, 405);
    }

    if (this.inFlight) {
      return secureJson({ error: "wake_in_progress", retryAfterSec: 5 }, 429, { "Retry-After": "5" });
    }
    this.inFlight = true;
    try {
      return await this.handleWake(request);
    } finally {
      this.inFlight = false;
    }
  }

  private async handleWake(request: Request): Promise<Response> {

    let body: Partial<VerifiedWakeDispatchBody>;
    try {
      body = (await request.json()) as Partial<VerifiedWakeDispatchBody>;
    } catch {
      return secureJson({ error: "invalid_json" }, 400);
    }

    if (
      typeof body.fcmToken !== "string" ||
      typeof body.nonceHex !== "string" ||
      typeof body.e2eeDoorbellB64 !== "string"
    ) {
      return secureJson({ error: "invalid_dispatch_payload" }, 400);
    }

    const now = Date.now();
    const storedNonces = (await this.state.storage.get<Record<string, number>>(KEY_NONCES)) ?? {};
    const prunedNonces: Record<string, number> = {};
    for (const [n, exp] of Object.entries(storedNonces)) {
      if (exp > now) prunedNonces[n] = exp;
    }

    if (prunedNonces[body.nonceHex] !== undefined) {
      return secureJson({ error: "nonce_replayed" }, 409);
    }

    const lastWakeAtMs = (await this.state.storage.get<number>(KEY_LAST_WAKE)) ?? 0;
    if (lastWakeAtMs > 0 && now - lastWakeAtMs < COOLDOWN_MS) {
      const retryAfterSec = Math.ceil((COOLDOWN_MS - (now - lastWakeAtMs)) / 1000);
      return secureJson(
        { error: "wake_cooldown_active", retryAfterSec },
        429,
        { "Retry-After": String(retryAfterSec) },
      );
    }

    const keys = Object.keys(prunedNonces);
    if (keys.length >= MAX_RECENT_NONCES) {
      delete prunedNonces[keys[0]];
    }
    prunedNonces[body.nonceHex] = now + SKEW_WINDOW_MS;
    await this.state.storage.put(KEY_NONCES, prunedNonces);

    if (!this.env.FCM_PROJECT_ID || !this.env.FCM_ACCESS_TOKEN) {
      await this.state.storage.put(KEY_LAST_WAKE, now);
      await this.state.storage.setAlarm(now + COOLDOWN_MS);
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
            token: body.fcmToken,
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
      // Do NOT lock the 15-minute cooldown when upstream FCM transiently fails.
      await this.state.storage.setAlarm(now + SKEW_WINDOW_MS);
      return secureJson({ error: "fcm_delivery_failed" }, 502);
    }

    await this.state.storage.put(KEY_LAST_WAKE, now);
    await this.state.storage.setAlarm(now + COOLDOWN_MS);
    return secureJson({ status: "dispatched", fcmDispatched: true, cooldownSec: 900 }, 200);
  }

  async alarm(): Promise<void> {
    // Auto-purge ephemeral cooldown/nonce state once expired so nothing persists long-term.
    await this.state.storage.deleteAll();
  }
}
