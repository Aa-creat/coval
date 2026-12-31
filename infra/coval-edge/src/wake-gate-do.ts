import { secureJson } from "./crypto.ts";
import { FcmAccessTokenProvider, type FcmAuthEnv } from "./fcm-auth.ts";

export interface WakeGateEnv extends FcmAuthEnv {}

export interface VerifiedWakeDispatchBody {
  fcmToken: string;
  nonceHex: string;
  e2eeDoorbellB64: string;
}

export interface WakeGateStorageLike {
  setAlarm(scheduledTime: number): Promise<void>;
  deleteAlarm?: () => Promise<void>;
  deleteAll?: () => Promise<void>;
}

export interface WakeGateStateLike {
  storage: WakeGateStorageLike;
}

const COOLDOWN_MS = 900_000; // 15 minutes
const SKEW_WINDOW_MS = 60_000;
const MAX_RECENT_NONCES = 1024;

export class WakeGateDO {
  private readonly state: WakeGateStateLike;
  private readonly env: WakeGateEnv;
  private readonly tokenProvider = new FcmAccessTokenProvider();
  private inFlight = false;
  // Strictly RAM-only state per spec/edge-doorbell.md §1.2 (never persists to DO storage).
  private lastWakeAtMs = 0;
  private alarmAtMs = 0;
  private readonly recentNonces = new Map<string, number>();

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

  private pruneExpiredNonces(now: number): void {
    for (const [nonce, exp] of this.recentNonces) {
      if (exp <= now) {
        this.recentNonces.delete(nonce);
      }
    }
  }

  private async scheduleAlarmAtLeast(targetMs: number): Promise<void> {
    if (targetMs > this.alarmAtMs) {
      await this.state.storage.setAlarm(targetMs);
      this.alarmAtMs = targetMs;
    }
  }

  private recordNonce(nonceHex: string, now: number): void {
    if (this.recentNonces.size >= MAX_RECENT_NONCES) {
      const oldest = this.recentNonces.keys().next().value;
      if (oldest !== undefined) {
        this.recentNonces.delete(oldest);
      }
    }
    this.recentNonces.set(nonceHex, now + SKEW_WINDOW_MS);
  }

  private async tryDispatchFcm(
    projectId: string,
    accessToken: string,
    body: VerifiedWakeDispatchBody,
    now: number,
  ): Promise<Response | null> {
    try {
      return await fetch(
        `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/messages:send`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${accessToken}`,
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
    } catch {
      return null;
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
    this.pruneExpiredNonces(now);

    if (this.recentNonces.has(body.nonceHex)) {
      return secureJson({ error: "nonce_replayed" }, 409);
    }

    if (this.lastWakeAtMs > 0 && now - this.lastWakeAtMs < COOLDOWN_MS) {
      const retryAfterSec = Math.ceil((COOLDOWN_MS - (now - this.lastWakeAtMs)) / 1000);
      return secureJson(
        { error: "wake_cooldown_active", retryAfterSec },
        429,
        { "Retry-After": String(retryAfterSec) },
      );
    }

    const projectId = this.tokenProvider.resolveProjectId(this.env);
    const hasFcmConfig = Boolean(projectId && (this.env.FCM_SERVICE_ACCOUNT_JSON || this.env.FCM_ACCESS_TOKEN));
    if (!hasFcmConfig || !projectId) {
      return secureJson({ error: "fcm_not_configured", fcmDispatched: false }, 503);
    }

    let accessToken = await this.tokenProvider.getAccessToken(this.env, now);
    if (!accessToken) {
      console.error(JSON.stringify({ event: "fcm_auth_failed" }));
      return secureJson({ error: "fcm_auth_failed" }, 502);
    }

    const verifiedBody: VerifiedWakeDispatchBody = {
      fcmToken: body.fcmToken,
      nonceHex: body.nonceHex,
      e2eeDoorbellB64: body.e2eeDoorbellB64,
    };

    let fcmRes = await this.tryDispatchFcm(projectId, accessToken, verifiedBody, now);
    if (fcmRes?.status === 401 && this.tokenProvider.usesServiceAccount(this.env)) {
      this.tokenProvider.invalidate();
      accessToken = await this.tokenProvider.getAccessToken(this.env, Date.now());
      if (accessToken) {
        fcmRes = await this.tryDispatchFcm(projectId, accessToken, verifiedBody, now);
      }
    }

    if (!fcmRes || !fcmRes.ok) {
      // Do NOT burn the nonce or lock the 15-minute cooldown when upstream FCM transiently fails.
      console.error(
        JSON.stringify({
          event: "fcm_delivery_failed",
          status: fcmRes?.status ?? 0,
          reason: fcmRes ? "upstream_http_error" : "fetch_error",
        }),
      );
      return secureJson({ error: "fcm_delivery_failed" }, 502);
    }

    this.recordNonce(body.nonceHex, now);
    this.lastWakeAtMs = now;
    await this.scheduleAlarmAtLeast(now + COOLDOWN_MS);
    return secureJson({ status: "dispatched", fcmDispatched: true, cooldownSec: 900 }, 200);
  }

  async alarm(): Promise<void> {
    const now = Date.now();
    this.pruneExpiredNonces(now);
    if (this.lastWakeAtMs > 0 && now - this.lastWakeAtMs >= COOLDOWN_MS) {
      this.lastWakeAtMs = 0;
    }

    let nextDeadline = this.lastWakeAtMs > 0 ? this.lastWakeAtMs + COOLDOWN_MS : 0;
    for (const exp of this.recentNonces.values()) {
      if (exp > nextDeadline) {
        nextDeadline = exp;
      }
    }

    if (nextDeadline > now) {
      this.alarmAtMs = nextDeadline;
      await this.state.storage.setAlarm(nextDeadline);
      return;
    }

    this.lastWakeAtMs = 0;
    this.alarmAtMs = 0;
    this.recentNonces.clear();
    await this.state.storage.deleteAll?.();
  }
}
