import { DurableObject } from "cloudflare:workers";
import { secureJson } from "./crypto.ts";
import { FcmAccessTokenProvider, type FcmAuthEnv } from "./fcm-auth.ts";
import {
  dispatchUnifiedPushWake,
  isUnifiedPushToken,
  parseSafeUnifiedPushEndpoint,
} from "./unified-push.ts";

export interface WakeGateEnv extends FcmAuthEnv {}

export interface VerifiedWakeDispatchBody {
  fcmToken: string;
  nonceHex: string;
  e2eeDoorbellB64: string;
}

export interface WakeDispatchRpcBody {
  status?: string;
  fcmDispatched?: boolean;
  unifiedPushDispatched?: boolean;
  transport?: "fcm" | "unifiedpush";
  cooldownSec?: number;
  error?: string;
  retryAfterSec?: number;
}

export interface WakeDispatchRpcResult {
  status: number;
  body: WakeDispatchRpcBody;
  headers?: Record<string, string>;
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

export class WakeGateDO extends DurableObject<WakeGateEnv> {
  private readonly state: WakeGateStateLike;
  private readonly tokenProvider = new FcmAccessTokenProvider();
  private inFlight = false;
  // Strictly RAM-only state per spec/edge-doorbell.md §1.2 (never persists to DO storage).
  private lastWakeAtMs = 0;
  private alarmAtMs = 0;
  private readonly recentNonces = new Map<string, number>();

  constructor(ctx: WakeGateStateLike | DurableObjectState, env: WakeGateEnv) {
    super(ctx as DurableObjectState, env);
    this.state = ctx;
  }

  async dispatchWake(body: Partial<VerifiedWakeDispatchBody>): Promise<WakeDispatchRpcResult> {
    if (this.inFlight) {
      return {
        status: 429,
        body: { error: "wake_in_progress", retryAfterSec: 5 },
        headers: { "Retry-After": "5" },
      };
    }
    this.inFlight = true;
    try {
      return await this.handleWakePayload(body);
    } finally {
      this.inFlight = false;
    }
  }

  async fetch(request: Request): Promise<Response> {
    if (request.method !== "POST") {
      return secureJson({ error: "method_not_allowed" }, 405);
    }

    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return secureJson({ error: "invalid_json" }, 400);
    }

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return secureJson({ error: "invalid_dispatch_payload" }, 400);
    }

    const result = await this.dispatchWake(body as Partial<VerifiedWakeDispatchBody>);
    return secureJson(result.body, result.status, result.headers);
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

  private async handleWakePayload(body: Partial<VerifiedWakeDispatchBody>): Promise<WakeDispatchRpcResult> {
    if (
      !body ||
      typeof body !== "object" ||
      Array.isArray(body) ||
      typeof body.fcmToken !== "string" ||
      typeof body.nonceHex !== "string" ||
      typeof body.e2eeDoorbellB64 !== "string"
    ) {
      return { status: 400, body: { error: "invalid_dispatch_payload" } };
    }

    const now = Date.now();
    this.pruneExpiredNonces(now);

    if (this.recentNonces.has(body.nonceHex)) {
      return { status: 409, body: { error: "nonce_replayed" } };
    }

    if (this.lastWakeAtMs > 0 && now - this.lastWakeAtMs < COOLDOWN_MS) {
      const retryAfterSec = Math.ceil((COOLDOWN_MS - (now - this.lastWakeAtMs)) / 1000);
      return {
        status: 429,
        body: { error: "wake_cooldown_active", retryAfterSec },
        headers: { "Retry-After": String(retryAfterSec) },
      };
    }

    if (isUnifiedPushToken(body.fcmToken)) {
      const parsedEndpoint = parseSafeUnifiedPushEndpoint(body.fcmToken);
      if (!parsedEndpoint.ok || !parsedEndpoint.endpointUrl) {
        return {
          status: 400,
          body: { error: parsedEndpoint.error ?? "invalid_unifiedpush_endpoint" },
        };
      }

      const upRes = await dispatchUnifiedPushWake(
        parsedEndpoint.endpointUrl,
        { e2eeDoorbellB64: body.e2eeDoorbellB64 },
        now,
      );
      if (!upRes || !upRes.ok) {
        // Do NOT burn the nonce or lock the 15-minute cooldown when upstream UnifiedPush fails.
        console.error(
          JSON.stringify({
            event: "unifiedpush_delivery_failed",
            status: upRes?.status ?? 0,
            reason: upRes ? "upstream_http_error" : "fetch_error",
          }),
        );
        return { status: 502, body: { error: "unifiedpush_delivery_failed" } };
      }

      await this.scheduleAlarmAtLeast(now + COOLDOWN_MS);
      this.recordNonce(body.nonceHex, now);
      this.lastWakeAtMs = now;
      return {
        status: 200,
        body: {
          status: "dispatched",
          fcmDispatched: false,
          unifiedPushDispatched: true,
          transport: "unifiedpush",
          cooldownSec: 900,
        },
      };
    }

    const projectId = this.tokenProvider.resolveProjectId(this.env);
    const hasFcmConfig = Boolean(projectId && (this.env.FCM_SERVICE_ACCOUNT_JSON || this.env.FCM_ACCESS_TOKEN));
    if (!hasFcmConfig || !projectId) {
      return { status: 503, body: { error: "fcm_not_configured", fcmDispatched: false } };
    }

    let accessToken = await this.tokenProvider.getAccessToken(this.env, now);
    if (!accessToken) {
      console.error(JSON.stringify({ event: "fcm_auth_failed" }));
      return { status: 502, body: { error: "fcm_auth_failed" } };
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
      return { status: 502, body: { error: "fcm_delivery_failed" } };
    }

    await this.scheduleAlarmAtLeast(now + COOLDOWN_MS);
    this.recordNonce(body.nonceHex, now);
    this.lastWakeAtMs = now;
    return {
      status: 200,
      body: { status: "dispatched", fcmDispatched: true, transport: "fcm", cooldownSec: 900 },
    };
  }

  async alarm(): Promise<void> {
    // Auto-purge ephemeral in-memory cooldown/nonce state once expired.
    this.lastWakeAtMs = 0;
    this.alarmAtMs = 0;
    this.recentNonces.clear();
    await this.state.storage.deleteAll?.();
  }
}
