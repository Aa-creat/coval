import {
  constantTimeEqualString,
  isHexString,
  openWakeTicket,
  sealWakeTicket,
  secureJson,
  verifyCallerProofHex,
} from "./crypto.ts";
import { DeviceRegistryDO } from "./device-registry-do.ts";
import { SignalBoxDO } from "./signal-box-do.ts";
import { WakeGateDO } from "./wake-gate-do.ts";
import {
  DEVICE_REGISTRY_SHARD,
  hasDevicePopHeaders,
  isDeviceRegistryPublicPath,
  validateDevicePopHeaders,
  verifyDevicePopAuth,
} from "./worker-device-auth.ts";

export { DeviceRegistryDO, SignalBoxDO, WakeGateDO };

export interface Env {
  K_GW_HEX?: string;
  EDGE_ISSUE_TOKEN?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
  CF_TURN_KEY_ID?: string;
  CF_TURN_API_TOKEN?: string;
  FCM_PROJECT_ID?: string;
  FCM_ACCESS_TOKEN?: string;
  FCM_SERVICE_ACCOUNT_JSON?: string;
  WAKE_GATE_DO: DurableObjectNamespace;
  SIGNAL_BOX_DO: DurableObjectNamespace;
  DEVICE_REGISTRY_DO?: DurableObjectNamespace;
}

interface TicketIssueBody {
  fcmToken: string;
  targetDeviceId: string;
  callerAuthPubHash: string;
  ttlSec?: unknown;
}

interface WakeRequestBody {
  targetDeviceId: string;
  wakeTicket: string;
  timestampMs: number;
  nonceHex: string;
  callerProofHex: string;
  e2eeDoorbellB64: string;
}

const MAX_TTL_SEC = 30 * 24 * 3600;
const SKEW_WINDOW_MS = 60_000;
const MAX_TICKET_LEN = 2048;
const MAX_DOORBELL_B64_LEN = 768;
const BASE64_RE = /^[A-Za-z0-9+/_-]+={0,2}$/;
const MAX_TICKET_BODY_BYTES = 4 * 1024;
const MAX_WAKE_BODY_BYTES = 8 * 1024;
const MAX_SIGNAL_BODY_BYTES = 20 * 1024;
const TURN_RATE_WINDOW_MS = 60_000;
const TURN_RATE_MAX_REQUESTS = 20;
const TURN_RATE_MAX_KEYS = 256;

const turnRateBuckets = new Map<string, number[]>();

export function resetTurnRateLimiterForTests(): void {
  turnRateBuckets.clear();
}

function checkTurnRateLimit(request: Request, nowMs: number): number | null {
  const ip = request.headers.get("cf-connecting-ip")?.trim() || "default";
  const cutoff = nowMs - TURN_RATE_WINDOW_MS;
  let hits = turnRateBuckets.get(ip);
  if (hits) {
    hits = hits.filter((ts) => ts > cutoff);
    turnRateBuckets.delete(ip);
    if (hits.length > 0) {
      turnRateBuckets.set(ip, hits);
    } else {
      hits = undefined;
    }
  }
  if (hits && hits.length >= TURN_RATE_MAX_REQUESTS) {
    const oldest = hits[0];
    return Math.max(1, Math.ceil((oldest + TURN_RATE_WINDOW_MS - nowMs) / 1000));
  }
  if (!hits && turnRateBuckets.size >= TURN_RATE_MAX_KEYS) {
    const oldestKey = turnRateBuckets.keys().next().value;
    if (oldestKey !== undefined) {
      turnRateBuckets.delete(oldestKey);
    }
  }
  const nextHits = hits ? [...hits, nowMs] : [nowMs];
  turnRateBuckets.delete(ip);
  turnRateBuckets.set(ip, nextHits);
  return null;
}

const MAX_DEFAULT_POP_BODY_BYTES = 20 * 1024;
const UTF8_DECODER = new TextDecoder();

function maxBodyBytesForPath(pathname: string): number {
  if (pathname === "/v1/ticket/issue") return MAX_TICKET_BODY_BYTES;
  if (pathname === "/v1/wake") return MAX_WAKE_BODY_BYTES;
  if (pathname.startsWith("/v1/signal/")) return MAX_SIGNAL_BODY_BYTES;
  return MAX_DEFAULT_POP_BODY_BYTES;
}

async function readBoundedBytes(request: Request, maxBytes: number): Promise<Uint8Array | null> {
  const cl = request.headers.get("content-length");
  if (cl !== null) {
    const n = Number(cl);
    if (!Number.isFinite(n) || n < 0 || n > maxBytes) return null;
  }
  if (!request.body) return new Uint8Array(0);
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
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  if (chunks.length === 0) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0];
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

async function readBoundedText(request: Request, maxBytes: number): Promise<string | null> {
  const bytes = await readBoundedBytes(request, maxBytes);
  return bytes === null ? null : UTF8_DECODER.decode(bytes);
}

async function isAuthorizedBearer(request: Request, env: Env): Promise<boolean> {
  if (!env.EDGE_ISSUE_TOKEN) return false;
  const authHeader = request.headers.get("authorization") ?? "";
  return constantTimeEqualString(authHeader, `Bearer ${env.EDGE_ISSUE_TOKEN}`);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    // Access-authenticated device enrollment & management routes (handled by DeviceRegistryDO).
    if (isDeviceRegistryPublicPath(url.pathname)) {
      if (!env.DEVICE_REGISTRY_DO) {
        return secureJson({ error: "device_registry_not_configured" }, 503);
      }
      const stub = env.DEVICE_REGISTRY_DO.get(env.DEVICE_REGISTRY_DO.idFromName(DEVICE_REGISTRY_SHARD));
      return stub.fetch(request);
    }

    // Dual-mode auth: per-device PoP (coval-edge-req-v1) or legacy Bearer token during migration.
    let preReadBodyText: string | null = null;
    if (hasDevicePopHeaders(request)) {
      const headerCheck = validateDevicePopHeaders(request, env.DEVICE_REGISTRY_DO);
      if (!headerCheck.ok) return headerCheck.response;
      const hasBody = request.method !== "GET" && request.method !== "HEAD";
      let bodyBytes: Uint8Array = new Uint8Array(0);
      if (hasBody) {
        const read = await readBoundedBytes(request, maxBodyBytesForPath(url.pathname));
        if (read === null) return secureJson({ error: "payload_too_large" }, 413);
        bodyBytes = read;
        preReadBodyText = UTF8_DECODER.decode(read);
      }
      const authError = await verifyDevicePopAuth(
        request,
        url.pathname,
        bodyBytes,
        env.DEVICE_REGISTRY_DO,
        headerCheck.parsed,
      );
      if (authError) return authError;
    } else {
      if (!env.EDGE_ISSUE_TOKEN) {
        return secureJson({ error: "service_unavailable" }, 503);
      }
      if (!(await isAuthorizedBearer(request, env))) {
        return secureJson({ error: "unauthorized" }, 401);
      }
    }

    if (request.method === "GET" && url.pathname === "/health") {
      return secureJson({ ok: true }, 200);
    }

    if ((request.method === "GET" || request.method === "POST") && url.pathname === "/v1/turn-credentials") {
      const retryAfterSec = checkTurnRateLimit(request, Date.now());
      if (retryAfterSec !== null) {
        return secureJson(
          { error: "rate_limited", retryAfterSec },
          429,
          { "Retry-After": String(retryAfterSec) },
        );
      }
      if (!env.CF_TURN_KEY_ID || !env.CF_TURN_API_TOKEN) {
        return secureJson({ error: "turn_not_configured" }, 503);
      }
      let cfResp: Response;
      try {
        cfResp = await fetch(
          `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(env.CF_TURN_KEY_ID)}/credentials/generate-ice-servers`,
          {
            method: "POST",
            headers: {
              Authorization: `Bearer ${env.CF_TURN_API_TOKEN}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ ttl: 3600 }),
          },
        );
      } catch (err) {
        console.error(JSON.stringify({
          event: "turn_upstream_error",
          errorName: err instanceof Error ? err.name : "Error",
        }));
        return secureJson({ error: "turn_upstream_failed" }, 502);
      }
      if (!cfResp.ok) {
        console.error(JSON.stringify({
          event: "turn_upstream_failed",
          status: cfResp.status,
        }));
        return secureJson({ error: "turn_upstream_failed", status: cfResp.status }, 502);
      }
      let data: {
        iceServers?: Array<{ urls?: string | string[]; username?: string; credential?: string }>;
      };
      try {
        const parsed: unknown = await cfResp.json();
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new TypeError("turn_upstream_non_object_json");
        }
        data = parsed as {
          iceServers?: Array<{ urls?: string | string[]; username?: string; credential?: string }>;
        };
      } catch {
        console.error(JSON.stringify({
          event: "turn_upstream_invalid_json",
          status: cfResp.status,
        }));
        return secureJson({ error: "turn_upstream_failed" }, 502);
      }
      const iceUrls: string[] = [];
      for (const entry of data.iceServers ?? []) {
        const rawUrls = Array.isArray(entry.urls) ? entry.urls : entry.urls ? [entry.urls] : [];
        for (const u of rawUrls) {
          if (u.startsWith("stun:")) {
            iceUrls.push(u);
          } else if ((u.startsWith("turn:") || u.startsWith("turns:")) && entry.username && entry.credential) {
            const schemeIdx = u.indexOf(":");
            const scheme = u.slice(0, schemeIdx);
            const rest = u.slice(schemeIdx + 1);
            iceUrls.push(`${scheme}:${encodeURIComponent(entry.username)}:${encodeURIComponent(entry.credential)}@${rest}`);
          }
        }
      }
      return secureJson({ iceUrls, ttlSec: 3600 }, 200);
    }

    if (request.method === "POST" && url.pathname === "/v1/ticket/issue") {
      if (!env.K_GW_HEX) return secureJson({ error: "service_unavailable" }, 503);
      const rawText = preReadBodyText ?? (await readBoundedText(request, MAX_TICKET_BODY_BYTES));
      if (rawText === null) return secureJson({ error: "payload_too_large" }, 413);

      let body: Partial<TicketIssueBody>;
      try {
        body = JSON.parse(rawText) as Partial<TicketIssueBody>;
      } catch {
        return secureJson({ error: "invalid_json" }, 400);
      }

      if (
        typeof body.fcmToken !== "string" ||
        body.fcmToken.length === 0 ||
        body.fcmToken.length > 512 ||
        typeof body.targetDeviceId !== "string" ||
        !isHexString(body.targetDeviceId, 64) ||
        typeof body.callerAuthPubHash !== "string" ||
        !isHexString(body.callerAuthPubHash, 64)
      ) {
        return secureJson({ error: "invalid_ticket_request" }, 400);
      }

      let rawTtl = MAX_TTL_SEC;
      if (body.ttlSec !== undefined) {
        if (typeof body.ttlSec !== "number" || !Number.isFinite(body.ttlSec)) {
          return secureJson({ error: "invalid_ttl_sec" }, 400);
        }
        rawTtl = body.ttlSec;
      }

      const ttlSec = Math.min(Math.max(Math.floor(rawTtl), 60), MAX_TTL_SEC);
      const expMs = Date.now() + ttlSec * 1000;
      const wakeTicket = await sealWakeTicket(env.K_GW_HEX, {
        fcmToken: body.fcmToken,
        targetDeviceId: body.targetDeviceId.toLowerCase(),
        callerAuthPubHash: body.callerAuthPubHash.toLowerCase(),
        expMs,
      });

      return secureJson({ wakeTicket, expMs }, 200);
    }

    if (request.method === "POST" && url.pathname === "/v1/wake") {
      if (!env.K_GW_HEX) return secureJson({ error: "service_unavailable" }, 503);
      const rawText = preReadBodyText ?? (await readBoundedText(request, MAX_WAKE_BODY_BYTES));
      if (rawText === null) return secureJson({ error: "payload_too_large" }, 413);

      let body: Partial<WakeRequestBody>;
      try {
        body = JSON.parse(rawText) as Partial<WakeRequestBody>;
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

      // Pre-verify ticket, expiry, skew window & HMAC proof BEFORE instantiating any Durable Object.
      const now = Date.now();
      if (Math.abs(now - body.timestampMs) > SKEW_WINDOW_MS) {
        return secureJson({ error: "timestamp_out_of_window" }, 401);
      }

      let ticket;
      try {
        ticket = await openWakeTicket(env.K_GW_HEX, body.wakeTicket);
      } catch {
        return secureJson({ error: "unauthorized" }, 401);
      }

      const normalizedTarget = body.targetDeviceId.toLowerCase();
      if (ticket.expMs <= now) {
        return secureJson({ error: "wake_ticket_expired" }, 401);
      }
      if (ticket.targetDeviceId.toLowerCase() !== normalizedTarget) {
        return secureJson({ error: "forbidden" }, 403);
      }

      const proofOk = await verifyCallerProofHex(
        ticket.callerAuthPubHash,
        normalizedTarget,
        body.timestampMs,
        body.nonceHex.toLowerCase(),
        body.callerProofHex,
      );
      if (!proofOk) {
        return secureJson({ error: "forbidden" }, 403);
      }

      const id = env.WAKE_GATE_DO.idFromName(normalizedTarget);
      const stub = env.WAKE_GATE_DO.get(id);
      return stub.fetch(
        new Request(request.url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            fcmToken: ticket.fcmToken,
            nonceHex: body.nonceHex.toLowerCase(),
            e2eeDoorbellB64: body.e2eeDoorbellB64,
          }),
        }),
      );
    }

    if (url.pathname.startsWith("/v1/relay/")) {
      const roomId = url.pathname.slice("/v1/relay/".length).toLowerCase();
      if (!isHexString(roomId, 64)) {
        return secureJson({ error: "invalid_room_id" }, 400);
      }
      if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
        return secureJson({ error: "websocket_required" }, 426);
      }
      const id = env.SIGNAL_BOX_DO.idFromName(`relay:${roomId}`);
      const stub = env.SIGNAL_BOX_DO.get(id);
      return stub.fetch(request);
    }

    if (url.pathname.startsWith("/v1/signal/")) {
      const rendezvousId = url.pathname.slice("/v1/signal/".length).toLowerCase();
      if (!isHexString(rendezvousId, 64)) {
        return secureJson({ error: "invalid_rendezvous_id" }, 400);
      }

      const id = env.SIGNAL_BOX_DO.idFromName(rendezvousId);
      const stub = env.SIGNAL_BOX_DO.get(id);
      if (request.method === "POST") {
        const rawText = preReadBodyText ?? (await readBoundedText(request, MAX_SIGNAL_BODY_BYTES));
        if (rawText === null) return secureJson({ error: "payload_too_large" }, 413);
        return stub.fetch(
          new Request(request.url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: rawText,
          }),
        );
      }
      return stub.fetch(request);
    }

    return secureJson({ error: "not_found" }, 404);
  },
};
