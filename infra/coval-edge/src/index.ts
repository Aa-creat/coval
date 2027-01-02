import {
  constantTimeEqualString,
  isHexString,
  openWakeTicket,
  sealWakeTicket,
  secureJson,
} from "./crypto.ts";
import { parseOptionalWakeProofAlg, verifyWakeCallerProof } from "./wake-proof.ts";
import { DeviceRegistryDO } from "./device-registry-do.ts";
import { verifyEdgeMtlsClientAuth } from "./mtls-guard.ts";
import { QuickPairDurableObject } from "./quick-pair-do.ts";
import { isQuickPairPath } from "./quick-pair-handler.ts";
import { SignalBoxDO } from "./signal-box-do.ts";
import { enforceTicketIssueTargetBinding } from "./ticket-issue-guard.ts";
import {
  handleTurnCredentialsRequest,
  resetTurnCredentialsCacheForTests,
  resetTurnRateLimiterForTests,
} from "./turn-credentials-handler.ts";
import { WakeGateDO, type VerifiedWakeDispatchBody } from "./wake-gate-do.ts";
import {
  computeSubjectHashHex,
  DEVICE_REGISTRY_SHARD,
  getNamedDurableObjectStub,
  handleVerifiedDeviceRegistryRoute,
  hasDevicePopHeaders,
  isDeviceRegistryPublicPath,
  isDeviceRotationPath,
  isDeviceSelfManagedPath,
  validateDevicePopHeaders,
  verifyDevicePopAuthWithIdentity,
  type VerifiedDeviceIdentity,
} from "./worker-device-auth.ts";

export {
  DeviceRegistryDO,
  QuickPairDurableObject,
  resetTurnCredentialsCacheForTests,
  resetTurnRateLimiterForTests,
  SignalBoxDO,
  WakeGateDO,
};

export interface Env {
  K_GW_HEX?: string;
  EDGE_ISSUE_TOKEN?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
  REQUIRE_MTLS_CLIENT_AUTH?: string;
  MTLS_ALLOWED_CERT_FINGERPRINTS?: string;
  MTLS_ALLOWED_SUBJECT_DN?: string;
  CF_TURN_KEY_ID?: string;
  CF_TURN_API_TOKEN?: string;
  FCM_PROJECT_ID?: string;
  FCM_ACCESS_TOKEN?: string;
  FCM_SERVICE_ACCOUNT_JSON?: string;
  WAKE_GATE_DO: DurableObjectNamespace<WakeGateDO>;
  SIGNAL_BOX_DO: DurableObjectNamespace<SignalBoxDO>;
  DEVICE_REGISTRY_DO?: DurableObjectNamespace<DeviceRegistryDO>;
  QUICK_PAIR_DO?: DurableObjectNamespace<QuickPairDurableObject>;
}

interface TicketIssueBody {
  fcmToken: string;
  targetDeviceId: string;
  callerAuthPubHash: string;
  callerAuthAlg?: unknown;
  ttlSec?: unknown;
}

interface WakeRequestBody {
  targetDeviceId: string;
  wakeTicket: string;
  timestampMs: number;
  nonceHex: string;
  alg?: string;
  callerPubKeyB64?: string;
  callerProofHex: string;
  e2eeDoorbellB64: string;
}

const MAX_TTL_SEC = 30 * 24 * 3600;
const SKEW_WINDOW_MS = 60_000;
const MAX_TICKET_LEN = 2048;
const MAX_DOORBELL_B64_LEN = 768;
const BASE64_RE = /^[A-Za-z0-9+/_-]+={0,2}$/;
const DECIMAL_INT_RE = /^\d+$/;
const MAX_TICKET_BODY_BYTES = 4 * 1024;
const MAX_WAKE_BODY_BYTES = 24 * 1024;
const MAX_QUICK_PAIR_BODY_BYTES = 16 * 1024;
const MAX_DEVICE_ROTATE_BODY_BYTES = 32 * 1024;
const MAX_SIGNAL_BODY_BYTES = 20 * 1024;
const MAX_DEFAULT_POP_BODY_BYTES = 20 * 1024;
const UTF8_DECODER = new TextDecoder();

function maxBodyBytesForPath(pathname: string): number {
  if (pathname === "/v1/ticket/issue") return MAX_TICKET_BODY_BYTES;
  if (pathname === "/v1/wake") return MAX_WAKE_BODY_BYTES;
  if (isQuickPairPath(pathname)) return MAX_QUICK_PAIR_BODY_BYTES;
  if (isDeviceRotationPath(pathname)) return MAX_DEVICE_ROTATE_BODY_BYTES;
  if (pathname.startsWith("/v1/signal/")) return MAX_SIGNAL_BODY_BYTES;
  return MAX_DEFAULT_POP_BODY_BYTES;
}

async function readBoundedBytes(request: Request, maxBytes: number): Promise<Uint8Array | null> {
  const cl = request.headers.get("content-length");
  if (cl !== null) {
    const trimmed = cl.trim();
    if (!DECIMAL_INT_RE.test(trimmed)) return null;
    const n = Number(trimmed);
    if (!Number.isSafeInteger(n) || n < 0 || n > maxBytes) return null;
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
    const mtlsError = verifyEdgeMtlsClientAuth(request, env);
    if (mtlsError) return mtlsError;

    const url = new URL(request.url);

    // Access-authenticated device enrollment & management routes (handled by DeviceRegistryDO).
    // When /v1/devices or /v1/devices/revoke carries per-device PoP headers, fall through to PoP auth.
    if (
      isDeviceRegistryPublicPath(url.pathname) &&
      !(isDeviceSelfManagedPath(url.pathname) && hasDevicePopHeaders(request))
    ) {
      if (!env.DEVICE_REGISTRY_DO) {
        return secureJson({ error: "device_registry_not_configured" }, 503);
      }
      const stub = getNamedDurableObjectStub(env.DEVICE_REGISTRY_DO, DEVICE_REGISTRY_SHARD);
      return stub.fetch(request);
    }

    if (isQuickPairPath(url.pathname) && !env.QUICK_PAIR_DO) {
      return secureJson({ error: "quick_pair_not_configured" }, 503);
    }
    if (isDeviceRotationPath(url.pathname) && !env.DEVICE_REGISTRY_DO) {
      return secureJson({ error: "device_registry_not_configured" }, 503);
    }

    // Dual-mode auth: per-device PoP (coval-edge-req-v1) or legacy Bearer token during migration.
    // /v1/pair/* strictly requires per-device PoP so verified subject & deviceId bind every call.
    let preReadBodyText: string | null = null;
    let verifiedDevice: VerifiedDeviceIdentity | null = null;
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
      const authResult = await verifyDevicePopAuthWithIdentity(
        request,
        url.pathname,
        bodyBytes,
        env.DEVICE_REGISTRY_DO,
        headerCheck.parsed,
      );
      if (!authResult.ok) return authResult.response;
      verifiedDevice = authResult.identity;
    } else if (isQuickPairPath(url.pathname) || isDeviceRotationPath(url.pathname)) {
      return secureJson({ error: "device_pop_required" }, 401);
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

    if (isDeviceRotationPath(url.pathname) || isDeviceSelfManagedPath(url.pathname)) {
      return handleVerifiedDeviceRegistryRoute(
        url.pathname,
        request,
        env.DEVICE_REGISTRY_DO,
        verifiedDevice,
        preReadBodyText,
      );
    }

    if (isQuickPairPath(url.pathname)) {
      if (!env.QUICK_PAIR_DO) {
        return secureJson({ error: "quick_pair_not_configured" }, 503);
      }
      if (!verifiedDevice || !verifiedDevice.subject || !verifiedDevice.deviceId) {
        return secureJson({ error: "missing_verified_identity" }, 401);
      }
      const subjectHash = await computeSubjectHashHex(verifiedDevice.subject);
      const internalUrl = new URL(url.toString());
      internalUrl.pathname = `/internal${url.pathname.slice("/v1".length)}`;
      const hasBody = request.method !== "GET" && request.method !== "HEAD";
      const sanitizedHeaders = new Headers();
      sanitizedHeaders.set("X-Coval-Subject", subjectHash);
      sanitizedHeaders.set("X-Coval-Device-Id", verifiedDevice.deviceId);
      if (hasBody) {
        sanitizedHeaders.set("Content-Type", "application/json");
      }
      const stub = getNamedDurableObjectStub(env.QUICK_PAIR_DO, subjectHash);
      return stub.fetch(
        new Request(internalUrl.toString(), {
          method: request.method,
          headers: sanitizedHeaders,
          body: hasBody ? (preReadBodyText ?? "") : undefined,
        }),
      );
    }

    if ((request.method === "GET" || request.method === "POST") && url.pathname === "/v1/turn-credentials") {
      return handleTurnCredentialsRequest(request, env, {
        cacheScope: verifiedDevice?.deviceId ? `device:${verifiedDevice.deviceId}` : undefined,
      });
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

      const targetBindingError = await enforceTicketIssueTargetBinding(
        verifiedDevice,
        body.targetDeviceId,
      );
      if (targetBindingError) return targetBindingError;

      let rawTtl = MAX_TTL_SEC;
      if (body.ttlSec !== undefined) {
        if (typeof body.ttlSec !== "number" || !Number.isFinite(body.ttlSec)) {
          return secureJson({ error: "invalid_ttl_sec" }, 400);
        }
        rawTtl = body.ttlSec;
      }

      const algCheck = parseOptionalWakeProofAlg(body.callerAuthAlg);
      if (!algCheck.ok) return secureJson({ error: "unsupported_algorithm" }, 400);

      const ttlSec = Math.min(Math.max(Math.floor(rawTtl), 60), MAX_TTL_SEC);
      const expMs = Date.now() + ttlSec * 1000;
      const wakeTicket = await sealWakeTicket(env.K_GW_HEX, {
        fcmToken: body.fcmToken,
        targetDeviceId: body.targetDeviceId.toLowerCase(),
        callerAuthPubHash: body.callerAuthPubHash.toLowerCase(),
        ...(algCheck.alg !== undefined ? { callerAuthAlg: algCheck.alg } : {}),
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

      if (
        (body.alg !== undefined && typeof body.alg !== "string") ||
        (body.callerPubKeyB64 !== undefined && typeof body.callerPubKeyB64 !== "string")
      ) return secureJson({ error: "invalid_request_fields" }, 400);

      const proofResult = await verifyWakeCallerProof({
        callerAuthPubHash: ticket.callerAuthPubHash,
        targetDeviceId: normalizedTarget,
        timestampMs: body.timestampMs,
        nonceHex: body.nonceHex.toLowerCase(),
        callerProofHex: body.callerProofHex,
        expectedAlg: ticket.callerAuthAlg,
        alg: body.alg,
        callerPubKeyB64: body.callerPubKeyB64,
      });
      if (!proofResult.ok) return secureJson({ error: proofResult.error ?? "forbidden" }, proofResult.status);

      const stub = getNamedDurableObjectStub(env.WAKE_GATE_DO, normalizedTarget);
      const wakePayload: VerifiedWakeDispatchBody = {
        fcmToken: ticket.fcmToken,
        nonceHex: body.nonceHex.toLowerCase(),
        e2eeDoorbellB64: body.e2eeDoorbellB64,
      };
      if (typeof stub.dispatchWake === "function") {
        const rpcRes = await stub.dispatchWake(wakePayload);
        return secureJson(rpcRes.body, rpcRes.status, rpcRes.headers);
      }
      return stub.fetch(new Request(request.url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(wakePayload) }));
    }

    if (url.pathname.startsWith("/v1/relay/")) {
      const roomId = url.pathname.slice("/v1/relay/".length).toLowerCase();
      if (!isHexString(roomId, 64)) {
        return secureJson({ error: "invalid_room_id" }, 400);
      }
      if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
        return secureJson({ error: "websocket_required" }, 426);
      }
      const stub = getNamedDurableObjectStub(env.SIGNAL_BOX_DO, `relay:${roomId}`);
      return stub.fetch(request);
    }

    if (url.pathname.startsWith("/v1/signal/")) {
      const rendezvousId = url.pathname.slice("/v1/signal/".length).toLowerCase();
      if (!isHexString(rendezvousId, 64)) {
        return secureJson({ error: "invalid_rendezvous_id" }, 400);
      }

      const stub = getNamedDurableObjectStub(env.SIGNAL_BOX_DO, rendezvousId);
      if (request.method === "POST") {
        const rawText = preReadBodyText ?? (await readBoundedText(request, MAX_SIGNAL_BODY_BYTES));
        if (rawText === null) return secureJson({ error: "payload_too_large" }, 413);
        if (typeof stub.putSignal === "function") {
          let parsed: unknown;
          try { parsed = JSON.parse(rawText); } catch { return secureJson({ error: "invalid_json" }, 400); }
          const rec = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
          if (!rec || typeof rec.role !== "string" || typeof rec.blob !== "string") {
            return secureJson({ error: "invalid_signal_payload" }, 400);
          }
          const rpcRes = await stub.putSignal(rec.role, rec.blob);
          return secureJson(rpcRes.body, rpcRes.status);
        }
        return stub.fetch(new Request(request.url, { method: "POST", headers: { "Content-Type": "application/json" }, body: rawText }));
      }
      if (request.method === "GET" && request.headers.get("upgrade")?.toLowerCase() !== "websocket" && typeof stub.getSignal === "function") {
        const rpcRes = await stub.getSignal(url.searchParams.get("role") ?? "");
        return secureJson(rpcRes.body, rpcRes.status);
      }
      return stub.fetch(request);
    }

    return secureJson({ error: "not_found" }, 404);
  },
} satisfies ExportedHandler<Env>;
