import {
  constantTimeEqualString,
  isHexString,
  sealWakeTicket,
  secureJson,
} from "./crypto.ts";
import { SignalBoxDO } from "./signal-box-do.ts";
import { WakeGateDO } from "./wake-gate-do.ts";

export { SignalBoxDO, WakeGateDO };

export interface Env {
  K_GW_HEX?: string;
  EDGE_ISSUE_TOKEN?: string;
  FCM_PROJECT_ID?: string;
  FCM_ACCESS_TOKEN?: string;
  WAKE_GATE_DO: DurableObjectNamespace;
  SIGNAL_BOX_DO: DurableObjectNamespace;
}

interface TicketIssueBody {
  fcmToken: string;
  targetDeviceId: string;
  callerAuthPubHash: string;
  ttlSec?: number;
}

const MAX_TTL_SEC = 30 * 24 * 3600;
const MAX_TICKET_BODY_BYTES = 4 * 1024;
const MAX_WAKE_BODY_BYTES = 8 * 1024;
const MAX_SIGNAL_BODY_BYTES = 20 * 1024;

async function readBoundedText(request: Request, maxBytes: number): Promise<string | null> {
  const cl = request.headers.get("content-length");
  if (cl !== null) {
    const n = Number(cl);
    if (!Number.isFinite(n) || n > maxBytes) {
      return null;
    }
  }
  const buf = await request.arrayBuffer();
  if (buf.byteLength > maxBytes) {
    return null;
  }
  return new TextDecoder().decode(buf);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return secureJson({ ok: true }, 200);
    }

    if (request.method === "POST" && url.pathname === "/v1/ticket/issue") {
      if (!env.K_GW_HEX || !env.EDGE_ISSUE_TOKEN) {
        return secureJson({ error: "service_unavailable" }, 503);
      }

      const authHeader = request.headers.get("authorization") ?? "";
      const expectedHeader = `Bearer ${env.EDGE_ISSUE_TOKEN}`;
      if (!constantTimeEqualString(authHeader, expectedHeader)) {
        return secureJson({ error: "unauthorized" }, 401);
      }

      const rawText = await readBoundedText(request, MAX_TICKET_BODY_BYTES);
      if (rawText === null) {
        return secureJson({ error: "payload_too_large" }, 413);
      }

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

      const ttlSec = Math.min(Math.max(body.ttlSec ?? MAX_TTL_SEC, 60), MAX_TTL_SEC);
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
      const rawText = await readBoundedText(request, MAX_WAKE_BODY_BYTES);
      if (rawText === null) {
        return secureJson({ error: "payload_too_large" }, 413);
      }

      let targetDeviceId = "";
      try {
        const parsed = JSON.parse(rawText) as { targetDeviceId?: unknown };
        if (typeof parsed.targetDeviceId === "string") {
          targetDeviceId = parsed.targetDeviceId.toLowerCase();
        }
      } catch {
        return secureJson({ error: "invalid_json" }, 400);
      }

      if (!isHexString(targetDeviceId, 64)) {
        return secureJson({ error: "invalid_target_device_id" }, 400);
      }

      const id = env.WAKE_GATE_DO.idFromName(targetDeviceId);
      const stub = env.WAKE_GATE_DO.get(id);
      return stub.fetch(
        new Request(request.url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: rawText,
        }),
      );
    }

    if (url.pathname.startsWith("/v1/signal/")) {
      const rendezvousId = url.pathname.slice("/v1/signal/".length).toLowerCase();
      if (!isHexString(rendezvousId, 64)) {
        return secureJson({ error: "invalid_rendezvous_id" }, 400);
      }

      if (request.method === "POST") {
        const rawText = await readBoundedText(request, MAX_SIGNAL_BODY_BYTES);
        if (rawText === null) {
          return secureJson({ error: "payload_too_large" }, 413);
        }
        const id = env.SIGNAL_BOX_DO.idFromName(rendezvousId);
        const stub = env.SIGNAL_BOX_DO.get(id);
        return stub.fetch(
          new Request(request.url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: rawText,
          }),
        );
      }

      const id = env.SIGNAL_BOX_DO.idFromName(rendezvousId);
      const stub = env.SIGNAL_BOX_DO.get(id);
      return stub.fetch(request);
    }

    return secureJson({ error: "not_found" }, 404);
  },
};
