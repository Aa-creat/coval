import { isHexString, sealWakeTicket } from "./crypto.ts";
import { SignalBoxDO } from "./signal-box-do.ts";
import { WakeGateDO } from "./wake-gate-do.ts";

export { SignalBoxDO, WakeGateDO };

export interface Env {
  K_GW_HEX?: string;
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

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return json({ ok: true, service: "coval-edge", version: "5.0" }, 200);
    }

    if (request.method === "POST" && url.pathname === "/v1/ticket/issue") {
      if (!env.K_GW_HEX) {
        return json({ error: "gateway_key_not_configured" }, 503);
      }
      let body: Partial<TicketIssueBody>;
      try {
        body = (await request.json()) as Partial<TicketIssueBody>;
      } catch {
        return json({ error: "invalid_json" }, 400);
      }

      if (
        typeof body.fcmToken !== "string" ||
        body.fcmToken.length === 0 ||
        typeof body.targetDeviceId !== "string" ||
        !isHexString(body.targetDeviceId, 64) ||
        typeof body.callerAuthPubHash !== "string" ||
        !isHexString(body.callerAuthPubHash, 64)
      ) {
        return json({ error: "invalid_ticket_request" }, 400);
      }

      const ttlSec = Math.min(Math.max(body.ttlSec ?? MAX_TTL_SEC, 60), MAX_TTL_SEC);
      const expMs = Date.now() + ttlSec * 1000;
      const wakeTicket = await sealWakeTicket(env.K_GW_HEX, {
        fcmToken: body.fcmToken,
        targetDeviceId: body.targetDeviceId,
        callerAuthPubHash: body.callerAuthPubHash,
        expMs,
      });

      return json({ wakeTicket, expMs }, 200);
    }

    if (request.method === "POST" && url.pathname === "/v1/wake") {
      const cloned = request.clone();
      let targetDeviceId = "";
      try {
        const parsed = (await cloned.json()) as { targetDeviceId?: unknown };
        if (typeof parsed.targetDeviceId === "string") {
          targetDeviceId = parsed.targetDeviceId;
        }
      } catch {
        return json({ error: "invalid_json" }, 400);
      }

      if (!isHexString(targetDeviceId, 64)) {
        return json({ error: "invalid_target_device_id" }, 400);
      }

      const id = env.WAKE_GATE_DO.idFromName(targetDeviceId);
      const stub = env.WAKE_GATE_DO.get(id);
      return stub.fetch(request);
    }

    if (url.pathname.startsWith("/v1/signal/")) {
      const rendezvousId = url.pathname.slice("/v1/signal/".length);
      if (!isHexString(rendezvousId, 64)) {
        return json({ error: "invalid_rendezvous_id" }, 400);
      }
      const id = env.SIGNAL_BOX_DO.idFromName(rendezvousId);
      const stub = env.SIGNAL_BOX_DO.get(id);
      return stub.fetch(request);
    }

    return json({ error: "not_found" }, 404);
  },
};

function json(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}
