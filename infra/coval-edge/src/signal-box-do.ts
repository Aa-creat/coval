import { secureJson } from "./crypto.ts";

const MAX_SIGNAL_BLOB_BYTES = 16 * 1024;
const MAX_RELAY_SOCKETS = 4;
const MAX_RELAY_MSG_BYTES = 4 * 1024 * 1024;
const SIGNAL_TTL_MS = 30_000;
const TEXT_ENCODER = new TextEncoder();

interface SignalSlot {
  offerBlob?: string;
  answerBlob?: string;
}

export interface DOStateLike {
  storage: {
    setAlarm(scheduledTime: number): Promise<void>;
    deleteAlarm(): Promise<void>;
    deleteAll?: () => Promise<void>;
  };
  acceptWebSocket(ws: WebSocket): void;
  getWebSockets(): WebSocket[];
}

export class SignalBoxDO {
  private readonly state: DOStateLike;
  private slot: SignalSlot = {};
  private alarmArmed = false;

  constructor(state: DOStateLike) {
    this.state = state;
  }

  async fetch(request: Request): Promise<Response> {
    if (request.headers.get("upgrade")?.toLowerCase() === "websocket") {
      if (typeof this.state.acceptWebSocket !== "function" || typeof this.state.getWebSockets !== "function") {
        return secureJson({ error: "websocket_unavailable" }, 500);
      }
      if (this.state.getWebSockets().length >= MAX_RELAY_SOCKETS) {
        return secureJson({ error: "room_full" }, 429);
      }
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.state.acceptWebSocket(server);
      return new Response(null, { status: 101, webSocket: client });
    }

    if (request.method === "POST") {
      let body: { role?: string; blob?: string };
      try {
        body = (await request.json()) as { role?: string; blob?: string };
      } catch {
        return secureJson({ error: "invalid_json" }, 400);
      }

      if (
        (body.role !== "offer" && body.role !== "answer") ||
        typeof body.blob !== "string" ||
        body.blob.length === 0
      ) {
        return secureJson({ error: "invalid_signal_payload" }, 400);
      }
      if (body.blob.length > MAX_SIGNAL_BLOB_BYTES || TEXT_ENCODER.encode(body.blob).byteLength > MAX_SIGNAL_BLOB_BYTES) {
        return secureJson({ error: "signal_blob_too_large" }, 413);
      }

      if (body.role === "offer") {
        this.slot.offerBlob = body.blob;
      } else {
        this.slot.answerBlob = body.blob;
      }

      // Always refresh the 30s TTL alarm on offer or answer writes so answer does not expire prematurely.
      this.alarmArmed = true;
      await this.state.storage.setAlarm(Date.now() + SIGNAL_TTL_MS);

      return secureJson({ status: "stored", role: body.role }, 200);
    }

    if (request.method === "GET") {
      const url = new URL(request.url);
      const role = url.searchParams.get("role");
      if (role !== "offer" && role !== "answer") {
        return secureJson({ error: "invalid_role_query" }, 400);
      }

      const blob = role === "offer" ? this.slot.offerBlob : this.slot.answerBlob;
      if (!blob) {
        return secureJson({ error: "not_found" }, 404);
      }

      if (role === "offer") {
        delete this.slot.offerBlob;
      } else {
        delete this.slot.answerBlob;
      }

      if (!this.slot.offerBlob && !this.slot.answerBlob) {
        this.alarmArmed = false;
        await this.state.storage.deleteAlarm();
        if (this.state.getWebSockets().length === 0) {
          await this.state.storage.deleteAll?.();
        }
      }

      return secureJson({ role, blob }, 200);
    }

    return secureJson({ error: "method_not_allowed" }, 405);
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message === "string" && message.length > MAX_RELAY_MSG_BYTES) {
      try { ws.close(1009, "message_too_big"); } catch { }
      return;
    }
    const size = typeof message === "string" ? TEXT_ENCODER.encode(message).byteLength : message.byteLength;
    if (size > MAX_RELAY_MSG_BYTES) {
      try { ws.close(1009, "message_too_big"); } catch { }
      return;
    }
    const peers = this.state.getWebSockets();
    for (const peer of peers) {
      if (peer !== ws) {
        try {
          peer.send(message);
        } catch {
          try { peer.close(1011, "send_failed"); } catch { }
        }
      }
    }
  }

  async webSocketClose(ws: WebSocket, code = 1000, reason = "closed"): Promise<void> {
    const safeCode = code === 1000 || (code >= 3000 && code <= 4999) ? code : 1000;
    try { ws.close(safeCode, reason); } catch { }
    for (const peer of this.state.getWebSockets()) {
      if (peer !== ws) {
        try { peer.close(1001, "peer_disconnected"); } catch { }
      }
    }
  }

  async webSocketError(ws: WebSocket, _error?: unknown): Promise<void> {
    try { ws.close(1011, "socket_error"); } catch { }
    for (const peer of this.state.getWebSockets()) {
      if (peer !== ws) {
        try { peer.close(1001, "peer_error"); } catch { }
      }
    }
  }

  async alarm(): Promise<void> {
    this.slot = {};
    this.alarmArmed = false;
    if (this.state.getWebSockets().length === 0) {
      await this.state.storage.deleteAll?.();
    }
  }
}
