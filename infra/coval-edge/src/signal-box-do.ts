import { DurableObject } from "cloudflare:workers";
import { secureJson } from "./crypto.ts";

const MAX_SIGNAL_BLOB_BYTES = 16 * 1024;
const MAX_RELAY_SOCKETS = 2;
const MAX_RELAY_MSG_BYTES = 4 * 1024 * 1024;
const SIGNAL_TTL_MS = 30_000;
const RELAY_IDLE_TTL_MS = 5 * 60_000;
const STORAGE_OFFER_KEY = "signal:offer";
const STORAGE_ANSWER_KEY = "signal:answer";
const STORAGE_RELAY_EXPIRES_KEY = "relay:expiresAtMs";
const TEXT_ENCODER = new TextEncoder();

export interface SignalBoxEnv {}

export interface SignalRpcBody {
  status?: string;
  role?: string;
  blob?: string;
  error?: string;
}

export interface SignalRpcResult {
  status: number;
  body: SignalRpcBody;
}

type SignalRole = "offer" | "answer";
type SocketMeta =
  | { mode: "relay" }
  | { mode: "signal"; role: SignalRole };

interface SignalSlot {
  offerBlob?: string;
  answerBlob?: string;
}

export interface DOStateLike {
  storage: {
    get?<T = unknown>(key: string): Promise<T | undefined>;
    put?<T = unknown>(key: string, value: T): Promise<void>;
    delete?(key: string): Promise<boolean | void>;
    setAlarm(scheduledTime: number): Promise<void>;
    deleteAlarm(): Promise<void>;
    deleteAll?: () => Promise<void>;
  };
  acceptWebSocket(ws: WebSocket): void;
  getWebSockets(): WebSocket[];
}

export class SignalBoxDO extends DurableObject<SignalBoxEnv> {
  private readonly state: DOStateLike;
  private readonly socketMeta = new WeakMap<WebSocket, SocketMeta>();
  private slot: SignalSlot = {};
  private alarmArmed = false;
  private relayExpiresAtMs: number | null = null;

  constructor(ctx: DOStateLike | DurableObjectState, env: SignalBoxEnv = {}) {
    super(ctx as DurableObjectState, env);
    this.state = ctx as unknown as DOStateLike;
  }

  private writeSocketMeta(ws: WebSocket, meta: SocketMeta): void {
    this.socketMeta.set(ws, meta);
    if (typeof ws.serializeAttachment === "function") {
      try {
        ws.serializeAttachment(meta);
      } catch {
        // Fallback to in-memory WeakMap when attachment serialization is unsupported.
      }
    }
  }

  private readSocketMeta(ws: WebSocket): SocketMeta {
    const cached = this.socketMeta.get(ws);
    if (cached) {
      return cached;
    }
    if (typeof ws.deserializeAttachment === "function") {
      try {
        const raw = ws.deserializeAttachment() as Partial<SocketMeta> | null | undefined;
        if (raw && raw.mode === "signal" && (raw.role === "offer" || raw.role === "answer")) {
          const parsed: SocketMeta = { mode: "signal", role: raw.role };
          this.socketMeta.set(ws, parsed);
          return parsed;
        }
      } catch {
        // Ignore malformed attachment and fall back to relay mode.
      }
    }
    return { mode: "relay" };
  }

  private getSocketsByMode(mode: "relay" | "signal"): WebSocket[] {
    return this.state.getWebSockets().filter((ws) => this.readSocketMeta(ws).mode === mode);
  }

  private async readSignalBlob(role: SignalRole): Promise<string | undefined> {
    const inMem = role === "offer" ? this.slot.offerBlob : this.slot.answerBlob;
    if (inMem !== undefined) {
      return inMem;
    }
    const key = role === "offer" ? STORAGE_OFFER_KEY : STORAGE_ANSWER_KEY;
    const stored = await this.state.storage.get?.<string>(key);
    return typeof stored === "string" && stored.length > 0 ? stored : undefined;
  }

  private async writeSignalBlob(role: SignalRole, blob: string): Promise<void> {
    if (role === "offer") {
      this.slot.offerBlob = blob;
    } else {
      this.slot.answerBlob = blob;
    }
    const key = role === "offer" ? STORAGE_OFFER_KEY : STORAGE_ANSWER_KEY;
    await this.state.storage.put?.(key, blob);
  }

  private async deleteSignalBlob(role: SignalRole): Promise<void> {
    if (role === "offer") {
      delete this.slot.offerBlob;
    } else {
      delete this.slot.answerBlob;
    }
    const key = role === "offer" ? STORAGE_OFFER_KEY : STORAGE_ANSWER_KEY;
    await this.state.storage.delete?.(key);
  }

  private async hasAnySignalBlob(): Promise<boolean> {
    if (this.slot.offerBlob || this.slot.answerBlob) {
      return true;
    }
    const offer = await this.state.storage.get?.<string>(STORAGE_OFFER_KEY);
    if (typeof offer === "string" && offer.length > 0) {
      return true;
    }
    const answer = await this.state.storage.get?.<string>(STORAGE_ANSWER_KEY);
    return typeof answer === "string" && answer.length > 0;
  }

  private async readRelayExpiresAtMs(): Promise<number | null> {
    if (this.relayExpiresAtMs !== null) {
      return this.relayExpiresAtMs;
    }
    const stored = await this.state.storage.get?.<number>(STORAGE_RELAY_EXPIRES_KEY);
    if (typeof stored === "number" && Number.isFinite(stored)) {
      this.relayExpiresAtMs = stored;
      return stored;
    }
    return null;
  }

  private async armRelayIdleAlarm(nowMs: number): Promise<void> {
    const expiresAtMs = nowMs + RELAY_IDLE_TTL_MS;
    this.relayExpiresAtMs = expiresAtMs;
    this.alarmArmed = true;
    await this.state.storage.put?.(STORAGE_RELAY_EXPIRES_KEY, expiresAtMs);
    await this.state.storage.setAlarm(expiresAtMs);
  }

  private async armSignalTtlAlarm(nowMs: number): Promise<void> {
    const persistedRelayExp = await this.readRelayExpiresAtMs();
    this.alarmArmed = true;
    const targetAlarm = Math.max(nowMs + SIGNAL_TTL_MS, persistedRelayExp ?? 0);
    await this.state.storage.setAlarm(targetAlarm);
  }

  private async cleanupIfIdle(): Promise<void> {
    if (this.state.getWebSockets().length === 0 && !(await this.hasAnySignalBlob())) {
      this.alarmArmed = false;
      this.relayExpiresAtMs = null;
      await this.state.storage.deleteAlarm();
      await this.state.storage.deleteAll?.();
    }
  }

  async putSignal(role: string, blob: string): Promise<SignalRpcResult> {
    if ((role !== "offer" && role !== "answer") || typeof blob !== "string" || blob.length === 0) {
      return { status: 400, body: { error: "invalid_signal_payload" } };
    }
    if (blob.length > MAX_SIGNAL_BLOB_BYTES || TEXT_ENCODER.encode(blob).byteLength > MAX_SIGNAL_BLOB_BYTES) {
      return { status: 413, body: { error: "signal_blob_too_large" } };
    }

    const payloadText = JSON.stringify({ role, blob });
    let pushedCount = 0;
    for (const ws of this.state.getWebSockets()) {
      const meta = this.readSocketMeta(ws);
      if (meta.mode === "signal" && meta.role === role) {
        try {
          ws.send(payloadText);
          pushedCount++;
          try { ws.close(1000, "signal_delivered"); } catch { }
        } catch {
          try { ws.close(1011, "send_failed"); } catch { }
        }
      }
    }

    if (pushedCount > 0) {
      await this.deleteSignalBlob(role);
      await this.cleanupIfIdle();
      return { status: 200, body: { status: "pushed", role } };
    }

    await this.writeSignalBlob(role, blob);
    await this.armSignalTtlAlarm(Date.now());
    return { status: 200, body: { status: "stored", role } };
  }

  async getSignal(role: string): Promise<SignalRpcResult> {
    if (role !== "offer" && role !== "answer") {
      return { status: 400, body: { error: "invalid_role_query" } };
    }

    const blob = await this.readSignalBlob(role);
    if (!blob) {
      return { status: 404, body: { error: "not_found" } };
    }

    await this.deleteSignalBlob(role);
    await this.cleanupIfIdle();
    return { status: 200, body: { role, blob } };
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (request.headers.get("upgrade")?.toLowerCase() === "websocket") {
      if (typeof this.state.acceptWebSocket !== "function" || typeof this.state.getWebSockets !== "function") {
        return secureJson({ error: "websocket_unavailable" }, 500);
      }

      if (url.pathname.startsWith("/v1/signal/")) {
        const role = url.searchParams.get("role");
        if (role !== "offer" && role !== "answer") {
          return secureJson({ error: "invalid_role_query" }, 400);
        }
        if (this.state.getWebSockets().length >= MAX_RELAY_SOCKETS) {
          return secureJson({ error: "room_full" }, 429);
        }

        const pair = new WebSocketPair();
        const [client, server] = Object.values(pair);
        this.state.acceptWebSocket(server);
        this.writeSocketMeta(server, { mode: "signal", role });

        const existingBlob = await this.readSignalBlob(role);
        if (existingBlob) {
          try {
            server.send(JSON.stringify({ role, blob: existingBlob }));
            await this.deleteSignalBlob(role);
            try { server.close(1000, "signal_delivered"); } catch { }
            await this.cleanupIfIdle();
          } catch {
            try { server.close(1011, "send_failed"); } catch { }
          }
        } else {
          await this.armSignalTtlAlarm(Date.now());
        }

        return new Response(null, { status: 101, webSocket: client });
      }

      if (this.state.getWebSockets().length >= MAX_RELAY_SOCKETS) {
        return secureJson({ error: "room_full" }, 429);
      }
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.state.acceptWebSocket(server);
      this.writeSocketMeta(server, { mode: "relay" });
      await this.armRelayIdleAlarm(Date.now());
      return new Response(null, { status: 101, webSocket: client });
    }

    if (request.method === "POST") {
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return secureJson({ error: "invalid_json" }, 400);
      }
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        return secureJson({ error: "invalid_signal_payload" }, 400);
      }
      const parsed = body as { role?: unknown; blob?: unknown };
      if (typeof parsed.role !== "string" || typeof parsed.blob !== "string") {
        return secureJson({ error: "invalid_signal_payload" }, 400);
      }
      const res = await this.putSignal(parsed.role, parsed.blob);
      return secureJson(res.body, res.status);
    }

    if (request.method === "GET") {
      const res = await this.getSignal(url.searchParams.get("role") ?? "");
      return secureJson(res.body, res.status);
    }

    return secureJson({ error: "method_not_allowed" }, 405);
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (this.readSocketMeta(ws).mode === "signal") {
      try { ws.close(1008, "signal_socket_receive_only"); } catch { }
      await this.cleanupIfIdle();
      return;
    }

    if (typeof message === "string" && message.length > MAX_RELAY_MSG_BYTES) {
      try { ws.close(1009, "message_too_big"); } catch { }
      return;
    }
    const size = typeof message === "string" ? TEXT_ENCODER.encode(message).byteLength : message.byteLength;
    if (size > MAX_RELAY_MSG_BYTES) {
      try { ws.close(1009, "message_too_big"); } catch { }
      return;
    }
    await this.armRelayIdleAlarm(Date.now());
    const peers = this.getSocketsByMode("relay");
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
    const meta = this.readSocketMeta(ws);
    try { ws.close(safeCode, reason); } catch { }
    if (meta.mode === "relay") {
      for (const peer of this.getSocketsByMode("relay")) {
        if (peer !== ws) {
          try { peer.close(1001, "peer_disconnected"); } catch { }
        }
      }
    }
    await this.cleanupIfIdle();
  }

  async webSocketError(ws: WebSocket, _error?: unknown): Promise<void> {
    const meta = this.readSocketMeta(ws);
    try { ws.close(1011, "socket_error"); } catch { }
    if (meta.mode === "relay") {
      for (const peer of this.getSocketsByMode("relay")) {
        if (peer !== ws) {
          try { peer.close(1001, "peer_error"); } catch { }
        }
      }
    }
    await this.cleanupIfIdle();
  }

  async alarm(): Promise<void> {
    this.slot = {};
    await this.state.storage.delete?.(STORAGE_OFFER_KEY);
    await this.state.storage.delete?.(STORAGE_ANSWER_KEY);

    for (const ws of this.getSocketsByMode("signal")) {
      try { ws.close(1001, "signal_timeout"); } catch { }
    }

    const relaySockets = this.getSocketsByMode("relay");
    const persistedRelayExp = await this.readRelayExpiresAtMs();
    const nowMs = Date.now();
    if (persistedRelayExp !== null && nowMs >= persistedRelayExp) {
      for (const ws of relaySockets) {
        try { ws.close(1001, "relay_idle_timeout"); } catch { }
      }
      this.relayExpiresAtMs = null;
      this.alarmArmed = false;
      await this.state.storage.deleteAll?.();
      return;
    }

    if (relaySockets.length === 0) {
      this.alarmArmed = false;
      this.relayExpiresAtMs = null;
      await this.state.storage.deleteAll?.();
      return;
    }

    // Active relay WebSockets remain before the idle deadline: re-arm the alarm
    // so the idle timeout is never silently lost after an early alarm invocation.
    const nextAlarm =
      persistedRelayExp !== null && persistedRelayExp > nowMs
        ? persistedRelayExp
        : nowMs + RELAY_IDLE_TTL_MS;
    this.relayExpiresAtMs = nextAlarm;
    this.alarmArmed = true;
    await this.state.storage.put?.(STORAGE_RELAY_EXPIRES_KEY, nextAlarm);
    await this.state.storage.setAlarm(nextAlarm);
  }
}
