const MAX_SIGNAL_BLOB_BYTES = 16 * 1024;
const SIGNAL_TTL_MS = 30_000;

interface SignalSlot {
  offerBlob?: string;
  answerBlob?: string;
}

export interface DOStateLike {
  storage: {
    setAlarm(scheduledTime: number): Promise<void>;
  };
}

export class SignalBoxDO {
  private readonly state: DOStateLike;
  private slot: SignalSlot = {};
  private alarmArmed = false;

  constructor(state: DOStateLike) {
    this.state = state;
  }

  async fetch(request: Request): Promise<Response> {
    if (request.method === "POST") {
      let body: { role?: string; blob?: string };
      try {
        body = (await request.json()) as { role?: string; blob?: string };
      } catch {
        return json({ error: "invalid_json" }, 400);
      }

      if ((body.role !== "offer" && body.role !== "answer") || typeof body.blob !== "string") {
        return json({ error: "invalid_signal_payload" }, 400);
      }
      if (new TextEncoder().encode(body.blob).length > MAX_SIGNAL_BLOB_BYTES) {
        return json({ error: "signal_blob_too_large" }, 413);
      }

      if (body.role === "offer") {
        this.slot.offerBlob = body.blob;
      } else {
        this.slot.answerBlob = body.blob;
      }

      if (!this.alarmArmed) {
        this.alarmArmed = true;
        await this.state.storage.setAlarm(Date.now() + SIGNAL_TTL_MS);
      }

      return json({ status: "stored", role: body.role }, 200);
    }

    if (request.method === "GET") {
      const url = new URL(request.url);
      const role = url.searchParams.get("role");
      if (role !== "offer" && role !== "answer") {
        return json({ error: "invalid_role_query" }, 400);
      }

      const blob = role === "offer" ? this.slot.offerBlob : this.slot.answerBlob;
      if (!blob) {
        return json({ error: "not_found" }, 404);
      }

      if (role === "offer") {
        delete this.slot.offerBlob;
      } else {
        delete this.slot.answerBlob;
      }

      if (!this.slot.offerBlob && !this.slot.answerBlob) {
        this.alarmArmed = false;
      }

      return json({ role, blob }, 200);
    }

    return json({ error: "method_not_allowed" }, 405);
  }

  async alarm(): Promise<void> {
    this.slot = {};
    this.alarmArmed = false;
  }
}

function json(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}
