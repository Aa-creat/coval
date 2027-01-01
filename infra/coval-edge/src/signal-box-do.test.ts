import assert from "node:assert/strict";
import test from "node:test";
import { SignalBoxDO, type DOStateLike } from "./signal-box-do.ts";

function createPersistentMockState() {
  const kv = new Map<string, unknown>();
  const alarms: number[] = [];
  let deleteAlarmCalls = 0;
  let deleteAllCalls = 0;
  const sockets: WebSocket[] = [];

  const state: DOStateLike = {
    storage: {
      get: async <T>(key: string) => kv.get(key) as T | undefined,
      put: async <T>(key: string, value: T) => { kv.set(key, value); },
      delete: async (key: string) => kv.delete(key),
      setAlarm: async (t: number) => { alarms.push(t); },
      deleteAlarm: async () => { deleteAlarmCalls++; },
      deleteAll: async () => {
        deleteAllCalls++;
        kv.clear();
      },
    },
    acceptWebSocket: (ws: WebSocket) => { sockets.push(ws); },
    getWebSockets: () => sockets,
  };

  return {
    state,
    kv,
    alarms,
    sockets,
    getDeleteAlarmCalls: () => deleteAlarmCalls,
    getDeleteAllCalls: () => deleteAllCalls,
  };
}

function withMockWebSocketPair<T>(fn: (created: Array<{
  sent: Array<string | ArrayBuffer>;
  closed: Array<{ code: number; reason: string }>;
  attachment: () => unknown;
  failOnSend: (shouldFail: boolean) => void;
}>) => Promise<T>): Promise<T> {
  const created: Array<{
    sent: Array<string | ArrayBuffer>;
    closed: Array<{ code: number; reason: string }>;
    attachment: () => unknown;
    failOnSend: (shouldFail: boolean) => void;
  }> = [];

  const origPair = (globalThis as Record<string, unknown>).WebSocketPair;
  const origResponse = globalThis.Response;

  class MockWebSocketPair {
    0: unknown;
    1: unknown;
    constructor() {
      const sent: Array<string | ArrayBuffer> = [];
      const closed: Array<{ code: number; reason: string }> = [];
      let attachment: unknown = null;
      let shouldFailSend = false;
      const server = {
        send: (msg: string | ArrayBuffer) => {
          if (shouldFailSend) throw new Error("socket send failed");
          sent.push(msg);
        },
        close: (code = 1000, reason = "") => {
          closed.push({ code, reason });
        },
        serializeAttachment: (val: unknown) => {
          attachment = val;
        },
        deserializeAttachment: () => attachment,
      };
      const client = { role: "client" };
      this[0] = client;
      this[1] = server;
      created.push({
        sent,
        closed,
        attachment: () => attachment,
        failOnSend: (v: boolean) => { shouldFailSend = v; },
      });
    }
  }

  class MockResponse {
    status: number;
    webSocket?: unknown;
    private readonly inner: Response;
    constructor(body?: BodyInit | null, init?: ResponseInit & { webSocket?: unknown }) {
      this.status = init?.status ?? 200;
      this.webSocket = init?.webSocket;
      this.inner = new origResponse(body, init?.status === 101 ? { status: 200 } : init);
    }
    json() { return this.inner.json(); }
    text() { return this.inner.text(); }
    get headers() { return this.inner.headers; }
  }

  (globalThis as Record<string, unknown>).WebSocketPair = MockWebSocketPair;
  (globalThis as Record<string, unknown>).Response = MockResponse;

  return fn(created).finally(() => {
    (globalThis as Record<string, unknown>).WebSocketPair = origPair;
    (globalThis as Record<string, unknown>).Response = origResponse;
  });
}

test("SignalBoxDO persists offer and answer across hibernation restarts and wipes on consume", async () => {
  const mock = createPersistentMockState();
  const box1 = new SignalBoxDO(mock.state);

  const postRes = await box1.fetch(
    new Request("https://edge.coval.dev/v1/signal/s1", {
      method: "POST",
      body: JSON.stringify({ role: "offer", blob: "hibernated-offer-blob" }),
    }),
  );
  assert.equal(postRes.status, 200);
  assert.equal(mock.kv.get("signal:offer"), "hibernated-offer-blob");

  // Simulate DO hibernation eviction by constructing a fresh SignalBoxDO instance over the same storage.
  const box2 = new SignalBoxDO(mock.state);
  const getRes = await box2.fetch(new Request("https://edge.coval.dev/v1/signal/s1?role=offer"));
  assert.equal(getRes.status, 200);
  assert.deepEqual(await getRes.json(), { role: "offer", blob: "hibernated-offer-blob" });
  assert.equal(mock.kv.size, 0);
  assert.equal(mock.getDeleteAlarmCalls(), 1);
  assert.equal(mock.getDeleteAllCalls(), 1);

  // Subsequent read returns 404.
  const secondGet = await box2.fetch(new Request("https://edge.coval.dev/v1/signal/s1?role=offer"));
  assert.equal(secondGet.status, 404);
});

test("SignalBoxDO enforces strict 2-peer P2P relay room cap", async () => {
  const mock = createPersistentMockState();
  const ws1 = { send: () => {}, close: () => {} } as unknown as WebSocket;
  const ws2 = { send: () => {}, close: () => {} } as unknown as WebSocket;
  mock.sockets.push(ws1, ws2);

  const box = new SignalBoxDO(mock.state);
  const thirdRes = await box.fetch(
    new Request("https://edge.coval.dev/v1/relay/room1", {
      headers: { Upgrade: "websocket" },
    }),
  );
  assert.equal(thirdRes.status, 429);
  assert.deepEqual(await thirdRes.json(), { error: "room_full" });
});

test("SignalBoxDO closes idle relay WebSockets when relay idle alarm fires and re-arms on early alarm", async () => {
  const mock = createPersistentMockState();
  const closedEvents: Array<{ id: string; code: number; reason: string }> = [];
  const wsA = {
    send: () => {},
    close: (code: number, reason: string) => closedEvents.push({ id: "A", code, reason }),
  } as unknown as WebSocket;
  const wsB = {
    send: () => {},
    close: (code: number, reason: string) => closedEvents.push({ id: "B", code, reason }),
  } as unknown as WebSocket;
  mock.sockets.push(wsA, wsB);

  const origNow = Date.now;
  let fakeNow = 1_735_700_000_000;
  Date.now = () => fakeNow;
  try {
    const box = new SignalBoxDO(mock.state);
    await box.webSocketMessage(wsA, "ping-frame");
    const expectedDeadline = fakeNow + 5 * 60_000;
    assert.equal(mock.alarms.length, 1);
    assert.equal(mock.alarms[0], expectedDeadline);

    // Before idle deadline, alarm does not drop active relay sockets and re-arms the persisted deadline.
    fakeNow += 60_000;
    await box.alarm();
    assert.equal(closedEvents.length, 0);
    assert.equal(mock.getDeleteAllCalls(), 0);
    assert.equal(mock.alarms.length, 2);
    assert.equal(mock.alarms[1], expectedDeadline);

    // Once idle deadline is reached, alarm closes both sockets and purges storage.
    fakeNow += 5 * 60_000;
    await box.alarm();
    assert.deepEqual(closedEvents, [
      { id: "A", code: 1001, reason: "relay_idle_timeout" },
      { id: "B", code: 1001, reason: "relay_idle_timeout" },
    ]);
    assert.equal(mock.getDeleteAllCalls(), 1);
    assert.equal(mock.kv.size, 0);
  } finally {
    Date.now = origNow;
  }
});

test("SignalBoxDO preserves persisted relay idle alarm across hibernation eviction on POST signal write", async () => {
  const mock = createPersistentMockState();
  const wsA = { send: () => {}, close: () => {} } as unknown as WebSocket;
  mock.sockets.push(wsA);

  const origNow = Date.now;
  let fakeNow = 1_735_700_100_000;
  Date.now = () => fakeNow;
  try {
    const box1 = new SignalBoxDO(mock.state);
    await box1.webSocketMessage(wsA, "keepalive");
    const relayDeadline = fakeNow + 5 * 60_000;
    assert.equal(mock.alarms[0], relayDeadline);

    // Simulate hibernation eviction (fresh instance with relayExpiresAtMs === null in memory).
    fakeNow += 10_000;
    const box2 = new SignalBoxDO(mock.state);
    const postRes = await box2.fetch(
      new Request("https://edge.coval.dev/v1/signal/s1", {
        method: "POST",
        body: JSON.stringify({ role: "offer", blob: "renegotiation-offer" }),
      }),
    );
    assert.equal(postRes.status, 200);
    assert.equal(mock.alarms.length, 2);
    assert.equal(mock.alarms[1], relayDeadline);
  } finally {
    Date.now = origNow;
  }
});

test("SignalBoxDO pushes signal immediately to waiting WebSocket subscriber and skips storage", async () => {
  await withMockWebSocketPair(async (created) => {
    const mock = createPersistentMockState();
    const box = new SignalBoxDO(mock.state);

    const wsRes = await box.fetch(
      new Request("https://edge.coval.dev/v1/signal/s1?role=answer", {
        headers: { Upgrade: "websocket" },
      }),
    );
    assert.equal(wsRes.status, 101);
    assert.equal(created.length, 1);
    assert.deepEqual(created[0].attachment(), { mode: "signal", role: "answer" });
    assert.equal(created[0].sent.length, 0);

    const postRes = await box.fetch(
      new Request("https://edge.coval.dev/v1/signal/s1", {
        method: "POST",
        body: JSON.stringify({ role: "answer", blob: "instant-answer-blob" }),
      }),
    );
    assert.equal(postRes.status, 200);
    assert.deepEqual(await postRes.json(), { status: "pushed", role: "answer" });
    assert.deepEqual(created[0].sent, [JSON.stringify({ role: "answer", blob: "instant-answer-blob" })]);
    assert.deepEqual(created[0].closed, [{ code: 1000, reason: "signal_delivered" }]);
    assert.equal(mock.kv.get("signal:answer"), undefined);
  });
});

test("SignalBoxDO delivers pre-stored signal immediately on WebSocket subscribe and wipes blob", async () => {
  await withMockWebSocketPair(async (created) => {
    const mock = createPersistentMockState();
    const box = new SignalBoxDO(mock.state);

    const postRes = await box.fetch(
      new Request("https://edge.coval.dev/v1/signal/s1", {
        method: "POST",
        body: JSON.stringify({ role: "offer", blob: "buffered-offer-blob" }),
      }),
    );
    assert.equal(postRes.status, 200);
    assert.deepEqual(await postRes.json(), { status: "stored", role: "offer" });

    const wsRes = await box.fetch(
      new Request("https://edge.coval.dev/v1/signal/s1?role=offer", {
        headers: { Upgrade: "websocket" },
      }),
    );
    assert.equal(wsRes.status, 101);
    assert.deepEqual(created[0].sent, [JSON.stringify({ role: "offer", blob: "buffered-offer-blob" })]);
    assert.deepEqual(created[0].closed, [{ code: 1000, reason: "signal_delivered" }]);
    assert.equal(mock.kv.get("signal:offer"), undefined);
  });
});

test("SignalBoxDO rejects invalid role on signal WebSocket upgrade, falls back to storage on send error, and times out waiters on alarm", async () => {
  await withMockWebSocketPair(async (created) => {
    const mock = createPersistentMockState();
    const box = new SignalBoxDO(mock.state);

    const badRes = await box.fetch(
      new Request("https://edge.coval.dev/v1/signal/s1?role=invalid", {
        headers: { Upgrade: "websocket" },
      }),
    );
    assert.equal(badRes.status, 400);
    assert.deepEqual(await badRes.json(), { error: "invalid_role_query" });

    const wsRes = await box.fetch(
      new Request("https://edge.coval.dev/v1/signal/s1?role=answer", {
        headers: { Upgrade: "websocket" },
      }),
    );
    assert.equal(wsRes.status, 101);
    created[0].failOnSend(true);

    const postRes = await box.fetch(
      new Request("https://edge.coval.dev/v1/signal/s1", {
        method: "POST",
        body: JSON.stringify({ role: "answer", blob: "fallback-answer-blob" }),
      }),
    );
    assert.equal(postRes.status, 200);
    assert.deepEqual(await postRes.json(), { status: "stored", role: "answer" });
    assert.equal(mock.kv.get("signal:answer"), "fallback-answer-blob");

    // Alarm closes any waiting signal sockets with signal_timeout and wipes storage.
    await box.alarm();
    assert.equal(created[0].closed.some((c) => c.code === 1001 && c.reason === "signal_timeout"), true);
    assert.equal(mock.kv.size, 0);
  });
});

test("SignalBoxDO alarm persists relay expiry across hibernation and closes idle relay sockets at deadline", async () => {
  await withMockWebSocketPair(async (created) => {
    const origNow = Date.now;
    let fakeNow = 2_000_000;
    Date.now = () => fakeNow;
    try {
      const mock = createPersistentMockState();
      const box = new SignalBoxDO(mock.state);

      const relayRes = await box.fetch(
        new Request("https://edge.coval.dev/v1/relay/r-hib", {
          headers: { Upgrade: "websocket" },
        }),
      );
      assert.equal(relayRes.status, 101);
      assert.equal(created.length, 1);

      // Simulate hibernation where persisted relay expiry is absent prior to alarm().
      mock.kv.delete("relay:expiresAtMs");
      const awakenedBox = new SignalBoxDO(mock.state);
      await awakenedBox.alarm();

      const expectedDeadline = fakeNow + 5 * 60_000;
      assert.equal(mock.kv.get("relay:expiresAtMs"), expectedDeadline);
      assert.equal(mock.alarms[mock.alarms.length - 1], expectedDeadline);
      assert.equal(created[0].closed.length, 0);

      // Simulate another hibernation cycle; at deadline, alarm() must close the idle relay socket.
      const hibernatedBox = new SignalBoxDO(mock.state);
      fakeNow = expectedDeadline + 1;
      await hibernatedBox.alarm();

      assert.equal(
        created[0].closed.some((c) => c.code === 1001 && c.reason === "relay_idle_timeout"),
        true,
      );
      assert.equal(mock.kv.size, 0);
    } finally {
      Date.now = origNow;
    }
  });
});
