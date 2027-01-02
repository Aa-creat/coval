import assert from "node:assert/strict";
import test from "node:test";
import { computeCallerProofHex, constantTimeEqualString, openWakeTicket, sealWakeTicket } from "./crypto.ts";
import worker, { type Env } from "./index.ts";
import { SignalBoxDO } from "./signal-box-do.ts";
import { WakeGateDO, type WakeGateStorageLike } from "./wake-gate-do.ts";

const K_GW_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ISSUE_TOKEN = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const TARGET_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CALLER_HASH = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

function createAlarmStorage(): WakeGateStorageLike & { alarmAt: number | null } {
  return {
    alarmAt: null,
    async setAlarm(t: number) {
      this.alarmAt = t;
    },
  };
}

test("constantTimeEqualString uses fixed-length digest comparison", async () => {
  assert.equal(await constantTimeEqualString("abc", "abc"), true);
  assert.equal(await constantTimeEqualString("abc", "abcdef"), false);
});

test("Worker enforces Bearer auth on all endpoints, validates ttlSec, and blocks invalid /v1/wake before DO", async () => {
  let doCalled = false;
  const trackingDo = {
    idFromName: () => {
      doCalled = true;
      return {} as DurableObjectId;
    },
    get: () => {
      doCalled = true;
      return { fetch: async () => new Response("ok") } as unknown as DurableObjectStub;
    },
  } as unknown as DurableObjectNamespace;

  const env = {
    K_GW_HEX,
    EDGE_ISSUE_TOKEN: ISSUE_TOKEN,
    WAKE_GATE_DO: trackingDo as unknown as Env["WAKE_GATE_DO"],
    SIGNAL_BOX_DO: trackingDo as unknown as Env["SIGNAL_BOX_DO"],
  };

  // Unauth /health and /v1/signal -> 401 and 0 DO calls
  assert.equal((await worker.fetch(new Request("https://edge.coval.dev/health"), env)).status, 401);
  assert.equal(
    (await worker.fetch(new Request(`https://edge.coval.dev/v1/signal/${TARGET_ID}?role=offer`), env)).status,
    401,
  );
  assert.equal(doCalled, false);

  // Authorized /health -> 200
  const health = await worker.fetch(
    new Request("https://edge.coval.dev/health", { headers: { Authorization: `Bearer ${ISSUE_TOKEN}` } }),
    env,
  );
  assert.equal(health.status, 200);

  // Invalid ttlSec -> 400 (prevents NaN)
  const badTtl = await worker.fetch(
    new Request("https://edge.coval.dev/v1/ticket/issue", {
      method: "POST",
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}` },
      body: JSON.stringify({ fcmToken: "tok", targetDeviceId: TARGET_ID, callerAuthPubHash: CALLER_HASH, ttlSec: "bad" }),
    }),
    env,
  );
  assert.equal(badTtl.status, 400);

  // Invalid /v1/wake ticket -> 401 BEFORE instantiating any DO
  const badWake = await worker.fetch(
    new Request("https://edge.coval.dev/v1/wake", {
      method: "POST",
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}` },
      body: JSON.stringify({
        targetDeviceId: TARGET_ID,
        wakeTicket: "not-a-valid-ticket",
        timestampMs: Date.now(),
        nonceHex: "11111111111111111111111111111111",
        callerProofHex: "2".repeat(64),
        e2eeDoorbellB64: "AQIDBA==",
      }),
    }),
    env,
  );
  assert.equal(badWake.status, 401);
  assert.equal(doCalled, false);
});

test("WakeGateDO enforces RAM-only replay & cooldown and purges on alarm", async () => {
  const storage = createAlarmStorage();
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(JSON.stringify({ name: "projects/test-project/messages/1" }), { status: 200 });
  try {
    const gate = new WakeGateDO({ storage }, { FCM_PROJECT_ID: "test-project", FCM_ACCESS_TOKEN: "tok-fcm" });
    const res1 = await gate.fetch(
      new Request("https://edge.coval.dev/v1/wake", {
        method: "POST",
        body: JSON.stringify({ fcmToken: "tok", nonceHex: "11111111111111111111111111111111", e2eeDoorbellB64: "AQID" }),
      }),
    );
    assert.equal(res1.status, 200);
    assert.ok(storage.alarmAt !== null);

    const resReplay = await gate.fetch(
      new Request("https://edge.coval.dev/v1/wake", {
        method: "POST",
        body: JSON.stringify({ fcmToken: "tok", nonceHex: "11111111111111111111111111111111", e2eeDoorbellB64: "AQID" }),
      }),
    );
    assert.equal(resReplay.status, 409);

    const resCooldown = await gate.fetch(
      new Request("https://edge.coval.dev/v1/wake", {
        method: "POST",
        body: JSON.stringify({ fcmToken: "tok", nonceHex: "22222222222222222222222222222222", e2eeDoorbellB64: "AQID" }),
      }),
    );
    assert.equal(resCooldown.status, 429);

    // Alarm wipes all in-memory state
    await gate.alarm();
    const resAfterAlarm = await gate.fetch(
      new Request("https://edge.coval.dev/v1/wake", {
        method: "POST",
        body: JSON.stringify({ fcmToken: "tok", nonceHex: "33333333333333333333333333333333", e2eeDoorbellB64: "AQID" }),
      }),
    );
    assert.equal(resAfterAlarm.status, 200);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("WakeGateDO rejects concurrent in-flight wake requests with 429", async () => {
  let releaseAlarm!: () => void;
  const gateWait = new Promise<void>((r) => {
    releaseAlarm = r;
  });
  const slowStorage: WakeGateStorageLike = {
    async setAlarm() {
      await gateWait;
    },
  };
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(JSON.stringify({ name: "projects/test-project/messages/2" }), { status: 200 });
  try {
    const gate = new WakeGateDO({ storage: slowStorage }, { FCM_PROJECT_ID: "test-project", FCM_ACCESS_TOKEN: "tok-fcm" });
    const req1 = gate.fetch(
      new Request("https://edge.coval.dev/v1/wake", {
        method: "POST",
        body: JSON.stringify({ fcmToken: "tok", nonceHex: "44444444444444444444444444444444", e2eeDoorbellB64: "AQID" }),
      }),
    );
    const res2 = await gate.fetch(
      new Request("https://edge.coval.dev/v1/wake", {
        method: "POST",
        body: JSON.stringify({ fcmToken: "tok", nonceHex: "55555555555555555555555555555555", e2eeDoorbellB64: "AQID" }),
      }),
    );
    assert.equal(res2.status, 429);
    releaseAlarm();
    const res1 = await req1;
    assert.equal(res1.status, 200);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("SignalBoxDO deletes alarm when last signal is consumed", async () => {
  let deleteAlarmCalled = false;
  const box = new SignalBoxDO({
    storage: {
      setAlarm: async () => {},
      deleteAlarm: async () => {
        deleteAlarmCalled = true;
      },
    },
    acceptWebSocket: () => {},
    getWebSockets: () => [],
  });

  await box.fetch(
    new Request("https://edge.coval.dev/v1/signal/x", {
      method: "POST",
      body: JSON.stringify({ role: "offer", blob: "encrypted-offer" }),
    }),
  );
  const g1 = await box.fetch(new Request("https://edge.coval.dev/v1/signal/x?role=offer"));
  assert.equal(g1.status, 200);
  assert.equal(deleteAlarmCalled, true);

  const g2 = await box.fetch(new Request("https://edge.coval.dev/v1/signal/x?role=offer"));
  assert.equal(g2.status, 404);
});

test("Worker /v1/turn-credentials returns 503 when unconfigured and formats STUN/TURN URLs", async () => {
  const noopDo = {
    idFromName: () => ({}) as DurableObjectId,
    get: () => ({ fetch: async () => new Response("ok") }) as unknown as DurableObjectStub,
  } as unknown as DurableObjectNamespace;

  const unconfigured = await worker.fetch(
    new Request("https://edge.coval.dev/v1/turn-credentials", {
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}` },
    }),
    { K_GW_HEX, EDGE_ISSUE_TOKEN: ISSUE_TOKEN, WAKE_GATE_DO: noopDo as unknown as Env["WAKE_GATE_DO"], SIGNAL_BOX_DO: noopDo as unknown as Env["SIGNAL_BOX_DO"] },
  );
  assert.equal(unconfigured.status, 503);

  const origFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        iceServers: [
          { urls: "stun:stun.cloudflare.com:3478" },
          { urls: ["turn:turn.cloudflare.com:3478?transport=udp"], username: "u1", credential: "c1" },
        ],
      }),
      { status: 200 },
    );
  try {
    const res = await worker.fetch(
      new Request("https://edge.coval.dev/v1/turn-credentials", {
        headers: { Authorization: `Bearer ${ISSUE_TOKEN}` },
      }),
      {
        K_GW_HEX,
        EDGE_ISSUE_TOKEN: ISSUE_TOKEN,
        CF_TURN_KEY_ID: "key-1",
        CF_TURN_API_TOKEN: "tok-1",
        WAKE_GATE_DO: noopDo as unknown as Env["WAKE_GATE_DO"],
        SIGNAL_BOX_DO: noopDo as unknown as Env["SIGNAL_BOX_DO"],
      },
    );
    assert.equal(res.status, 200);
    const body = (await res.json()) as { iceUrls: string[]; ttlSec: number };
    assert.equal(body.ttlSec, 3600);
    assert.deepEqual(body.iceUrls, [
      "stun:stun.cloudflare.com:3478",
      "turn:u1:c1@turn.cloudflare.com:3478?transport=udp",
    ]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Worker /v1/relay validates roomId and requires WebSocket upgrade", async () => {
  let relayRouted = false;
  const trackingDo = {
    idFromName: (name: string) => {
      relayRouted = name.startsWith("relay:");
      return {} as DurableObjectId;
    },
    get: () => ({ fetch: async () => new Response("upgraded", { status: 200 }) }) as unknown as DurableObjectStub,
  } as unknown as DurableObjectNamespace;

  const env: Env = { K_GW_HEX, EDGE_ISSUE_TOKEN: ISSUE_TOKEN, WAKE_GATE_DO: trackingDo as unknown as Env["WAKE_GATE_DO"], SIGNAL_BOX_DO: trackingDo as unknown as Env["SIGNAL_BOX_DO"] };
  const badRoom = await worker.fetch(
    new Request("https://edge.coval.dev/v1/relay/short", { headers: { Authorization: `Bearer ${ISSUE_TOKEN}` } }),
    env,
  );
  assert.equal(badRoom.status, 400);

  const nonWs = await worker.fetch(
    new Request(`https://edge.coval.dev/v1/relay/${TARGET_ID}`, { headers: { Authorization: `Bearer ${ISSUE_TOKEN}` } }),
    env,
  );
  assert.equal(nonWs.status, 426);
  assert.equal(relayRouted, false);

  const wsRes = await worker.fetch(
    new Request(`https://edge.coval.dev/v1/relay/${TARGET_ID}`, {
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}`, Upgrade: "websocket" },
    }),
    env,
  );
  assert.equal(wsRes.status, 200);
  assert.equal(relayRouted, true);
});

test("Worker /v1/ticket/issue and /v1/wake verify ticket sealing, callerProof, expiry, and clock skew", async () => {
  let wakeForwarded = 0;
  const trackingDo = {
    idFromName: () => ({}) as DurableObjectId,
    get: () =>
      ({
        fetch: async () => {
          wakeForwarded++;
          return new Response(JSON.stringify({ ok: true }), { status: 202 });
        },
      }) as unknown as DurableObjectStub,
  } as unknown as DurableObjectNamespace;
  const env: Env = { K_GW_HEX, EDGE_ISSUE_TOKEN: ISSUE_TOKEN, WAKE_GATE_DO: trackingDo as unknown as Env["WAKE_GATE_DO"], SIGNAL_BOX_DO: trackingDo as unknown as Env["SIGNAL_BOX_DO"] };

  const issueRes = await worker.fetch(
    new Request("https://edge.coval.dev/v1/ticket/issue", {
      method: "POST",
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}` },
      body: JSON.stringify({ fcmToken: "fcm-live-tok", targetDeviceId: TARGET_ID, callerAuthPubHash: CALLER_HASH, ttlSec: 3600 }),
    }),
    env,
  );
  assert.equal(issueRes.status, 200);
  const { wakeTicket } = (await issueRes.json()) as { wakeTicket: string };
  const opened = await openWakeTicket(K_GW_HEX, wakeTicket);
  assert.equal(opened?.fcmToken, "fcm-live-tok");

  const nowMs = Date.now();
  const nonceHex = "abcdef0123456789abcdef0123456789";
  const doorbell = "AQIDBA==";
  const validProof = await computeCallerProofHex(CALLER_HASH, TARGET_ID, nowMs, nonceHex);

  // Valid wake -> 202 forwarded to DO
  const okWake = await worker.fetch(
    new Request("https://edge.coval.dev/v1/wake", {
      method: "POST",
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}` },
      body: JSON.stringify({ targetDeviceId: TARGET_ID, wakeTicket, timestampMs: nowMs, nonceHex, callerProofHex: validProof, e2eeDoorbellB64: doorbell }),
    }),
    env,
  );
  assert.equal(okWake.status, 202);
  assert.equal(wakeForwarded, 1);

  // Tampered callerProof -> 403
  const badProof = await worker.fetch(
    new Request("https://edge.coval.dev/v1/wake", {
      method: "POST",
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}` },
      body: JSON.stringify({ targetDeviceId: TARGET_ID, wakeTicket, timestampMs: nowMs, nonceHex, callerProofHex: "0".repeat(64), e2eeDoorbellB64: doorbell }),
    }),
    env,
  );
  assert.equal(badProof.status, 403);

  // Clock skew > 60s -> 401
  const skewedMs = nowMs - 120_000;
  const skewProof = await computeCallerProofHex(CALLER_HASH, TARGET_ID, skewedMs, nonceHex);
  const skewWake = await worker.fetch(
    new Request("https://edge.coval.dev/v1/wake", {
      method: "POST",
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}` },
      body: JSON.stringify({ targetDeviceId: TARGET_ID, wakeTicket, timestampMs: skewedMs, nonceHex, callerProofHex: skewProof, e2eeDoorbellB64: doorbell }),
    }),
    env,
  );
  assert.equal(skewWake.status, 401);

  // Expired ticket -> 401
  const expiredTicket = await sealWakeTicket(K_GW_HEX, { fcmToken: "t", targetDeviceId: TARGET_ID, callerAuthPubHash: CALLER_HASH, expMs: nowMs - 1000 });
  const expWake = await worker.fetch(
    new Request("https://edge.coval.dev/v1/wake", {
      method: "POST",
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}` },
      body: JSON.stringify({ targetDeviceId: TARGET_ID, wakeTicket: expiredTicket, timestampMs: nowMs, nonceHex, callerProofHex: validProof, e2eeDoorbellB64: doorbell }),
    }),
    env,
  );
  assert.equal(expWake.status, 401);
  assert.equal(wakeForwarded, 1);
});

test("SignalBoxDO relays binary WebSocket messages to peer sockets and tolerates closed peers", async () => {
  const sentA: unknown[] = [];
  const sentB: unknown[] = [];
  const wsA = { send: (m: unknown) => sentA.push(m), close: () => {} } as unknown as WebSocket;
  const wsB = { send: (m: unknown) => sentB.push(m), close: () => {} } as unknown as WebSocket;
  const wsBroken = { send: () => { throw new Error("closed"); }, close: () => {} } as unknown as WebSocket;
  const box = new SignalBoxDO({
    storage: { setAlarm: async () => {}, deleteAlarm: async () => {} },
    acceptWebSocket: () => {},
    getWebSockets: () => [wsA, wsB, wsBroken],
  } as unknown as ConstructorParameters<typeof SignalBoxDO>[0]);

  const payload = new Uint8Array([1, 2, 3, 4]).buffer;
  await box.webSocketMessage(wsA, payload);
  assert.equal(sentA.length, 0);
  assert.equal(sentB.length, 1);
  assert.equal(sentB[0], payload);
});

test("SignalBoxDO enforces 4-socket room limit, 4 MiB UTF-8 frame cap, and close cleanup", async () => {
  const closedEvents: Array<{ code: number; reason: string }> = [];
  const sent: unknown[] = [];
  const wsA = {
    send: (m: unknown) => sent.push(m),
    close: (code: number, reason: string) => closedEvents.push({ code, reason }),
  } as unknown as WebSocket;
  const wsB = { send: (m: unknown) => sent.push(m), close: () => {} } as unknown as WebSocket;

  const fullBox = new SignalBoxDO({
    storage: { setAlarm: async () => {}, deleteAlarm: async () => {} },
    acceptWebSocket: () => {},
    getWebSockets: () => [wsA, wsB, wsB, wsB],
  });
  const fullRes = await fullBox.fetch(
    new Request("https://edge.coval.dev/v1/relay/room", { headers: { Upgrade: "websocket" } }),
  );
  assert.equal(fullRes.status, 429);

  // Multi-byte UTF-8 string whose .length < 4 MiB (~2M chars) but UTF-8 byteLength > 4 MiB (6 MiB)
  const oversizedUtf8 = "中".repeat(2 * 1024 * 1024);
  await fullBox.webSocketMessage(wsA, oversizedUtf8);
  assert.equal(sent.length, 0);
  assert.equal(closedEvents.length, 1);
  assert.equal(closedEvents[0].code, 1009);

  await fullBox.webSocketClose(wsA);
  assert.equal(closedEvents.length, 2);
  assert.equal(closedEvents[1].code, 1000);

  const unavailableBox = new SignalBoxDO({
    storage: { setAlarm: async () => {}, deleteAlarm: async () => {} },
  } as unknown as ConstructorParameters<typeof SignalBoxDO>[0]);
  const unavailableRes = await unavailableBox.fetch(
    new Request("https://edge.coval.dev/v1/relay/room", { headers: { Upgrade: "websocket" } }),
  );
  assert.equal(unavailableRes.status, 500);
  assert.deepEqual(await unavailableRes.json(), { error: "websocket_unavailable" });
});
