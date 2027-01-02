import assert from "node:assert/strict";
import { DurableObject } from "cloudflare:workers";
import test from "node:test";
import { computeCallerProofHex, sealWakeTicket } from "./crypto.ts";
import { DeviceRegistryDO } from "./device-registry-do.ts";
import worker, { type Env } from "./index.ts";
import { QuickPairDurableObject } from "./quick-pair-do.ts";
import { SignalBoxDO } from "./signal-box-do.ts";
import { WakeGateDO } from "./wake-gate-do.ts";

const K_GW_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ISSUE_TOKEN = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const TARGET_ID = "a".repeat(64);
const CALLER_HASH = "b".repeat(64);
const RENDEZVOUS_ID = "c".repeat(64);
const ROOM_ID = "d".repeat(64);

test("all four Durable Object classes extend cloudflare:workers DurableObject", () => {
  const wakeGate = new WakeGateDO({ storage: { setAlarm: async () => {} } }, {});
  const signalBox = new SignalBoxDO({
    storage: { setAlarm: async () => {}, deleteAlarm: async () => {} },
    acceptWebSocket: () => {},
    getWebSockets: () => [],
  });
  const registry = new DeviceRegistryDO(
    { storage: { get: async () => undefined, put: async () => {} } },
    {},
  );
  const quickPair = new QuickPairDurableObject(
    { storage: { setAlarm: async () => {} } },
    {},
  );

  assert.ok(wakeGate instanceof DurableObject);
  assert.ok(signalBox instanceof DurableObject);
  assert.ok(registry instanceof DurableObject);
  assert.ok(quickPair instanceof DurableObject);
});

test("WakeGateDO.dispatchWake Typed RPC dispatches FCM, blocks replay & cooldown, and resets on alarm", async () => {
  let alarmAt: number | null = null;
  let deleteAllCalls = 0;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(JSON.stringify({ name: "projects/test-project/messages/rpc-1" }), { status: 200 });

  try {
    const gate = new WakeGateDO(
      {
        storage: {
          setAlarm: async (t: number) => {
            alarmAt = t;
          },
          deleteAll: async () => {
            deleteAllCalls++;
          },
        },
      },
      { FCM_PROJECT_ID: "test-project", FCM_ACCESS_TOKEN: "tok-fcm" },
    );

    const ok = await gate.dispatchWake({
      fcmToken: "fcm-tok-1",
      nonceHex: "11".repeat(16),
      e2eeDoorbellB64: "AQIDBA==",
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.status, "dispatched");
    assert.equal(ok.body.fcmDispatched, true);
    assert.ok(alarmAt !== null);

    const replay = await gate.dispatchWake({
      fcmToken: "fcm-tok-1",
      nonceHex: "11".repeat(16),
      e2eeDoorbellB64: "AQIDBA==",
    });
    assert.equal(replay.status, 409);
    assert.equal(replay.body.error, "nonce_replayed");

    const cooldown = await gate.dispatchWake({
      fcmToken: "fcm-tok-1",
      nonceHex: "22".repeat(16),
      e2eeDoorbellB64: "AQIDBA==",
    });
    assert.equal(cooldown.status, 429);
    assert.equal(cooldown.body.error, "wake_cooldown_active");
    assert.ok(Number(cooldown.headers?.["Retry-After"]) > 0);

    await gate.alarm();
    assert.equal(deleteAllCalls, 1);

    const afterAlarm = await gate.dispatchWake({
      fcmToken: "fcm-tok-1",
      nonceHex: "33".repeat(16),
      e2eeDoorbellB64: "AQIDBA==",
    });
    assert.equal(afterAlarm.status, 200);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("SignalBoxDO.putSignal and getSignal Typed RPC store, single-consume, and validate bounds", async () => {
  const kv = new Map<string, unknown>();
  let deleteAllCalls = 0;
  const box = new SignalBoxDO({
    storage: {
      get: async <T = unknown>(k: string) => kv.get(k) as T | undefined,
      put: async (k: string, v: unknown) => {
        kv.set(k, v);
      },
      delete: async (k: string) => kv.delete(k),
      setAlarm: async () => {},
      deleteAlarm: async () => {},
      deleteAll: async () => {
        kv.clear();
        deleteAllCalls++;
      },
    },
    acceptWebSocket: () => {},
    getWebSockets: () => [],
  });

  const badRole = await box.putSignal("invalid", "blob");
  assert.equal(badRole.status, 400);
  assert.equal(badRole.body.error, "invalid_signal_payload");

  const oversized = await box.putSignal("offer", "A".repeat(16 * 1024 + 1));
  assert.equal(oversized.status, 413);
  assert.equal(oversized.body.error, "signal_blob_too_large");

  const stored = await box.putSignal("offer", "ZW5jcnlwdGVkLW9mZmVy");
  assert.equal(stored.status, 200);
  assert.equal(stored.body.status, "stored");

  const fetched = await box.getSignal("offer");
  assert.equal(fetched.status, 200);
  assert.equal(fetched.body.role, "offer");
  assert.equal(fetched.body.blob, "ZW5jcnlwdGVkLW9mZmVy");
  assert.equal(deleteAllCalls, 1);

  const second = await box.getSignal("offer");
  assert.equal(second.status, 404);
  assert.equal(second.body.error, "not_found");
});

test("Worker routes /v1/wake and HTTP /v1/signal/* via Typed RPC without stub.fetch, keeping WebSocket upgrades on stub.fetch", async () => {
  let wakeRpcCalls = 0;
  let wakeFetchCalls = 0;
  let signalPutCalls = 0;
  let signalGetCalls = 0;
  let signalFetchCalls = 0;

  const wakeStub = {
    dispatchWake: async () => {
      wakeRpcCalls++;
      return { status: 200, body: { status: "dispatched", fcmDispatched: true, cooldownSec: 900 } };
    },
    fetch: async () => {
      wakeFetchCalls++;
      return new Response("unexpected", { status: 500 });
    },
  };

  const signalStub = {
    putSignal: async (role: string, _blob: string) => {
      signalPutCalls++;
      return { status: 200, body: { status: "stored", role } };
    },
    getSignal: async (role: string) => {
      signalGetCalls++;
      return { status: 200, body: { role, blob: "rpc-blob" } };
    },
    fetch: async () => {
      signalFetchCalls++;
      return new Response(null, { status: 200 });
    },
  };

  const env: Env = {
    K_GW_HEX,
    EDGE_ISSUE_TOKEN: ISSUE_TOKEN,
    WAKE_GATE_DO: {
      getByName: () => wakeStub,
      idFromName: () => ({}),
      get: () => wakeStub,
    } as unknown as Env["WAKE_GATE_DO"],
    SIGNAL_BOX_DO: {
      getByName: () => signalStub,
      idFromName: () => ({}),
      get: () => signalStub,
    } as unknown as Env["SIGNAL_BOX_DO"],
  };

  const ticket = await sealWakeTicket(K_GW_HEX, {
    fcmToken: "fcm-tok",
    targetDeviceId: TARGET_ID,
    callerAuthPubHash: CALLER_HASH,
    expMs: Date.now() + 60_000,
  });
  const ts = Date.now();
  const nonce = "aa".repeat(16);
  const proof = await computeCallerProofHex(CALLER_HASH, TARGET_ID, ts, nonce);

  const wakeRes = await worker.fetch(
    new Request("https://edge.coval.dev/v1/wake", {
      method: "POST",
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        targetDeviceId: TARGET_ID,
        wakeTicket: ticket,
        timestampMs: ts,
        nonceHex: nonce,
        callerProofHex: proof,
        e2eeDoorbellB64: "AQIDBA==",
      }),
    }),
    env,
  );
  assert.equal(wakeRes.status, 200);
  assert.equal(wakeRpcCalls, 1);
  assert.equal(wakeFetchCalls, 0);

  const putRes = await worker.fetch(
    new Request(`https://edge.coval.dev/v1/signal/${RENDEZVOUS_ID}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({ role: "offer", blob: "rpc-blob" }),
    }),
    env,
  );
  assert.equal(putRes.status, 200);
  assert.equal(signalPutCalls, 1);
  assert.equal(signalFetchCalls, 0);

  const getRes = await worker.fetch(
    new Request(`https://edge.coval.dev/v1/signal/${RENDEZVOUS_ID}?role=offer`, {
      method: "GET",
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}` },
    }),
    env,
  );
  assert.equal(getRes.status, 200);
  assert.equal(signalGetCalls, 1);
  assert.equal(signalFetchCalls, 0);

  // WebSocket upgrades MUST still route through stub.fetch
  const wsSignalRes = await worker.fetch(
    new Request(`https://edge.coval.dev/v1/signal/${RENDEZVOUS_ID}?role=answer`, {
      method: "GET",
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}`, Upgrade: "websocket" },
    }),
    env,
  );
  assert.equal(wsSignalRes.status, 200);
  assert.equal(signalFetchCalls, 1);

  const wsRelayRes = await worker.fetch(
    new Request(`https://edge.coval.dev/v1/relay/${ROOM_ID}`, {
      method: "GET",
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}`, Upgrade: "websocket" },
    }),
    env,
  );
  assert.equal(wsRelayRes.status, 200);
  assert.equal(signalFetchCalls, 2);
});

test("QuickPairDurableObject forwards env to super(ctx, env) on 2-arg runtime construction", () => {
  const runtimeEnv = { MARKER: "cf-binding" };
  const qp = new QuickPairDurableObject(
    { storage: { setAlarm: async () => {} } },
    runtimeEnv as unknown as Record<string, never>,
  );
  assert.equal((qp as unknown as { env: unknown }).env, runtimeEnv);
});

test("WakeGateDO.dispatchWake rejects null, array, and non-object payloads with 400", async () => {
  const gate = new WakeGateDO({ storage: { setAlarm: async () => {} } }, {});
  for (const invalid of [null, undefined, [], "raw-string", 123]) {
    const res = await gate.dispatchWake(invalid as never);
    assert.equal(res.status, 400);
    assert.equal(res.body.error, "invalid_dispatch_payload");
  }
});
