import test from "node:test";
import assert from "node:assert/strict";
import { WakeGateDO, type WakeGateEnv, type WakeGateStateLike } from "./wake-gate-do.ts";

function createMockState() {
  const alarms: number[] = [];
  let deleteAllCalls = 0;
  const state: WakeGateStateLike = {
    storage: {
      async setAlarm(scheduledTime: number) {
        alarms.push(scheduledTime);
      },
      async deleteAll() {
        deleteAllCalls += 1;
      },
    },
  };
  return {
    state,
    alarms,
    get deleteAllCalls() {
      return deleteAllCalls;
    },
  };
}

function makeWakeRequest(nonceHex: string, method = "POST"): Request {
  return new Request("https://wake-gate.internal/wake", {
    method,
    headers: { "Content-Type": "application/json" },
    body:
      method === "POST"
        ? JSON.stringify({
            fcmToken: "fcm-token-sample",
            nonceHex,
            e2eeDoorbellB64: "ZW5jcnlwdGVkLWRvb3JiZWxs",
          })
        : undefined,
  });
}

test("WakeGateDO rejects non-POST and malformed payloads", async () => {
  const mock = createMockState();
  const gate = new WakeGateDO(mock.state, {});

  const getRes = await gate.fetch(makeWakeRequest("n1", "GET"));
  assert.equal(getRes.status, 405);

  const badJsonRes = await gate.fetch(
    new Request("https://wake-gate.internal/wake", { method: "POST", body: "{not-json" }),
  );
  assert.equal(badJsonRes.status, 400);

  const missingFieldRes = await gate.fetch(
    new Request("https://wake-gate.internal/wake", {
      method: "POST",
      body: JSON.stringify({ fcmToken: "t" }),
    }),
  );
  assert.equal(missingFieldRes.status, 400);
});

test("WakeGateDO returns 503 when FCM is unconfigured without burning nonce or locking cooldown", async () => {
  const mock = createMockState();
  const env: WakeGateEnv = {};
  const gate = new WakeGateDO(mock.state, env);

  const first = await gate.fetch(makeWakeRequest("nonce-unconfigured"));
  assert.equal(first.status, 503);
  const body = (await first.json()) as { error: string; fcmDispatched: boolean };
  assert.equal(body.error, "fcm_not_configured");
  assert.equal(body.fcmDispatched, false);
  assert.equal(mock.alarms.length, 0);

  // Configure FCM and retry with the same nonce; must succeed (not 409/429).
  env.FCM_PROJECT_ID = "coval-test-proj";
  env.FCM_ACCESS_TOKEN = "static-token";
  const origFetch = globalThis.fetch;
  globalThis.fetch = (async () => new Response(JSON.stringify({ name: "msg/1" }), { status: 200 })) as typeof fetch;
  try {
    const second = await gate.fetch(makeWakeRequest("nonce-unconfigured"));
    assert.equal(second.status, 200);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("WakeGateDO does not burn nonce or lock cooldown on upstream HTTP 502 or fetch throw", async () => {
  const mock = createMockState();
  const env: WakeGateEnv = {
    FCM_PROJECT_ID: "coval-test-proj",
    FCM_ACCESS_TOKEN: "static-token",
  };
  const gate = new WakeGateDO(mock.state, env);
  const origFetch = globalThis.fetch;
  const origError = console.error;
  const logged: string[] = [];
  console.error = (msg?: unknown) => {
    logged.push(String(msg ?? ""));
  };

  let attempt = 0;
  globalThis.fetch = (async () => {
    attempt += 1;
    if (attempt === 1) {
      return new Response("upstream down", { status: 503 });
    }
    if (attempt === 2) {
      throw new Error("network timeout");
    }
    return new Response(JSON.stringify({ name: "msg/ok" }), { status: 200 });
  }) as typeof fetch;

  try {
    const res1 = await gate.fetch(makeWakeRequest("nonce-retryable"));
    assert.equal(res1.status, 502);
    assert.deepEqual(await res1.json(), { error: "fcm_delivery_failed" });
    assert.equal(mock.alarms.length, 0);

    const res2 = await gate.fetch(makeWakeRequest("nonce-retryable"));
    assert.equal(res2.status, 502);
    assert.deepEqual(await res2.json(), { error: "fcm_delivery_failed" });
    assert.equal(mock.alarms.length, 0);

    // Same nonce succeeds once upstream recovers.
    const res3 = await gate.fetch(makeWakeRequest("nonce-retryable"));
    assert.equal(res3.status, 200);
    assert.deepEqual(await res3.json(), { status: "dispatched", fcmDispatched: true, cooldownSec: 900 });
    assert.equal(mock.alarms.length, 1);

    // Structured error logs must never leak the FCM token or access token.
    assert.equal(logged.length, 2);
    for (const entry of logged) {
      assert.ok(entry.includes("fcm_delivery_failed"));
      assert.ok(!entry.includes("fcm-token-sample"));
      assert.ok(!entry.includes("static-token"));
    }
  } finally {
    globalThis.fetch = origFetch;
    console.error = origError;
  }
});

test("WakeGateDO enforces replay 409, 15-minute cooldown 429, and alarm lifecycle", async () => {
  const mock = createMockState();
  const gate = new WakeGateDO(mock.state, {
    FCM_PROJECT_ID: "coval-test-proj",
    FCM_ACCESS_TOKEN: "static-token",
  });
  const origFetch = globalThis.fetch;
  const origNow = Date.now;
  let fakeNow = 1_767_200_000_000;
  Date.now = () => fakeNow;
  globalThis.fetch = (async () => new Response(JSON.stringify({ name: "msg/2" }), { status: 200 })) as typeof fetch;

  try {
    const ok = await gate.fetch(makeWakeRequest("nonce-a"));
    assert.equal(ok.status, 200);
    assert.equal(mock.alarms[0], fakeNow + 900_000);

    const replay = await gate.fetch(makeWakeRequest("nonce-a"));
    assert.equal(replay.status, 409);
    assert.deepEqual(await replay.json(), { error: "nonce_replayed" });

    const cooldown = await gate.fetch(makeWakeRequest("nonce-b"));
    assert.equal(cooldown.status, 429);
    assert.equal(cooldown.headers.get("Retry-After"), "900");

    // Early alarm before cooldown expires must preserve cooldown and re-arm alarm without deleteAll.
    fakeNow += 60_000;
    await gate.alarm();
    assert.equal(mock.deleteAllCalls, 0);
    assert.equal(mock.alarms.length, 2);

    const stillCooling = await gate.fetch(makeWakeRequest("nonce-c"));
    assert.equal(stillCooling.status, 429);

    // Alarm after cooldown expires purges state and calls deleteAll.
    fakeNow += 900_000;
    await gate.alarm();
    assert.equal(mock.deleteAllCalls, 1);

    const afterReset = await gate.fetch(makeWakeRequest("nonce-a"));
    assert.equal(afterReset.status, 200);
  } finally {
    globalThis.fetch = origFetch;
    Date.now = origNow;
  }
});

test("WakeGateDO rejects concurrent in-flight wake with 429 without burning second nonce", async () => {
  const mock = createMockState();
  const gate = new WakeGateDO(mock.state, {
    FCM_PROJECT_ID: "coval-test-proj",
    FCM_ACCESS_TOKEN: "static-token",
  });
  const origFetch = globalThis.fetch;

  let releaseFirst!: () => void;
  const firstBlocked = new Promise<void>((resolve) => {
    releaseFirst = resolve;
  });

  globalThis.fetch = (async () => {
    await firstBlocked;
    return new Response("transient", { status: 503 });
  }) as typeof fetch;

  try {
    const p1 = gate.fetch(makeWakeRequest("nonce-inflight-1"));
    const p2 = gate.fetch(makeWakeRequest("nonce-inflight-2"));

    const res2 = await p2;
    assert.equal(res2.status, 429);
    assert.equal(res2.headers.get("Retry-After"), "5");
    assert.deepEqual(await res2.json(), { error: "wake_in_progress", retryAfterSec: 5 });

    releaseFirst();
    const res1 = await p1;
    assert.equal(res1.status, 502);

    // Neither nonce was burned; switching fetch to 200 allows nonce-inflight-2 to succeed.
    globalThis.fetch = (async () => new Response(JSON.stringify({ name: "msg/3" }), { status: 200 })) as typeof fetch;
    const retry2 = await gate.fetch(makeWakeRequest("nonce-inflight-2"));
    assert.equal(retry2.status, 200);
  } finally {
    globalThis.fetch = origFetch;
  }
});
