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

async function generateTestServiceAccountJson(): Promise<string> {
  const keyPair = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", keyPair.privateKey)) as ArrayBuffer);
  let bin = "";
  for (let i = 0; i < pkcs8.length; i++) {
    bin += String.fromCharCode(pkcs8[i]);
  }
  const pem = `-----BEGIN PRIVATE KEY-----\n${btoa(bin)}\n-----END PRIVATE KEY-----`;
  return JSON.stringify({
    client_email: "coval-edge@test-project.iam.gserviceaccount.com",
    private_key: pem,
    project_id: "coval-test-proj",
    token_uri: "https://oauth2.googleapis.com/token",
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

test("WakeGateDO does not burn nonce, lock cooldown, or schedule alarm on upstream HTTP 502 or fetch throw", async () => {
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
    assert.deepEqual(await res3.json(), { status: "dispatched", fcmDispatched: true, transport: "fcm", cooldownSec: 900 });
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

test("WakeGateDO returns 502 fcm_auth_failed without scheduling alarm or burning nonce when accessToken is empty", async () => {
  const mock = createMockState();
  const env: WakeGateEnv = {
    FCM_SERVICE_ACCOUNT_JSON: JSON.stringify({
      client_email: "coval-edge@test-project.iam.gserviceaccount.com",
      private_key: "secret-malformed-pem",
      project_id: "coval-test-proj",
    }),
  };
  const gate = new WakeGateDO(mock.state, env);
  const origFetch = globalThis.fetch;
  const origError = console.error;
  const logged: string[] = [];
  console.error = (msg?: unknown) => {
    logged.push(String(msg ?? ""));
  };

  try {
    const authFail = await gate.fetch(makeWakeRequest("nonce-auth-fail"));
    assert.equal(authFail.status, 502);
    assert.deepEqual(await authFail.json(), { error: "fcm_auth_failed" });
    assert.equal(mock.alarms.length, 0);
    assert.ok(logged.some((entry) => entry.includes("fcm_auth_failed")));
    for (const entry of logged) {
      assert.ok(!entry.includes("fcm-token-sample"));
      assert.ok(!entry.includes("secret-malformed-pem"));
    }

    // Switching to valid credentials allows retrying the exact same nonce.
    delete env.FCM_SERVICE_ACCOUNT_JSON;
    env.FCM_PROJECT_ID = "coval-test-proj";
    env.FCM_ACCESS_TOKEN = "recovered-token";
    globalThis.fetch = (async () => new Response(JSON.stringify({ name: "msg/recovered" }), { status: 200 })) as typeof fetch;

    const retryOk = await gate.fetch(makeWakeRequest("nonce-auth-fail"));
    assert.equal(retryOk.status, 200);
    assert.equal(mock.alarms.length, 1);
  } finally {
    globalThis.fetch = origFetch;
    console.error = origError;
  }
});

test("WakeGateDO invalidates cached service account token and retries once on FCM 401", async () => {
  const mock = createMockState();
  const saJson = await generateTestServiceAccountJson();
  const gate = new WakeGateDO(mock.state, { FCM_SERVICE_ACCOUNT_JSON: saJson });
  const origFetch = globalThis.fetch;

  let oauthCalls = 0;
  const fcmAuthHeaders: string[] = [];

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.startsWith("https://oauth2.googleapis.com/token")) {
      oauthCalls += 1;
      return new Response(JSON.stringify({ access_token: `sa-token-${oauthCalls}`, expires_in: 3600 }), {
        status: 200,
      });
    }
    const headers = new Headers(init?.headers);
    fcmAuthHeaders.push(headers.get("Authorization") ?? "");
    if (fcmAuthHeaders.length === 1) {
      return new Response("unauthorized", { status: 401 });
    }
    return new Response(JSON.stringify({ name: "msg/retried" }), { status: 200 });
  }) as typeof fetch;

  try {
    const res = await gate.fetch(makeWakeRequest("nonce-401-retry"));
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { status: "dispatched", fcmDispatched: true, transport: "fcm", cooldownSec: 900 });
    assert.equal(oauthCalls, 2);
    assert.deepEqual(fcmAuthHeaders, ["Bearer sa-token-1", "Bearer sa-token-2"]);
    assert.equal(mock.alarms.length, 1);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("WakeGateDO enforces replay 409, 15-minute cooldown 429, and alarm purge", async () => {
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

    // Alarm purges state and calls deleteAll.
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
    assert.equal(mock.alarms.length, 0);

    // Neither nonce was burned; switching fetch to 200 allows nonce-inflight-2 to succeed.
    globalThis.fetch = (async () => new Response(JSON.stringify({ name: "msg/3" }), { status: 200 })) as typeof fetch;
    const retry2 = await gate.fetch(makeWakeRequest("nonce-inflight-2"));
    assert.equal(retry2.status, 200);
  } finally {
    globalThis.fetch = origFetch;
  }
});
