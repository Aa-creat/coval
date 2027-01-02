import assert from "node:assert/strict";
import test from "node:test";
import { FcmAccessTokenProvider } from "./fcm-auth.ts";
import worker, { type Env,  resetTurnRateLimiterForTests } from "./index.ts";
import { SignalBoxDO } from "./signal-box-do.ts";
import { WakeGateDO } from "./wake-gate-do.ts";

const K_GW_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ISSUE_TOKEN = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

async function generateTestServiceAccountJson(): Promise<string> {
  const kp = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", kp.privateKey)) as ArrayBuffer);
  let bin = "";
  for (let i = 0; i < pkcs8.length; i++) bin += String.fromCharCode(pkcs8[i]);
  const pem = `-----BEGIN PRIVATE KEY-----\n${btoa(bin)}\n-----END PRIVATE KEY-----`;
  return JSON.stringify({
    client_email: "coval-edge@test-project.iam.gserviceaccount.com",
    private_key: pem,
    project_id: "test-project",
    token_uri: "https://oauth2.googleapis.com/token",
  });
}

test("FcmAccessTokenProvider signs RS256 JWT, exchanges OAuth2 token, and caches in RAM", async () => {
  const saJson = await generateTestServiceAccountJson();
  const provider = new FcmAccessTokenProvider();
  const origFetch = globalThis.fetch;
  let oauthCalls = 0;
  globalThis.fetch = async (input, init) => {
    oauthCalls++;
    assert.equal(String(input), "https://oauth2.googleapis.com/token");
    assert.equal(init?.method, "POST");
    const bodyText = String(init?.body ?? "");
    assert.ok(bodyText.includes("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"));
    assert.ok(bodyText.includes("assertion="));
    return new Response(JSON.stringify({ access_token: `tok-${oauthCalls}`, expires_in: 3600 }), { status: 200 });
  };
  try {
    const t1 = await provider.getAccessToken({ FCM_SERVICE_ACCOUNT_JSON: saJson }, 1_000_000);
    const t2 = await provider.getAccessToken({ FCM_SERVICE_ACCOUNT_JSON: saJson }, 1_005_000);
    assert.equal(t1, "tok-1");
    assert.equal(t2, "tok-1");
    assert.equal(oauthCalls, 1);

    // Near expiry (within 60s safety margin) triggers refresh
    const t3 = await provider.getAccessToken({ FCM_SERVICE_ACCOUNT_JSON: saJson }, 1_000_000 + 3_550_000);
    assert.equal(t3, "tok-2");
    assert.equal(oauthCalls, 2);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("WakeGateDO uses RAM-only storage and retries once on FCM 401 with refreshed OAuth2 token", async () => {
  const saJson = await generateTestServiceAccountJson();
  let alarmCount = 0;
  const storage = {
    setAlarm: async () => {
      alarmCount++;
    },
  };
  const gate = new WakeGateDO({ storage }, { FCM_SERVICE_ACCOUNT_JSON: saJson });
  const origFetch = globalThis.fetch;
  let oauthCalls = 0;
  let fcmCalls = 0;
  globalThis.fetch = async (input) => {
    const url = String(input);
    if (url.includes("oauth2.googleapis.com")) {
      oauthCalls++;
      return new Response(JSON.stringify({ access_token: `sa-tok-${oauthCalls}`, expires_in: 3600 }), { status: 200 });
    }
    fcmCalls++;
    if (fcmCalls === 1) {
      return new Response(JSON.stringify({ error: "UNAUTHENTICATED" }), { status: 401 });
    }
    return new Response(JSON.stringify({ name: "projects/test-project/messages/1" }), { status: 200 });
  };
  try {
    const res = await gate.fetch(
      new Request("https://edge.coval.dev/v1/wake", {
        method: "POST",
        body: JSON.stringify({ fcmToken: "fcm-1", nonceHex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", e2eeDoorbellB64: "AQID" }),
      }),
    );
    assert.equal(res.status, 200);
    assert.equal(oauthCalls, 2);
    assert.equal(fcmCalls, 2);
    assert.equal(alarmCount, 1);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("SignalBoxDO refreshes 30s alarm on answer write and notifies peers on close/error", async () => {
  const alarmTimes: number[] = [];
  const wsACloses: Array<{ code: number; reason: string }> = [];
  const wsBCloses: Array<{ code: number; reason: string }> = [];
  const wsA = { send: () => {}, close: (code: number, reason: string) => wsACloses.push({ code, reason }) } as unknown as WebSocket;
  const wsB = { send: () => {}, close: (code: number, reason: string) => wsBCloses.push({ code, reason }) } as unknown as WebSocket;

  const box = new SignalBoxDO({
    storage: {
      setAlarm: async (t: number) => {
        alarmTimes.push(t);
      },
      deleteAlarm: async () => {},
    },
    acceptWebSocket: () => {},
    getWebSockets: () => [wsA, wsB],
  });

  await box.fetch(
    new Request("https://edge.coval.dev/v1/signal/x", {
      method: "POST",
      body: JSON.stringify({ role: "offer", blob: "enc-offer" }),
    }),
  );
  await box.fetch(
    new Request("https://edge.coval.dev/v1/signal/x", {
      method: "POST",
      body: JSON.stringify({ role: "answer", blob: "enc-answer" }),
    }),
  );
  assert.equal(alarmTimes.length, 2);
  assert.ok(alarmTimes[1] >= alarmTimes[0]);

  await box.webSocketClose(wsA);
  assert.deepEqual(wsACloses[0], { code: 1000, reason: "closed" });
  assert.deepEqual(wsBCloses[0], { code: 1001, reason: "peer_disconnected" });

  await box.webSocketError(wsA, new Error("boom"));
  assert.deepEqual(wsACloses[1], { code: 1011, reason: "socket_error" });
  assert.deepEqual(wsBCloses[1], { code: 1001, reason: "peer_error" });
});

test("Worker /v1/turn-credentials enforces sliding-window rate limit", async () => {
  resetTurnRateLimiterForTests();
  const noopDo = {
    idFromName: () => ({}) as DurableObjectId,
    get: () => ({ fetch: async () => new Response("ok") }) as unknown as DurableObjectStub,
  } as unknown as DurableObjectNamespace;
  const env = {
    K_GW_HEX,
    EDGE_ISSUE_TOKEN: ISSUE_TOKEN,
    WAKE_GATE_DO: noopDo as unknown as Env["WAKE_GATE_DO"],
    SIGNAL_BOX_DO: noopDo as unknown as Env["SIGNAL_BOX_DO"],
  };
  for (let i = 0; i < 20; i++) {
    const res = await worker.fetch(
      new Request("https://edge.coval.dev/v1/turn-credentials", {
        headers: { Authorization: `Bearer ${ISSUE_TOKEN}`, "CF-Connecting-IP": "198.51.100.10" },
      }),
      env,
    );
    assert.equal(res.status, 503);
  }
  const limited = await worker.fetch(
    new Request("https://edge.coval.dev/v1/turn-credentials", {
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}`, "CF-Connecting-IP": "198.51.100.10" },
    }),
    env,
  );
  assert.equal(limited.status, 429);
  assert.ok(Number(limited.headers.get("Retry-After")) >= 1);
  resetTurnRateLimiterForTests();
});

test("FcmAccessTokenProvider catches malformed PEM and fetch errors so WakeGateDO returns 502", async () => {
  const badPemJson = JSON.stringify({
    client_email: "coval-edge@test-project.iam.gserviceaccount.com",
    private_key: "-----BEGIN PRIVATE KEY-----\nnot-valid-base64!!!\n-----END PRIVATE KEY-----",
    project_id: "test-project",
  });
  const gate1 = new WakeGateDO({ storage: { setAlarm: async () => {} } }, { FCM_SERVICE_ACCOUNT_JSON: badPemJson });
  const res1 = await gate1.fetch(
    new Request("https://edge.coval.dev/v1/wake", {
      method: "POST",
      body: JSON.stringify({ fcmToken: "fcm-1", nonceHex: "11111111111111111111111111111111", e2eeDoorbellB64: "AQID" }),
    }),
  );
  assert.equal(res1.status, 502);

  const validSaJson = await generateTestServiceAccountJson();
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    throw new Error("network_down");
  };
  try {
    const gate2 = new WakeGateDO({ storage: { setAlarm: async () => {} } }, { FCM_SERVICE_ACCOUNT_JSON: validSaJson });
    const res2 = await gate2.fetch(
      new Request("https://edge.coval.dev/v1/wake", {
        method: "POST",
        body: JSON.stringify({ fcmToken: "fcm-2", nonceHex: "22222222222222222222222222222222", e2eeDoorbellB64: "AQID" }),
      }),
    );
    assert.equal(res2.status, 502);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("SignalBoxDO sanitizes reserved WebSocket close codes to 1000 while keeping 3000..4999", async () => {
  const closed: number[] = [];
  const ws = { send: () => {}, close: (code: number) => closed.push(code) } as unknown as WebSocket;
  const box = new SignalBoxDO({
    storage: { setAlarm: async () => {}, deleteAlarm: async () => {} },
    acceptWebSocket: () => {},
    getWebSockets: () => [ws],
  });
  await box.webSocketClose(ws, 1005, "no_status");
  await box.webSocketClose(ws, 1006, "abnormal");
  await box.webSocketClose(ws, 1015, "tls");
  await box.webSocketClose(ws, 4001, "custom_app");
  assert.deepEqual(closed, [1000, 1000, 1000, 4001]);
});

test("Worker /v1/turn-credentials refreshes LRU order for active IPs on capacity overflow", async () => {
  resetTurnRateLimiterForTests();
  const noopDo = {
    idFromName: () => ({}) as DurableObjectId,
    get: () => ({ fetch: async () => new Response("ok") }) as unknown as DurableObjectStub,
  } as unknown as DurableObjectNamespace;
  const env = {
    K_GW_HEX,
    EDGE_ISSUE_TOKEN: ISSUE_TOKEN,
    WAKE_GATE_DO: noopDo as unknown as Env["WAKE_GATE_DO"],
    SIGNAL_BOX_DO: noopDo as unknown as Env["SIGNAL_BOX_DO"],
  };
  const hit = (ip: string) =>
    worker.fetch(
      new Request("https://edge.coval.dev/v1/turn-credentials", {
        headers: { Authorization: `Bearer ${ISSUE_TOKEN}`, "CF-Connecting-IP": ip },
      }),
      env,
    );

  // Hot IP starts first (19 hits), followed by 255 other IPs (fills 256-key map)
  for (let i = 0; i < 19; i++) assert.equal((await hit("198.51.100.1")).status, 503);
  for (let i = 2; i <= 256; i++) assert.equal((await hit(`198.51.101.${i}`)).status, 503);
  // Touch hot IP once more (20th hit) to refresh its LRU position before 257th IP arrives
  assert.equal((await hit("198.51.100.1")).status, 503);
  // 257th IP evicts cold 198.51.101.2, NOT hot 198.51.100.1
  assert.equal((await hit("198.51.102.1")).status, 503);
  assert.equal((await hit("198.51.100.1")).status, 429);
  resetTurnRateLimiterForTests();
});

test("WakeGateDO returns 503 when FCM is unconfigured without locking cooldown or recording nonce", async () => {
  let alarmCalls = 0;
  const gate = new WakeGateDO({ storage: { setAlarm: async () => { alarmCalls++; } } }, {});
  const body = JSON.stringify({
    fcmToken: "tok",
    nonceHex: "66666666666666666666666666666666",
    e2eeDoorbellB64: "AQID",
  });
  const res1 = await gate.fetch(new Request("https://edge.coval.dev/v1/wake", { method: "POST", body }));
  assert.equal(res1.status, 503);
  assert.deepEqual(await res1.json(), { error: "fcm_not_configured", fcmDispatched: false });
  assert.equal(alarmCalls, 0);

  // Same nonce and subsequent requests still return 503 (neither 409 replay nor 429 cooldown)
  const res2 = await gate.fetch(new Request("https://edge.coval.dev/v1/wake", { method: "POST", body }));
  assert.equal(res2.status, 503);
});

test("WakeGateDO keeps alarm monotonic, recovers from setAlarm throw, and purges storage on alarm", async () => {
  const alarms: number[] = [];
  let deleteAllCalls = 0;
  let failNextSetAlarm = true;
  const storage = {
    setAlarm: async (t: number) => {
      if (failNextSetAlarm) {
        failNextSetAlarm = false;
        throw new Error("transient_storage_error");
      }
      alarms.push(t);
    },
    deleteAll: async () => { deleteAllCalls++; },
  };
  const origFetch = globalThis.fetch;
  const origNow = Date.now;
  let fakeNow = 1_735_600_100_000;
  Date.now = () => fakeNow;
  let fcmStatus = 500;
  globalThis.fetch = async () => new Response(JSON.stringify({ ok: fcmStatus === 200 }), { status: fcmStatus });
  try {
    const gate = new WakeGateDO({ storage }, { FCM_PROJECT_ID: "test-project", FCM_ACCESS_TOKEN: "tok-fcm" });

    // Upstream 500 returns 502 without scheduling any alarm or burning nonce
    const resFail = await gate.fetch(
      new Request("https://edge.coval.dev/v1/wake", {
        method: "POST",
        body: JSON.stringify({ fcmToken: "tok", nonceHex: "70707070707070707070707070707070", e2eeDoorbellB64: "AQID" }),
      }),
    );
    assert.equal(resFail.status, 502);
    assert.equal(alarms.length, 0);

    // Transient setAlarm throw on 200 must not advance alarmAtMs watermark or burn nonce
    fcmStatus = 200;
    await assert.rejects(
      gate.fetch(
        new Request("https://edge.coval.dev/v1/wake", {
          method: "POST",
          body: JSON.stringify({ fcmToken: "tok", nonceHex: "70707070707070707070707070707070", e2eeDoorbellB64: "AQID" }),
        }),
      ),
      /transient_storage_error/,
    );
    assert.equal(alarms.length, 0);

    // Retry at the same timestamp succeeds in arming the 15m cooldown alarm
    const res1 = await gate.fetch(
      new Request("https://edge.coval.dev/v1/wake", {
        method: "POST",
        body: JSON.stringify({ fcmToken: "tok", nonceHex: "70707070707070707070707070707070", e2eeDoorbellB64: "AQID" }),
      }),
    );
    assert.equal(res1.status, 200);
    assert.equal(alarms.length, 1);
    assert.equal(alarms[0], fakeNow + 900_000);

    // After cooldown elapses, subsequent dispatch advances alarm monotonically
    fakeNow += 900_000;
    const res2 = await gate.fetch(
      new Request("https://edge.coval.dev/v1/wake", {
        method: "POST",
        body: JSON.stringify({ fcmToken: "tok", nonceHex: "88888888888888888888888888888888", e2eeDoorbellB64: "AQID" }),
      }),
    );
    assert.equal(res2.status, 200);
    assert.equal(alarms.length, 2);
    assert.equal(alarms[1], fakeNow + 900_000);

    await gate.alarm();
    assert.equal(deleteAllCalls, 1);
  } finally {
    globalThis.fetch = origFetch;
    Date.now = origNow;
  }
});

test("SignalBoxDO invokes deleteAll on alarm and after last signal consumption when no WebSockets are active", async () => {
  let deleteAllCalls = 0;
  let deleteAlarmCalls = 0;
  let activeSockets: WebSocket[] = [];
  const box = new SignalBoxDO({
    storage: {
      setAlarm: async () => {},
      deleteAlarm: async () => { deleteAlarmCalls++; },
      deleteAll: async () => { deleteAllCalls++; },
    },
    acceptWebSocket: () => {},
    getWebSockets: () => activeSockets,
  });

  await box.fetch(
    new Request("https://edge.coval.dev/v1/signal/s1", {
      method: "POST",
      body: JSON.stringify({ role: "offer", blob: "enc-offer" }),
    }),
  );
  await box.fetch(new Request("https://edge.coval.dev/v1/signal/s1?role=offer"));
  assert.equal(deleteAlarmCalls, 1);
  assert.equal(deleteAllCalls, 1);

  // When a WebSocket is active, alarm clears memory slot without calling deleteAll
  activeSockets = [{} as WebSocket];
  await box.alarm();
  assert.equal(deleteAllCalls, 1);

  // When no WebSockets remain, alarm calls deleteAll
  activeSockets = [];
  await box.alarm();
  assert.equal(deleteAllCalls, 2);
});
