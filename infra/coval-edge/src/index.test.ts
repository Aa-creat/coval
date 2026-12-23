import assert from "node:assert/strict";
import test from "node:test";
import { computeCallerProofHex, openWakeTicket, sealWakeTicket } from "./crypto.ts";
import worker from "./index.ts";
import { SignalBoxDO } from "./signal-box-do.ts";
import { WakeGateDO } from "./wake-gate-do.ts";

const K_GW_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ISSUE_TOKEN = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const TARGET_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CALLER_HASH = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

test("sealWakeTicket and openWakeTicket roundtrip with AAD", async () => {
  const payload = {
    fcmToken: "fcm_token_demo_123",
    targetDeviceId: TARGET_ID,
    callerAuthPubHash: CALLER_HASH,
    expMs: Date.now() + 60_000,
  };
  const ticket = await sealWakeTicket(K_GW_HEX, payload);
  const opened = await openWakeTicket(K_GW_HEX, ticket);
  assert.deepEqual(opened, payload);
});

test("Worker enforces Bearer auth on /v1/ticket/issue and attaches security headers", async () => {
  const dummyDo = {} as DurableObjectNamespace;
  const env = {
    K_GW_HEX,
    EDGE_ISSUE_TOKEN: ISSUE_TOKEN,
    WAKE_GATE_DO: dummyDo,
    SIGNAL_BOX_DO: dummyDo,
  };

  const health = await worker.fetch(new Request("https://edge.coval.dev/health"), env);
  assert.equal(health.status, 200);
  assert.equal(health.headers.get("x-content-type-options"), "nosniff");
  assert.equal(health.headers.get("cache-control"), "no-store, no-cache, must-revalidate");
  assert.equal(health.headers.get("x-frame-options"), "DENY");

  const unauth = await worker.fetch(
    new Request("https://edge.coval.dev/v1/ticket/issue", {
      method: "POST",
      body: JSON.stringify({
        fcmToken: "tok",
        targetDeviceId: TARGET_ID,
        callerAuthPubHash: CALLER_HASH,
      }),
    }),
    env,
  );
  assert.equal(unauth.status, 401);

  const authOk = await worker.fetch(
    new Request("https://edge.coval.dev/v1/ticket/issue", {
      method: "POST",
      headers: { Authorization: `Bearer ${ISSUE_TOKEN}` },
      body: JSON.stringify({
        fcmToken: "tok",
        targetDeviceId: TARGET_ID,
        callerAuthPubHash: CALLER_HASH,
      }),
    }),
    env,
  );
  assert.equal(authOk.status, 200);
  const issued = (await authOk.json()) as { wakeTicket: string; expMs: number };
  assert.ok(issued.wakeTicket.length > 20);
});

test("WakeGateDO enforces proof, anti-replay, and 15-minute cooldown", async () => {
  const gate = new WakeGateDO({}, { K_GW_HEX });
  const now = Date.now();
  const ticket = await sealWakeTicket(K_GW_HEX, {
    fcmToken: "fcm_token_demo_123",
    targetDeviceId: TARGET_ID,
    callerAuthPubHash: CALLER_HASH,
    expMs: now + 60_000,
  });

  const nonce1 = "11111111111111111111111111111111";
  const proof1 = await computeCallerProofHex(CALLER_HASH, TARGET_ID, now, nonce1);

  const res1 = await gate.fetch(
    new Request("https://edge.coval.dev/v1/wake", {
      method: "POST",
      body: JSON.stringify({
        targetDeviceId: TARGET_ID,
        wakeTicket: ticket,
        timestampMs: now,
        nonceHex: nonce1,
        callerProofHex: proof1,
        e2eeDoorbellB64: "AQIDBA==",
      }),
    }),
  );
  assert.equal(res1.status, 202);

  // Replay same nonce -> 409
  const resReplay = await gate.fetch(
    new Request("https://edge.coval.dev/v1/wake", {
      method: "POST",
      body: JSON.stringify({
        targetDeviceId: TARGET_ID,
        wakeTicket: ticket,
        timestampMs: now,
        nonceHex: nonce1,
        callerProofHex: proof1,
        e2eeDoorbellB64: "AQIDBA==",
      }),
    }),
  );
  assert.equal(resReplay.status, 409);

  // Different nonce within 15 min -> 429
  const nonce2 = "22222222222222222222222222222222";
  const proof2 = await computeCallerProofHex(CALLER_HASH, TARGET_ID, now, nonce2);
  const resCooldown = await gate.fetch(
    new Request("https://edge.coval.dev/v1/wake", {
      method: "POST",
      body: JSON.stringify({
        targetDeviceId: TARGET_ID,
        wakeTicket: ticket,
        timestampMs: now,
        nonceHex: nonce2,
        callerProofHex: proof2,
        e2eeDoorbellB64: "AQIDBA==",
      }),
    }),
  );
  assert.equal(resCooldown.status, 429);
});

test("SignalBoxDO stores offer/answer in RAM, burns on read, and clears on alarm", async () => {
  let alarmScheduledAt = 0;
  const box = new SignalBoxDO({
    storage: {
      setAlarm: async (t: number) => {
        alarmScheduledAt = t;
      },
    },
  });

  const postOffer = await box.fetch(
    new Request("https://edge.coval.dev/v1/signal/x", {
      method: "POST",
      body: JSON.stringify({ role: "offer", blob: "encrypted-offer" }),
    }),
  );
  assert.equal(postOffer.status, 200);
  assert.ok(alarmScheduledAt > Date.now());

  const getOffer1 = await box.fetch(new Request("https://edge.coval.dev/v1/signal/x?role=offer"));
  assert.equal(getOffer1.status, 200);
  const body1 = (await getOffer1.json()) as { blob: string };
  assert.equal(body1.blob, "encrypted-offer");

  // Burned after read
  const getOffer2 = await box.fetch(new Request("https://edge.coval.dev/v1/signal/x?role=offer"));
  assert.equal(getOffer2.status, 404);

  // Alarm clears remaining state
  await box.fetch(
    new Request("https://edge.coval.dev/v1/signal/x", {
      method: "POST",
      body: JSON.stringify({ role: "answer", blob: "encrypted-answer" }),
    }),
  );
  await box.alarm();
  const getAnswerAfterAlarm = await box.fetch(
    new Request("https://edge.coval.dev/v1/signal/x?role=answer"),
  );
  assert.equal(getAnswerAfterAlarm.status, 404);
});
