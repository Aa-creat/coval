import assert from "node:assert/strict";
import test from "node:test";
import { QuickPairDurableObject } from "./quick-pair-do.ts";

const SUBJECT_A = "subj-alpha-001";
const DEV_CALLER = "a".repeat(64);
const DEV_TARGET = "b".repeat(64);
const REQ_ID = "0123456789abcdef0123456789abcdef";
const CALLER_PUB = "A".repeat(43);
const RESPONDER_PUB = "B".repeat(43);
const KEM_CT = "C".repeat(64);

function createMockState() {
  const alarms: number[] = [];
  let deleteAlarmCalls = 0;
  let deleteAllCalls = 0;
  return {
    alarms,
    get deleteAlarmCalls() {
      return deleteAlarmCalls;
    },
    get deleteAllCalls() {
      return deleteAllCalls;
    },
    state: {
      storage: {
        async setAlarm(t: number) {
          alarms.push(t);
        },
        async deleteAlarm() {
          deleteAlarmCalls++;
        },
        async deleteAll() {
          deleteAllCalls++;
        },
      },
    },
  };
}

function makeReq(
  path: string,
  method: string,
  identity?: { subject: string; deviceId: string },
  body?: unknown,
): Request {
  const headers: Record<string, string> = {};
  if (identity) {
    headers["X-Coval-Subject"] = identity.subject;
    headers["X-Coval-Device-Id"] = identity.deviceId;
  }
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  return new Request(`https://do.internal${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}

test("QuickPairDurableObject completes hybrid handshake, schedules alarm, and wipes on read-once-and-burn", async () => {
  const mock = createMockState();
  let now = 1_798_000_000_000;
  const doObj = new QuickPairDurableObject(mock.state, { nowMs: () => now });

  const created = await doObj.fetch(
    makeReq(
      "/internal/pair/request",
      "POST",
      { subject: SUBJECT_A, deviceId: DEV_CALLER },
      {
        requestId: REQ_ID,
        targetDeviceId: DEV_TARGET,
        alg: "X25519MLKEM768",
        callerEphemeralPubKeyB64: CALLER_PUB,
        ttlMs: 60_000,
      },
    ),
  );
  assert.equal(created.status, 201);
  assert.deepEqual(mock.alarms, [now + 60_000]);

  const pending = await doObj.fetch(
    makeReq("/internal/pair/pending", "GET", { subject: SUBJECT_A, deviceId: DEV_TARGET }),
  );
  assert.equal(pending.status, 200);
  const pendingJson = (await pending.json()) as { requests: Array<{ requestId: string }> };
  assert.equal(pendingJson.requests.length, 1);
  assert.equal(pendingJson.requests[0].requestId, REQ_ID);

  const accepted = await doObj.fetch(
    makeReq(
      "/internal/pair/accept",
      "POST",
      { subject: SUBJECT_A, deviceId: DEV_TARGET },
      {
        requestId: REQ_ID,
        alg: "X25519MLKEM768",
        responderEphemeralPubKeyB64: RESPONDER_PUB,
        kemCiphertextB64: KEM_CT,
      },
    ),
  );
  assert.equal(accepted.status, 200);

  const status1 = await doObj.fetch(
    makeReq(`/internal/pair/status?requestId=${REQ_ID}`, "GET", {
      subject: SUBJECT_A,
      deviceId: DEV_CALLER,
    }),
  );
  assert.equal(status1.status, 200);
  const statusJson = (await status1.json()) as {
    status: string;
    request: { responderEphemeralPubKeyB64?: string; kemCiphertextB64?: string };
  };
  assert.equal(statusJson.status, "accepted");
  assert.equal(statusJson.request.responderEphemeralPubKeyB64, RESPONDER_PUB);
  assert.equal(statusJson.request.kemCiphertextB64, KEM_CT);
  assert.equal(mock.deleteAlarmCalls, 1);
  assert.equal(mock.deleteAllCalls, 1);

  const status2 = await doObj.fetch(
    makeReq(`/internal/pair/status?requestId=${REQ_ID}`, "GET", {
      subject: SUBJECT_A,
      deviceId: DEV_CALLER,
    }),
  );
  assert.equal(status2.status, 404);
});

test("QuickPairDurableObject sweeps expired records on alarm() and enforces identity/method/payload guards", async () => {
  const mock = createMockState();
  let now = 1_798_000_000_000;
  const doObj = new QuickPairDurableObject(mock.state, {
    nowMs: () => now,
    maxBodyBytes: 256,
  });

  const noAuth = await doObj.fetch(makeReq("/internal/pair/pending", "GET"));
  assert.equal(noAuth.status, 401);

  const badMethod = await doObj.fetch(
    makeReq("/internal/pair/pending", "POST", { subject: SUBJECT_A, deviceId: DEV_CALLER }, {}),
  );
  assert.equal(badMethod.status, 405);
  assert.equal(badMethod.headers.get("allow"), "GET");

  const oversized = await doObj.fetch(
    makeReq(
      "/internal/pair/request",
      "POST",
      { subject: SUBJECT_A, deviceId: DEV_CALLER },
      { pad: "x".repeat(400) },
    ),
  );
  assert.equal(oversized.status, 413);

  const created = await doObj.fetch(
    makeReq(
      "/internal/pair/request",
      "POST",
      { subject: SUBJECT_A, deviceId: DEV_CALLER },
      {
        requestId: REQ_ID,
        targetDeviceId: DEV_TARGET,
        callerEphemeralPubKeyB64: CALLER_PUB,
        ttlMs: 30_000,
      },
    ),
  );
  assert.equal(created.status, 201);

  // Advance clock past TTL and fire alarm()
  now += 31_000;
  await doObj.alarm();
  assert.equal(mock.deleteAlarmCalls, 1);
  assert.equal(mock.deleteAllCalls, 1);

  const afterAlarm = await doObj.fetch(
    makeReq(`/internal/pair/status?requestId=${REQ_ID}`, "GET", {
      subject: SUBJECT_A,
      deviceId: DEV_CALLER,
    }),
  );
  assert.equal(afterAlarm.status, 404);
});

test("QuickPairDurableObject handles reject/cancel, 400/404 guards, and monotonic setAlarm across overlapping TTLs", async () => {
  const mock = createMockState();
  let now = 1_798_000_000_000;
  const doObj = new QuickPairDurableObject(mock.state, { nowMs: () => now, maxBodyBytes: 512 });

  const reqA = "11111111111111111111111111111111";
  const reqB = "22222222222222222222222222222222";
  const reqC = "33333333333333333333333333333333";

  // Unknown route -> 404
  const notFound = await doObj.fetch(
    makeReq("/internal/pair/unknown", "GET", { subject: SUBJECT_A, deviceId: DEV_CALLER }),
  );
  assert.equal(notFound.status, 404);

  // Missing requestId on /status -> 400
  const missingId = await doObj.fetch(
    makeReq("/internal/pair/status", "GET", { subject: SUBJECT_A, deviceId: DEV_CALLER }),
  );
  assert.equal(missingId.status, 400);

  // Invalid JSON -> 400
  const badJson = await doObj.fetch(
    new Request("https://do.internal/internal/pair/request", {
      method: "POST",
      headers: {
        "X-Coval-Subject": SUBJECT_A,
        "X-Coval-Device-Id": DEV_CALLER,
        "Content-Type": "application/json",
      },
      body: "{not-json",
    }),
  );
  assert.equal(badJson.status, 400);

  // Overlapping TTLs: 60s -> alarm at +60s; 90s -> no extra alarm; 30s -> rescheduled to +30s.
  assert.equal(
    (
      await doObj.fetch(
        makeReq(
          "/internal/pair/request",
          "POST",
          { subject: SUBJECT_A, deviceId: DEV_CALLER },
          { requestId: reqA, targetDeviceId: DEV_TARGET, callerEphemeralPubKeyB64: CALLER_PUB, ttlMs: 60_000 },
        ),
      )
    ).status,
    201,
  );
  assert.equal(
    (
      await doObj.fetch(
        makeReq(
          "/internal/pair/request",
          "POST",
          { subject: SUBJECT_A, deviceId: DEV_CALLER },
          { requestId: reqB, targetDeviceId: DEV_TARGET, callerEphemeralPubKeyB64: CALLER_PUB, ttlMs: 90_000 },
        ),
      )
    ).status,
    201,
  );
  assert.equal(
    (
      await doObj.fetch(
        makeReq(
          "/internal/pair/request",
          "POST",
          { subject: SUBJECT_A, deviceId: DEV_CALLER },
          { requestId: reqC, targetDeviceId: DEV_TARGET, callerEphemeralPubKeyB64: CALLER_PUB, ttlMs: 30_000 },
        ),
      )
    ).status,
    201,
  );
  assert.deepEqual(mock.alarms, [now + 60_000, now + 30_000]);

  // Target rejects reqA
  const rejected = await doObj.fetch(
    makeReq(
      "/internal/pair/reject",
      "POST",
      { subject: SUBJECT_A, deviceId: DEV_TARGET },
      { requestId: reqA },
    ),
  );
  assert.equal(rejected.status, 200);
  assert.equal(((await rejected.json()) as { status: string }).status, "rejected");

  // Caller cancels reqB
  const cancelled = await doObj.fetch(
    makeReq(
      "/internal/pair/cancel",
      "POST",
      { subject: SUBJECT_A, deviceId: DEV_CALLER },
      { requestId: reqB },
    ),
  );
  assert.equal(cancelled.status, 200);
  assert.equal(((await cancelled.json()) as { status: string }).status, "cancelled");
});
