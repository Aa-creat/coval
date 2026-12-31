import assert from "node:assert/strict";
import test from "node:test";
import {
  QuickPairHandler,
  isQuickPairPath,
} from "./quick-pair-handler.ts";

const SUBJECT_A = "subj-account-alpha";
const SUBJECT_B = "subj-account-beta";
const DEV_CALLER = "a".repeat(64);
const DEV_TARGET = "b".repeat(64);
const DEV_OTHER = "c".repeat(64);
const REQ_ID = "0123456789abcdef0123456789abcdef";
const CALLER_PUB = "A".repeat(43);
const RESPONDER_PUB = "B".repeat(43);
const KEM_CT = "C".repeat(64);

function jsonReq(path: string, method: string, body?: unknown): Request {
  return new Request(`https://edge.example.com${path}`, {
    method,
    headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}

test("isQuickPairPath matches only the 6 quick-pair routes", () => {
  assert.equal(isQuickPairPath("/v1/pair/request"), true);
  assert.equal(isQuickPairPath("/v1/pair/pending"), true);
  assert.equal(isQuickPairPath("/v1/pair/accept"), true);
  assert.equal(isQuickPairPath("/v1/pair/reject"), true);
  assert.equal(isQuickPairPath("/v1/pair/cancel"), true);
  assert.equal(isQuickPairPath("/v1/pair/status"), true);
  assert.equal(isQuickPairPath("/v1/pair/unknown"), false);
  assert.equal(isQuickPairPath("/v1/devices"), false);
});

test("QuickPairHandler supports full X25519MLKEM768 lifecycle with read-once-and-burn", async () => {
  let now = 1_798_000_000_000;
  const active = new Set([`${SUBJECT_A}:${DEV_CALLER}`, `${SUBJECT_A}:${DEV_TARGET}`]);
  const handler = new QuickPairHandler({
    nowMs: () => now,
    isDeviceActive: (sub, dev) => active.has(`${sub}:${dev}`),
  });

  const createResp = await handler.handle(
    jsonReq("/v1/pair/request", "POST", {
      requestId: REQ_ID,
      targetDeviceId: DEV_TARGET,
      alg: "X25519MLKEM768",
      callerEphemeralPubKeyB64: CALLER_PUB,
      callerLabel: "Desktop-Win",
      ttlMs: 60_000,
    }),
    { subjectHash: SUBJECT_A, deviceId: DEV_CALLER },
  );
  assert.equal(createResp.status, 201);
  assert.equal(createResp.headers.get("cache-control"), "no-store, no-cache, must-revalidate");
  assert.equal(createResp.headers.get("x-content-type-options"), "nosniff");
  const createJson = (await createResp.json()) as { ok: boolean; requestId: string; expiresAtMs: number };
  assert.equal(createJson.ok, true);
  assert.equal(createJson.requestId, REQ_ID);
  assert.equal(createJson.expiresAtMs, now + 60_000);
  assert.equal(handler.nextAlarmMs(), now + 60_000);

  const pendingResp = await handler.handle(
    jsonReq("/v1/pair/pending", "GET"),
    { subjectHash: SUBJECT_A, deviceId: DEV_TARGET },
  );
  assert.equal(pendingResp.status, 200);
  const pendingJson = (await pendingResp.json()) as {
    ok: boolean;
    requests: Array<{ requestId: string; callerEphemeralPubKeyB64?: string; alg: string }>;
  };
  assert.equal(pendingJson.ok, true);
  assert.equal(pendingJson.requests.length, 1);
  assert.equal(pendingJson.requests[0].requestId, REQ_ID);
  assert.equal(pendingJson.requests[0].callerEphemeralPubKeyB64, CALLER_PUB);

  const acceptResp = await handler.handle(
    jsonReq("/v1/pair/accept", "POST", {
      requestId: REQ_ID,
      alg: "X25519MLKEM768",
      responderEphemeralPubKeyB64: RESPONDER_PUB,
      kemCiphertextB64: KEM_CT,
    }),
    { subjectHash: SUBJECT_A, deviceId: DEV_TARGET },
  );
  assert.equal(acceptResp.status, 200);
  const acceptJson = (await acceptResp.json()) as { ok: boolean; status: string };
  assert.equal(acceptJson.ok, true);
  assert.equal(acceptJson.status, "accepted");

  const statusResp1 = await handler.handle(
    jsonReq(`/v1/pair/status?requestId=${REQ_ID}`, "GET"),
    { subjectHash: SUBJECT_A, deviceId: DEV_CALLER },
  );
  assert.equal(statusResp1.status, 200);
  const statusJson1 = (await statusResp1.json()) as {
    ok: boolean;
    status: string;
    request: {
      responderEphemeralPubKeyB64?: string;
      kemCiphertextB64?: string;
      callerEphemeralPubKeyB64?: string;
    };
  };
  assert.equal(statusJson1.status, "accepted");
  assert.equal(statusJson1.request.responderEphemeralPubKeyB64, RESPONDER_PUB);
  assert.equal(statusJson1.request.kemCiphertextB64, KEM_CT);
  assert.equal(statusJson1.request.callerEphemeralPubKeyB64, undefined);

  // Second poll after read-once-and-burn returns 404.
  const statusResp2 = await handler.handle(
    jsonReq(`/v1/pair/status?requestId=${REQ_ID}`, "GET"),
    { subjectHash: SUBJECT_A, deviceId: DEV_CALLER },
  );
  assert.equal(statusResp2.status, 404);
  assert.equal(handler.nextAlarmMs(), null);
});

test("QuickPairHandler enforces active-device checks, cross-account isolation, reject/cancel", async () => {
  const active = new Set([`${SUBJECT_A}:${DEV_CALLER}`, `${SUBJECT_A}:${DEV_TARGET}`]);
  const handler = new QuickPairHandler({
    nowMs: () => 1_798_000_000_000,
    isDeviceActive: (sub, dev) => active.has(`${sub}:${dev}`),
  });

  // Revoked/unknown caller -> 401
  const revokedCaller = await handler.handle(
    jsonReq("/v1/pair/pending", "GET"),
    { subjectHash: SUBJECT_A, deviceId: DEV_OTHER },
  );
  assert.equal(revokedCaller.status, 401);

  // Inactive target -> 404
  const missingTarget = await handler.handle(
    jsonReq("/v1/pair/request", "POST", {
      requestId: REQ_ID,
      targetDeviceId: DEV_OTHER,
      callerEphemeralPubKeyB64: CALLER_PUB,
    }),
    { subjectHash: SUBJECT_A, deviceId: DEV_CALLER },
  );
  assert.equal(missingTarget.status, 404);

  // Create valid request
  const created = await handler.handle(
    jsonReq("/v1/pair/request", "POST", {
      requestId: REQ_ID,
      targetDeviceId: DEV_TARGET,
      callerEphemeralPubKeyB64: CALLER_PUB,
    }),
    { subjectHash: SUBJECT_A, deviceId: DEV_CALLER },
  );
  assert.equal(created.status, 201);

  // Cross-account reject -> 401 (inactive in SUBJECT_B)
  const crossSub = await handler.handle(
    jsonReq("/v1/pair/reject", "POST", { requestId: REQ_ID }),
    { subjectHash: SUBJECT_B, deviceId: DEV_TARGET },
  );
  assert.equal(crossSub.status, 401);

  // Caller cannot reject target's prompt -> 403
  const wrongActor = await handler.handle(
    jsonReq("/v1/pair/reject", "POST", { requestId: REQ_ID }),
    { subjectHash: SUBJECT_A, deviceId: DEV_CALLER },
  );
  assert.equal(wrongActor.status, 403);

  // Caller cancels own request -> 200
  const cancelled = await handler.handle(
    jsonReq("/v1/pair/cancel", "POST", { requestId: REQ_ID }),
    { subjectHash: SUBJECT_A, deviceId: DEV_CALLER },
  );
  assert.equal(cancelled.status, 200);
  const cancelJson = (await cancelled.json()) as { status: string };
  assert.equal(cancelJson.status, "cancelled");
});

test("QuickPairHandler validates HTTP methods, body limits, query params, and rate limits", async () => {
  const handler = new QuickPairHandler({
    nowMs: () => 1_798_000_000_000,
    maxBodyBytes: 256,
    rateLimit: { windowMs: 60_000, maxRequests: 2, maxKeys: 16 },
  });

  const wrongMethod = await handler.handle(
    jsonReq("/v1/pair/pending", "POST", {}),
    { subjectHash: SUBJECT_A, deviceId: DEV_CALLER },
  );
  assert.equal(wrongMethod.status, 405);
  assert.equal(wrongMethod.headers.get("allow"), "GET");

  const missingQuery = await handler.handle(
    jsonReq("/v1/pair/status", "GET"),
    { subjectHash: SUBJECT_A, deviceId: DEV_CALLER },
  );
  assert.equal(missingQuery.status, 400);

  const oversized = await handler.handle(
    jsonReq("/v1/pair/request", "POST", { pad: "x".repeat(512) }),
    { subjectHash: SUBJECT_A, deviceId: DEV_CALLER },
  );
  assert.equal(oversized.status, 413);

  // 3rd request within window hits rate limit (maxRequests: 2)
  const limited = await handler.handle(
    jsonReq("/v1/pair/pending", "GET"),
    { subjectHash: SUBJECT_A, deviceId: DEV_CALLER },
  );
  assert.equal(limited.status, 429);
  assert.ok(Number(limited.headers.get("retry-after")) >= 1);
});

test("QuickPairHandler rejects malformed Content-Length and invalid status requestId with 400", async () => {
  const handler = new QuickPairHandler({ nowMs: () => 1_798_000_000_000 });

  const badReqId = await handler.handle(
    jsonReq("/v1/pair/status?requestId=not-a-valid-hex-id", "GET"),
    { subjectHash: SUBJECT_A, deviceId: DEV_CALLER },
  );
  assert.equal(badReqId.status, 400);
  const badReqIdJson = (await badReqId.json()) as { error: string };
  assert.equal(badReqIdJson.error, "invalid_request_id");

  const badCl = new Request("https://edge.example.com/v1/pair/request", {
    method: "POST",
    headers: { "Content-Type": "application/json", "Content-Length": "12.3" },
    body: JSON.stringify({ requestId: REQ_ID }),
  });
  const badClResp = await handler.handle(badCl, { subjectHash: SUBJECT_A, deviceId: DEV_CALLER });
  assert.equal(badClResp.status, 400);
  const badClJson = (await badClResp.json()) as { error: string };
  assert.equal(badClJson.error, "invalid_content_length");
});
