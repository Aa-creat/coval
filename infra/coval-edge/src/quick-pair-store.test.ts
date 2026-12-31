import test from "node:test";
import assert from "node:assert/strict";
import { QuickPairStore } from "./quick-pair-store.ts";

const CALLER_ID = "a".repeat(64);
const TARGET_ID = "b".repeat(64);
const OTHER_ID = "c".repeat(64);
const REQ_ID = "0123456789abcdef0123456789abcdef";
const CALLER_PUB = "A".repeat(43);
const RESPONDER_PUB = "B".repeat(43);

test("QuickPairStore completes single-step consent flow and wipes ephemeral keys on caller read", () => {
  const store = new QuickPairStore();
  const t0 = 1_798_000_000_000;

  const created = store.createRequest(
    {
      requestId: REQ_ID,
      subjectHash: "sub-hash-1",
      callerDeviceId: CALLER_ID,
      targetDeviceId: TARGET_ID,
      alg: "X25519MLKEM768",
      callerEphemeralPubKeyB64: CALLER_PUB,
      callerLabel: "Workstation",
    },
    t0,
  );
  assert.equal(created.ok, true);
  if (!created.ok) return;
  assert.equal(created.status, 201);
  assert.equal(created.data.alg, "X25519MLKEM768");
  assert.equal(store.size, 1);

  // Target sees the pending request; another device or subject does not
  assert.equal(store.listPendingForTarget("sub-hash-1", TARGET_ID, t0 + 1000).length, 1);
  assert.equal(store.listPendingForTarget("sub-hash-2", TARGET_ID, t0 + 1000).length, 0);
  assert.equal(store.listPendingForTarget("sub-hash-1", OTHER_ID, t0 + 1000).length, 0);

  // Target accepts with responder ephemeral key
  const accepted = store.acceptRequest(
    {
      requestId: REQ_ID,
      subjectHash: "sub-hash-1",
      targetDeviceId: TARGET_ID,
      alg: "X25519MLKEM768",
      responderEphemeralPubKeyB64: RESPONDER_PUB,
    },
    t0 + 2000,
  );
  assert.equal(accepted.ok, true);
  if (!accepted.ok) return;
  assert.equal(accepted.data.status, "accepted");
  assert.equal(accepted.data.callerEphemeralPubKeyB64, undefined);
  assert.equal(accepted.data.responderEphemeralPubKeyB64, RESPONDER_PUB);

  // Caller reads once -> receives responder key, record immediately wiped from RAM
  const statusRes = store.getStatus("sub-hash-1", REQ_ID, CALLER_ID, t0 + 3000);
  assert.equal(statusRes.ok, true);
  if (!statusRes.ok) return;
  assert.equal(statusRes.data.status, "accepted");
  assert.equal(statusRes.data.responderEphemeralPubKeyB64, RESPONDER_PUB);
  assert.equal(store.size, 0);

  // Second read returns 404 (one-shot delivery)
  const secondRead = store.getStatus("sub-hash-1", REQ_ID, CALLER_ID, t0 + 4000);
  assert.equal(secondRead.ok, false);
  if (!secondRead.ok) assert.equal(secondRead.status, 404);
});

test("QuickPairStore enforces actor isolation, cancel/reject key wiping, and TTL expiry", () => {
  const store = new QuickPairStore();
  const t0 = 1_798_000_000_000;

  const r1 = store.createRequest(
    {
      requestId: REQ_ID,
      subjectHash: "sub-hash-1",
      callerDeviceId: CALLER_ID,
      targetDeviceId: TARGET_ID,
      callerEphemeralPubKeyB64: CALLER_PUB,
      ttlMs: 60_000,
    },
    t0,
  );
  assert.equal(r1.ok, true);

  // Cross-account or wrong-device accept/cancel/status rejected with 403
  const badSub = store.acceptRequest(
    { requestId: REQ_ID, subjectHash: "sub-other", targetDeviceId: TARGET_ID, responderEphemeralPubKeyB64: RESPONDER_PUB },
    t0 + 1000,
  );
  assert.equal(badSub.ok, false);
  if (!badSub.ok) assert.equal(badSub.status, 403);

  const callerCannotReject = store.rejectOrCancel("sub-hash-1", REQ_ID, CALLER_ID, "reject", t0 + 1000);
  assert.equal(callerCannotReject.ok, false);
  if (!callerCannotReject.ok) assert.equal(callerCannotReject.status, 403);

  // Target rejects -> wipes ephemeral key and blocks subsequent accept
  const rejected = store.rejectOrCancel("sub-hash-1", REQ_ID, TARGET_ID, "reject", t0 + 2000);
  assert.equal(rejected.ok, true);
  if (!rejected.ok) return;
  assert.equal(rejected.data.status, "rejected");
  assert.equal(rejected.data.callerEphemeralPubKeyB64, undefined);

  const lateAccept = store.acceptRequest(
    { requestId: REQ_ID, subjectHash: "sub-hash-1", targetDeviceId: TARGET_ID, responderEphemeralPubKeyB64: RESPONDER_PUB },
    t0 + 3000,
  );
  assert.equal(lateAccept.ok, false);
  if (!lateAccept.ok) assert.equal(lateAccept.status, 409);

  // TTL expiry purges record
  assert.equal(store.pruneExpired(t0 + 60_000), 1);
  assert.equal(store.size, 0);
  assert.equal(store.nextAlarmMs(), null);
});

test("QuickPairStore rejects self-pairing, unsupported alg, control chars, and subject quota overflow", () => {
  const store = new QuickPairStore();
  const t0 = 1_798_000_000_000;

  const selfPair = store.createRequest(
    { requestId: REQ_ID, subjectHash: "sub-1", callerDeviceId: CALLER_ID, targetDeviceId: CALLER_ID, callerEphemeralPubKeyB64: CALLER_PUB },
    t0,
  );
  assert.equal(selfPair.ok, false);
  if (!selfPair.ok) assert.equal(selfPair.error, "self_pair_forbidden");

  const badAlg = store.createRequest(
    { requestId: REQ_ID, subjectHash: "sub-1", callerDeviceId: CALLER_ID, targetDeviceId: TARGET_ID, alg: "RSA-2048", callerEphemeralPubKeyB64: CALLER_PUB },
    t0,
  );
  assert.equal(badAlg.ok, false);
  if (!badAlg.ok) assert.equal(badAlg.error, "unsupported_alg");

  const badLabel = store.createRequest(
    { requestId: REQ_ID, subjectHash: "sub-1", callerDeviceId: CALLER_ID, targetDeviceId: TARGET_ID, callerEphemeralPubKeyB64: CALLER_PUB, callerLabel: "bad\nlabel" },
    t0,
  );
  assert.equal(badLabel.ok, false);
  if (!badLabel.ok) assert.equal(badLabel.error, "invalid_caller_label");

  for (let i = 0; i < 16; i++) {
    const id = i.toString(16).padStart(32, "0");
    const res = store.createRequest(
      { requestId: id, subjectHash: "sub-quota", callerDeviceId: CALLER_ID, targetDeviceId: TARGET_ID, callerEphemeralPubKeyB64: CALLER_PUB },
      t0,
    );
    assert.equal(res.ok, true);
  }
  const overQuota = store.createRequest(
    { requestId: "f".repeat(32), subjectHash: "sub-quota", callerDeviceId: CALLER_ID, targetDeviceId: TARGET_ID, callerEphemeralPubKeyB64: CALLER_PUB },
    t0,
  );
  assert.equal(overQuota.ok, false);
  if (!overQuota.ok) assert.equal(overQuota.status, 429);
});
