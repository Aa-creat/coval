import test from "node:test";
import assert from "node:assert/strict";
import { QuickPairStore } from "./quick-pair-store.ts";

const CALLER_ID = "a".repeat(64);
const TARGET_ID = "b".repeat(64);
const OTHER_ID = "c".repeat(64);
const REQ_ID = "0123456789abcdef0123456789abcdef";
const CALLER_PUB = "A".repeat(43);
const RESPONDER_PUB = "B".repeat(43);
const KEM_CIPHERTEXT = "C".repeat(64);

test("QuickPairStore completes single-step consent flow with hybrid KEM ciphertext and wipes keys on caller read", () => {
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

  // Target accepts with responder ephemeral key and optional hybrid KEM ciphertext
  const accepted = store.acceptRequest(
    {
      requestId: REQ_ID,
      subjectHash: "sub-hash-1",
      targetDeviceId: TARGET_ID,
      alg: "X25519MLKEM768",
      responderEphemeralPubKeyB64: RESPONDER_PUB,
      kemCiphertextB64: KEM_CIPHERTEXT,
    },
    t0 + 2000,
  );
  assert.equal(accepted.ok, true);
  if (!accepted.ok) return;
  assert.equal(accepted.data.status, "accepted");
  assert.equal(accepted.data.callerEphemeralPubKeyB64, undefined);
  assert.equal(accepted.data.responderEphemeralPubKeyB64, RESPONDER_PUB);
  assert.equal(accepted.data.kemCiphertextB64, KEM_CIPHERTEXT);

  // Caller reads once -> receives responder key & KEM ciphertext, record immediately wiped from RAM
  const statusRes = store.getStatus("sub-hash-1", REQ_ID, CALLER_ID, t0 + 3000);
  assert.equal(statusRes.ok, true);
  if (!statusRes.ok) return;
  assert.equal(statusRes.data.status, "accepted");
  assert.equal(statusRes.data.responderEphemeralPubKeyB64, RESPONDER_PUB);
  assert.equal(statusRes.data.kemCiphertextB64, KEM_CIPHERTEXT);
  assert.equal(store.size, 0);

  // Second read returns 404 (one-shot delivery)
  const secondRead = store.getStatus("sub-hash-1", REQ_ID, CALLER_ID, t0 + 4000);
  assert.equal(secondRead.ok, false);
  if (!secondRead.ok) assert.equal(secondRead.status, 404);
});

test("QuickPairStore validates optional kemCiphertextB64 and rejects invalid or X25519 ciphertext", () => {
  const store = new QuickPairStore();
  const t0 = 1_798_000_000_000;

  // Hybrid KEM rejects malformed base64url kemCiphertextB64 without mutating pending state
  const createdHybrid = store.createRequest(
    {
      requestId: REQ_ID,
      subjectHash: "sub-kem",
      callerDeviceId: CALLER_ID,
      targetDeviceId: TARGET_ID,
      alg: "X25519MLKEM768",
      callerEphemeralPubKeyB64: CALLER_PUB,
    },
    t0,
  );
  assert.equal(createdHybrid.ok, true);

  const badCt = store.acceptRequest(
    {
      requestId: REQ_ID,
      subjectHash: "sub-kem",
      targetDeviceId: TARGET_ID,
      alg: "X25519MLKEM768",
      responderEphemeralPubKeyB64: RESPONDER_PUB,
      kemCiphertextB64: "bad+slash/ciphertext==",
    },
    t0 + 500,
  );
  assert.equal(badCt.ok, false);
  if (!badCt.ok) {
    assert.equal(badCt.status, 400);
    assert.equal(badCt.error, "invalid_kem_ciphertext");
  }
  assert.equal(store.listPendingForTarget("sub-kem", TARGET_ID, t0 + 600).length, 1);

  // Classic X25519 rejects unexpected kemCiphertextB64 without mutating pending state
  const x25519ReqId = "1".repeat(32);
  const createdX25519 = store.createRequest(
    {
      requestId: x25519ReqId,
      subjectHash: "sub-kem",
      callerDeviceId: CALLER_ID,
      targetDeviceId: TARGET_ID,
      alg: "X25519",
      callerEphemeralPubKeyB64: CALLER_PUB,
    },
    t0,
  );
  assert.equal(createdX25519.ok, true);

  const unexpectedCt = store.acceptRequest(
    {
      requestId: x25519ReqId,
      subjectHash: "sub-kem",
      targetDeviceId: TARGET_ID,
      alg: "X25519",
      responderEphemeralPubKeyB64: RESPONDER_PUB,
      kemCiphertextB64: KEM_CIPHERTEXT,
    },
    t0 + 500,
  );
  assert.equal(unexpectedCt.ok, false);
  if (!unexpectedCt.ok) {
    assert.equal(unexpectedCt.status, 400);
    assert.equal(unexpectedCt.error, "kem_ciphertext_not_allowed");
  }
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
  assert.equal(rejected.data.kemCiphertextB64, undefined);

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

test("QuickPairStore handles caller cancel, alg_mismatch, global 128 cap, and invalid nowMs without wiping records", () => {
  const store = new QuickPairStore();
  const t0 = 1_798_000_000_000;

  // 1. Caller cancel wipes ephemeral key and blocks subsequent accept
  const created = store.createRequest(
    { requestId: REQ_ID, subjectHash: "sub-1", callerDeviceId: CALLER_ID, targetDeviceId: TARGET_ID, alg: "X25519", callerEphemeralPubKeyB64: CALLER_PUB },
    t0,
  );
  assert.equal(created.ok, true);

  // Invalid nowMs (Infinity / NaN / negative) must never wipe active records
  for (const badTs of [Number.POSITIVE_INFINITY, Number.NaN, -1]) {
    assert.equal(store.pruneExpired(badTs), 0);
    assert.equal(store.size, 1);
    const badCreate = store.createRequest(
      { requestId: "e".repeat(32), subjectHash: "sub-1", callerDeviceId: CALLER_ID, targetDeviceId: TARGET_ID, callerEphemeralPubKeyB64: CALLER_PUB },
      badTs,
    );
    assert.equal(badCreate.ok, false);
    if (!badCreate.ok) assert.equal(badCreate.status, 400);
    assert.equal(store.listPendingForTarget("sub-1", TARGET_ID, badTs).length, 0);
    assert.equal(store.acceptRequest({ requestId: REQ_ID, subjectHash: "sub-1", targetDeviceId: TARGET_ID, responderEphemeralPubKeyB64: RESPONDER_PUB }, badTs).ok, false);
    assert.equal(store.rejectOrCancel("sub-1", REQ_ID, CALLER_ID, "cancel", badTs).ok, false);
    assert.equal(store.getStatus("sub-1", REQ_ID, CALLER_ID, badTs).ok, false);
    assert.equal(store.size, 1);
  }

  // 2. acceptRequest alg_mismatch returns 400 without mutating pending state
  const mismatch = store.acceptRequest(
    { requestId: REQ_ID, subjectHash: "sub-1", targetDeviceId: TARGET_ID, alg: "X25519MLKEM768", responderEphemeralPubKeyB64: RESPONDER_PUB },
    t0 + 500,
  );
  assert.equal(mismatch.ok, false);
  if (!mismatch.ok) {
    assert.equal(mismatch.status, 400);
    assert.equal(mismatch.error, "alg_mismatch");
  }

  // Target cannot cancel; caller cancels -> wipes ephemeral key and blocks accept
  const targetCancel = store.rejectOrCancel("sub-1", REQ_ID, TARGET_ID, "cancel", t0 + 1000);
  assert.equal(targetCancel.ok, false);
  if (!targetCancel.ok) assert.equal(targetCancel.status, 403);

  const cancelled = store.rejectOrCancel("sub-1", REQ_ID, CALLER_ID, "cancel", t0 + 1000);
  assert.equal(cancelled.ok, true);
  if (!cancelled.ok) return;
  assert.equal(cancelled.data.status, "cancelled");
  assert.equal(cancelled.data.callerEphemeralPubKeyB64, undefined);

  const acceptAfterCancel = store.acceptRequest(
    { requestId: REQ_ID, subjectHash: "sub-1", targetDeviceId: TARGET_ID, responderEphemeralPubKeyB64: RESPONDER_PUB },
    t0 + 1500,
  );
  assert.equal(acceptAfterCancel.ok, false);
  if (!acceptAfterCancel.ok) assert.equal(acceptAfterCancel.status, 409);

  // 3. Global MAX_GLOBAL_REQUESTS (128) capacity cap returns 429
  store.clear();
  for (let i = 0; i < 128; i++) {
    const id = i.toString(16).padStart(32, "0");
    const sub = `sub-cap-${Math.floor(i / 16)}`;
    const res = store.createRequest(
      { requestId: id, subjectHash: sub, callerDeviceId: CALLER_ID, targetDeviceId: TARGET_ID, callerEphemeralPubKeyB64: CALLER_PUB },
      t0,
    );
    assert.equal(res.ok, true);
  }
  const overGlobal = store.createRequest(
    { requestId: "d".repeat(32), subjectHash: "sub-cap-extra", callerDeviceId: CALLER_ID, targetDeviceId: TARGET_ID, callerEphemeralPubKeyB64: CALLER_PUB },
    t0,
  );
  assert.equal(overGlobal.ok, false);
  if (!overGlobal.ok) {
    assert.equal(overGlobal.status, 429);
    assert.equal(overGlobal.error, "pair_capacity_exceeded");
  }
});
