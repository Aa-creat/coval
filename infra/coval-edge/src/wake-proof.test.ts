import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { encodeStandardBase64, sha256Hex } from "./access-jwt-codec.ts";
import { bytesToHex, computeCallerProofHex, sealWakeTicket } from "./crypto.ts";
import worker, { type Env } from "./index.ts";
import { encodeMlDsaSpkiDer } from "./pqc-ml-dsa.ts";
import { buildWakeTranscript, verifyWakeCallerProof } from "./wake-proof.ts";

const TEXT_ENCODER = new TextEncoder();
const K_GW_HEX = "11".repeat(32);
const TARGET_DEVICE_ID = "aa".repeat(32);
const NONCE_HEX = "bb".repeat(16);

describe("wake-proof (POST /v1/wake algorithm agility: HMAC-SHA256, ES256, ML-DSA-65, ML-DSA-87)", () => {
  it("verifies legacy HMAC-SHA256 when alg is omitted or explicitly HMAC-SHA256", async () => {
    const callerHash = "cc".repeat(32);
    const ts = 1_797_998_400_000;
    const proof = await computeCallerProofHex(callerHash, TARGET_DEVICE_ID, ts, NONCE_HEX);

    const omitted = await verifyWakeCallerProof({
      callerAuthPubHash: callerHash,
      targetDeviceId: TARGET_DEVICE_ID,
      timestampMs: ts,
      nonceHex: NONCE_HEX,
      callerProofHex: proof,
    });
    assert.equal(omitted.ok, true);

    const explicit = await verifyWakeCallerProof({
      callerAuthPubHash: callerHash,
      targetDeviceId: TARGET_DEVICE_ID,
      timestampMs: ts,
      nonceHex: NONCE_HEX,
      callerProofHex: proof,
      alg: "HMAC-SHA256",
    });
    assert.equal(explicit.ok, true);
  });

  it("verifies real ES256 asymmetric wake proof bound to callerAuthPubHash", async () => {
    const kp = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const spki = new Uint8Array((await crypto.subtle.exportKey("spki", kp.publicKey)) as ArrayBuffer);
    const callerHash = await sha256Hex(spki);
    const ts = 1_797_998_400_000;
    const transcript = TEXT_ENCODER.encode(buildWakeTranscript(TARGET_DEVICE_ID, ts, NONCE_HEX, "ES256"));
    const sig = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, transcript),
    );

    const ok = await verifyWakeCallerProof({
      callerAuthPubHash: callerHash,
      targetDeviceId: TARGET_DEVICE_ID,
      timestampMs: ts,
      nonceHex: NONCE_HEX,
      callerProofHex: bytesToHex(sig),
      alg: "ES256",
      callerPubKeyB64: encodeStandardBase64(spki),
    });
    assert.deepEqual(ok, { ok: true, status: 200 });

    const wrongHash = await verifyWakeCallerProof({
      callerAuthPubHash: "dd".repeat(32),
      targetDeviceId: TARGET_DEVICE_ID,
      timestampMs: ts,
      nonceHex: NONCE_HEX,
      callerProofHex: bytesToHex(sig),
      alg: "ES256",
      callerPubKeyB64: encodeStandardBase64(spki),
    });
    assert.deepEqual(wrongHash, { ok: false, status: 403, error: "forbidden" });
  });

  it("verifies real FIPS 204 ML-DSA-65 wake proof and rejects tampered signatures", async () => {
    const { publicKey, secretKey } = ml_dsa65.keygen(new Uint8Array(32).fill(7));
    const spki = encodeMlDsaSpkiDer("ML-DSA-65", publicKey);
    const callerHash = await sha256Hex(spki);
    const ts = 1_797_998_400_000;
    const msg = TEXT_ENCODER.encode(buildWakeTranscript(TARGET_DEVICE_ID, ts, NONCE_HEX, "ML-DSA-65"));
    const sig = ml_dsa65.sign(msg, secretKey);

    const ok = await verifyWakeCallerProof({
      callerAuthPubHash: callerHash,
      targetDeviceId: TARGET_DEVICE_ID,
      timestampMs: ts,
      nonceHex: NONCE_HEX,
      callerProofHex: bytesToHex(sig),
      alg: "ML-DSA-65",
      callerPubKeyB64: encodeStandardBase64(spki),
    });
    assert.deepEqual(ok, { ok: true, status: 200 });

    const tampered = new Uint8Array(sig);
    tampered[0] ^= 0xff;
    const bad = await verifyWakeCallerProof({
      callerAuthPubHash: callerHash,
      targetDeviceId: TARGET_DEVICE_ID,
      timestampMs: ts,
      nonceHex: NONCE_HEX,
      callerProofHex: bytesToHex(tampered),
      alg: "ML-DSA-65",
      callerPubKeyB64: encodeStandardBase64(spki),
    });
    assert.deepEqual(bad, { ok: false, status: 403, error: "forbidden" });
  });

  it("rejects unsupported algorithm and missing callerPubKeyB64 with 400", async () => {
    const unsupported = await verifyWakeCallerProof({
      callerAuthPubHash: "cc".repeat(32),
      targetDeviceId: TARGET_DEVICE_ID,
      timestampMs: 1_797_998_400_000,
      nonceHex: NONCE_HEX,
      callerProofHex: "00".repeat(32),
      alg: "RS256",
    });
    assert.deepEqual(unsupported, { ok: false, status: 400, error: "unsupported_algorithm" });

    const missingPub = await verifyWakeCallerProof({
      callerAuthPubHash: "cc".repeat(32),
      targetDeviceId: TARGET_DEVICE_ID,
      timestampMs: 1_797_998_400_000,
      nonceHex: NONCE_HEX,
      callerProofHex: "00".repeat(64),
      alg: "ES256",
    });
    assert.deepEqual(missingPub, { ok: false, status: 400, error: "missing_caller_public_key" });
  });

  it("accepts full POST /v1/wake with ML-DSA-87 (> 8 KiB body) end-to-end in worker fetch", async () => {
    const { publicKey, secretKey } = ml_dsa87.keygen(new Uint8Array(32).fill(9));
    const spki = encodeMlDsaSpkiDer("ML-DSA-87", publicKey);
    const callerHash = await sha256Hex(spki);
    const now = Date.now();
    const wakeTicket = await sealWakeTicket(K_GW_HEX, {
      fcmToken: "fcm-token-pqc-test",
      targetDeviceId: TARGET_DEVICE_ID,
      callerAuthPubHash: callerHash,
      callerAuthAlg: "ML-DSA-87",
      expMs: now + 300_000,
    });
    const msg = TEXT_ENCODER.encode(buildWakeTranscript(TARGET_DEVICE_ID, now, NONCE_HEX, "ML-DSA-87"));
    const sig = ml_dsa87.sign(msg, secretKey);

    let dispatched = false;
    const wakeStub = {
      dispatchWake: async () => {
        dispatched = true;
        return { status: 200, body: { status: "dispatched", fcmDispatched: true } };
      },
    };
    const env = {
      K_GW_HEX,
      EDGE_ISSUE_TOKEN: "test-bearer-token",
      WAKE_GATE_DO: {
        getByName: () => wakeStub,
        idFromName: () => ({} as DurableObjectId),
        get: () => wakeStub,
      } as unknown as Env["WAKE_GATE_DO"],
      SIGNAL_BOX_DO: {} as Env["SIGNAL_BOX_DO"],
    } as Env;

    // Downgrade attack: forging HMAC-SHA256 with the public SPKI hash must be rejected on an ML-DSA-87 ticket.
    const forgedHmac = await computeCallerProofHex(callerHash, TARGET_DEVICE_ID, now, NONCE_HEX);
    for (const downgradeAlg of [undefined, "HMAC-SHA256"] as const) {
      const downgradeRes = await worker.fetch(
        new Request("https://localhost/v1/wake", {
          method: "POST",
          headers: {
            Authorization: "Bearer test-bearer-token",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            targetDeviceId: TARGET_DEVICE_ID,
            wakeTicket,
            timestampMs: now,
            nonceHex: NONCE_HEX,
            ...(downgradeAlg !== undefined ? { alg: downgradeAlg } : {}),
            callerProofHex: forgedHmac,
            e2eeDoorbellB64: "AQIDBAUGBwg=",
          }),
        }),
        env,
      );
      assert.equal(downgradeRes.status, 403);
      assert.equal(dispatched, false);
    }

    const payloadJson = JSON.stringify({
      targetDeviceId: TARGET_DEVICE_ID,
      wakeTicket,
      timestampMs: now,
      nonceHex: NONCE_HEX,
      alg: "ML-DSA-87",
      callerPubKeyB64: encodeStandardBase64(spki),
      callerProofHex: bytesToHex(sig),
      e2eeDoorbellB64: "AQIDBAUGBwg=",
    });
    assert.ok(payloadJson.length > 8 * 1024);

    const res = await worker.fetch(
      new Request("https://localhost/v1/wake", {
        method: "POST",
        headers: {
          Authorization: "Bearer test-bearer-token",
          "Content-Type": "application/json",
        },
        body: payloadJson,
      }),
      env,
    );
    assert.equal(res.status, 200);
    assert.equal(dispatched, true);
  });

  it("binds callerAuthAlg in POST /v1/ticket/issue and blocks HMAC downgrade on ES256 tickets", async () => {
    const kp = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const spki = new Uint8Array((await crypto.subtle.exportKey("spki", kp.publicKey)) as ArrayBuffer);
    const callerHash = await sha256Hex(spki);

    const env = {
      K_GW_HEX,
      EDGE_ISSUE_TOKEN: "test-bearer-token",
      WAKE_GATE_DO: {} as Env["WAKE_GATE_DO"],
      SIGNAL_BOX_DO: {} as Env["SIGNAL_BOX_DO"],
    } as Env;

    const badAlgRes = await worker.fetch(
      new Request("https://localhost/v1/ticket/issue", {
        method: "POST",
        headers: {
          Authorization: "Bearer test-bearer-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          fcmToken: "fcm-token-es256",
          targetDeviceId: TARGET_DEVICE_ID,
          callerAuthPubHash: callerHash,
          callerAuthAlg: "RS256",
        }),
      }),
      env,
    );
    assert.equal(badAlgRes.status, 400);

    const issueRes = await worker.fetch(
      new Request("https://localhost/v1/ticket/issue", {
        method: "POST",
        headers: {
          Authorization: "Bearer test-bearer-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          fcmToken: "fcm-token-es256",
          targetDeviceId: TARGET_DEVICE_ID,
          callerAuthPubHash: callerHash,
          callerAuthAlg: "ES256",
        }),
      }),
      env,
    );
    assert.equal(issueRes.status, 200);
    const { wakeTicket } = (await issueRes.json()) as { wakeTicket: string };

    const now = Date.now();
    const forgedHmac = await computeCallerProofHex(callerHash, TARGET_DEVICE_ID, now, NONCE_HEX);
    const downgradeRes = await worker.fetch(
      new Request("https://localhost/v1/wake", {
        method: "POST",
        headers: {
          Authorization: "Bearer test-bearer-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          targetDeviceId: TARGET_DEVICE_ID,
          wakeTicket,
          timestampMs: now,
          nonceHex: NONCE_HEX,
          callerProofHex: forgedHmac,
          e2eeDoorbellB64: "AQIDBAUGBwg=",
        }),
      }),
      env,
    );
    assert.equal(downgradeRes.status, 403);
  });
});
