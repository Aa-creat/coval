import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker, { DeviceRegistryDO, type Env } from "./index.ts";
import {
  ENROLL_TRANSCRIPT_PREFIX,
  JwksCache,
  sha256Hex,
  type FetchLike,
  type PqcPopVerifier,
} from "./access-jwt.ts";
import { buildEdgeRequestCanonicalString } from "./device-registry.ts";
import type { DeviceRegistryStateLike } from "./device-registry-do.ts";
import {
  buildDeviceRotateTranscript,
  executeDeviceRotation,
  parseRotateDevicePayload,
} from "./device-rotation.ts";

const TEAM_DOMAIN = ["coval-rotate", "cloudflareaccess", "com"].join(".");
const AUDIENCE = "test-aud-rotate";
const PROTO = "https";
const ORIGIN = `${PROTO}://localhost`;

function toB64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function toB64Url(bytes: Uint8Array): string {
  return toB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

const createMemoryDoNamespace = (doInst: DeviceRegistryDO): DurableObjectNamespace<DeviceRegistryDO> => ({
  idFromName: (name: string) => ({ toString: () => name }) as DurableObjectId,
  get: () => ({ fetch: (req: Request) => doInst.fetch(req) }) as unknown as DurableObjectStub,
}) as unknown as DurableObjectNamespace<DeviceRegistryDO>;

const createStubDoNamespace = <T extends Rpc.DurableObjectBranded>(): DurableObjectNamespace<T> => ({
  idFromName: (name: string) => ({ toString: () => name }) as DurableObjectId,
  get: () => ({ fetch: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }) }) as unknown as DurableObjectStub,
}) as unknown as DurableObjectNamespace<T>;

async function createAccessIssuer(nowMs: number) {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const kid = "rotate-kid-1";
  const fetcher: FetchLike = async () => ({
    ok: true, status: 200,
    json: async () => ({ keys: [{ ...pubJwk, kid, use: "sig", alg: "ES256" }] }),
  });
  async function issueJwt(sub: string, email: string): Promise<string> {
    const enc = new TextEncoder();
    const header = toB64Url(enc.encode(JSON.stringify({ alg: "ES256", kid })));
    const payload = toB64Url(enc.encode(JSON.stringify({
      iss: `${PROTO}://${TEAM_DOMAIN}`, aud: [AUDIENCE], sub, email,
      iat: Math.floor(nowMs / 1000) - 10, exp: Math.floor(nowMs / 1000) + 300,
    })));
    const sigBuf = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, enc.encode(`${header}.${payload}`));
    return `${header}.${payload}.${toB64Url(new Uint8Array(sigBuf))}`;
  }
  return { fetcher, issueJwt };
}

async function createEs256Device() {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const spkiBytes = new Uint8Array((await crypto.subtle.exportKey("spki", kp.publicKey)) as ArrayBuffer);
  const deviceId = await sha256Hex(spkiBytes);
  const spkiB64 = toB64(spkiBytes);
  const signRaw = async (text: string) => toB64Url(new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, new TextEncoder().encode(text)),
  ));
  const buildEnrollBody = async (nowMs: number, nonceHex: string, label?: string) => ({
    deviceId, alg: "ES256", devicePubKeyB64: spkiB64, timestampMs: nowMs, nonceHex,
    popSignatureB64Url: await signRaw(`${ENROLL_TRANSCRIPT_PREFIX}|${deviceId}|ES256|${nowMs}|${nonceHex}|${deviceId}`),
    ...(label ? { label } : {}),
  });
  const signHeaders = async (method: string, path: string, bodyText: string, nowMs: number, nonceHex: string) => {
    const bodyHash = await sha256Hex(new Uint8Array(new TextEncoder().encode(bodyText)));
    const canonical = buildEdgeRequestCanonicalString(method, path, deviceId, "ES256", nowMs, nonceHex, bodyHash);
    return {
      "X-Coval-Device-Id": deviceId, "X-Coval-Key-Alg": "ES256",
      "X-Coval-Timestamp": String(nowMs), "X-Coval-Nonce": nonceHex,
      "X-Coval-Signature": await signRaw(canonical),
    };
  };
  return { deviceId, spkiB64, signRaw, buildEnrollBody, signHeaders };
}

function createMemoryState(failPut?: () => boolean): DeviceRegistryStateLike {
  const store = new Map<string, unknown>();
  return {
    storage: {
      async get<T>(k: string) {
        const v = store.get(k);
        return v === undefined ? undefined : (structuredClone(v) as T);
      },
      async put(k: string, v: unknown) {
        if (failPut && failPut()) throw new Error("simulated_storage_failure");
        store.set(k, structuredClone(v));
      },
    },
  };
}

describe("POST /v1/devices/rotate — zero-downtime dual-proof device key rotation", () => {
  it("rotates ES256 -> ES256 end-to-end through Worker, revokes old key, and accepts new key PoP immediately", async () => {
    const nowMs = Date.now();
    const issuer = await createAccessIssuer(nowMs);
    const doInst = new DeviceRegistryDO(
      createMemoryState(),
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE },
      { nowMs: () => nowMs, jwksCache: new JwksCache(), fetcher: issuer.fetcher },
    );
    const env: Env = {
      K_GW_HEX: "ab".repeat(32),
      EDGE_ISSUE_TOKEN: "legacy-bearer",
      WAKE_GATE_DO: createStubDoNamespace(),
      SIGNAL_BOX_DO: createStubDoNamespace(),
      DEVICE_REGISTRY_DO: createMemoryDoNamespace(doInst),
    };

    const oldDev = await createEs256Device();
    const newDev = await createEs256Device();
    const jwt = await issuer.issueJwt("user-rotate-1", "alice@example.com");

    // 1. Enroll old device
    const enrollRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Cf-Access-Jwt-Assertion": jwt },
        body: JSON.stringify(await oldDev.buildEnrollBody(nowMs, "11".repeat(16), "Workstation")),
      }),
      env,
    );
    assert.equal(enrollRes.status, 201);

    // 2. Bearer-only call to /v1/devices/rotate MUST be rejected with 401 device_pop_required
    const bearerRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices/rotate`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer legacy-bearer" },
        body: "{}",
      }),
      env,
    );
    assert.equal(bearerRes.status, 401);
    assert.equal(((await bearerRes.json()) as { error: string }).error, "device_pop_required");

    // 3. Rotate oldDev -> newDev with dual-PoP body + oldDev outer PoP headers
    const rotateNonce = "22".repeat(16);
    const transcript = buildDeviceRotateTranscript(oldDev.deviceId, newDev.deviceId, "ES256", nowMs, rotateNonce);
    const rotateBody = JSON.stringify({
      oldDeviceId: oldDev.deviceId,
      newDeviceId: newDev.deviceId,
      newAlg: "ES256",
      newDevicePubKeyB64: newDev.spkiB64,
      timestampMs: nowMs,
      nonceHex: rotateNonce,
      oldPopSignatureB64Url: await oldDev.signRaw(transcript),
      newPopSignatureB64Url: await newDev.signRaw(transcript),
    });
    const rotateHeaders = await oldDev.signHeaders("POST", "/v1/devices/rotate", rotateBody, nowMs, "33".repeat(16));
    const rotateRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices/rotate`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...rotateHeaders },
        body: rotateBody,
      }),
      env,
    );
    assert.equal(rotateRes.status, 200);
    const rotatedJson = (await rotateRes.json()) as {
      ok: boolean; oldDeviceId: string; newDeviceId: string; alg: string; record: { label?: string; subject: string };
    };
    assert.equal(rotatedJson.ok, true);
    assert.equal(rotatedJson.oldDeviceId, oldDev.deviceId);
    assert.equal(rotatedJson.newDeviceId, newDev.deviceId);
    assert.equal(rotatedJson.alg, "ES256");
    assert.equal(rotatedJson.record.label, "Workstation");
    assert.equal(rotatedJson.record.subject, "user-rotate-1");

    // 4. Old key PoP MUST immediately fail with 403 device_revoked
    const oldHealthHeaders = await oldDev.signHeaders("GET", "/health", "", nowMs, "44".repeat(16));
    const oldHealthRes = await worker.fetch(
      new Request(`${ORIGIN}/health`, { method: "GET", headers: oldHealthHeaders }),
      env,
    );
    assert.equal(oldHealthRes.status, 403);
    assert.equal(((await oldHealthRes.json()) as { error: string }).error, "device_revoked");

    // 5. New key PoP MUST immediately succeed without re-enrolling via Cloudflare Access
    const newHealthHeaders = await newDev.signHeaders("GET", "/health", "", nowMs, "55".repeat(16));
    const newHealthRes = await worker.fetch(
      new Request(`${ORIGIN}/health`, { method: "GET", headers: newHealthHeaders }),
      env,
    );
    assert.equal(newHealthRes.status, 200);
  });

  it("supports ES256 -> ML-DSA-65 PQC migration via pluggable pqcVerifier and allows rotation at maxDevicesPerSubject", async () => {
    const nowMs = Date.now();
    const oldDev = await createEs256Device();
    // Realistic ML-DSA-87 sizes (2614B SPKI + 4627B sigs) to also prove >16 KiB Worker body cap (32 KiB)
    const pqcSpki = new Uint8Array(2614).fill(0x87);
    const pqcDeviceId = await sha256Hex(pqcSpki);
    const pqcSpkiB64 = toB64(pqcSpki);
    const pqcSigBytes = new Uint8Array(4627).fill(0x65);

    const pqcVerifier: PqcPopVerifier = (alg, spki, _transcript, sig) =>
      (alg === "ML-DSA-65" || alg === "ML-DSA-87") &&
      spki.byteLength === pqcSpki.byteLength &&
      sig.byteLength === pqcSigBytes.byteLength &&
      sig[4] === 0x65;

    const issuer = await createAccessIssuer(nowMs);
    const doInst = new DeviceRegistryDO(
      createMemoryState(),
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE },
      {
        nowMs: () => nowMs,
        jwksCache: new JwksCache(),
        fetcher: issuer.fetcher,
        pqcVerifier,
        storeOptions: { maxDevicesPerSubject: 1 },
      },
    );

    const jwt = await issuer.issueJwt("user-pqc", "pqc@example.com");
    const enrollRes = await doInst.fetch(
      new Request(`${ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Cf-Access-Jwt-Assertion": jwt },
        body: JSON.stringify(await oldDev.buildEnrollBody(nowMs, "66".repeat(16), "Phone")),
      }),
    );
    assert.equal(enrollRes.status, 201);

    const nonce = "77".repeat(16);
    const transcript = buildDeviceRotateTranscript(
      oldDev.deviceId,
      pqcDeviceId,
      "ML-DSA-65",
      nowMs,
      nonce,
    );
    const env: Env = {
      WAKE_GATE_DO: createStubDoNamespace(),
      SIGNAL_BOX_DO: createStubDoNamespace(),
      DEVICE_REGISTRY_DO: createMemoryDoNamespace(doInst),
    };
    const body1 = JSON.stringify({
      oldDeviceId: oldDev.deviceId, newDeviceId: pqcDeviceId, newAlg: "ML-DSA-65",
      newDevicePubKeyB64: pqcSpkiB64, timestampMs: nowMs, nonceHex: nonce,
      oldPopSignatureB64Url: await oldDev.signRaw(transcript), newPopSignatureB64Url: toB64Url(pqcSigBytes),
      label: "Phone-PQC", reason: "pqc_migration",
    });
    const hdr1 = await oldDev.signHeaders("POST", "/v1/devices/rotate", body1, nowMs, "78".repeat(16));
    const rotateRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices/rotate`, {
        method: "POST", headers: { "Content-Type": "application/json", ...hdr1 }, body: body1,
      }),
      env,
    );
    assert.equal(rotateRes.status, 200);
    const body = (await rotateRes.json()) as { ok: boolean; newDeviceId: string; alg: string; record: { label?: string } };
    assert.equal(body.ok, true);
    assert.equal(body.newDeviceId, pqcDeviceId);
    assert.equal(body.alg, "ML-DSA-65");
    assert.equal(body.record.label, "Phone-PQC");
    const pqcSpki2 = new Uint8Array(2614).fill(0x88);
    const pqcId2 = await sha256Hex(pqcSpki2);
    const body2 = JSON.stringify({
      oldDeviceId: pqcDeviceId, newDeviceId: pqcId2, newAlg: "ML-DSA-87",
      newDevicePubKeyB64: toB64(pqcSpki2), timestampMs: nowMs, nonceHex: "79".repeat(16),
      oldPopSignatureB64Url: toB64Url(pqcSigBytes), newPopSignatureB64Url: toB64Url(pqcSigBytes),
      label: "Workstation-ML-DSA-87-Primary-Device-Rotation-Production-01",
      reason: "scheduled_ml_dsa_87_post_quantum_identity_key_rotation_with_dual_proof_attestation_and_full_audit_trail_record_2027",
    }, null, 2);
    assert.ok(new TextEncoder().encode(body2).byteLength > 16 * 1024, "ML-DSA-87 rotation body exceeds 16 KiB");
    const rotate87 = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices/rotate`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Coval-Device-Id": pqcDeviceId, "X-Coval-Key-Alg": "ML-DSA-65",
          "X-Coval-Timestamp": String(nowMs), "X-Coval-Nonce": "7a".repeat(16),
          "X-Coval-Signature": toB64Url(pqcSigBytes),
        },
        body: body2,
      }),
      env,
    );
    assert.equal(rotate87.status, 200);
  });

  it("rejects tampered new PoP, mismatched oldDeviceId binding, duplicate newDeviceId, and rolls back on storage failure", async () => {
    const nowMs = Date.now();
    const oldDev = await createEs256Device();
    const newDev = await createEs256Device();
    const snapshot = [
      {
        deviceId: oldDev.deviceId,
        alg: "ES256",
        spkiBase64: oldDev.spkiB64,
        subject: "user-1",
        enrolledAtMs: nowMs - 10_000,
        label: "Desktop",
      },
    ];
    const nonce = "88".repeat(16);
    const transcript = buildDeviceRotateTranscript(
      oldDev.deviceId,
      newDev.deviceId,
      "ES256",
      nowMs,
      nonce,
    );
    const validPayload = {
      oldDeviceId: oldDev.deviceId,
      newDeviceId: newDev.deviceId,
      newAlg: "ES256",
      newDevicePubKeyB64: newDev.spkiB64,
      timestampMs: nowMs,
      nonceHex: nonce,
      oldPopSignatureB64Url: await oldDev.signRaw(transcript),
      newPopSignatureB64Url: await newDev.signRaw(transcript),
    };

    // Wrong new key signature -> 403
    const badNewPop = await executeDeviceRotation(
      snapshot,
      oldDev.deviceId,
      "user-1",
      { ...validPayload, newPopSignatureB64Url: await oldDev.signRaw(transcript) },
      { nowMs },
    );
    assert.equal(badNewPop.ok, false);
    assert.equal(badNewPop.status, 403);
    assert.equal(badNewPop.error, "new_pop_verification_failed");

    // Authenticated device mismatch -> 403
    const wrongBinding = await executeDeviceRotation(
      snapshot,
      newDev.deviceId,
      "user-1",
      validPayload,
      { nowMs },
    );
    assert.equal(wrongBinding.ok, false);
    assert.equal(wrongBinding.status, 403);
    assert.equal(wrongBinding.error, "device_id_binding_mismatch");

    // Duplicate newDeviceId already in snapshot -> 409
    const dupSnapshot = [
      ...snapshot,
      {
        deviceId: newDev.deviceId,
        alg: "ES256",
        spkiBase64: newDev.spkiB64,
        subject: "user-1",
        enrolledAtMs: nowMs - 5_000,
        revokedAtMs: nowMs - 1_000,
      },
    ];
    const dupRes = await executeDeviceRotation(
      dupSnapshot,
      oldDev.deviceId,
      "user-1",
      validPayload,
      { nowMs },
    );
    assert.equal(dupRes.ok, false);
    assert.equal(dupRes.status, 409);
    assert.equal(dupRes.error, "new_device_id_exists");

    // Control characters in label rejected by parser -> 400
    const badLabel = parseRotateDevicePayload({ ...validPayload, label: "bad\nlabel" });
    assert.equal(badLabel.ok, false);
    assert.equal(badLabel.status, 400);

    // Storage put failure rolls back in-memory state cleanly
    let shouldFailPut = false;
    const issuer = await createAccessIssuer(nowMs);
    const doInst = new DeviceRegistryDO(
      createMemoryState(() => shouldFailPut),
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE },
      { nowMs: () => nowMs, jwksCache: new JwksCache(), fetcher: issuer.fetcher },
    );
    const jwt = await issuer.issueJwt("user-rollback", "rb@example.com");
    const enrollRes = await doInst.fetch(
      new Request(`${ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Cf-Access-Jwt-Assertion": jwt },
        body: JSON.stringify(await oldDev.buildEnrollBody(nowMs, "99".repeat(16))),
      }),
    );
    assert.equal(enrollRes.status, 201);

    shouldFailPut = true;
    const failRotate = await doInst.fetch(
      new Request(`${ORIGIN}/internal/devices/rotate`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Coval-Subject": "user-rollback",
          "X-Coval-Device-Id": oldDev.deviceId,
        },
        body: JSON.stringify(validPayload),
      }),
    );
    assert.equal(failRotate.status, 500);
    assert.equal(((await failRotate.json()) as { error: string }).error, "storage_persist_failed");

    // Old device must still be active in memory after rollback
    const listRes = await doInst.fetch(
      new Request(`${ORIGIN}/v1/devices`, {
        method: "GET",
        headers: { "Cf-Access-Jwt-Assertion": jwt },
      }),
    );
    assert.equal(listRes.status, 200);
    const listed = (await listRes.json()) as {
      devices: Array<{ deviceId: string; revokedAtMs?: number }>;
    };
    assert.equal(listed.devices.length, 1);
    assert.equal(listed.devices[0].deviceId, oldDev.deviceId);
    assert.equal(listed.devices[0].revokedAtMs, undefined);
  });
});
