import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { sha256Hex } from "./access-jwt.ts";
import {
  buildEdgeRequestCanonicalString,
  DeviceRegistryStore,
  type EnrolledDeviceRecord,
  isValidEdgePath,
} from "./device-registry.ts";

function toBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function generateEs256Device() {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const spkiBuf = (await crypto.subtle.exportKey("spki", kp.publicKey)) as ArrayBuffer;
  const spkiBytes = new Uint8Array(spkiBuf);
  const deviceId = await sha256Hex(spkiBytes);
  return {
    privateKey: kp.privateKey,
    spkiBytes,
    spkiBase64: toBase64(spkiBytes),
    deviceId,
  };
}

async function signEs256Request(
  privateKey: CryptoKey,
  deviceId: string,
  method: string,
  path: string,
  body: Uint8Array<ArrayBuffer>,
  timestampMs: number,
  nonceHex: string,
) {
  const bodyHashHex = await sha256Hex(body);
  const canonical = buildEdgeRequestCanonicalString(
    method,
    path,
    deviceId,
    "ES256",
    timestampMs,
    nonceHex,
    bodyHashHex,
  );
  const sigBuf = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    new TextEncoder().encode(canonical),
  );
  return {
    method,
    path,
    body,
    deviceId,
    alg: "ES256",
    timestampMs,
    nonceHex,
    signatureB64Url: toBase64Url(new Uint8Array(sigBuf)),
  };
}

describe("DeviceRegistryStore & coval-edge-req-v1 PoP verifier", () => {
  it("enrolls an ES256 device and verifies signed requests with nonce replay protection", async () => {
    const store = new DeviceRegistryStore();
    const dev = await generateEs256Device();
    const nowMs = 1_767_000_000_000;

    const enrolled = await store.enrollDevice({
      deviceId: dev.deviceId,
      alg: "ES256",
      spkiBase64: dev.spkiBase64,
      subject: "user@example.com",
      enrolledAtMs: nowMs,
      label: "ThinkPad-X1",
    });
    assert.equal(enrolled.ok, true);
    assert.equal(enrolled.status, 201);

    const body = new TextEncoder().encode('{"target":"abc"}') as Uint8Array<ArrayBuffer>;
    const req = await signEs256Request(
      dev.privateKey,
      dev.deviceId,
      "POST",
      "/v1/wake",
      body,
      nowMs,
      "0123456789abcdef0123456789abcdef",
    );

    const badSig = await store.verifyRequest(
      { ...req, signatureB64Url: toBase64Url(new Uint8Array(64)) },
      { nowMs },
    );
    assert.equal(badSig.ok, false);
    assert.equal(badSig.status, 401);
    assert.equal(badSig.error, "invalid_signature");

    // Fractional timestamps must be rejected as non-safe-integer.
    const fracTs = await store.verifyRequest(
      { ...req, timestampMs: nowMs + 0.5 },
      { nowMs },
    );
    assert.equal(fracTs.ok, false);
    assert.equal(fracTs.status, 409);
    assert.equal(fracTs.error, "timestamp_out_of_window");

    // Concurrent identical valid requests must not both succeed (TOCTOU guard).
    const [c1, c2] = await Promise.all([
      store.verifyRequest(req, { nowMs: nowMs + 2_000 }),
      store.verifyRequest(req, { nowMs: nowMs + 2_000 }),
    ]);
    const statuses = [c1.status, c2.status].sort((a, b) => a - b);
    assert.deepEqual(statuses, [200, 409]);

    const replay = await store.verifyRequest(req, { nowMs: nowMs + 3_000 });
    assert.equal(replay.ok, false);
    assert.equal(replay.status, 409);
    assert.equal(replay.error, "nonce_replayed");
  });

  it("enforces per-device revocation, subject isolation, and device quota", async () => {
    const store = new DeviceRegistryStore({ maxDevicesPerSubject: 1 });
    const dev1 = await generateEs256Device();
    const dev2 = await generateEs256Device();
    const nowMs = 1_767_000_000_000;

    assert.equal(
      (await store.enrollDevice({
        deviceId: dev1.deviceId,
        alg: "ES256",
        spkiBase64: dev1.spkiBase64,
        subject: "alice@example.com",
        enrolledAtMs: nowMs,
      })).status,
      201,
    );

    assert.equal(
      (await store.enrollDevice({
        deviceId: dev1.deviceId,
        alg: "ES256",
        spkiBase64: dev1.spkiBase64,
        subject: "mallory@example.com",
        enrolledAtMs: nowMs,
      })).status,
      409,
    );

    assert.equal(
      (await store.enrollDevice({
        deviceId: dev2.deviceId,
        alg: "ES256",
        spkiBase64: dev2.spkiBase64,
        subject: "alice@example.com",
        enrolledAtMs: nowMs,
      })).status,
      429,
    );

    assert.equal(store.revokeDevice(dev1.deviceId, "mallory@example.com", nowMs + 1000).status, 403);
    assert.equal(store.revokeDevice(dev1.deviceId, "alice@example.com", nowMs + 1000, "lost").status, 200);

    const req = await signEs256Request(
      dev1.privateKey,
      dev1.deviceId,
      "GET",
      "/v1/turn-credentials",
      new Uint8Array(0),
      nowMs + 2000,
      "abcdef0123456789abcdef0123456789",
    );
    const revokedRes = await store.verifyRequest(req, { nowMs: nowMs + 2000 });
    assert.equal(revokedRes.status, 403);
    assert.equal(revokedRes.error, "device_revoked");

    assert.equal(
      (await store.enrollDevice({
        deviceId: dev1.deviceId,
        alg: "ES256",
        spkiBase64: dev1.spkiBase64,
        subject: "alice@example.com",
        enrolledAtMs: nowMs + 3000,
      })).error,
      "device_revoked",
    );
  });

  it("rejects percent-encoded path traversal, clock skew 409, and non-canonical Base64Url", async () => {
    assert.equal(isValidEdgePath("/v1/wake"), true);
    for (const bad of ["/v1/../wake", "/v1/%2e%2e/wake", "/v1/%2Fwake", "/v1/%5cwake", "/v1/wake%2", "/v1/wake?a=1", "v1/wake"]) {
      assert.equal(isValidEdgePath(bad), false, `expected invalid path: ${bad}`);
    }

    const store = new DeviceRegistryStore();
    const dev = await generateEs256Device();
    const nowMs = 1_767_000_000_000;
    await store.enrollDevice({
      deviceId: dev.deviceId,
      alg: "ES256",
      spkiBase64: dev.spkiBase64,
      subject: "alice@example.com",
      enrolledAtMs: nowMs,
    });

    const req = await signEs256Request(
      dev.privateKey,
      dev.deviceId,
      "POST",
      "/v1/wake",
      new Uint8Array(0),
      nowMs,
      "0123456789abcdef0123456789abcdef",
    );
    assert.equal((await store.verifyRequest(req, { nowMs: nowMs + 400_000 })).status, 409);
    assert.equal((await store.verifyRequest({ ...req, signatureB64Url: "AB" }, { nowMs })).error, "invalid_signature_encoding");
  });

  it("validates importSnapshot atomically, enforces quota, strips extra fields, and prevents revocation resurrection", async () => {
    const store = new DeviceRegistryStore({ maxDevicesPerSubject: 1 });
    const dev1 = await generateEs256Device();
    const dev2 = await generateEs256Device();
    const dev3 = await generateEs256Device();
    const nowMs = 1_767_000_000_000;

    await store.enrollDevice({
      deviceId: dev1.deviceId,
      alg: "ES256",
      spkiBase64: dev1.spkiBase64,
      subject: "alice@example.com",
      enrolledAtMs: nowMs,
    });

    // Non-array throws without wiping existing devices.
    assert.throws(
      () => store.importSnapshot(null as unknown as EnrolledDeviceRecord[]),
      TypeError,
    );
    assert.ok(store.getDevice(dev1.deviceId));

    const polluted = {
      deviceId: dev1.deviceId,
      alg: "ES256",
      spkiBase64: dev1.spkiBase64,
      subject: "alice@example.com",
      enrolledAtMs: nowMs,
      revokedAtMs: nowMs + 100,
      revokeReason: "stolen",
      extraProp: "should-be-stripped",
    } as unknown as EnrolledDeviceRecord;

    const resurrectAttempt: EnrolledDeviceRecord = {
      deviceId: dev1.deviceId,
      alg: "ES256",
      spkiBase64: dev1.spkiBase64,
      subject: "alice@example.com",
      enrolledAtMs: nowMs,
    };

    const validActive: EnrolledDeviceRecord = {
      deviceId: dev2.deviceId,
      alg: "ES256",
      spkiBase64: dev2.spkiBase64,
      subject: "alice@example.com",
      enrolledAtMs: nowMs,
    };

    const overQuotaActive: EnrolledDeviceRecord = {
      deviceId: dev3.deviceId,
      alg: "ES256",
      spkiBase64: dev3.spkiBase64,
      subject: "alice@example.com",
      enrolledAtMs: nowMs,
    };

    store.importSnapshot([
      null as unknown as EnrolledDeviceRecord,
      polluted,
      resurrectAttempt,
      validActive,
      overQuotaActive,
    ]);

    const imported1 = store.getDevice(dev1.deviceId);
    assert.ok(imported1);
    assert.equal(imported1.revokedAtMs, nowMs + 100);
    assert.equal("extraProp" in imported1, false);
    assert.ok(store.getDevice(dev2.deviceId));
    assert.equal(store.getDevice(dev3.deviceId), undefined);
  });

  it("dispatches variable-length ML-DSA-65 signatures to pqcVerifier and supports snapshot restore", async () => {
    const store = new DeviceRegistryStore();
    const pqcSpki = new Uint8Array(1952).fill(7);
    const deviceId = await sha256Hex(pqcSpki);
    const nowMs = 1_767_000_000_000;

    await store.enrollDevice({
      deviceId,
      alg: "ML-DSA-65",
      spkiBase64: toBase64(pqcSpki),
      subject: "pqc@example.com",
      enrolledAtMs: nowMs,
    });

    const restored = new DeviceRegistryStore();
    restored.importSnapshot(store.exportSnapshot());

    const req = {
      method: "POST",
      path: "/v1/signal/room1",
      body: new Uint8Array(0),
      deviceId,
      alg: "ML-DSA-65",
      timestampMs: nowMs,
      nonceHex: "fedcba9876543210fedcba9876543210",
      signatureB64Url: toBase64Url(new Uint8Array(3309).fill(3)),
    };

    const noHook = await restored.verifyRequest(req, { nowMs });
    assert.equal(noHook.status, 501);
    assert.equal(noHook.error, "pqc_verifier_unavailable");

    const ok = await restored.verifyRequest(req, {
      nowMs,
      pqcVerifier: (alg, spki, _msg, sig) => alg === "ML-DSA-65" && spki.byteLength === 1952 && sig.byteLength === 3309,
    });
    assert.equal(ok.ok, true);
    assert.equal(ok.alg, "ML-DSA-65");
  });
});
