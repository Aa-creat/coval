import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import worker, { DeviceRegistryDO, type Env } from "./index.ts";
import {
  ENROLL_TRANSCRIPT_PREFIX,
  JwksCache,
  sha256Hex,
  type FetchLike,
} from "./access-jwt.ts";
import { buildEdgeRequestCanonicalString } from "./device-registry.ts";
import type { DeviceRegistryStateLike } from "./device-registry-do.ts";
import { buildDeviceRotateTranscript } from "./device-rotation.ts";
import {
  encodeMlDsaSpkiDer,
  extractMlDsaPublicKeyFromSpki,
  isSupportedMlDsaAlgorithm,
  verifyMlDsaSpkiSignature,
  type MlDsaAlgorithm,
} from "./pqc-ml-dsa.ts";

const TEAM_DOMAIN = ["coval-pqc", "cloudflareaccess", "com"].join(".");
const AUDIENCE = "test-aud-pqc-mldsa";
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

function createMemoryState(): DeviceRegistryStateLike {
  const store = new Map<string, unknown>();
  return {
    storage: {
      async get<T>(k: string) {
        const v = store.get(k);
        return v === undefined ? undefined : (structuredClone(v) as T);
      },
      async put(k: string, v: unknown) {
        store.set(k, structuredClone(v));
      },
    },
  };
}

const createMemoryDoNamespace = (
  doInst: DeviceRegistryDO,
): DurableObjectNamespace<DeviceRegistryDO> =>
  ({
    idFromName: (name: string) => ({ toString: () => name }) as DurableObjectId,
    get: () => ({ fetch: (req: Request) => doInst.fetch(req) }) as unknown as DurableObjectStub,
  }) as unknown as DurableObjectNamespace<DeviceRegistryDO>;

const createStubDoNamespace = <T extends Rpc.DurableObjectBranded>(): DurableObjectNamespace<T> =>
  ({
    idFromName: (name: string) => ({ toString: () => name }) as DurableObjectId,
    get: () =>
      ({
        fetch: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
      }) as unknown as DurableObjectStub,
  }) as unknown as DurableObjectNamespace<T>;

async function createAccessIssuer(nowMs: number) {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const kid = "pqc-access-kid-1";
  const fetcher: FetchLike = async () => ({
    ok: true,
    status: 200,
    json: async () => ({ keys: [{ ...pubJwk, kid, use: "sig", alg: "ES256" }] }),
  });
  async function issueJwt(sub: string, email: string): Promise<string> {
    const enc = new TextEncoder();
    const header = toB64Url(enc.encode(JSON.stringify({ alg: "ES256", kid })));
    const payload = toB64Url(
      enc.encode(
        JSON.stringify({
          iss: `${PROTO}://${TEAM_DOMAIN}`,
          aud: [AUDIENCE],
          sub,
          email,
          iat: Math.floor(nowMs / 1000) - 10,
          exp: Math.floor(nowMs / 1000) + 300,
        }),
      ),
    );
    const sigBuf = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      kp.privateKey,
      enc.encode(`${header}.${payload}`),
    );
    return `${header}.${payload}.${toB64Url(new Uint8Array(sigBuf))}`;
  }
  return { fetcher, issueJwt };
}

async function createMlDsaDevice(alg: MlDsaAlgorithm) {
  const impl = alg === "ML-DSA-65" ? ml_dsa65 : ml_dsa87;
  const { publicKey, secretKey } = impl.keygen();
  const spkiBytes = encodeMlDsaSpkiDer(alg, publicKey);
  const deviceId = await sha256Hex(spkiBytes);
  const spkiB64 = toB64(spkiBytes);
  const signRaw = (text: string): string =>
    toB64Url(impl.sign(new TextEncoder().encode(text), secretKey));
  const buildEnrollBody = (nowMs: number, nonceHex: string, label?: string) => ({
    deviceId,
    alg,
    devicePubKeyB64: spkiB64,
    timestampMs: nowMs,
    nonceHex,
    popSignatureB64Url: signRaw(
      `${ENROLL_TRANSCRIPT_PREFIX}|${deviceId}|${alg}|${nowMs}|${nonceHex}|${deviceId}`,
    ),
    ...(label ? { label } : {}),
  });
  const signHeaders = async (
    method: string,
    path: string,
    bodyText: string,
    nowMs: number,
    nonceHex: string,
  ) => {
    const bodyHash = await sha256Hex(new TextEncoder().encode(bodyText));
    const canonical = buildEdgeRequestCanonicalString(
      method,
      path,
      deviceId,
      alg,
      nowMs,
      nonceHex,
      bodyHash,
    );
    return {
      "X-Coval-Device-Id": deviceId,
      "X-Coval-Key-Alg": alg,
      "X-Coval-Timestamp": String(nowMs),
      "X-Coval-Nonce": nonceHex,
      "X-Coval-Signature": signRaw(canonical),
    };
  };
  return { alg, deviceId, spkiBytes, spkiB64, publicKey, secretKey, signRaw, buildEnrollBody, signHeaders };
}

describe("FIPS 204 ML-DSA-65 / ML-DSA-87 RFC 9881 SPKI verifier (#133)", () => {
  it("encodes, parses, and verifies real ML-DSA-65 and ML-DSA-87 signatures", () => {
    assert.equal(isSupportedMlDsaAlgorithm("ML-DSA-65"), true);
    assert.equal(isSupportedMlDsaAlgorithm("ML-DSA-87"), true);
    assert.equal(isSupportedMlDsaAlgorithm("ES256"), false);
    assert.equal(isSupportedMlDsaAlgorithm("ML-DSA-44"), false);

    const msg = new TextEncoder().encode("coval-pqc-fips204-test-message");

    for (const [alg, impl, expectedSpkiLen, expectedSigLen] of [
      ["ML-DSA-65", ml_dsa65, 1974, 3309],
      ["ML-DSA-87", ml_dsa87, 2614, 4627],
    ] as const) {
      const { publicKey, secretKey } = impl.keygen();
      const spki = encodeMlDsaSpkiDer(alg, publicKey);
      assert.equal(spki.byteLength, expectedSpkiLen);

      const extracted = extractMlDsaPublicKeyFromSpki(alg, spki);
      assert.ok(extracted);
      assert.deepEqual(extracted, publicKey);

      const sig = impl.sign(msg, secretKey);
      assert.equal(sig.byteLength, expectedSigLen);
      assert.equal(verifyMlDsaSpkiSignature(alg, spki, msg, sig), true);

      // Tampered message
      const badMsg = new Uint8Array(msg);
      badMsg[0] ^= 0x01;
      assert.equal(verifyMlDsaSpkiSignature(alg, spki, badMsg, sig), false);

      // Tampered signature
      const badSig = new Uint8Array(sig);
      badSig[0] ^= 0x80;
      assert.equal(verifyMlDsaSpkiSignature(alg, spki, msg, badSig), false);

      // Truncated signature
      assert.equal(verifyMlDsaSpkiSignature(alg, spki, msg, sig.subarray(0, sig.byteLength - 1)), false);
    }
  });

  it("rejects cross-parameter-set SPKI, malformed DER headers, trailing bytes, and invalid lengths", () => {
    const k65 = ml_dsa65.keygen();
    const k87 = ml_dsa87.keygen();
    const spki65 = encodeMlDsaSpkiDer("ML-DSA-65", k65.publicKey);
    const spki87 = encodeMlDsaSpkiDer("ML-DSA-87", k87.publicKey);
    const msg = new TextEncoder().encode("cross-alg-check");
    const sig65 = ml_dsa65.sign(msg, k65.secretKey);
    const sig87 = ml_dsa87.sign(msg, k87.secretKey);

    // Cross-parameter-set rejection
    assert.equal(extractMlDsaPublicKeyFromSpki("ML-DSA-87", spki65), null);
    assert.equal(extractMlDsaPublicKeyFromSpki("ML-DSA-65", spki87), null);
    assert.equal(verifyMlDsaSpkiSignature("ML-DSA-87", spki65, msg, sig87), false);
    assert.equal(verifyMlDsaSpkiSignature("ML-DSA-65", spki87, msg, sig65), false);
    assert.equal(verifyMlDsaSpkiSignature("ES256", spki65, msg, sig65), false);

    // Non-zero BIT STRING unused bits byte (index 21)
    const badUnusedBits = new Uint8Array(spki65);
    badUnusedBits[21] = 0x01;
    assert.equal(extractMlDsaPublicKeyFromSpki("ML-DSA-65", badUnusedBits), null);
    assert.equal(verifyMlDsaSpkiSignature("ML-DSA-65", badUnusedBits, msg, sig65), false);

    // Trailing byte
    const withTrailing = new Uint8Array(spki65.byteLength + 1);
    withTrailing.set(spki65, 0);
    assert.equal(extractMlDsaPublicKeyFromSpki("ML-DSA-65", withTrailing), null);

    // Invalid raw public key length throws in encoder
    assert.throws(() => encodeMlDsaSpkiDer("ML-DSA-65", new Uint8Array(32)), /Invalid ML-DSA-65/);
    assert.throws(() => encodeMlDsaSpkiDer("ML-DSA-87", new Uint8Array(1952)), /Invalid ML-DSA-87/);
  });

  it("runs real ML-DSA-65 enroll -> PoP verify -> ML-DSA-87 rotation through Worker + DeviceRegistryDO with default production verifier", async () => {
    const nowMs = Date.now();
    const issuer = await createAccessIssuer(nowMs);
    // Intentionally omit options.pqcVerifier to exercise the real production default verifier.
    const doInst = new DeviceRegistryDO(
      createMemoryState(),
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE },
      { nowMs: () => nowMs, jwksCache: new JwksCache(), fetcher: issuer.fetcher },
    );
    const env: Env = {
      K_GW_HEX: "cd".repeat(32),
      EDGE_ISSUE_TOKEN: "legacy-bearer",
      WAKE_GATE_DO: createStubDoNamespace(),
      SIGNAL_BOX_DO: createStubDoNamespace(),
      DEVICE_REGISTRY_DO: createMemoryDoNamespace(doInst),
    };

    const jwt = await issuer.issueJwt("pqc-sub-1", "pqc@example.com");
    const dev65 = await createMlDsaDevice("ML-DSA-65");
    const dev87 = await createMlDsaDevice("ML-DSA-87");

    // 1. Enroll real ML-DSA-65 device via /v1/enroll
    const enrollRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Cf-Access-Jwt-Assertion": jwt },
        body: JSON.stringify(dev65.buildEnrollBody(nowMs, "11".repeat(16), "PQC Laptop")),
      }),
      env,
    );
    assert.equal(enrollRes.status, 201);

    // 2. Authenticate /health via real ML-DSA-65 coval-edge-req-v1 PoP
    const healthHeaders65 = await dev65.signHeaders("GET", "/health", "", nowMs, "22".repeat(16));
    const healthRes = await worker.fetch(
      new Request(`${ORIGIN}/health`, { method: "GET", headers: healthHeaders65 }),
      env,
    );
    assert.equal(healthRes.status, 200);

    // 3. Reject tampered ML-DSA-65 PoP signature
    const badHeaders65 = {
      ...healthHeaders65,
      "X-Coval-Nonce": "23".repeat(16),
      "X-Coval-Signature": "A".repeat(4412),
    };
    const badRes = await worker.fetch(
      new Request(`${ORIGIN}/health`, { method: "GET", headers: badHeaders65 }),
      env,
    );
    assert.equal(badRes.status, 401);

    // 4. Zero-downtime rotation ML-DSA-65 -> ML-DSA-87 using real Dual-PoP
    const rotateNonce = "33".repeat(16);
    const rotateTranscript = buildDeviceRotateTranscript(
      dev65.deviceId,
      dev87.deviceId,
      "ML-DSA-87",
      nowMs,
      rotateNonce,
    );
    const rotateBody = JSON.stringify({
      oldDeviceId: dev65.deviceId,
      newDeviceId: dev87.deviceId,
      newAlg: "ML-DSA-87",
      newDevicePubKeyB64: dev87.spkiB64,
      timestampMs: nowMs,
      nonceHex: rotateNonce,
      oldPopSignatureB64Url: dev65.signRaw(rotateTranscript),
      newPopSignatureB64Url: dev87.signRaw(rotateTranscript),
    });
    const rotateHeaders = await dev65.signHeaders(
      "POST",
      "/v1/devices/rotate",
      rotateBody,
      nowMs,
      "44".repeat(16),
    );
    const rotateRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices/rotate`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...rotateHeaders },
        body: rotateBody,
      }),
      env,
    );
    assert.equal(rotateRes.status, 200);

    // 5. Old ML-DSA-65 key is immediately revoked; new ML-DSA-87 key works immediately
    const oldAfterRotate = await worker.fetch(
      new Request(`${ORIGIN}/health`, {
        method: "GET",
        headers: await dev65.signHeaders("GET", "/health", "", nowMs, "55".repeat(16)),
      }),
      env,
    );
    assert.equal(oldAfterRotate.status, 403);
    assert.equal(((await oldAfterRotate.json()) as { error: string }).error, "device_revoked");

    const newAfterRotate = await worker.fetch(
      new Request(`${ORIGIN}/health`, {
        method: "GET",
        headers: await dev87.signHeaders("GET", "/health", "", nowMs, "66".repeat(16)),
      }),
      env,
    );
    assert.equal(newAfterRotate.status, 200);
  });

  it("returns 501 pqc_verifier_unavailable when DeviceRegistryDO explicitly opts out via pqcVerifier: null", async () => {
    const nowMs = Date.now();
    const issuer = await createAccessIssuer(nowMs);
    const doInst = new DeviceRegistryDO(
      createMemoryState(),
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE },
      { nowMs: () => nowMs, jwksCache: new JwksCache(), fetcher: issuer.fetcher, pqcVerifier: null },
    );
    const jwt = await issuer.issueJwt("pqc-sub-2", "pqc2@example.com");
    const dev65 = await createMlDsaDevice("ML-DSA-65");
    const res = await doInst.fetch(
      new Request(`${ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Cf-Access-Jwt-Assertion": jwt },
        body: JSON.stringify(dev65.buildEnrollBody(nowMs, "77".repeat(16))),
      }),
    );
    assert.equal(res.status, 501);
    assert.equal(((await res.json()) as { error: string }).error, "pqc_verifier_unavailable");
  });
});
