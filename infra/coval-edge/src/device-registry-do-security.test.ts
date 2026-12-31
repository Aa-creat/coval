import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { ENROLL_TRANSCRIPT_PREFIX, JwksCache, sha256Hex, type FetchLike } from "./access-jwt.ts";
import { buildEdgeRequestCanonicalString } from "./device-registry.ts";
import {
  DeviceRegistryDO,
  type DeviceRegistryEnv,
  type DeviceRegistryStateLike,
} from "./device-registry-do.ts";

const TEAM_DOMAIN = ["coval-test", "cloudflareaccess", "com"].join(".");
const AUDIENCE = "test-aud-tag-coval";
const BASE_NOW_MS = 1_750_000_000_000;
const PROTO = "https";
const DO_ORIGIN = `${PROTO}://localhost`;

function toB64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function toB64Url(bytes: Uint8Array): string {
  return toB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function createFaultyState() {
  const store = new Map<string, unknown>();
  let failPut = false;
  let failGet = false;
  let putHook: (() => Promise<void>) | null = null;
  const state: DeviceRegistryStateLike = {
    storage: {
      async get<T = unknown>(key: string): Promise<T | undefined> {
        if (failGet) throw new Error("simulated_storage_load_failure");
        const val = store.get(key);
        return val === undefined ? undefined : (structuredClone(val) as T);
      },
      async put(key: string, value: unknown): Promise<void> {
        if (putHook) await putHook();
        if (failPut) throw new Error("simulated_storage_failure");
        store.set(key, structuredClone(value));
      },
    },
  };
  return {
    state,
    setFailPut: (v: boolean) => { failPut = v; },
    setFailGet: (v: boolean) => { failGet = v; },
    setPutHook: (fn: (() => Promise<void>) | null) => { putHook = fn; },
  };
}

async function createAccessIssuer() {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const kid = "access-kid-sec";
  const fetcher: FetchLike = async () => ({
    ok: true,
    status: 200,
    json: async () => ({ keys: [{ ...pubJwk, kid, use: "sig", alg: "ES256" }] }),
  });
  async function issueJwt(sub: string, email: string): Promise<string> {
    const header = toB64Url(new TextEncoder().encode(JSON.stringify({ alg: "ES256", kid })));
    const payload = toB64Url(
      new TextEncoder().encode(
        JSON.stringify({
          iss: `${PROTO}://${TEAM_DOMAIN}`,
          aud: [AUDIENCE],
          sub,
          email,
          iat: Math.floor(BASE_NOW_MS / 1000) - 10,
          exp: Math.floor(BASE_NOW_MS / 1000) + 300,
        }),
      ),
    );
    const sigBuf = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      kp.privateKey,
      new TextEncoder().encode(`${header}.${payload}`),
    );
    return `${header}.${payload}.${toB64Url(new Uint8Array(sigBuf))}`;
  }
  return { fetcher, issueJwt };
}

async function createDeviceKey() {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const spkiBytes = new Uint8Array(
    (await crypto.subtle.exportKey("spki", kp.publicKey)) as ArrayBuffer,
  );
  const deviceId = await sha256Hex(spkiBytes);
  const spkiB64 = toB64(spkiBytes);

  async function buildEnrollBody(nonceHex: string) {
    const transcript = `${ENROLL_TRANSCRIPT_PREFIX}|${deviceId}|ES256|${BASE_NOW_MS}|${nonceHex}|${deviceId}`;
    const sigBuf = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      kp.privateKey,
      new TextEncoder().encode(transcript),
    );
    return {
      deviceId,
      alg: "ES256",
      devicePubKeyB64: spkiB64,
      timestampMs: BASE_NOW_MS,
      nonceHex,
      popSignatureB64Url: toB64Url(new Uint8Array(sigBuf)),
    };
  }

  async function buildVerifyBody(nonceHex: string) {
    const bodyBytes = new Uint8Array(new TextEncoder().encode("{}"));
    const bodyHash = await sha256Hex(bodyBytes);
    const canonical = buildEdgeRequestCanonicalString(
      "POST",
      "/v1/wake",
      deviceId,
      "ES256",
      BASE_NOW_MS,
      nonceHex,
      bodyHash,
    );
    const sigBuf = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      kp.privateKey,
      new TextEncoder().encode(canonical),
    );
    return {
      method: "POST",
      path: "/v1/wake",
      bodyB64: toB64(bodyBytes),
      deviceId,
      alg: "ES256",
      timestampMs: BASE_NOW_MS,
      nonceHex,
      signatureB64Url: toB64Url(new Uint8Array(sigBuf)),
    };
  }

  return { deviceId, buildEnrollBody, buildVerifyBody };
}

describe("DeviceRegistryDO security regressions", () => {
  const env: DeviceRegistryEnv = {
    CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
    CF_ACCESS_AUD: AUDIENCE,
  };

  it("never exposes uncommitted enroll or revoke state to concurrent readers while storage.put fails", async () => {
    const mem = createFaultyState();
    mem.setFailPut(true);
    const issuer = await createAccessIssuer();
    const device = await createDeviceKey();
    const jwt = await issuer.issueJwt("user-alice", "alice@example.com");
    const doInst = new DeviceRegistryDO(mem.state, env, {
      nowMs: () => BASE_NOW_MS,
      jwksCache: new JwksCache(),
      fetcher: issuer.fetcher,
    });

    let releasePut!: () => void;
    let putStarted!: () => void;
    const putStartedP = new Promise<void>((r) => { putStarted = r; });
    mem.setPutHook(async () => {
      putStarted();
      await new Promise<void>((r) => { releasePut = r; });
    });

    const enrollBody = await device.buildEnrollBody("e".repeat(32));
    const enrollP = doInst.fetch(
      new Request(`${DO_ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Cf-Access-Jwt-Assertion": jwt,
          "CF-Connecting-IP": "198.51.100.20",
        },
        body: JSON.stringify(enrollBody),
      }),
    );

    await putStartedP;
    const listDuringEnroll = await doInst.fetch(
      new Request(`${DO_ORIGIN}/v1/devices`, {
        method: "GET",
        headers: { "Cf-Access-Jwt-Assertion": jwt },
      }),
    );
    assert.equal(listDuringEnroll.status, 200);
    assert.equal(((await listDuringEnroll.json()) as { devices: unknown[] }).devices.length, 0);

    const verifyDuringEnroll = await doInst.fetch(
      new Request(`${DO_ORIGIN}/v1/devices/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.21" },
        body: JSON.stringify(await device.buildVerifyBody("f".repeat(32))),
      }),
    );
    assert.equal(verifyDuringEnroll.status, 401);

    releasePut();
    assert.equal((await enrollP).status, 500);

    // Commit enrollment, then verify concurrent revoke failure never leaks revoked state.
    mem.setPutHook(null);
    mem.setFailPut(false);
    const enrolled = await doInst.fetch(
      new Request(`${DO_ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Cf-Access-Jwt-Assertion": jwt,
          "CF-Connecting-IP": "198.51.100.20",
        },
        body: JSON.stringify(enrollBody),
      }),
    );
    assert.equal(enrolled.status, 201);

    mem.setFailPut(true);
    let releaseRevoke!: () => void;
    let revokeStarted!: () => void;
    const revokeStartedP = new Promise<void>((r) => { revokeStarted = r; });
    mem.setPutHook(async () => {
      revokeStarted();
      await new Promise<void>((r) => { releaseRevoke = r; });
    });

    const revokeP = doInst.fetch(
      new Request(`${DO_ORIGIN}/v1/devices/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Cf-Access-Jwt-Assertion": jwt },
        body: JSON.stringify({ deviceId: device.deviceId, reason: "pending_fail" }),
      }),
    );
    await revokeStartedP;
    const verifyDuringRevoke = await doInst.fetch(
      new Request(`${DO_ORIGIN}/v1/devices/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.22" },
        body: JSON.stringify(await device.buildVerifyBody("1".repeat(32))),
      }),
    );
    assert.equal(verifyDuringRevoke.status, 200);
    releaseRevoke();
    assert.equal((await revokeP).status, 500);
  });

  it("rate-limits /v1/devices/verify by caller IP without victim lockout and caps revoke reason", async () => {
    const mem = createFaultyState();
    const issuer = await createAccessIssuer();
    const device = await createDeviceKey();
    const jwt = await issuer.issueJwt("user-alice", "alice@example.com");
    const doInst = new DeviceRegistryDO(mem.state, env, {
      nowMs: () => BASE_NOW_MS,
      jwksCache: new JwksCache(),
      fetcher: issuer.fetcher,
      verifyRateLimit: { windowMs: 60_000, maxRequests: 2, maxKeys: 16 },
    });

    const enrollRes = await doInst.fetch(
      new Request(`${DO_ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Cf-Access-Jwt-Assertion": jwt },
        body: JSON.stringify(await device.buildEnrollBody("2".repeat(32))),
      }),
    );
    assert.equal(enrollRes.status, 201);

    const forged = {
      method: "POST",
      path: "/v1/wake",
      deviceId: device.deviceId,
      alg: "ES256",
      timestampMs: BASE_NOW_MS,
      nonceHex: "3".repeat(32),
      signatureB64Url: "AAAA",
    };
    for (let i = 0; i < 2; i++) {
      const r = await doInst.fetch(
        new Request(`${DO_ORIGIN}/v1/devices/verify`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.99" },
          body: JSON.stringify(forged),
        }),
      );
      assert.equal(r.status, 401);
    }
    const attackerLimited = await doInst.fetch(
      new Request(`${DO_ORIGIN}/v1/devices/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.99" },
        body: JSON.stringify(forged),
      }),
    );
    assert.equal(attackerLimited.status, 429);
    assert.ok(Number(attackerLimited.headers.get("Retry-After")) >= 1);

    // Legitimate device from its own IP is not locked out.
    const legitRes = await doInst.fetch(
      new Request(`${DO_ORIGIN}/v1/devices/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.55" },
        body: JSON.stringify(await device.buildVerifyBody("4".repeat(32))),
      }),
    );
    assert.equal(legitRes.status, 200);

    // Overlong revoke reason (>256 chars) is rejected with 400.
    const longReasonRes = await doInst.fetch(
      new Request(`${DO_ORIGIN}/v1/devices/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Cf-Access-Jwt-Assertion": jwt },
        body: JSON.stringify({ deviceId: device.deviceId, reason: "x".repeat(257) }),
      }),
    );
    assert.equal(longReasonRes.status, 400);
  });

  it("returns 500 with security headers on storage.get failure and recovers once storage succeeds", async () => {
    const mem = createFaultyState();
    mem.setFailGet(true);
    const issuer = await createAccessIssuer();
    const jwt = await issuer.issueJwt("user-alice", "alice@example.com");
    const doInst = new DeviceRegistryDO(mem.state, env, {
      nowMs: () => BASE_NOW_MS,
      jwksCache: new JwksCache(),
      fetcher: issuer.fetcher,
    });

    const failList = await doInst.fetch(
      new Request(`${DO_ORIGIN}/v1/devices`, {
        method: "GET",
        headers: { "Cf-Access-Jwt-Assertion": jwt },
      }),
    );
    assert.equal(failList.status, 500);
    assert.equal(failList.headers.get("x-content-type-options"), "nosniff");
    assert.ok(failList.headers.get("cache-control")?.includes("no-store"));
    assert.equal(((await failList.json()) as { error: string }).error, "storage_load_failed");

    mem.setFailGet(false);
    const okList = await doInst.fetch(
      new Request(`${DO_ORIGIN}/v1/devices`, {
        method: "GET",
        headers: { "Cf-Access-Jwt-Assertion": jwt },
      }),
    );
    assert.equal(okList.status, 200);
  });
});
