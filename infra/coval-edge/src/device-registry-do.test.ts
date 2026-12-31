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

function createMemoryState(failPut = false): {
  state: DeviceRegistryStateLike;
  store: Map<string, unknown>;
  setFailPut(v: boolean): void;
} {
  const store = new Map<string, unknown>();
  let shouldFailPut = failPut;
  return {
    store,
    setFailPut(v: boolean) {
      shouldFailPut = v;
    },
    state: {
      storage: {
        async get<T = unknown>(key: string): Promise<T | undefined> {
          const val = store.get(key);
          return val === undefined ? undefined : (structuredClone(val) as T);
        },
        async put(key: string, value: unknown): Promise<void> {
          if (shouldFailPut) throw new Error("simulated_storage_failure");
          store.set(key, structuredClone(value));
        },
      },
    },
  };
}

async function createAccessIssuer() {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const kid = "access-kid-1";
  const fetcher: FetchLike = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      keys: [{ ...pubJwk, kid, use: "sig", alg: "ES256" }],
    }),
  });

  async function issueJwt(sub: string, email: string, nowMs = BASE_NOW_MS): Promise<string> {
    const header = toB64Url(new TextEncoder().encode(JSON.stringify({ alg: "ES256", kid })));
    const payload = toB64Url(
      new TextEncoder().encode(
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

  async function buildEnrollBody(timestampMs: number, nonceHex: string, label?: string) {
    const transcript = `${ENROLL_TRANSCRIPT_PREFIX}|${deviceId}|ES256|${timestampMs}|${nonceHex}|${deviceId}`;
    const sigBuf = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      kp.privateKey,
      new TextEncoder().encode(transcript),
    );
    return {
      deviceId,
      alg: "ES256",
      devicePubKeyB64: spkiB64,
      timestampMs,
      nonceHex,
      popSignatureB64Url: toB64Url(new Uint8Array(sigBuf)),
      ...(label ? { label } : {}),
    };
  }

  async function buildVerifyBody(
    method: string,
    path: string,
    bodyText: string,
    timestampMs: number,
    nonceHex: string,
  ) {
    const bodyBytes = new Uint8Array(new TextEncoder().encode(bodyText));
    const bodyHash = await sha256Hex(bodyBytes);
    const canonical = buildEdgeRequestCanonicalString(
      method,
      path,
      deviceId,
      "ES256",
      timestampMs,
      nonceHex,
      bodyHash,
    );
    const sigBuf = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      kp.privateKey,
      new TextEncoder().encode(canonical),
    );
    return {
      method,
      path,
      bodyB64: toB64(bodyBytes),
      deviceId,
      alg: "ES256",
      timestampMs,
      nonceHex,
      signatureB64Url: toB64Url(new Uint8Array(sigBuf)),
    };
  }

  return { deviceId, spkiB64, buildEnrollBody, buildVerifyBody };
}

describe("DeviceRegistryDO", () => {
  const env: DeviceRegistryEnv = {
    CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
    CF_ACCESS_AUD: AUDIENCE,
  };

  it("enrolls, persists across cold restart, verifies PoP, rejects replay, and revokes", async () => {
    const mem = createMemoryState();
    const issuer = await createAccessIssuer();
    const device = await createDeviceKey();
    let nowMs = BASE_NOW_MS;

    const makeDo = () =>
      new DeviceRegistryDO(mem.state, env, {
        nowMs: () => nowMs,
        jwksCache: new JwksCache(),
        fetcher: issuer.fetcher,
      });

    const jwt = await issuer.issueJwt("user-alice", "alice@example.com", nowMs);
    const enrollBody = await device.buildEnrollBody(nowMs, "a".repeat(32), "ThinkPad X1");

    const do1 = makeDo();
    const enrollRes = await do1.fetch(
      new Request(`${DO_ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Cf-Access-Jwt-Assertion": jwt,
          "CF-Connecting-IP": "203.0.113.10",
        },
        body: JSON.stringify(enrollBody),
      }),
    );
    assert.equal(enrollRes.status, 201);
    const enrollJson = (await enrollRes.json()) as { ok: boolean; deviceId: string };
    assert.equal(enrollJson.ok, true);
    assert.equal(enrollJson.deviceId, device.deviceId);

    const do2 = makeDo();
    const listRes = await do2.fetch(
      new Request(`${DO_ORIGIN}/v1/devices`, {
        method: "GET",
        headers: { "Cf-Access-Jwt-Assertion": jwt },
      }),
    );
    assert.equal(listRes.status, 200);
    const listJson = (await listRes.json()) as {
      ok: boolean;
      subject: string;
      devices: Array<{ deviceId: string; label?: string }>;
    };
    assert.equal(listJson.ok, true);
    assert.equal(listJson.subject, "user-alice");
    assert.equal(listJson.devices.length, 1);
    assert.equal(listJson.devices[0]?.label, "ThinkPad X1");

    const verifyBody = await device.buildVerifyBody(
      "POST",
      "/v1/wake",
      '{"ping":1}',
      nowMs,
      "b".repeat(32),
    );
    const verifyRes1 = await do2.fetch(
      new Request(`${DO_ORIGIN}/v1/devices/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(verifyBody),
      }),
    );
    assert.equal(verifyRes1.status, 200);
    const verifyJson1 = (await verifyRes1.json()) as { ok: boolean; subject: string };
    assert.equal(verifyJson1.ok, true);
    assert.equal(verifyJson1.subject, "user-alice");

    const replayRes = await do2.fetch(
      new Request(`${DO_ORIGIN}/v1/devices/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(verifyBody),
      }),
    );
    assert.equal(replayRes.status, 409);

    const bobJwt = await issuer.issueJwt("user-bob", "bob@example.com", nowMs);
    const forbiddenRevoke = await do2.fetch(
      new Request(`${DO_ORIGIN}/v1/devices/revoke`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Cf-Access-Jwt-Assertion": bobJwt,
        },
        body: JSON.stringify({ deviceId: device.deviceId, reason: "hijack" }),
      }),
    );
    assert.equal(forbiddenRevoke.status, 403);

    nowMs += 1_000;
    const revokeRes = await do2.fetch(
      new Request(`${DO_ORIGIN}/v1/devices/revoke`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Cf-Access-Jwt-Assertion": jwt,
        },
        body: JSON.stringify({ deviceId: device.deviceId, reason: "lost_laptop" }),
      }),
    );
    assert.equal(revokeRes.status, 200);

    const do3 = makeDo();
    const verifyAfterRevoke = await do3.fetch(
      new Request(`${DO_ORIGIN}/v1/devices/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(
          await device.buildVerifyBody("POST", "/v1/wake", "{}", nowMs, "c".repeat(32)),
        ),
      }),
    );
    assert.equal(verifyAfterRevoke.status, 403);
  });

  it("enforces rate limits, Access configuration presence, storage rollback, and HTTP methods", async () => {
    const mem = createMemoryState();
    const issuer = await createAccessIssuer();
    const device = await createDeviceKey();

    const unconfigured = new DeviceRegistryDO(mem.state, {}, { nowMs: () => BASE_NOW_MS });
    const res503 = await unconfigured.fetch(
      new Request(`${DO_ORIGIN}/v1/devices`, { method: "GET" }),
    );
    assert.equal(res503.status, 503);

    const res405 = await unconfigured.fetch(
      new Request(`${DO_ORIGIN}/v1/enroll`, { method: "GET" }),
    );
    assert.equal(res405.status, 405);
    assert.equal(res405.headers.get("Allow"), "POST");

    const res404 = await unconfigured.fetch(
      new Request(`${DO_ORIGIN}/v1/unknown`, { method: "GET" }),
    );
    assert.equal(res404.status, 404);

    mem.setFailPut(true);
    const doFail = new DeviceRegistryDO(mem.state, env, {
      nowMs: () => BASE_NOW_MS,
      jwksCache: new JwksCache(),
      fetcher: issuer.fetcher,
      enrollRateLimit: { windowMs: 60_000, maxRequests: 2, maxKeys: 16 },
    });
    const jwt = await issuer.issueJwt("user-alice", "alice@example.com", BASE_NOW_MS);
    const enrollBody = await device.buildEnrollBody(BASE_NOW_MS, "d".repeat(32));
    const failRes = await doFail.fetch(
      new Request(`${DO_ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Cf-Access-Jwt-Assertion": jwt,
          "CF-Connecting-IP": "198.51.100.7",
        },
        body: JSON.stringify(enrollBody),
      }),
    );
    assert.equal(failRes.status, 500);

    mem.setFailPut(false);
    const okRes = await doFail.fetch(
      new Request(`${DO_ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Cf-Access-Jwt-Assertion": jwt,
          "CF-Connecting-IP": "198.51.100.7",
        },
        body: JSON.stringify(enrollBody),
      }),
    );
    assert.equal(okRes.status, 201);

    const limitedRes = await doFail.fetch(
      new Request(`${DO_ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Cf-Access-Jwt-Assertion": jwt,
          "CF-Connecting-IP": "198.51.100.7",
        },
        body: JSON.stringify(enrollBody),
      }),
    );
    assert.equal(limitedRes.status, 429);
    assert.ok(Number(limitedRes.headers.get("Retry-After")) >= 1);
  });
});
