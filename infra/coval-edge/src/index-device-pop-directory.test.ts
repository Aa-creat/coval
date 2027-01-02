import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker, { DeviceRegistryDO, type Env } from "./index.ts";
import { ENROLL_TRANSCRIPT_PREFIX, JwksCache, sha256Hex, type FetchLike } from "./access-jwt.ts";
import { buildEdgeRequestCanonicalString } from "./device-registry.ts";
import type { DeviceRegistryStateLike } from "./device-registry-do.ts";

const TEAM_DOMAIN = ["coval-test", "cloudflareaccess", "com"].join(".");
const AUDIENCE = "test-aud-tag-worker";
const ORIGIN = "https://localhost";

function toB64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function toB64Url(bytes: Uint8Array): string {
  return toB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function createMemoryDoNamespace(doInst: DeviceRegistryDO): DurableObjectNamespace<DeviceRegistryDO> {
  return {
    idFromName: (name: string) => ({ toString: () => name }) as DurableObjectId,
    get: () => ({ fetch: (req: Request) => doInst.fetch(req) }) as unknown as DurableObjectStub,
  } as unknown as DurableObjectNamespace<DeviceRegistryDO>;
}

function createStubDoNamespace<T extends Rpc.DurableObjectBranded>(): DurableObjectNamespace<T> {
  return {
    idFromName: (name: string) => ({ toString: () => name }) as DurableObjectId,
    get: () => ({ fetch: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }) }) as unknown as DurableObjectStub,
  } as unknown as DurableObjectNamespace<T>;
}

async function createAccessIssuer(nowMs: number) {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const kid = "pop-dir-kid-1";
  const fetcher: FetchLike = async () => ({ ok: true, status: 200, json: async () => ({ keys: [{ ...pubJwk, kid, use: "sig", alg: "ES256" }] }) });
  async function issueJwt(sub: string, email: string): Promise<string> {
    const header = toB64Url(new TextEncoder().encode(JSON.stringify({ alg: "ES256", kid })));
    const payload = toB64Url(new TextEncoder().encode(JSON.stringify({
      iss: `https://${TEAM_DOMAIN}`, aud: [AUDIENCE], sub, email,
      iat: Math.floor(nowMs / 1000) - 10, exp: Math.floor(nowMs / 1000) + 300,
    })));
    const sigBuf = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, new TextEncoder().encode(`${header}.${payload}`));
    return `${header}.${payload}.${toB64Url(new Uint8Array(sigBuf))}`;
  }
  return { fetcher, issueJwt };
}

async function createDeviceKey() {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const spkiBytes = new Uint8Array((await crypto.subtle.exportKey("spki", kp.publicKey)) as ArrayBuffer);
  const deviceId = await sha256Hex(spkiBytes);
  const spkiB64 = toB64(spkiBytes);

  async function buildEnrollBody(nowMs: number, nonceHex: string) {
    const transcript = `${ENROLL_TRANSCRIPT_PREFIX}|${deviceId}|ES256|${nowMs}|${nonceHex}|${deviceId}`;
    const sigBuf = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, new TextEncoder().encode(transcript));
    return { deviceId, alg: "ES256", devicePubKeyB64: spkiB64, timestampMs: nowMs, nonceHex, popSignatureB64Url: toB64Url(new Uint8Array(sigBuf)) };
  }

  async function signHeaders(method: string, path: string, bodyText: string, nowMs: number, nonceHex: string) {
    const bodyHash = await sha256Hex(new Uint8Array(new TextEncoder().encode(bodyText)));
    const canonical = buildEdgeRequestCanonicalString(method, path, deviceId, "ES256", nowMs, nonceHex, bodyHash);
    const sigBuf = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, new TextEncoder().encode(canonical));
    return {
      "X-Coval-Device-Id": deviceId,
      "X-Coval-Key-Alg": "ES256",
      "X-Coval-Timestamp": String(nowMs),
      "X-Coval-Nonce": nonceHex,
      "X-Coval-Signature": toB64Url(new Uint8Array(sigBuf)),
    };
  }
  return { deviceId, buildEnrollBody, signHeaders };
}

describe("Worker per-device PoP auth on /v1/devices and /v1/devices/revoke", () => {
  it("lists and revokes same-account devices via PoP without Access JWT and blocks spoofing", async () => {
    const nowMs = Date.now();
    const store = new Map<string, unknown>();
    const state: DeviceRegistryStateLike = {
      storage: {
        async get<T>(k: string) { const v = store.get(k); return v === undefined ? undefined : (structuredClone(v) as T); },
        async put(k: string, v: unknown) { store.set(k, structuredClone(v)); },
      },
    };
    const issuer = await createAccessIssuer(nowMs);
    const doInst = new DeviceRegistryDO(
      state,
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE },
      { nowMs: () => nowMs, jwksCache: new JwksCache(), fetcher: issuer.fetcher },
    );
    const env: Env = {
      WAKE_GATE_DO: createStubDoNamespace(),
      SIGNAL_BOX_DO: createStubDoNamespace(),
      DEVICE_REGISTRY_DO: createMemoryDoNamespace(doInst),
    };

    const devA = await createDeviceKey();
    const devB = await createDeviceKey();
    const devOther = await createDeviceKey();
    const jwt = await issuer.issueJwt("user-pop-1", "pop@example.com");
    const jwtOther = await issuer.issueJwt("user-pop-2", "other@example.com");

    for (const [idx, dev] of [devA, devB].entries()) {
      const enrollRes = await worker.fetch(
        new Request(`${ORIGIN}/v1/enroll`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "Cf-Access-Jwt-Assertion": jwt },
          body: JSON.stringify(await dev.buildEnrollBody(nowMs, `${idx + 1}`.repeat(32))),
        }),
        env,
      );
      assert.equal(enrollRes.status, 201);
    }

    const otherEnrollRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Cf-Access-Jwt-Assertion": jwtOther },
        body: JSON.stringify(await devOther.buildEnrollBody(nowMs, "9".repeat(32))),
      }),
      env,
    );
    assert.equal(otherEnrollRes.status, 201);

    // 1. Without PoP headers, GET /v1/devices still takes the Cloudflare Access JWT path
    const jwtListRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices`, { method: "GET", headers: { "Cf-Access-Jwt-Assertion": jwt } }),
      env,
    );
    assert.equal(jwtListRes.status, 200);
    const noAuthListRes = await worker.fetch(new Request(`${ORIGIN}/v1/devices`, { method: "GET" }), env);
    assert.equal(noAuthListRes.status, 401);

    const listHeaders = await devA.signHeaders("GET", "/v1/devices", "", nowMs, "11".repeat(16));
    const listRes = await worker.fetch(new Request(`${ORIGIN}/v1/devices`, { method: "GET", headers: listHeaders }), env);
    assert.equal(listRes.status, 200);
    const listBody = (await listRes.json()) as { ok: boolean; subject: string; devices: Array<{ deviceId: string }> };
    assert.equal(listBody.ok, true);
    assert.equal(listBody.subject, "user-pop-1");
    assert.equal(listBody.devices.length, 2);

    const badListRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices`, {
        method: "GET",
        headers: { ...listHeaders, "X-Coval-Nonce": "22".repeat(16), "X-Coval-Signature": "invalid-sig" },
      }),
      env,
    );
    assert.equal(badListRes.status, 401);

    const spoofRes = await worker.fetch(
      new Request(`${ORIGIN}/internal/devices`, { method: "GET", headers: { "X-Coval-Subject": "user-pop-1" } }),
      env,
    );
    assert.equal(spoofRes.status, 503);

    const spoofRevokeRes = await worker.fetch(
      new Request(`${ORIGIN}/internal/devices/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Coval-Subject": "user-pop-1" },
        body: JSON.stringify({ deviceId: devA.deviceId, reason: "spoofed" }),
      }),
      env,
    );
    assert.equal(spoofRevokeRes.status, 503);

    // Cross-account PoP calling POST /v1/devices/revoke must be rejected with 403
    const crossRevokeBody = JSON.stringify({ deviceId: devA.deviceId, reason: "cross_account" });
    const crossRevokeHeaders = await devOther.signHeaders("POST", "/v1/devices/revoke", crossRevokeBody, nowMs, "31".repeat(16));
    const crossRevokeRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...crossRevokeHeaders },
        body: crossRevokeBody,
      }),
      env,
    );
    assert.equal(crossRevokeRes.status, 403);

    const revokeBody = JSON.stringify({ deviceId: devB.deviceId, reason: "user_logout" });
    const revokeHeaders = await devA.signHeaders("POST", "/v1/devices/revoke", revokeBody, nowMs, "33".repeat(16));
    const revokeRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...revokeHeaders },
        body: revokeBody,
      }),
      env,
    );
    assert.equal(revokeRes.status, 200);

    const revokedHeaders = await devB.signHeaders("GET", "/v1/devices", "", nowMs, "44".repeat(16));
    const revokedRes = await worker.fetch(new Request(`${ORIGIN}/v1/devices`, { method: "GET", headers: revokedHeaders }), env);
    assert.equal(revokedRes.status, 403);

    // Revoked device PoP calling POST /v1/devices/revoke must also return 403
    const revokedRevokeBody = JSON.stringify({ deviceId: devA.deviceId, reason: "revoked_caller" });
    const revokedRevokeHeaders = await devB.signHeaders("POST", "/v1/devices/revoke", revokedRevokeBody, nowMs, "55".repeat(16));
    const revokedRevokeRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...revokedRevokeHeaders },
        body: revokedRevokeBody,
      }),
      env,
    );
    assert.equal(revokedRevokeRes.status, 403);
  });
});