import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker, { DeviceRegistryDO, type Env } from "./index.ts";
import { ENROLL_TRANSCRIPT_PREFIX, JwksCache, sha256Hex, type FetchLike } from "./access-jwt.ts";
import { buildEdgeRequestCanonicalString } from "./device-registry.ts";
import type { DeviceRegistryStateLike } from "./device-registry-do.ts";

const TEAM_DOMAIN = ["coval-test", "cloudflareaccess", "com"].join(".");
const AUDIENCE = "test-aud-tag-worker";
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

function createMemoryDoNamespace(doInst: DeviceRegistryDO): DurableObjectNamespace<DeviceRegistryDO> {
  return {
    idFromName: (name: string) => ({ toString: () => name }) as DurableObjectId,
    get: () => ({ fetch: (req: Request) => doInst.fetch(req) }) as unknown as DurableObjectStub,
  } as unknown as DurableObjectNamespace<DeviceRegistryDO>;
}

function createStubDoNamespace<T extends Rpc.DurableObjectBranded>(): DurableObjectNamespace<T> {
  return {
    idFromName: (name: string) => ({ toString: () => name }) as DurableObjectId,
    get: () =>
      ({
        fetch: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
      }) as unknown as DurableObjectStub,
  } as unknown as DurableObjectNamespace<T>;
}

async function createAccessIssuer(nowMs: number) {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const kid = "worker-kid-1";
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

  async function buildEnrollBody(nowMs: number, nonceHex: string) {
    const transcript = `${ENROLL_TRANSCRIPT_PREFIX}|${deviceId}|ES256|${nowMs}|${nonceHex}|${deviceId}`;
    const sigBuf = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      kp.privateKey,
      new TextEncoder().encode(transcript),
    );
    return {
      deviceId,
      alg: "ES256",
      devicePubKeyB64: spkiB64,
      timestampMs: nowMs,
      nonceHex,
      popSignatureB64Url: toB64Url(new Uint8Array(sigBuf)),
    };
  }

  async function signHeaders(method: string, path: string, bodyText: string, nowMs: number, nonceHex: string) {
    const bodyBytes = new Uint8Array(new TextEncoder().encode(bodyText));
    const bodyHash = await sha256Hex(bodyBytes);
    const canonical = buildEdgeRequestCanonicalString(
      method,
      path,
      deviceId,
      "ES256",
      nowMs,
      nonceHex,
      bodyHash,
    );
    const sigBuf = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      kp.privateKey,
      new TextEncoder().encode(canonical),
    );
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

describe("Worker DeviceRegistryDO wiring & dual-mode PoP auth", () => {
  it("routes /v1/enroll, /v1/devices, /v1/devices/revoke and authenticates /v1/ticket/issue via device PoP without Bearer token", async () => {
    const nowMs = Date.now();
    const store = new Map<string, unknown>();
    const state: DeviceRegistryStateLike = {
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
    const issuer = await createAccessIssuer(nowMs);
    const doInst = new DeviceRegistryDO(
      state,
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE },
      { nowMs: () => nowMs, jwksCache: new JwksCache(), fetcher: issuer.fetcher },
    );

    const env: Env = {
      K_GW_HEX: "ab".repeat(32),
      WAKE_GATE_DO: createStubDoNamespace(),
      SIGNAL_BOX_DO: createStubDoNamespace(),
      DEVICE_REGISTRY_DO: createMemoryDoNamespace(doInst),
    };

    const jwt = await issuer.issueJwt("user-alice", "alice@example.com");
    const device = await createDeviceKey();

    // 1. Enroll via Access JWT without EDGE_ISSUE_TOKEN configured.
    const enrollRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Cf-Access-Jwt-Assertion": jwt,
          "CF-Connecting-IP": "203.0.113.10",
        },
        body: JSON.stringify(await device.buildEnrollBody(nowMs, "a".repeat(32))),
      }),
      env,
    );
    assert.equal(enrollRes.status, 201);

    // 2. Call POST /v1/ticket/issue using per-device PoP headers (body preserved for downstream handler).
    const ticketBody = JSON.stringify({
      fcmToken: "fcm-token-123",
      targetDeviceId: device.deviceId,
      callerAuthPubHash: "2".repeat(64),
      ttlSec: 3600,
    });
    const popHeaders = await device.signHeaders("POST", "/v1/ticket/issue", ticketBody, nowMs, "b".repeat(32));
    const ticketRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/ticket/issue`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...popHeaders },
        body: ticketBody,
      }),
      env,
    );
    assert.equal(ticketRes.status, 200);
    const ticketJson = (await ticketRes.json()) as { wakeTicket: string };
    assert.ok(ticketJson.wakeTicket.length > 0);

    // 3. Replaying the same PoP nonce is rejected with 409.
    const replayRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/ticket/issue`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...popHeaders },
        body: ticketBody,
      }),
      env,
    );
    assert.equal(replayRes.status, 409);

    // 4. Internal /v1/devices/verify is never exposed publicly.
    const internalRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(await device.signHeaders("POST", "/v1/devices/verify", "{}", nowMs, "c".repeat(32))),
        },
        body: "{}",
      }),
      env,
    );
    assert.equal(internalRes.status, 404);

    // 5. Revoke device via Access JWT, then verify subsequent PoP request is rejected with 403.
    const revokeRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Cf-Access-Jwt-Assertion": jwt },
        body: JSON.stringify({ deviceId: device.deviceId, reason: "rotated" }),
      }),
      env,
    );
    assert.equal(revokeRes.status, 200);

    const afterRevokeRes = await worker.fetch(
      new Request(`${ORIGIN}/health`, {
        method: "GET",
        headers: await device.signHeaders("GET", "/health", "", nowMs, "d".repeat(32)),
      }),
      env,
    );
    assert.equal(afterRevokeRes.status, 403);
  });

  it("returns 503 when DEVICE_REGISTRY_DO is unbound for enroll or device PoP", async () => {
    const env: Env = {
      EDGE_ISSUE_TOKEN: "secret-token",
      WAKE_GATE_DO: createStubDoNamespace(),
      SIGNAL_BOX_DO: createStubDoNamespace(),
    };

    const enroll503 = await worker.fetch(new Request(`${ORIGIN}/v1/enroll`, { method: "POST" }), env);
    assert.equal(enroll503.status, 503);

    const pop503 = await worker.fetch(
      new Request(`${ORIGIN}/health`, {
        method: "GET",
        headers: { "X-Coval-Device-Id": "a".repeat(64) },
      }),
      env,
    );
    assert.equal(pop503.status, 503);

    // Legacy Bearer auth continues to work unchanged.
    const bearerOk = await worker.fetch(
      new Request(`${ORIGIN}/health`, {
        method: "GET",
        headers: { Authorization: "Bearer secret-token" },
      }),
      env,
    );
    assert.equal(bearerOk.status, 200);
  });

  it("rejects POST /v1/ticket/issue with Upgrade: websocket and empty-body PoP signature", async () => {
    const nowMs = Date.now();
    const store = new Map<string, unknown>();
    const state: DeviceRegistryStateLike = {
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
    const issuer = await createAccessIssuer(nowMs);
    const doInst = new DeviceRegistryDO(
      state,
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE },
      { nowMs: () => nowMs, jwksCache: new JwksCache(), fetcher: issuer.fetcher },
    );
    const env: Env = {
      K_GW_HEX: "ab".repeat(32),
      EDGE_ISSUE_TOKEN: "legacy-token",
      WAKE_GATE_DO: createStubDoNamespace(),
      SIGNAL_BOX_DO: createStubDoNamespace(),
      DEVICE_REGISTRY_DO: createMemoryDoNamespace(doInst),
    };

    const jwt = await issuer.issueJwt("user-bob", "bob@example.com");
    const device = await createDeviceKey();
    const enrollRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Cf-Access-Jwt-Assertion": jwt },
        body: JSON.stringify(await device.buildEnrollBody(nowMs, "e".repeat(32))),
      }),
      env,
    );
    assert.equal(enrollRes.status, 201);

    // Sign an empty body, then send a tampered JSON body alongside Upgrade: websocket.
    const emptyBodyPopHeaders = await device.signHeaders("POST", "/v1/ticket/issue", "", nowMs, "f".repeat(32));
    const tamperedBody = JSON.stringify({
      fcmToken: "fcm-tampered",
      targetDeviceId: "1".repeat(64),
      callerAuthPubHash: "2".repeat(64),
      ttlSec: 3600,
    });
    const tamperedRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/ticket/issue`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Upgrade: "websocket",
          ...emptyBodyPopHeaders,
        },
        body: tamperedBody,
      }),
      env,
    );
    assert.equal(tamperedRes.status, 401);
  });

  it("rejects partial PoP headers with 401 even when valid Authorization: Bearer is present", async () => {
    const nowMs = Date.now();
    const store = new Map<string, unknown>();
    const state: DeviceRegistryStateLike = {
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
    const issuer = await createAccessIssuer(nowMs);
    const doInst = new DeviceRegistryDO(
      state,
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE },
      { nowMs: () => nowMs, jwksCache: new JwksCache(), fetcher: issuer.fetcher },
    );
    const env: Env = {
      EDGE_ISSUE_TOKEN: "legacy-token",
      WAKE_GATE_DO: createStubDoNamespace(),
      SIGNAL_BOX_DO: createStubDoNamespace(),
      DEVICE_REGISTRY_DO: createMemoryDoNamespace(doInst),
    };

    const res = await worker.fetch(
      new Request(`${ORIGIN}/health`, {
        method: "GET",
        headers: {
          "X-Coval-Device-Id": "a".repeat(64),
          Authorization: "Bearer legacy-token",
        },
      }),
      env,
    );
    assert.equal(res.status, 401);
  });

  it("authenticates GET /v1/devices and POST /v1/devices/revoke via per-device PoP without Access JWT", async () => {
    const nowMs = Date.now();
    const store = new Map<string, unknown>();
    const state: DeviceRegistryStateLike = {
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
    const jwt = await issuer.issueJwt("user-pop-1", "pop@example.com");

    for (const [idx, dev] of [devA, devB].entries()) {
      const enrollBody = await dev.buildEnrollBody(nowMs, `${idx + 1}`.repeat(32));
      const enrollRes = await worker.fetch(
        new Request(`${ORIGIN}/v1/enroll`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "Cf-Access-Jwt-Assertion": jwt },
          body: JSON.stringify(enrollBody),
        }),
        env,
      );
      assert.equal(enrollRes.status, 201);
    }

    // 1. PoP-authenticated GET /v1/devices (no Cf-Access-Jwt-Assertion) succeeds
    const listHeaders = await devA.signHeaders("GET", "/v1/devices", "", nowMs, "11".repeat(16));
    const listRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices`, { method: "GET", headers: listHeaders }),
      env,
    );
    assert.equal(listRes.status, 200);
    const listBody = (await listRes.json()) as { ok: boolean; subject: string; devices: Array<{ deviceId: string }> };
    assert.equal(listBody.ok, true);
    assert.equal(listBody.subject, "user-pop-1");
    assert.equal(listBody.devices.length, 2);

    // 2. Tampered PoP on GET /v1/devices is rejected with 401
    const badListRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices`, {
        method: "GET",
        headers: { ...listHeaders, "X-Coval-Nonce": "22".repeat(16), "X-Coval-Signature": "invalid-sig" },
      }),
      env,
    );
    assert.equal(badListRes.status, 401);

    // 3. Direct external call to /internal/devices with spoofed X-Coval-Subject is rejected
    const spoofRes = await worker.fetch(
      new Request(`${ORIGIN}/internal/devices`, {
        method: "GET",
        headers: { "X-Coval-Subject": "user-pop-1" },
      }),
      env,
    );
    assert.equal(spoofRes.status, 503);

    // 4. PoP-authenticated POST /v1/devices/revoke revokes devB under the same subject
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

    // 5. Revoked devB can no longer authenticate via PoP
    const revokedListHeaders = await devB.signHeaders("GET", "/v1/devices", "", nowMs, "44".repeat(16));
    const revokedRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/devices`, { method: "GET", headers: revokedListHeaders }),
      env,
    );
    assert.equal(revokedRes.status, 403);
  });
});
