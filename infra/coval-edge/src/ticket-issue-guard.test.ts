import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker, { DeviceRegistryDO, type Env } from "./index.ts";
import { ENROLL_TRANSCRIPT_PREFIX, JwksCache, sha256Hex, type FetchLike } from "./access-jwt.ts";
import { buildEdgeRequestCanonicalString } from "./device-registry.ts";
import type { DeviceRegistryStateLike } from "./device-registry-do.ts";
import { enforceTicketIssueTargetBinding } from "./ticket-issue-guard.ts";

const TEAM_DOMAIN = ["coval-test", "cloudflareaccess", "com"].join(".");
const AUDIENCE = "test-aud-ticket-owner";
const ORIGIN = "https://localhost";
const K_GW_HEX = "11".repeat(32);
const LEGACY_TOKEN = "aa".repeat(32);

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

function createMemoryRegistryState(): DeviceRegistryStateLike {
  const store = new Map<string, unknown>();
  return {
    storage: {
      async get<T>(key: string) {
        const v = store.get(key);
        return v === undefined ? undefined : (structuredClone(v) as T);
      },
      async put(key: string, value: unknown) {
        store.set(key, structuredClone(value));
      },
    },
  };
}

async function createAccessIssuer(nowMs: number) {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const kid = "ticket-kid-1";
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
          iss: `https://${TEAM_DOMAIN}`,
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

async function createEnrolledDevice(
  env: Env,
  issuer: Awaited<ReturnType<typeof createAccessIssuer>>,
  nowMs: number,
) {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const spkiBytes = new Uint8Array(
    (await crypto.subtle.exportKey("spki", kp.publicKey)) as ArrayBuffer,
  );
  const deviceId = await sha256Hex(spkiBytes);
  const nonceHex = "ab".repeat(16);
  const transcript = `${ENROLL_TRANSCRIPT_PREFIX}|${deviceId}|ES256|${nowMs}|${nonceHex}|${deviceId}`;
  const popSig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      kp.privateKey,
      new TextEncoder().encode(transcript),
    ),
  );
  const jwt = await issuer.issueJwt("user-sub-1", "owner@example.com");
  const enrollRes = await worker.fetch(
    new Request(`${ORIGIN}/v1/enroll`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Cf-Access-Jwt-Assertion": jwt,
        "CF-Connecting-IP": "203.0.113.20",
      },
      body: JSON.stringify({
        deviceId,
        alg: "ES256",
        devicePubKeyB64: toB64(spkiBytes),
        timestampMs: nowMs,
        nonceHex,
        popSignatureB64Url: toB64Url(popSig),
      }),
    }),
    env,
  );
  assert.equal(enrollRes.status, 201);

  async function signPost(pathname: string, bodyText: string, tsMs: number, reqNonce: string) {
    const bodyHash = await sha256Hex(new TextEncoder().encode(bodyText));
    const canonical = buildEdgeRequestCanonicalString(
      "POST",
      pathname,
      deviceId,
      "ES256",
      tsMs,
      reqNonce,
      bodyHash,
    );
    const sig = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        kp.privateKey,
        new TextEncoder().encode(canonical),
      ),
    );
    return new Request(`${ORIGIN}${pathname}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Coval-Device-Id": deviceId,
        "X-Coval-Key-Alg": "ES256",
        "X-Coval-Timestamp": String(tsMs),
        "X-Coval-Nonce": reqNonce,
        "X-Coval-Signature": toB64Url(sig),
      },
      body: bodyText,
    });
  }

  return { deviceId, signPost };
}

describe("enforceTicketIssueTargetBinding (#126 P0 #4)", () => {
  it("allows legacy Bearer callers when verifiedDevice is null", async () => {
    const res = await enforceTicketIssueTargetBinding(null, "a".repeat(64));
    assert.equal(res, null);
  });

  it("allows matching PoP deviceId case-insensitively and rejects mismatched targetDeviceId", async () => {
    const devId = "a1b2".repeat(16);
    const ok = await enforceTicketIssueTargetBinding(
      { deviceId: devId, subject: "sub-1" },
      devId.toUpperCase(),
    );
    assert.equal(ok, null);

    const mismatch = await enforceTicketIssueTargetBinding(
      { deviceId: devId, subject: "sub-1" },
      "f".repeat(64),
    );
    assert.ok(mismatch);
    assert.equal(mismatch.status, 403);
    assert.deepEqual(await mismatch.json(), { error: "target_device_mismatch" });
  });

  it("enforces PoP targetDeviceId ownership end-to-end on POST /v1/ticket/issue", async () => {
    const nowMs = Date.now();
    const issuer = await createAccessIssuer(nowMs);
    const regDo = new DeviceRegistryDO(
      createMemoryRegistryState(),
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE },
      { nowMs: () => nowMs, jwksCache: new JwksCache(), fetcher: issuer.fetcher },
    );
    const env: Env = {
      K_GW_HEX,
      EDGE_ISSUE_TOKEN: LEGACY_TOKEN,
      CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
      CF_ACCESS_AUD: AUDIENCE,
      DEVICE_REGISTRY_DO: createMemoryDoNamespace(regDo),
      WAKE_GATE_DO: createStubDoNamespace(),
      SIGNAL_BOX_DO: createStubDoNamespace(),
    };

    const dev = await createEnrolledDevice(env, issuer, nowMs);
    const callerHash = "c".repeat(64);

    const ownBody = JSON.stringify({
      fcmToken: "fcm-own-token",
      targetDeviceId: dev.deviceId,
      callerAuthPubHash: callerHash,
    });
    const ownReq = await dev.signPost("/v1/ticket/issue", ownBody, nowMs, "11".repeat(16));
    const ownRes = await worker.fetch(ownReq, env);
    assert.equal(ownRes.status, 200);
    const ownJson = (await ownRes.json()) as { wakeTicket?: string };
    assert.ok(ownJson.wakeTicket);

    const otherBody = JSON.stringify({
      fcmToken: "fcm-hijack-token",
      targetDeviceId: "9".repeat(64),
      callerAuthPubHash: callerHash,
    });
    const otherReq = await dev.signPost("/v1/ticket/issue", otherBody, nowMs, "22".repeat(16));
    const otherRes = await worker.fetch(otherReq, env);
    assert.equal(otherRes.status, 403);
    assert.deepEqual(await otherRes.json(), { error: "target_device_mismatch" });

    // Legacy Bearer auth remains compatible during transition.
    const bearerRes = await worker.fetch(
      new Request(`${ORIGIN}/v1/ticket/issue`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${LEGACY_TOKEN}`,
        },
        body: otherBody,
      }),
      env,
    );
    assert.equal(bearerRes.status, 200);
  });
});
