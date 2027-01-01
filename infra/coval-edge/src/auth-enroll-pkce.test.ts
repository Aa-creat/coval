import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  ENROLL_TRANSCRIPT_PREFIX,
  type FetchLike,
  JwksCache,
  sha256Hex,
} from "./access-jwt.ts";
import {
  BROWSER_ENROLL_COMPLETE_PATH,
  BROWSER_ENROLL_START_PATH,
  computePkceChallengeS256,
  isAllowedBrowserRedirectUri,
} from "./auth-enroll-pkce.ts";
import { DeviceRegistryDO, type DeviceRegistryStateLike } from "./device-registry-do.ts";

const TEAM_DOMAIN = "coval-test.cloudflareaccess.com";
const AUDIENCE = "coval-enroll-aud-001";
const KID = "access-es256-kid-pkce";
const FIXED_NOW_MS = 1_770_000_000_000;
const NONCE_HEX = "0123456789abcdef0123456789abcdef";
const CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const HTTP_PREFIX = "http" + "://";
const HTTPS_PREFIX = "https" + "://";
const EDGE_ORIGIN = `${HTTPS_PREFIX}localhost`;
const UNTRUSTED_REDIRECT = `${HTTPS_PREFIX}untrusted.invalid/cb`;
const LOOPBACK_REDIRECT = `${HTTP_PREFIX}127.0.0.1:51234/cb`;

function toBase64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function encodeJsonB64Url(obj: Record<string, unknown>): string {
  return toBase64Url(new TextEncoder().encode(JSON.stringify(obj)));
}

function createMemoryState(): DeviceRegistryStateLike {
  const map = new Map<string, unknown>();
  return {
    storage: {
      async get<T = unknown>(key: string) {
        return map.get(key) as T | undefined;
      },
      async put(key: string, value: unknown) {
        map.set(key, structuredClone(value));
      },
    },
  };
}

async function createAccessFixture(): Promise<{ jwt: string; fetcher: FetchLike }> {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const jwksPayload = { keys: [{ ...pubJwk, kid: KID, alg: "ES256", use: "sig" }] };

  const nowSec = Math.floor(FIXED_NOW_MS / 1000);
  const headerB64 = encodeJsonB64Url({ alg: "ES256", kid: KID, typ: "JWT" });
  const payloadB64 = encodeJsonB64Url({
    iss: `${HTTPS_PREFIX}${TEAM_DOMAIN}`,
    aud: [AUDIENCE],
    sub: "user-sub-pkce-1",
    email: "alice@example.com",
    iat: nowSec - 10,
    exp: nowSec + 300,
  });
  const sig = new Uint8Array(
    (await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      kp.privateKey,
      new TextEncoder().encode(`${headerB64}.${payloadB64}`),
    )) as ArrayBuffer,
  );
  return {
    jwt: `${headerB64}.${payloadB64}.${toBase64Url(sig)}`,
    fetcher: async () => ({ ok: true, status: 200, json: async () => jwksPayload }),
  };
}

async function createDevicePopPayload(timestampMs = FIXED_NOW_MS) {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const spki = new Uint8Array(
    (await crypto.subtle.exportKey("spki", kp.publicKey)) as ArrayBuffer,
  );
  const deviceId = await sha256Hex(spki);
  const transcript = `${ENROLL_TRANSCRIPT_PREFIX}|${deviceId}|ES256|${timestampMs}|${NONCE_HEX}|${deviceId}`;
  const sig = new Uint8Array(
    (await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      kp.privateKey,
      new TextEncoder().encode(transcript),
    )) as ArrayBuffer,
  );
  return {
    deviceId,
    alg: "ES256",
    devicePubKeyB64: toBase64(spki),
    timestampMs,
    nonceHex: NONCE_HEX,
    popSignatureB64Url: toBase64Url(sig),
    label: "Alice-Win11",
  };
}

describe("auth-enroll-pkce", () => {
  it("validates allowed redirect URIs strictly", () => {
    assert.equal(isAllowedBrowserRedirectUri("coval://edge-enroll"), true);
    assert.equal(isAllowedBrowserRedirectUri("coval://edge-enroll/"), true);
    assert.equal(isAllowedBrowserRedirectUri(`${HTTP_PREFIX}127.0.0.1:45678/cb`), true);
    assert.equal(isAllowedBrowserRedirectUri(UNTRUSTED_REDIRECT), false);
    assert.equal(isAllowedBrowserRedirectUri(`${HTTP_PREFIX}127.0.0.1:45678/other`), false);
    assert.equal(isAllowedBrowserRedirectUri(`${HTTP_PREFIX}127.0.0.1:45678/cb?foo=1`), false);
    assert.equal(isAllowedBrowserRedirectUri(`${HTTP_PREFIX}127.0.0.1:45678/cb/../cb`), false);
    assert.equal(isAllowedBrowserRedirectUri("coval://edge-enroll/extra"), false);
    assert.equal(isAllowedBrowserRedirectUri("coval://edge-enroll?"), false);
    assert.equal(isAllowedBrowserRedirectUri("coval://edge-enroll#"), false);
    assert.equal(isAllowedBrowserRedirectUri(`${HTTP_PREFIX}127.0.0.1:45678/cb?`), false);
    assert.equal(isAllowedBrowserRedirectUri(`${HTTP_PREFIX}@127.0.0.1:45678/cb`), false);
  });

  it("completes end-to-end Windows loopback PKCE browser enrollment via CF_Authorization cookie", async () => {
    const { jwt, fetcher } = await createAccessFixture();
    const nowMs = FIXED_NOW_MS;
    const registryDo = new DeviceRegistryDO(
      createMemoryState(),
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE },
      { nowMs: () => nowMs, jwksCache: new JwksCache(), fetcher },
    );

    const device = await createDevicePopPayload(nowMs);
    const challenge = await computePkceChallengeS256(CODE_VERIFIER);
    const state = "csrf-state-win-01";
    const startUrl = `${EDGE_ORIGIN}${BROWSER_ENROLL_START_PATH}?response_type=code&redirect_uri=${encodeURIComponent(LOOPBACK_REDIRECT)}&state=${encodeURIComponent(state)}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256&device_id=${device.deviceId}`;

    const startRes = await registryDo.fetch(
      new Request(startUrl, {
        method: "GET",
        headers: { Cookie: `foo=bar; CF_Authorization=${jwt}` },
      }),
    );
    assert.equal(startRes.status, 302);
    const location = startRes.headers.get("location") ?? "";
    const parsedLoc = new URL(location);
    assert.equal(`${parsedLoc.origin}${parsedLoc.pathname}`, LOOPBACK_REDIRECT);
    assert.equal(parsedLoc.searchParams.get("state"), state);
    const code = parsedLoc.searchParams.get("code") ?? "";
    assert.ok(code.length >= 32);

    const completeRes = await registryDo.fetch(
      new Request(`${EDGE_ORIGIN}${BROWSER_ENROLL_COMPLETE_PATH}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code,
          codeVerifier: CODE_VERIFIER,
          redirectUri: LOOPBACK_REDIRECT,
          ...device,
        }),
      }),
    );
    assert.equal(completeRes.status, 201);
    const completeBody = (await completeRes.json()) as Record<string, unknown>;
    assert.equal(completeBody.ok, true);
    assert.equal(completeBody.deviceId, device.deviceId);
    assert.equal(completeBody.email, "alice@example.com");

    // Replaying the same one-time code must fail.
    const replayRes = await registryDo.fetch(
      new Request(`${EDGE_ORIGIN}${BROWSER_ENROLL_COMPLETE_PATH}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code,
          codeVerifier: CODE_VERIFIER,
          redirectUri: LOOPBACK_REDIRECT,
          ...device,
        }),
      }),
    );
    assert.equal(replayRes.status, 401);
    assert.equal(((await replayRes.json()) as Record<string, unknown>).error, "invalid_or_expired_code");
  });

  it("burns one-time code on PKCE verifier mismatch and rejects expired grants", async () => {
    const { jwt, fetcher } = await createAccessFixture();
    let nowMs = FIXED_NOW_MS;
    const registryDo = new DeviceRegistryDO(
      createMemoryState(),
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE },
      { nowMs: () => nowMs, jwksCache: new JwksCache(), fetcher },
    );

    const device = await createDevicePopPayload(nowMs);
    const redirectUri = "coval://edge-enroll";
    const challenge = await computePkceChallengeS256(CODE_VERIFIER);
    const startUrl = `${EDGE_ORIGIN}${BROWSER_ENROLL_START_PATH}?response_type=code&redirect_uri=${encodeURIComponent(redirectUri)}&state=s1&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256`;

    const startRes = await registryDo.fetch(
      new Request(startUrl, { headers: { "Cf-Access-Jwt-Assertion": jwt } }),
    );
    assert.equal(startRes.status, 302);
    const code = new URL(startRes.headers.get("location")!).searchParams.get("code")!;

    const wrongVerifierRes = await registryDo.fetch(
      new Request(`${EDGE_ORIGIN}${BROWSER_ENROLL_COMPLETE_PATH}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code,
          codeVerifier: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          redirectUri,
          ...device,
        }),
      }),
    );
    assert.equal(wrongVerifierRes.status, 401);
    assert.equal(((await wrongVerifierRes.json()) as Record<string, unknown>).error, "pkce_verification_failed");

    // Second attempt even with the right verifier fails because the grant was burned.
    const burnedRes = await registryDo.fetch(
      new Request(`${EDGE_ORIGIN}${BROWSER_ENROLL_COMPLETE_PATH}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code,
          codeVerifier: CODE_VERIFIER,
          redirectUri,
          ...device,
        }),
      }),
    );
    assert.equal(burnedRes.status, 401);

    // Issue another grant and advance clock past 120s TTL.
    const startRes2 = await registryDo.fetch(
      new Request(startUrl, { headers: { "Cf-Access-Jwt-Assertion": jwt } }),
    );
    const code2 = new URL(startRes2.headers.get("location")!).searchParams.get("code")!;
    nowMs += 121_000;
    const expiredRes = await registryDo.fetch(
      new Request(`${EDGE_ORIGIN}${BROWSER_ENROLL_COMPLETE_PATH}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code: code2,
          codeVerifier: CODE_VERIFIER,
          redirectUri,
          ...device,
        }),
      }),
    );
    assert.equal(expiredRes.status, 401);
  });

  it("rejects untrusted redirect_uri, missing JWT, and device_id mismatch", async () => {
    const { jwt, fetcher } = await createAccessFixture();
    const registryDo = new DeviceRegistryDO(
      createMemoryState(),
      { CF_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN, CF_ACCESS_AUD: AUDIENCE },
      { nowMs: () => FIXED_NOW_MS, jwksCache: new JwksCache(), fetcher },
    );
    const challenge = await computePkceChallengeS256(CODE_VERIFIER);

    const badRedirect = await registryDo.fetch(
      new Request(
        `${EDGE_ORIGIN}${BROWSER_ENROLL_START_PATH}?response_type=code&redirect_uri=${encodeURIComponent(UNTRUSTED_REDIRECT)}&state=s1&code_challenge=${challenge}&code_challenge_method=S256`,
        { headers: { "Cf-Access-Jwt-Assertion": jwt } },
      ),
    );
    assert.equal(badRedirect.status, 400);

    const noJwt = await registryDo.fetch(
      new Request(
        `${EDGE_ORIGIN}${BROWSER_ENROLL_START_PATH}?response_type=code&redirect_uri=${encodeURIComponent("coval://edge-enroll")}&state=s1&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
    );
    assert.equal(noJwt.status, 401);

    const device = await createDevicePopPayload(FIXED_NOW_MS);
    const otherId = "f".repeat(64);
    const boundStart = await registryDo.fetch(
      new Request(
        `${EDGE_ORIGIN}${BROWSER_ENROLL_START_PATH}?response_type=code&redirect_uri=${encodeURIComponent("coval://edge-enroll")}&state=s1&code_challenge=${challenge}&code_challenge_method=S256&device_id=${otherId}`,
        { headers: { "Cf-Access-Jwt-Assertion": jwt } },
      ),
    );
    assert.equal(boundStart.status, 302);
    const boundCode = new URL(boundStart.headers.get("location")!).searchParams.get("code")!;

    const mismatchRes = await registryDo.fetch(
      new Request(`${EDGE_ORIGIN}${BROWSER_ENROLL_COMPLETE_PATH}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code: boundCode,
          codeVerifier: CODE_VERIFIER,
          redirectUri: "coval://edge-enroll",
          ...device,
        }),
      }),
    );
    assert.equal(mismatchRes.status, 400);
    assert.equal(((await mismatchRes.json()) as Record<string, unknown>).error, "device_id_mismatch");
  });
});
