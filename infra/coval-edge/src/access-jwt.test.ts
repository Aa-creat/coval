import assert from "node:assert/strict";
import test from "node:test";
import {
  ENROLL_TRANSCRIPT_PREFIX,
  JwksCache,
  sha256Hex,
  verifyCloudflareAccessJwt,
  verifyEnrollmentPop,
  type EdgeEnrollmentRequest,
  type FetchLike,
} from "./access-jwt.ts";

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function toBase64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

async function signJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
  alg: "RS256" | "ES256",
): Promise<string> {
  const enc = new TextEncoder();
  const h = toBase64Url(enc.encode(JSON.stringify(header)));
  const p = toBase64Url(enc.encode(JSON.stringify(payload)));
  const signingInput = new Uint8Array(enc.encode(`${h}.${p}`));
  const sigAlg = alg === "RS256" ? { name: "RSASSA-PKCS1-v1_5" } : { name: "ECDSA", hash: "SHA-256" };
  const sig = new Uint8Array(await crypto.subtle.sign(sigAlg, privateKey, signingInput));
  return `${h}.${p}.${toBase64Url(sig)}`;
}

test("verifyCloudflareAccessJwt accepts valid RS256 token and caches JWKS", async () => {
  const kp = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pubJwk = { ...((await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey), kid: "kid-rsa-1" };
  let fetchCount = 0;
  const fetcher: FetchLike = async () => {
    fetchCount++;
    return { ok: true, status: 200, json: async () => ({ keys: [pubJwk] }) };
  };

  const nowMs = 1_750_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);
  const token = await signJwt(
    { alg: "RS256", typ: "JWT", kid: "kid-rsa-1" },
    { iss: "https://coval.cloudflareaccess.com", aud: ["aud-coval-enroll"], sub: "user-123", exp: nowSec + 300 },
    kp.privateKey,
    "RS256",
  );

  const cache = new JwksCache();
  const cfg = { teamDomain: "coval.cloudflareaccess.com", audience: "aud-coval-enroll" };
  const r1 = await verifyCloudflareAccessJwt(token, cfg, { nowMs, cache, fetcher });
  const r2 = await verifyCloudflareAccessJwt(token, cfg, { nowMs: nowMs + 1000, cache, fetcher });

  assert.equal(r1.ok, true);
  assert.equal(r1.claims?.sub, "user-123");
  assert.equal(r2.ok, true);
  assert.equal(fetchCount, 1);
});

test("verifyCloudflareAccessJwt rejects expired, wrong audience, wrong issuer, and tampered ES256 tokens", async () => {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pubJwk = { ...((await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey), kid: "kid-ec-1" };
  const fetcher: FetchLike = async () => ({ ok: true, status: 200, json: async () => ({ keys: [pubJwk] }) });

  const nowMs = 1_750_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);
  const cfg = { teamDomain: "https://coval.cloudflareaccess.com/", audience: "aud-prod" };

  const valid = await signJwt(
    { alg: "ES256", kid: "kid-ec-1" },
    { iss: "https://coval.cloudflareaccess.com", aud: "aud-prod", email: "owner@example.com", exp: nowSec + 120 },
    kp.privateKey,
    "ES256",
  );
  assert.equal((await verifyCloudflareAccessJwt(valid, cfg, { nowMs, fetcher })).ok, true);

  const expired = await signJwt(
    { alg: "ES256", kid: "kid-ec-1" },
    { iss: "https://coval.cloudflareaccess.com", aud: "aud-prod", email: "owner@example.com", exp: nowSec - 120 },
    kp.privateKey,
    "ES256",
  );
  assert.equal((await verifyCloudflareAccessJwt(expired, cfg, { nowMs, fetcher })).error, "jwt_expired");

  const wrongAud = await signJwt(
    { alg: "ES256", kid: "kid-ec-1" },
    { iss: "https://coval.cloudflareaccess.com", aud: ["aud-other"], email: "owner@example.com", exp: nowSec + 120 },
    kp.privateKey,
    "ES256",
  );
  assert.equal((await verifyCloudflareAccessJwt(wrongAud, cfg, { nowMs, fetcher })).error, "jwt_audience_mismatch");

  const wrongIss = await signJwt(
    { alg: "ES256", kid: "kid-ec-1" },
    { iss: "https://evil.cloudflareaccess.com", aud: "aud-prod", email: "owner@example.com", exp: nowSec + 120 },
    kp.privateKey,
    "ES256",
  );
  assert.equal((await verifyCloudflareAccessJwt(wrongIss, cfg, { nowMs, fetcher })).error, "jwt_issuer_mismatch");

  const tampered = valid.slice(0, -4) + (valid.endsWith("AAAA") ? "BBBB" : "AAAA");
  assert.equal((await verifyCloudflareAccessJwt(tampered, cfg, { nowMs, fetcher })).error, "jwt_signature_invalid");
});

test("verifyEnrollmentPop validates ES256 coval-enroll-v5 transcript and rejects tampering/skew", async () => {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const spkiBytes = new Uint8Array((await crypto.subtle.exportKey("spki", kp.publicKey)) as ArrayBuffer);
  const deviceId = await sha256Hex(spkiBytes);
  const nowMs = 1_750_000_000_000;
  const nonceHex = "0123456789abcdef0123456789abcdef";
  const transcript = `${ENROLL_TRANSCRIPT_PREFIX}|${deviceId}|ES256|${nowMs}|${nonceHex}|${deviceId}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, new TextEncoder().encode(transcript)),
  );

  const req: EdgeEnrollmentRequest = {
    deviceId,
    alg: "ES256",
    devicePubKeyB64: toBase64(spkiBytes),
    timestampMs: nowMs,
    nonceHex,
    popSignatureB64Url: toBase64Url(sig),
  };

  assert.equal((await verifyEnrollmentPop(req, { nowMs })).ok, true);
  assert.equal((await verifyEnrollmentPop({ ...req, nonceHex: "fedcba9876543210fedcba9876543210" }, { nowMs })).error, "invalid_pop_signature");
  assert.equal((await verifyEnrollmentPop({ ...req, deviceId: "a".repeat(64) }, { nowMs })).error, "device_id_mismatch");
  assert.equal((await verifyEnrollmentPop(req, { nowMs: nowMs + 120_000 })).error, "timestamp_out_of_window");
});

test("verifyEnrollmentPop dispatches ML-DSA-65 to pluggable PQC verifier", async () => {
  const fakeSpki = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const deviceId = await sha256Hex(fakeSpki);
  const nowMs = 1_750_000_000_000;
  const req: EdgeEnrollmentRequest = {
    deviceId,
    alg: "ML-DSA-65",
    devicePubKeyB64: toBase64(fakeSpki),
    timestampMs: nowMs,
    nonceHex: "abcdef0123456789abcdef0123456789",
    popSignatureB64Url: toBase64Url(new Uint8Array(3309)),
  };

  assert.equal((await verifyEnrollmentPop(req, { nowMs })).status, 501);
  const okRes = await verifyEnrollmentPop(req, {
    nowMs,
    pqcVerifier: (alg, _spki, _msg, sig) => alg === "ML-DSA-65" && sig.byteLength === 3309,
  });
  assert.equal(okRes.ok, true);
});
