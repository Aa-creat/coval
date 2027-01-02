import assert from "node:assert/strict";
import test from "node:test";
import {
  decodeBase64Url,
  decodeStandardBase64,
  ENROLL_TRANSCRIPT_PREFIX,
  JwksCache,
  normalizeTeamDomain,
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
  const pubJwk = { ...((await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey), kid: "kid-rsa-1", use: "sig", alg: "RS256" };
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

  // Unknown kid inside cooldown window must not trigger an origin fetch storm
  const unknownKid = await signJwt(
    { alg: "RS256", kid: "kid-random-flood" },
    { iss: "https://coval.cloudflareaccess.com", aud: ["aud-coval-enroll"], sub: "user-123", exp: nowSec + 300 },
    kp.privateKey,
    "RS256",
  );
  const r3 = await verifyCloudflareAccessJwt(unknownKid, cfg, { nowMs: nowMs + 2000, cache, fetcher });
  assert.equal(r3.error, "jwt_key_not_found");
  assert.equal(fetchCount, 1);
});

test("verifyCloudflareAccessJwt rejects SSRF domains, invalid JWK use/alg, NaN skew, and tampered ES256 tokens", async () => {
  assert.equal(normalizeTeamDomain("coval.cloudflareaccess.com:8443"), null);
  assert.equal(normalizeTeamDomain("evil.example.com"), null);
  assert.equal(normalizeTeamDomain("a\\b.cloudflareaccess.com"), null);
  assert.equal(normalizeTeamDomain("https://coval.cloudflareaccess.com/"), "coval.cloudflareaccess.com");

  // Strict RFC 4648 §3.5 canonical Base64 / Base64Url check ("AB" has non-zero unused trailing bits)
  assert.equal(decodeBase64Url("AB"), null);
  assert.equal(decodeStandardBase64("AB=="), null);
  assert.ok(decodeBase64Url("AA"));
  assert.ok(decodeStandardBase64("AA=="));

  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pubJwk = { ...((await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey), kid: "kid-ec-1", use: "sig", alg: "ES256" };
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
  assert.equal((await verifyCloudflareAccessJwt(valid, cfg, { nowMs, cache: new JwksCache(), fetcher })).ok, true);
  assert.equal((await verifyCloudflareAccessJwt(valid, { ...cfg, clockSkewSec: Number.NaN }, { nowMs, cache: new JwksCache(), fetcher })).status, 500);
  assert.equal((await verifyCloudflareAccessJwt(valid, { ...cfg, clockSkewSec: -1 }, { nowMs, cache: new JwksCache(), fetcher })).status, 500);

  // JWK with wrong use ("enc") or wrong alg ("RS256") must be rejected
  const encFetcher: FetchLike = async () => ({ ok: true, status: 200, json: async () => ({ keys: [{ ...pubJwk, use: "enc" }] }) });
  assert.equal((await verifyCloudflareAccessJwt(valid, cfg, { nowMs, cache: new JwksCache(), fetcher: encFetcher })).error, "jwt_key_invalid");

  const wrongAlgFetcher: FetchLike = async () => ({ ok: true, status: 200, json: async () => ({ keys: [{ ...pubJwk, alg: "RS256" }] }) });
  assert.equal((await verifyCloudflareAccessJwt(valid, cfg, { nowMs, cache: new JwksCache(), fetcher: wrongAlgFetcher })).error, "jwt_key_invalid");

  // Network / JSON failure must return 401 instead of throwing
  const throwingFetcher: FetchLike = async () => {
    throw new Error("network_down");
  };
  assert.equal((await verifyCloudflareAccessJwt(valid, cfg, { nowMs, cache: new JwksCache(), fetcher: throwingFetcher })).error, "jwt_key_not_found");

  const expired = await signJwt(
    { alg: "ES256", kid: "kid-ec-1" },
    { iss: "https://coval.cloudflareaccess.com", aud: "aud-prod", email: "owner@example.com", exp: nowSec - 120 },
    kp.privateKey,
    "ES256",
  );
  assert.equal((await verifyCloudflareAccessJwt(expired, cfg, { nowMs, cache: new JwksCache(), fetcher })).error, "jwt_expired");

  const wrongAud = await signJwt(
    { alg: "ES256", kid: "kid-ec-1" },
    { iss: "https://coval.cloudflareaccess.com", aud: ["aud-other"], email: "owner@example.com", exp: nowSec + 120 },
    kp.privateKey,
    "ES256",
  );
  assert.equal((await verifyCloudflareAccessJwt(wrongAud, cfg, { nowMs, cache: new JwksCache(), fetcher })).error, "jwt_audience_mismatch");

  const wrongIss = await signJwt(
    { alg: "ES256", kid: "kid-ec-1" },
    { iss: "https://evil.cloudflareaccess.com", aud: "aud-prod", email: "owner@example.com", exp: nowSec + 120 },
    kp.privateKey,
    "ES256",
  );
  assert.equal((await verifyCloudflareAccessJwt(wrongIss, cfg, { nowMs, cache: new JwksCache(), fetcher })).error, "jwt_issuer_mismatch");

  const tampered = valid.slice(0, -4) + (valid.endsWith("AAAA") ? "BBBB" : "AAAA");
  assert.equal((await verifyCloudflareAccessJwt(tampered, cfg, { nowMs, cache: new JwksCache(), fetcher })).error, "jwt_signature_invalid");
});

test("verifyEnrollmentPop validates ES256 coval-enroll-v5 transcript and returns 409 on skew", async () => {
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

  const skewed = await verifyEnrollmentPop(req, { nowMs: nowMs + 120_000 });
  assert.equal(skewed.error, "timestamp_out_of_window");
  assert.equal(skewed.status, 409);

  assert.equal((await verifyEnrollmentPop(req, { nowMs, maxClockSkewMs: -1 })).status, 500);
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

test("verifyEnrollmentPop accepts unpadded base64url SPKI and canonicalizes to standard Base64", async () => {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey("spki", kp.publicKey)) as ArrayBuffer);
  const deviceId = await sha256Hex(spki);
  const nowMs = 1_750_000_000_000;
  const nonceHex = "0123456789abcdef0123456789abcdef";
  const transcript = `coval-enroll-v5|${deviceId}|ES256|${nowMs}|${nonceHex}|${deviceId}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      kp.privateKey,
      new TextEncoder().encode(transcript),
    ),
  );
  const req: EdgeEnrollmentRequest = {
    deviceId,
    alg: "ES256",
    devicePubKeyB64: toBase64Url(spki),
    timestampMs: nowMs,
    nonceHex,
    popSignatureB64Url: toBase64Url(sig),
  };

  const res = await verifyEnrollmentPop(req, { nowMs });
  assert.equal(res.ok, true);
  assert.equal(res.canonicalSpkiBase64, toBase64(spki));
});
