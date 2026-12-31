import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  type EnrollmentRecord,
  handleAccessEnrollmentRequest,
} from "./access-enrollment-handler.ts";
import {
  ENROLL_TRANSCRIPT_PREFIX,
  type FetchLike,
  JwksCache,
  sha256Hex,
} from "./access-jwt.ts";

const TEAM_DOMAIN = "coval-test.cloudflareaccess.com";
const AUDIENCE = "coval-enroll-aud-001";
const KID = "access-es256-kid-1";
const FIXED_NOW_MS = 1_770_000_000_000;
const NONCE_HEX = "0123456789abcdef0123456789abcdef";

function toBase64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function encodeJsonB64Url(obj: Record<string, unknown>): string {
  return toBase64Url(new TextEncoder().encode(JSON.stringify(obj)));
}

async function createAccessFixture(): Promise<{ jwt: string; fetcher: FetchLike }> {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;

  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const jwksPayload = {
    keys: [{ ...pubJwk, kid: KID, alg: "ES256", use: "sig" }],
  };

  const nowSec = Math.floor(FIXED_NOW_MS / 1000);
  const headerB64 = encodeJsonB64Url({ alg: "ES256", kid: KID, typ: "JWT" });
  const payloadB64 = encodeJsonB64Url({
    iss: `https://${TEAM_DOMAIN}`,
    aud: [AUDIENCE],
    sub: "user-sub-42",
    email: "alice@example.com",
    iat: nowSec - 10,
    exp: nowSec + 300,
  });

  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const sig = new Uint8Array(
    (await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      kp.privateKey,
      signingInput,
    )) as ArrayBuffer,
  );
  const jwt = `${headerB64}.${payloadB64}.${toBase64Url(sig)}`;

  const fetcher: FetchLike = async () => ({
    ok: true,
    status: 200,
    json: async () => jwksPayload,
  });

  return { jwt, fetcher };
}

async function createEs256EnrollmentPayload(
  timestampMs = FIXED_NOW_MS,
  extra: Record<string, unknown> = {},
): Promise<Record<string, unknown>> {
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
    ...extra,
  };
}

describe("handleAccessEnrollmentRequest", () => {
  it("enrolls a valid ES256 device with Cloudflare Access JWT and returns 201", async () => {
    const { jwt, fetcher } = await createAccessFixture();
    const payload = await createEs256EnrollmentPayload(FIXED_NOW_MS, { label: " Pixel 9 Pro " });
    const saved: EnrollmentRecord[] = [];

    const req = new Request("https://edge.coval.test/v1/enroll", {
      method: "POST",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cf-Access-Jwt-Assertion": jwt,
      },
      body: JSON.stringify(payload),
    });

    const res = await handleAccessEnrollmentRequest(req, {
      config: { teamDomain: TEAM_DOMAIN, audience: AUDIENCE },
      cache: new JwksCache(),
      fetcher,
      nowMs: () => FIXED_NOW_MS,
      sink: (record) => {
        saved.push(record);
        return { ok: true, created: true };
      },
    });

    assert.equal(res.status, 201);
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    const json = (await res.json()) as Record<string, unknown>;
    assert.equal(json.ok, true);
    assert.equal(json.deviceId, payload.deviceId);
    assert.equal(saved.length, 1);
    assert.equal(saved[0].label, "Pixel 9 Pro");
    assert.equal(saved[0].enrolledByEmail, "alice@example.com");
    assert.equal(saved[0].enrolledBySub, "user-sub-42");
  });

  it("rejects non-POST, non-JSON, and missing Access JWT", async () => {
    const baseOpts = {
      config: { teamDomain: TEAM_DOMAIN, audience: AUDIENCE },
      cache: new JwksCache(),
      nowMs: () => FIXED_NOW_MS,
      sink: () => ({ ok: true as const }),
    };

    const getRes = await handleAccessEnrollmentRequest(
      new Request("https://edge.coval.test/v1/enroll", { method: "GET" }),
      baseOpts,
    );
    assert.equal(getRes.status, 405);
    assert.equal(getRes.headers.get("allow"), "POST");

    const ctRes = await handleAccessEnrollmentRequest(
      new Request("https://edge.coval.test/v1/enroll", {
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: "{}",
      }),
      baseOpts,
    );
    assert.equal(ctRes.status, 415);

    const noJwtRes = await handleAccessEnrollmentRequest(
      new Request("https://edge.coval.test/v1/enroll", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      }),
      baseOpts,
    );
    assert.equal(noJwtRes.status, 401);
  });

  it("rejects oversized streaming payloads with 413", async () => {
    const { jwt, fetcher } = await createAccessFixture();
    const oversized = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(600).fill(65));
        controller.enqueue(new Uint8Array(600).fill(66));
        controller.close();
      },
    });

    const req = new Request("https://edge.coval.test/v1/enroll", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Cf-Access-Jwt-Assertion": jwt,
      },
      body: oversized,
      duplex: "half",
    } as RequestInit);

    const res = await handleAccessEnrollmentRequest(req, {
      config: { teamDomain: TEAM_DOMAIN, audience: AUDIENCE },
      cache: new JwksCache(),
      fetcher,
      nowMs: () => FIXED_NOW_MS,
      maxBodyBytes: 1024,
      sink: () => ({ ok: true }),
    });

    assert.equal(res.status, 413);
  });

  it("rejects control chars in label (including leading/trailing) and propagates PoP skew and sink errors", async () => {
    const { jwt, fetcher } = await createAccessFixture();

    for (const badLabel of ["Desktop\r\nEvil", "Pixel\r\n", "\r\n", "\tPixel"]) {
      const badLabelPayload = await createEs256EnrollmentPayload(FIXED_NOW_MS, {
        label: badLabel,
      });
      const badLabelRes = await handleAccessEnrollmentRequest(
        new Request("https://edge.coval.test/v1/enroll", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Cf-Access-Jwt-Assertion": jwt,
          },
          body: JSON.stringify(badLabelPayload),
        }),
        {
          config: { teamDomain: TEAM_DOMAIN, audience: AUDIENCE },
          cache: new JwksCache(),
          fetcher,
          nowMs: () => FIXED_NOW_MS,
          sink: () => ({ ok: true }),
        },
      );
      assert.equal(badLabelRes.status, 400);
    }

    const skewedPayload = await createEs256EnrollmentPayload(FIXED_NOW_MS - 120_000);
    const skewRes = await handleAccessEnrollmentRequest(
      new Request("https://edge.coval.test/v1/enroll", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Cf-Access-Jwt-Assertion": jwt,
        },
        body: JSON.stringify(skewedPayload),
      }),
      {
        config: { teamDomain: TEAM_DOMAIN, audience: AUDIENCE },
        cache: new JwksCache(),
        fetcher,
        nowMs: () => FIXED_NOW_MS,
        sink: () => ({ ok: true }),
      },
    );
    assert.equal(skewRes.status, 409);

    const validPayload = await createEs256EnrollmentPayload(FIXED_NOW_MS);
    const conflictRes = await handleAccessEnrollmentRequest(
      new Request("https://edge.coval.test/v1/enroll", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Cf-Access-Jwt-Assertion": jwt,
        },
        body: JSON.stringify(validPayload),
      }),
      {
        config: { teamDomain: TEAM_DOMAIN, audience: AUDIENCE },
        cache: new JwksCache(),
        fetcher,
        nowMs: () => FIXED_NOW_MS,
        sink: () => ({ ok: false, status: 409, error: "device_already_enrolled" }),
      },
    );
    assert.equal(conflictRes.status, 409);

    const sinkThrowRes = await handleAccessEnrollmentRequest(
      new Request("https://edge.coval.test/v1/enroll", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Cf-Access-Jwt-Assertion": jwt,
        },
        body: JSON.stringify(validPayload),
      }),
      {
        config: { teamDomain: TEAM_DOMAIN, audience: AUDIENCE },
        cache: new JwksCache(),
        fetcher,
        nowMs: () => FIXED_NOW_MS,
        sink: async () => {
          throw new Error("storage offline");
        },
      },
    );
    assert.equal(sinkThrowRes.status, 500);
    assert.equal(sinkThrowRes.headers.get("cache-control"), "no-store");
    assert.equal(sinkThrowRes.headers.get("pragma"), "no-cache");
    assert.equal(sinkThrowRes.headers.get("x-content-type-options"), "nosniff");
    const sinkErrJson = (await sinkThrowRes.json()) as Record<string, unknown>;
    assert.deepEqual(sinkErrJson, { ok: false, error: "sink_error" });
  });

  it("supports ML-DSA-65 via injected pqcVerifier and returns 501 when unavailable", async () => {
    const { jwt, fetcher } = await createAccessFixture();
    const fakePub = new Uint8Array(64).fill(7);
    const deviceId = await sha256Hex(fakePub);
    const pqcPayload = {
      deviceId,
      alg: "ML-DSA-65",
      devicePubKeyB64: toBase64(fakePub),
      timestampMs: FIXED_NOW_MS,
      nonceHex: NONCE_HEX,
      popSignatureB64Url: toBase64Url(new Uint8Array(32).fill(9)),
    };

    const noVerifierRes = await handleAccessEnrollmentRequest(
      new Request("https://edge.coval.test/v1/enroll", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Cf-Access-Jwt-Assertion": jwt,
        },
        body: JSON.stringify(pqcPayload),
      }),
      {
        config: { teamDomain: TEAM_DOMAIN, audience: AUDIENCE },
        cache: new JwksCache(),
        fetcher,
        nowMs: () => FIXED_NOW_MS,
        sink: () => ({ ok: true }),
      },
    );
    assert.equal(noVerifierRes.status, 501);

    const okRes = await handleAccessEnrollmentRequest(
      new Request("https://edge.coval.test/v1/enroll", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Cf-Access-Jwt-Assertion": jwt,
        },
        body: JSON.stringify(pqcPayload),
      }),
      {
        config: { teamDomain: TEAM_DOMAIN, audience: AUDIENCE },
        cache: new JwksCache(),
        fetcher,
        nowMs: () => FIXED_NOW_MS,
        pqcVerifier: (alg) => alg === "ML-DSA-65",
        sink: () => ({ ok: true, created: false }),
      },
    );
    assert.equal(okRes.status, 200);
  });
});
