import test from "node:test";
import assert from "node:assert/strict";
import {
  SECURITY_HEADERS,
  base64UrlDecode,
  base64UrlEncode,
  bytesToHex,
  computeCallerProofHex,
  constantTimeEqualBytes,
  constantTimeEqualString,
  hexToBytes,
  isHexString,
  openWakeTicket,
  sealWakeTicket,
  secureJson,
  verifyCallerProofHex,
} from "./crypto.ts";

const TEST_K_GW_HEX = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const OTHER_K_GW_HEX = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
const CALLER_HASH = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const TARGET_ID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

async function encryptCustomWakeTicket(
  kGwHex: string,
  plaintextObj: unknown,
  aad?: Uint8Array,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    hexToBytes(kGwHex),
    { name: "AES-GCM" },
    false,
    ["encrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const alg: AesGcmParams = aad ? { name: "AES-GCM", iv, additionalData: aad } : { name: "AES-GCM", iv };
  const cipherBuf = await crypto.subtle.encrypt(alg, key, new TextEncoder().encode(JSON.stringify(plaintextObj)));
  const cipherBytes = new Uint8Array(cipherBuf);
  const combined = new Uint8Array(iv.length + cipherBytes.length);
  combined.set(iv, 0);
  combined.set(cipherBytes, iv.length);
  return base64UrlEncode(combined);
}

test("isHexString, hexToBytes, and bytesToHex round-trip and reject invalid inputs", () => {
  assert.equal(isHexString("0a1B2c", 6), true);
  assert.equal(isHexString("0a1B2c", 8), false);
  assert.equal(isHexString("abc"), false); // odd length
  assert.equal(isHexString("zzzz"), false);
  assert.equal(isHexString(""), false);

  const bytes = hexToBytes("00ff0a1b");
  assert.deepEqual(Array.from(bytes), [0x00, 0xff, 0x0a, 0x1b]);
  assert.equal(bytesToHex(bytes), "00ff0a1b");

  assert.throws(() => hexToBytes("123"), /Invalid hex string/);
  assert.throws(() => hexToBytes("gg"), /Invalid hex string/);
});

test("base64UrlEncode and base64UrlDecode round-trip URL-safe bytes without padding", () => {
  // Bytes chosen to exercise '+'/'-' and '/'/'_' and padding removal.
  const raw = new Uint8Array([0xfb, 0xff, 0xfe, 0x00, 0x3f, 0x3e, 0x80]);
  const encoded = base64UrlEncode(raw);
  assert.ok(!encoded.includes("+"));
  assert.ok(!encoded.includes("/"));
  assert.ok(!encoded.includes("="));

  const decoded = base64UrlDecode(encoded);
  assert.deepEqual(Array.from(decoded), Array.from(raw));
});

test("constantTimeEqualBytes and constantTimeEqualString handle equal, unequal, and length mismatches", async () => {
  assert.equal(constantTimeEqualBytes(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3])), true);
  assert.equal(constantTimeEqualBytes(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4])), false);
  assert.equal(constantTimeEqualBytes(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3])), false);
  assert.equal(constantTimeEqualBytes(new Uint8Array([]), new Uint8Array([])), true);

  assert.equal(await constantTimeEqualString("secret-token", "secret-token"), true);
  assert.equal(await constantTimeEqualString("secret-token", "secret-tokeN"), false);
  assert.equal(await constantTimeEqualString("short", "much-longer-string"), false);
  assert.equal(await constantTimeEqualString("", ""), true);
});

test("constantTimeEqualBytes delegates to crypto.subtle.timingSafeEqual when available", () => {
  const subtle = crypto.subtle as unknown as {
    timingSafeEqual?: (a: ArrayBufferView | ArrayBuffer, b: ArrayBufferView | ArrayBuffer) => boolean;
  };
  const hadOwn = Object.prototype.hasOwnProperty.call(subtle, "timingSafeEqual");
  const original = subtle.timingSafeEqual;

  let calls = 0;
  subtle.timingSafeEqual = (a, b) => {
    calls += 1;
    const ua = a instanceof Uint8Array ? a : new Uint8Array(a as ArrayBuffer);
    const ub = b instanceof Uint8Array ? b : new Uint8Array(b as ArrayBuffer);
    return ua.length === ub.length && ua.every((v, i) => v === ub[i]);
  };

  try {
    assert.equal(constantTimeEqualBytes(new Uint8Array([7, 8]), new Uint8Array([7, 8])), true);
    assert.equal(constantTimeEqualBytes(new Uint8Array([7, 8]), new Uint8Array([7, 9])), false);
    assert.equal(calls, 2);

    // Length mismatch returns false before calling timingSafeEqual.
    assert.equal(constantTimeEqualBytes(new Uint8Array([7]), new Uint8Array([7, 8])), false);
    assert.equal(calls, 2);
  } finally {
    if (hadOwn) {
      subtle.timingSafeEqual = original;
    } else {
      delete subtle.timingSafeEqual;
    }
  }
});

test("sealWakeTicket and openWakeTicket round-trip and reject tampering, wrong key, AAD, and invalid payloads", async () => {
  const payload = {
    fcmToken: "fcm-registration-token-sample",
    targetDeviceId: TARGET_ID,
    callerAuthPubHash: CALLER_HASH,
    expMs: 1_767_200_300_000,
  };

  const ticket = await sealWakeTicket(TEST_K_GW_HEX, payload);
  const opened = await openWakeTicket(TEST_K_GW_HEX, ticket);
  assert.deepEqual(opened, payload);

  // Wrong K_GW_HEX must fail AES-GCM authentication.
  await assert.rejects(() => openWakeTicket(OTHER_K_GW_HEX, ticket));

  // Flipping one byte in ciphertext must fail AES-GCM authentication.
  const raw = base64UrlDecode(ticket);
  raw[raw.length - 1] ^= 0x01;
  await assert.rejects(() => openWakeTicket(TEST_K_GW_HEX, base64UrlEncode(raw)));

  // Missing or wrong AAD must fail AES-GCM authentication.
  const noAadTicket = await encryptCustomWakeTicket(TEST_K_GW_HEX, payload);
  await assert.rejects(() => openWakeTicket(TEST_K_GW_HEX, noAadTicket));

  const wrongAadTicket = await encryptCustomWakeTicket(
    TEST_K_GW_HEX,
    payload,
    new TextEncoder().encode("wrong-aad"),
  );
  await assert.rejects(() => openWakeTicket(TEST_K_GW_HEX, wrongAadTicket));

  // Valid AAD/key but malformed payload field types must throw Invalid wakeTicket payload.
  const validAad = new TextEncoder().encode("coval-wake-ticket-v5");
  const badExpTicket = await encryptCustomWakeTicket(
    TEST_K_GW_HEX,
    { ...payload, expMs: "not-a-number" },
    validAad,
  );
  await assert.rejects(() => openWakeTicket(TEST_K_GW_HEX, badExpTicket), /Invalid wakeTicket payload/);

  const missingFieldTicket = await encryptCustomWakeTicket(
    TEST_K_GW_HEX,
    { fcmToken: "t", targetDeviceId: TARGET_ID },
    validAad,
  );
  await assert.rejects(() => openWakeTicket(TEST_K_GW_HEX, missingFieldTicket), /Invalid wakeTicket payload/);

  // Malformed short ticket (<= 28 bytes = 12B IV + 16B tag) must throw.
  await assert.rejects(
    () => openWakeTicket(TEST_K_GW_HEX, base64UrlEncode(new Uint8Array(28))),
    /Malformed wakeTicket/,
  );

  // Invalid K_GW_HEX length must throw.
  await assert.rejects(() => sealWakeTicket("abcd", payload), /K_GW_HEX must be 64 hex/);
});

test("computeCallerProofHex and verifyCallerProofHex validate proofs case-insensitively and fail closed", async () => {
  const ts = 1_767_200_000_000;
  const nonce = "00112233445566778899aabbccddeeff";
  const proof = await computeCallerProofHex(CALLER_HASH, TARGET_ID, ts, nonce);
  assert.equal(proof.length, 64);

  assert.equal(await verifyCallerProofHex(CALLER_HASH, TARGET_ID, ts, nonce, proof), true);
  assert.equal(
    await verifyCallerProofHex(CALLER_HASH, TARGET_ID.toUpperCase(), ts, nonce.toUpperCase(), proof.toUpperCase()),
    true,
  );

  // Tampered inputs fail closed.
  assert.equal(await verifyCallerProofHex(CALLER_HASH, TARGET_ID, ts + 1, nonce, proof), false);
  assert.equal(await verifyCallerProofHex(CALLER_HASH, TARGET_ID, ts, "ff" + nonce.slice(2), proof), false);
  assert.equal(await verifyCallerProofHex(CALLER_HASH, TARGET_ID, ts, nonce, "00".repeat(32)), false);

  // Invalid hex lengths return false rather than throwing.
  assert.equal(await verifyCallerProofHex("short", TARGET_ID, ts, nonce, proof), false);
  assert.equal(await verifyCallerProofHex(CALLER_HASH, TARGET_ID, ts, nonce, "short"), false);
});

test("secureJson attaches all SECURITY_HEADERS and merges extra headers", async () => {
  const res = secureJson({ ok: true }, 201, { "X-Custom": "1" });
  assert.equal(res.status, 201);
  assert.deepEqual(await res.json(), { ok: true });
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    assert.equal(res.headers.get(k), v);
  }
  assert.equal(res.headers.get("X-Custom"), "1");
});
