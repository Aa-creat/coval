export interface WakeTicketPayload {
  fcmToken: string;
  targetDeviceId: string;
  callerAuthPubHash: string;
  callerAuthAlg?: string;
  expMs: number;
}

type TimingSafeSubtle = {
  timingSafeEqual?: (a: ArrayBufferView | ArrayBuffer, b: ArrayBufferView | ArrayBuffer) => boolean;
};

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();
const TICKET_AAD = TEXT_ENCODER.encode("coval-wake-ticket-v5");

export const SECURITY_HEADERS: Record<string, string> = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store, no-cache, must-revalidate",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
};

export function secureJson(
  body: unknown,
  status: number,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...SECURITY_HEADERS, ...extraHeaders },
  });
}

export function isHexString(value: string, expectedLength?: number): boolean {
  if (expectedLength !== undefined && value.length !== expectedLength) {
    return false;
  }
  return /^[0-9a-fA-F]+$/.test(value) && value.length % 2 === 0;
}

export function hexToBytes(hex: string): Uint8Array {
  if (!isHexString(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((input.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  const subtle = crypto.subtle as unknown as TimingSafeSubtle;
  if (typeof subtle.timingSafeEqual === "function") {
    return subtle.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Constant-time string comparison via fixed 32-byte SHA-256 digests to prevent length side-channels.
 */
export async function constantTimeEqualString(a: string, b: string): Promise<boolean> {
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(a)),
    crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(b)),
  ]);
  return constantTimeEqualBytes(new Uint8Array(da), new Uint8Array(db));
}

async function importAesKey(kGwHex: string): Promise<CryptoKey> {
  if (!isHexString(kGwHex, 64)) {
    throw new Error("K_GW_HEX must be 64 hex characters (256-bit)");
  }
  const raw = hexToBytes(kGwHex);
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export async function sealWakeTicket(kGwHex: string, payload: WakeTicketPayload): Promise<string> {
  const key = await importAesKey(kGwHex);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = TEXT_ENCODER.encode(JSON.stringify(payload));
  const cipherBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: TICKET_AAD },
    key,
    plaintext,
  );
  const cipherBytes = new Uint8Array(cipherBuf);
  const combined = new Uint8Array(iv.length + cipherBytes.length);
  combined.set(iv, 0);
  combined.set(cipherBytes, iv.length);
  return base64UrlEncode(combined);
}

export async function openWakeTicket(kGwHex: string, ticket: string): Promise<WakeTicketPayload> {
  const combined = base64UrlDecode(ticket);
  if (combined.length <= 28) {
    throw new Error("Malformed wakeTicket");
  }
  const iv = combined.subarray(0, 12);
  const ciphertext = combined.subarray(12);
  const key = await importAesKey(kGwHex);
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: TICKET_AAD },
    key,
    ciphertext,
  );
  const parsed = JSON.parse(TEXT_DECODER.decode(plainBuf)) as Partial<WakeTicketPayload>;
  if (
    typeof parsed.fcmToken !== "string" ||
    typeof parsed.targetDeviceId !== "string" ||
    typeof parsed.callerAuthPubHash !== "string" ||
    (parsed.callerAuthAlg !== undefined && typeof parsed.callerAuthAlg !== "string") ||
    typeof parsed.expMs !== "number"
  ) {
    throw new Error("Invalid wakeTicket payload");
  }
  return parsed as WakeTicketPayload;
}

export async function computeCallerProofHex(
  callerAuthPubHash: string,
  targetDeviceId: string,
  timestampMs: number,
  nonceHex: string,
): Promise<string> {
  const keyBytes = hexToBytes(callerAuthPubHash);
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const msg = TEXT_ENCODER.encode(`coval-wake-v5|${targetDeviceId.toLowerCase()}|${timestampMs}|${nonceHex.toLowerCase()}`);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  return bytesToHex(sig);
}

export async function verifyCallerProofHex(
  callerAuthPubHash: string,
  targetDeviceId: string,
  timestampMs: number,
  nonceHex: string,
  callerProofHex: string,
): Promise<boolean> {
  if (!isHexString(callerProofHex, 64) || !isHexString(callerAuthPubHash, 64)) {
    return false;
  }
  const expectedHex = await computeCallerProofHex(
    callerAuthPubHash,
    targetDeviceId,
    timestampMs,
    nonceHex,
  );
  return constantTimeEqualBytes(hexToBytes(expectedHex), hexToBytes(callerProofHex));
}
