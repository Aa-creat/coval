import { decodeStandardBase64 } from "./access-jwt.ts";

export const MAX_REASON_LENGTH = 256;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

export type BoundedJsonResult =
  | { ok: true; obj: Record<string, unknown> }
  | { ok: false; status: number; error: string };

export interface VerifyDevicePayload {
  method: string;
  path: string;
  body: Uint8Array<ArrayBuffer>;
  deviceId: string;
  alg: string;
  timestampMs: number;
  nonceHex: string;
  signatureB64Url: string;
}

export type ParseVerifyDeviceResult =
  | { ok: true; payload: VerifyDevicePayload }
  | { ok: false; status: number; error: string };

export interface RevokeDevicePayload {
  deviceId: string;
  reason?: string;
}

export type ParseRevokeDeviceResult =
  | { ok: true; payload: RevokeDevicePayload }
  | { ok: false; status: number; error: string };

export function isJsonContentType(raw: string | null): boolean {
  if (!raw) return false;
  const mediaType = raw.split(";", 1)[0]?.trim().toLowerCase();
  return mediaType === "application/json";
}

export function sanitizeRateKey(raw: string, fallback: string): string {
  const cleaned = raw.trim().replace(/[^A-Za-z0-9._:@/-]/g, "_").slice(0, 120);
  return cleaned.length > 0 ? cleaned : fallback;
}

export function extractClientKey(request: Request): string {
  const cfIp = request.headers.get("cf-connecting-ip");
  return cfIp && cfIp.trim().length > 0 ? sanitizeRateKey(cfIp, "unknown") : "anonymous";
}

export async function readBoundedJsonObject(
  request: Request,
  maxBytes: number,
): Promise<BoundedJsonResult> {
  if (!isJsonContentType(request.headers.get("content-type"))) {
    return { ok: false, status: 415, error: "unsupported_media_type" };
  }
  const declared = request.headers.get("content-length")?.trim();
  if (declared && /^\d+$/.test(declared) && Number(declared) > maxBytes) {
    return { ok: false, status: 413, error: "payload_too_large" };
  }
  if (!request.body) {
    return { ok: false, status: 400, error: "empty_body" };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel("payload_too_large").catch(() => undefined);
        return { ok: false, status: 413, error: "payload_too_large" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, status: 400, error: "body_read_failed" };
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  let text: string;
  try {
    text = TEXT_DECODER.decode(merged);
  } catch {
    return { ok: false, status: 400, error: "invalid_utf8" };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, status: 400, error: "invalid_json" };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { ok: false, status: 400, error: "invalid_json_object" };
  }
  return { ok: true, obj: parsed as Record<string, unknown> };
}

export function parseVerifyDevicePayload(obj: Record<string, unknown>): ParseVerifyDeviceResult {
  if (
    typeof obj.method !== "string" ||
    typeof obj.path !== "string" ||
    typeof obj.deviceId !== "string" ||
    typeof obj.alg !== "string" ||
    typeof obj.timestampMs !== "number" ||
    !Number.isFinite(obj.timestampMs) ||
    typeof obj.nonceHex !== "string" ||
    typeof obj.signatureB64Url !== "string" ||
    (obj.bodyB64 !== undefined && typeof obj.bodyB64 !== "string")
  ) {
    return { ok: false, status: 400, error: "missing_or_invalid_fields" };
  }

  let bodyBytes: Uint8Array<ArrayBuffer>;
  if (!obj.bodyB64) {
    bodyBytes = new Uint8Array(new ArrayBuffer(0));
  } else {
    const decoded = decodeStandardBase64(obj.bodyB64);
    if (!decoded) return { ok: false, status: 400, error: "invalid_body_base64" };
    bodyBytes = decoded;
  }

  return {
    ok: true,
    payload: {
      method: obj.method,
      path: obj.path,
      body: bodyBytes,
      deviceId: obj.deviceId,
      alg: obj.alg,
      timestampMs: obj.timestampMs,
      nonceHex: obj.nonceHex,
      signatureB64Url: obj.signatureB64Url,
    },
  };
}

export function parseRevokeDevicePayload(obj: Record<string, unknown>): ParseRevokeDeviceResult {
  const { deviceId, reason } = obj;
  if (typeof deviceId !== "string") {
    return { ok: false, status: 400, error: "missing_device_id" };
  }
  if (
    reason !== undefined &&
    (typeof reason !== "string" || reason.length > MAX_REASON_LENGTH || CONTROL_CHAR_RE.test(reason))
  ) {
    return { ok: false, status: 400, error: "invalid_reason" };
  }
  return { ok: true, payload: { deviceId, reason } };
}
