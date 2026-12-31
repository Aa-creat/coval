import { secureJson } from "./crypto.ts";
import { type ParsedDevicePopHeaders } from "./worker-device-auth.ts";

export const VERIFIED_SUBJECT_HEADER = "X-Coval-Subject";
export const VERIFIED_DEVICE_ID_HEADER = "X-Coval-Device-Id";

const DEFAULT_MAX_BODY_BYTES = 16_384;
const DECIMAL_INT_RE = /^\d+$/;
const HEX_64_RE = /^[0-9a-f]{64}$/;

const QUICK_PAIR_PUBLIC_TO_INTERNAL: ReadonlyMap<string, { method: "GET" | "POST"; internalPath: string }> =
  new Map([
    ["/v1/pair/request", { method: "POST", internalPath: "/internal/pair/request" }],
    ["/v1/pair/pending", { method: "GET", internalPath: "/internal/pair/pending" }],
    ["/v1/pair/accept", { method: "POST", internalPath: "/internal/pair/accept" }],
    ["/v1/pair/reject", { method: "POST", internalPath: "/internal/pair/reject" }],
    ["/v1/pair/cancel", { method: "POST", internalPath: "/internal/pair/cancel" }],
    ["/v1/pair/status", { method: "GET", internalPath: "/internal/pair/status" }],
  ]);

export type QuickPairVerifyResult =
  | { ok: true; subjectHash: string; deviceId: string }
  | { ok: false; status: number; error: string; retryAfterSec?: number };

export type QuickPairDeviceVerifier = (input: {
  method: string;
  pathname: string;
  bodyBytes: Uint8Array;
  headers: ParsedDevicePopHeaders;
  clientIp: string | null;
}) => Promise<QuickPairVerifyResult> | QuickPairVerifyResult;

export interface QuickPairAuthGateOptions {
  verifyDevicePop: QuickPairDeviceVerifier;
  maxBodyBytes?: number;
}

export type QuickPairGateOutcome =
  | {
      ok: true;
      subjectHash: string;
      deviceId: string;
      internalRequest: Request;
    }
  | {
      ok: false;
      response: Response;
    };

export function isQuickPairPublicPath(pathname: string): boolean {
  return QUICK_PAIR_PUBLIC_TO_INTERNAL.has(pathname);
}

function parsePopHeaders(
  request: Request,
): { ok: true; parsed: ParsedDevicePopHeaders } | { ok: false; response: Response } {
  const deviceId = request.headers.get("x-coval-device-id")?.trim().toLowerCase() ?? "";
  const alg = request.headers.get("x-coval-key-alg")?.trim() ?? "";
  const tsRaw = request.headers.get("x-coval-timestamp")?.trim() ?? "";
  const nonceHex = request.headers.get("x-coval-nonce")?.trim() ?? "";
  const signatureB64Url = request.headers.get("x-coval-signature")?.trim() ?? "";

  if (!HEX_64_RE.test(deviceId) || !alg || !DECIMAL_INT_RE.test(tsRaw) || !nonceHex || !signatureB64Url) {
    return { ok: false, response: secureJson({ ok: false, error: "invalid_device_auth_headers" }, 401) };
  }
  const timestampMs = Number(tsRaw);
  if (!Number.isSafeInteger(timestampMs)) {
    return { ok: false, response: secureJson({ ok: false, error: "invalid_device_auth_headers" }, 401) };
  }
  return {
    ok: true,
    parsed: { deviceId, alg, timestampMs, nonceHex, signatureB64Url },
  };
}

async function readBoundedBodyBytes(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; response: Response }> {
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const trimmed = contentLength.trim();
    if (!DECIMAL_INT_RE.test(trimmed)) {
      return { ok: false, response: secureJson({ ok: false, error: "invalid_content_length" }, 400) };
    }
    const parsedLen = Number(trimmed);
    if (!Number.isSafeInteger(parsedLen)) {
      return { ok: false, response: secureJson({ ok: false, error: "invalid_content_length" }, 400) };
    }
    if (parsedLen > maxBytes) {
      return { ok: false, response: secureJson({ ok: false, error: "payload_too_large" }, 413) };
    }
  }

  const reader = request.body?.getReader();
  if (!reader) {
    return { ok: true, bytes: new Uint8Array(0) };
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          return { ok: false, response: secureJson({ ok: false, error: "payload_too_large" }, 413) };
        }
        chunks.push(value);
      }
    }
  } catch {
    return { ok: false, response: secureJson({ ok: false, error: "body_read_failed" }, 400) };
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: merged };
}

/**
 * Worker-layer authentication gate for `/v1/pair/*` routes (`spec/edge-doorbell.md §2.7`,
 * Issues #173, #133, #126): validates method, bounded body, and per-device PoP signature,
 * strips any client-spoofed identity headers, and emits a sanitized internal DO request.
 */
export async function authenticateQuickPairRequest(
  request: Request,
  options: QuickPairAuthGateOptions,
): Promise<QuickPairGateOutcome> {
  const url = new URL(request.url);
  const route = QUICK_PAIR_PUBLIC_TO_INTERNAL.get(url.pathname);
  if (!route) {
    return { ok: false, response: secureJson({ ok: false, error: "not_found" }, 404) };
  }

  const method = request.method.toUpperCase();
  if (method !== route.method) {
    return {
      ok: false,
      response: secureJson({ ok: false, error: "method_not_allowed" }, 405, { Allow: route.method }),
    };
  }

  const popCheck = parsePopHeaders(request);
  if (!popCheck.ok) return popCheck;

  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  let bodyBytes: Uint8Array;
  if (method === "POST") {
    const bodyRes = await readBoundedBodyBytes(request, maxBodyBytes);
    if (!bodyRes.ok) return bodyRes;
    bodyBytes = bodyRes.bytes;
  } else {
    bodyBytes = new Uint8Array(0);
  }

  const verified = await options.verifyDevicePop({
    method,
    pathname: url.pathname,
    bodyBytes,
    headers: popCheck.parsed,
    clientIp: request.headers.get("cf-connecting-ip"),
  });
  if (!verified.ok) {
    const extraHeaders: Record<string, string> = {};
    if (
      typeof verified.retryAfterSec === "number" &&
      Number.isFinite(verified.retryAfterSec) &&
      verified.retryAfterSec >= 0
    ) {
      extraHeaders["Retry-After"] = String(Math.ceil(verified.retryAfterSec));
    }
    return {
      ok: false,
      response: secureJson({ ok: false, error: verified.error }, verified.status, extraHeaders),
    };
  }

  const verifiedSubject = verified.subjectHash.trim();
  const verifiedDeviceId = verified.deviceId.trim().toLowerCase();
  if (
    !verifiedSubject ||
    !HEX_64_RE.test(verifiedDeviceId) ||
    verifiedDeviceId !== popCheck.parsed.deviceId
  ) {
    return { ok: false, response: secureJson({ ok: false, error: "unauthorized" }, 401) };
  }

  const internalUrl = new URL(`https://quick-pair.internal${route.internalPath}`);
  if (method === "GET" && url.search) {
    internalUrl.search = url.search;
  }

  const internalHeaders = new Headers();
  internalHeaders.set(VERIFIED_SUBJECT_HEADER, verifiedSubject);
  internalHeaders.set(VERIFIED_DEVICE_ID_HEADER, verifiedDeviceId);
  if (method === "POST") {
    internalHeaders.set("Content-Type", "application/json");
  }

  const internalRequest = new Request(internalUrl.toString(), {
    method,
    headers: internalHeaders,
    body: method === "POST" ? bodyBytes : undefined,
  });

  return {
    ok: true,
    subjectHash: verifiedSubject,
    deviceId: verifiedDeviceId,
    internalRequest,
  };
}
