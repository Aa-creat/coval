import {
  type AccessJwtClaims,
  type AccessJwtConfig,
  type EdgeEnrollmentRequest,
  type FetchLike,
  type JwksCache,
  type PqcPopVerifier,
  verifyCloudflareAccessJwt,
  verifyEnrollmentPop,
} from "./access-jwt.ts";

export const MAX_ENROLL_BODY_BYTES = 16 * 1024;
export const MAX_DEVICE_LABEL_LENGTH = 64;

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

export interface EnrollmentRecord {
  deviceId: string;
  alg: string;
  devicePubKeyB64: string;
  label?: string;
  enrolledAtMs: number;
  enrolledBySub?: string;
  enrolledByEmail?: string;
}

export type EnrollmentSinkResult =
  | { ok: true; created?: boolean }
  | { ok: false; status: number; error: string };

export type EnrollmentSink = (
  record: EnrollmentRecord,
) => Promise<EnrollmentSinkResult> | EnrollmentSinkResult;

export interface AccessEnrollmentHandlerOptions {
  config: AccessJwtConfig;
  sink: EnrollmentSink;
  nowMs?: () => number;
  cache?: JwksCache;
  fetcher?: FetchLike;
  maxClockSkewMs?: number;
  maxBodyBytes?: number;
  pqcVerifier?: PqcPopVerifier;
  minRefreshIntervalMs?: number;
}

function jsonResponse(
  status: number,
  body: Record<string, unknown>,
  extraHeaders?: Record<string, string>,
): Response {
  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    Pragma: "no-cache",
    "X-Content-Type-Options": "nosniff",
    ...extraHeaders,
  };
  return new Response(JSON.stringify(body), { status, headers });
}

function isJsonContentType(raw: string | null): boolean {
  if (!raw) return false;
  const mediaType = raw.split(";", 1)[0]?.trim().toLowerCase();
  return mediaType === "application/json";
}

async function readBoundedUtf8Body(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; text: string } | { ok: false; status: number; error: string }> {
  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const trimmed = contentLengthHeader.trim();
    if (/^\d+$/.test(trimmed)) {
      const declared = Number(trimmed);
      if (Number.isSafeInteger(declared) && declared > maxBytes) {
        return { ok: false, status: 413, error: "payload_too_large" };
      }
    }
  }

  if (!request.body) {
    return { ok: true, text: "" };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel("payload_too_large").catch(() => undefined);
        return { ok: false, status: 413, error: "payload_too_large" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, status: 400, error: "body_read_failed" };
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    return { ok: true, text: TEXT_DECODER.decode(merged) };
  } catch {
    return { ok: false, status: 400, error: "invalid_utf8" };
  }
}

function sanitizeLabel(
  raw: unknown,
): { ok: true; value: string | undefined } | { ok: false; error: string } {
  if (raw === undefined || raw === null) {
    return { ok: true, value: undefined };
  }
  if (typeof raw !== "string") {
    return { ok: false, error: "invalid_label" };
  }
  if (CONTROL_CHAR_RE.test(raw)) {
    return { ok: false, error: "invalid_label" };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: true, value: undefined };
  }
  if (trimmed.length > MAX_DEVICE_LABEL_LENGTH) {
    return { ok: false, error: "invalid_label" };
  }
  return { ok: true, value: trimmed };
}

function parseEnrollmentPayload(
  rawText: string,
): { ok: true; req: EdgeEnrollmentRequest; label?: string } | { ok: false; error: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return { ok: false, error: "invalid_json" };
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { ok: false, error: "invalid_json_object" };
  }

  const obj = parsed as Record<string, unknown>;
  if (
    typeof obj.deviceId !== "string" ||
    typeof obj.alg !== "string" ||
    typeof obj.devicePubKeyB64 !== "string" ||
    typeof obj.timestampMs !== "number" ||
    typeof obj.nonceHex !== "string" ||
    typeof obj.popSignatureB64Url !== "string"
  ) {
    return { ok: false, error: "missing_or_invalid_fields" };
  }

  const labelCheck = sanitizeLabel(obj.label);
  if (!labelCheck.ok) {
    return { ok: false, error: labelCheck.error };
  }

  return {
    ok: true,
    req: {
      deviceId: obj.deviceId,
      alg: obj.alg,
      devicePubKeyB64: obj.devicePubKeyB64,
      timestampMs: obj.timestampMs,
      nonceHex: obj.nonceHex,
      popSignatureB64Url: obj.popSignatureB64Url,
    },
    label: labelCheck.value,
  };
}

function buildRecord(
  req: EdgeEnrollmentRequest,
  label: string | undefined,
  claims: AccessJwtClaims | undefined,
  nowMs: number,
): EnrollmentRecord {
  return {
    deviceId: req.deviceId,
    alg: req.alg,
    devicePubKeyB64: req.devicePubKeyB64,
    label,
    enrolledAtMs: nowMs,
    enrolledBySub: claims?.sub,
    enrolledByEmail: claims?.email,
  };
}

export async function handleAccessEnrollmentRequest(
  request: Request,
  options: AccessEnrollmentHandlerOptions,
): Promise<Response> {
  if (request.method.toUpperCase() !== "POST") {
    return jsonResponse(405, { ok: false, error: "method_not_allowed" }, { Allow: "POST" });
  }

  if (!isJsonContentType(request.headers.get("content-type"))) {
    return jsonResponse(415, { ok: false, error: "unsupported_media_type" });
  }

  const accessJwt = request.headers.get("cf-access-jwt-assertion")?.trim() ?? "";
  if (!accessJwt) {
    return jsonResponse(401, { ok: false, error: "missing_access_jwt" });
  }

  const nowMs = options.nowMs ? options.nowMs() : Date.now();
  const jwtResult = await verifyCloudflareAccessJwt(accessJwt, options.config, {
    nowMs,
    cache: options.cache,
    fetcher: options.fetcher,
    minRefreshIntervalMs: options.minRefreshIntervalMs,
  });
  if (!jwtResult.ok) {
    return jsonResponse(jwtResult.status, {
      ok: false,
      error: jwtResult.error ?? "access_jwt_rejected",
    });
  }

  const maxBodyBytes = options.maxBodyBytes ?? MAX_ENROLL_BODY_BYTES;
  const bodyResult = await readBoundedUtf8Body(request, maxBodyBytes);
  if (!bodyResult.ok) {
    return jsonResponse(bodyResult.status, { ok: false, error: bodyResult.error });
  }

  const payloadResult = parseEnrollmentPayload(bodyResult.text);
  if (!payloadResult.ok) {
    return jsonResponse(400, { ok: false, error: payloadResult.error });
  }

  const popResult = await verifyEnrollmentPop(payloadResult.req, {
    nowMs,
    maxClockSkewMs: options.maxClockSkewMs,
    pqcVerifier: options.pqcVerifier,
  });
  if (!popResult.ok) {
    return jsonResponse(popResult.status, {
      ok: false,
      error: popResult.error ?? "pop_verification_failed",
    });
  }

  const canonicalReq: EdgeEnrollmentRequest = popResult.canonicalSpkiBase64
    ? { ...payloadResult.req, devicePubKeyB64: popResult.canonicalSpkiBase64 }
    : payloadResult.req;
  const record = buildRecord(canonicalReq, payloadResult.label, jwtResult.claims, nowMs);
  let sinkResult: EnrollmentSinkResult;
  try {
    sinkResult = await options.sink(record);
  } catch {
    return jsonResponse(500, { ok: false, error: "sink_error" });
  }
  if (!sinkResult.ok) {
    return jsonResponse(sinkResult.status, { ok: false, error: sinkResult.error });
  }

  const status = sinkResult.created === false ? 200 : 201;
  return jsonResponse(status, {
    ok: true,
    deviceId: record.deviceId,
    alg: record.alg,
    enrolledAtMs: record.enrolledAtMs,
  });
}
