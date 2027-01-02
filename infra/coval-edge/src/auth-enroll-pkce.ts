import {
  type AccessJwtConfig,
  type EdgeEnrollmentRequest,
  type FetchLike,
  type JwksCache,
  type PqcPopVerifier,
  verifyCloudflareAccessJwt,
  verifyEnrollmentPop,
} from "./access-jwt.ts";
import {
  type EnrollmentRecord,
  type EnrollmentSink,
  MAX_DEVICE_LABEL_LENGTH,
  MAX_ENROLL_BODY_BYTES,
} from "./access-enrollment-handler.ts";
import { constantTimeEqualString, secureJson } from "./crypto.ts";

export const BROWSER_ENROLL_START_PATH = "/v1/auth/enroll/start";
export const BROWSER_ENROLL_COMPLETE_PATH = "/v1/auth/enroll/complete";
export const DEFAULT_GRANT_TTL_MS = 120_000;
export const DEFAULT_MAX_GRANTS = 512;

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const BASE64URL_RE = /^[A-Za-z0-9_-]{43,128}$/;
const PKCE_VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
const HEX64_RE = /^[0-9a-f]{64}$/i;
const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

export interface BrowserEnrollGrant {
  codeChallenge: string;
  redirectUri: string;
  subject: string;
  email?: string;
  deviceId?: string;
  expiresAtMs: number;
}

export interface BrowserEnrollGrantStoreOptions {
  ttlMs?: number;
  maxGrants?: number;
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", UTF8_ENCODER.encode(text));
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, "0");
  return hex;
}

export async function computePkceChallengeS256(codeVerifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", UTF8_ENCODER.encode(codeVerifier));
  return toBase64Url(new Uint8Array(digest));
}

export function isAllowedBrowserRedirectUri(raw: string): boolean {
  if (!raw || raw.length > 256 || CONTROL_CHAR_RE.test(raw)) return false;
  if (raw.includes("?") || raw.includes("#") || raw.includes("@")) return false;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return false;
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) return false;
  const schemeEnd = raw.indexOf("://");
  if (schemeEnd < 0) return false;
  const authorityStart = schemeEnd + 3;
  const pathStart = raw.indexOf("/", authorityStart);
  const rawPath = pathStart < 0 ? "" : raw.slice(pathStart);
  if (rawPath.includes("..")) return false;

  const scheme = parsed.protocol.toLowerCase();
  const host = parsed.hostname.toLowerCase();
  if (scheme === "coval:" && host === "edge-enroll" && parsed.port === "") {
    return rawPath === "" || rawPath === "/";
  }
  if (scheme === "http:" && host === "127.0.0.1" && parsed.port !== "") {
    const port = Number(parsed.port);
    return Number.isInteger(port) && port >= 1 && port <= 65535 && rawPath === "/cb";
  }
  return false;
}

export function extractAccessJwtFromRequest(request: Request): string {
  const headerJwt = request.headers.get("cf-access-jwt-assertion")?.trim() ?? "";
  if (headerJwt) return headerJwt;
  const cookieHeader = request.headers.get("cookie") ?? "";
  if (!cookieHeader) return "";
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    if (name === "CF_Authorization") {
      return part.slice(eq + 1).trim();
    }
  }
  return "";
}

export class BrowserEnrollGrantStore {
  private readonly grants = new Map<string, BrowserEnrollGrant>();
  private readonly ttlMs: number;
  private readonly maxGrants: number;

  constructor(options: BrowserEnrollGrantStoreOptions = {}) {
    this.ttlMs = options.ttlMs ?? DEFAULT_GRANT_TTL_MS;
    this.maxGrants = options.maxGrants ?? DEFAULT_MAX_GRANTS;
  }

  private prune(nowMs: number): void {
    for (const [key, grant] of this.grants) {
      if (grant.expiresAtMs <= nowMs) this.grants.delete(key);
    }
    while (this.grants.size >= this.maxGrants) {
      const oldest = this.grants.keys().next().value;
      if (oldest === undefined) break;
      this.grants.delete(oldest);
    }
  }

  async issue(
    grant: Omit<BrowserEnrollGrant, "expiresAtMs">,
    nowMs: number,
  ): Promise<string> {
    this.prune(nowMs);
    const rawBytes = new Uint8Array(32);
    crypto.getRandomValues(rawBytes);
    const code = toBase64Url(rawBytes);
    const codeHash = await sha256Hex(code);
    this.grants.set(codeHash, { ...grant, expiresAtMs: nowMs + this.ttlMs });
    return code;
  }

  async consume(code: string, nowMs: number): Promise<BrowserEnrollGrant | null> {
    if (!code || code.length > 256 || CONTROL_CHAR_RE.test(code)) return null;
    const codeHash = await sha256Hex(code);
    const existing = this.grants.get(codeHash);
    if (!existing) return null;
    // Always burn on first lookup to prevent replay or verifier brute-forcing.
    this.grants.delete(codeHash);
    if (existing.expiresAtMs <= nowMs) return null;
    return existing;
  }

  get size(): number {
    return this.grants.size;
  }
}

export interface BrowserEnrollStartOptions {
  config: AccessJwtConfig;
  grantStore: BrowserEnrollGrantStore;
  nowMs?: () => number;
  cache?: JwksCache;
  fetcher?: FetchLike;
}

export interface BrowserEnrollCompleteOptions {
  grantStore: BrowserEnrollGrantStore;
  sink: EnrollmentSink;
  nowMs?: () => number;
  maxClockSkewMs?: number;
  maxBodyBytes?: number;
  pqcVerifier?: PqcPopVerifier;
}

export async function handleBrowserEnrollStart(
  request: Request,
  options: BrowserEnrollStartOptions,
): Promise<Response> {
  if (request.method.toUpperCase() !== "GET") {
    return secureJson({ ok: false, error: "method_not_allowed" }, 405, { Allow: "GET" });
  }
  const url = new URL(request.url);
  const responseType = url.searchParams.get("response_type")?.trim() ?? "";
  const redirectUri = url.searchParams.get("redirect_uri")?.trim() ?? "";
  const state = url.searchParams.get("state")?.trim() ?? "";
  const codeChallenge = url.searchParams.get("code_challenge")?.trim() ?? "";
  const codeChallengeMethod = url.searchParams.get("code_challenge_method")?.trim() ?? "";
  const rawDeviceId = url.searchParams.get("device_id")?.trim() ?? "";

  if (responseType !== "code") {
    return secureJson({ ok: false, error: "unsupported_response_type" }, 400);
  }
  if (!isAllowedBrowserRedirectUri(redirectUri)) {
    return secureJson({ ok: false, error: "invalid_redirect_uri" }, 400);
  }
  if (!state || state.length > 256 || CONTROL_CHAR_RE.test(state)) {
    return secureJson({ ok: false, error: "invalid_state" }, 400);
  }
  if (codeChallengeMethod !== "S256" || !BASE64URL_RE.test(codeChallenge)) {
    return secureJson({ ok: false, error: "invalid_code_challenge" }, 400);
  }
  if (rawDeviceId && !HEX64_RE.test(rawDeviceId)) {
    return secureJson({ ok: false, error: "invalid_device_id" }, 400);
  }

  const accessJwt = extractAccessJwtFromRequest(request);
  if (!accessJwt) {
    return secureJson({ ok: false, error: "missing_access_jwt" }, 401);
  }
  const nowMs = options.nowMs ? options.nowMs() : Date.now();
  const jwtResult = await verifyCloudflareAccessJwt(accessJwt, options.config, {
    nowMs,
    cache: options.cache,
    fetcher: options.fetcher,
  });
  if (!jwtResult.ok || !jwtResult.claims) {
    return secureJson(
      { ok: false, error: jwtResult.error ?? "access_jwt_rejected" },
      jwtResult.status,
    );
  }
  const subject = jwtResult.claims.sub ?? jwtResult.claims.email ?? "";
  if (!subject) {
    return secureJson({ ok: false, error: "jwt_subject_missing" }, 401);
  }

  const code = await options.grantStore.issue(
    {
      codeChallenge,
      redirectUri,
      subject,
      email: jwtResult.claims.email,
      deviceId: rawDeviceId ? rawDeviceId.toLowerCase() : undefined,
    },
    nowMs,
  );
  const sep = redirectUri.includes("?") ? "&" : "?";
  const location = `${redirectUri}${sep}code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`;
  return new Response(null, {
    status: 302,
    headers: {
      Location: location,
      "Cache-Control": "no-store",
      Pragma: "no-cache",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

async function readBoundedText(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; text: string } | { ok: false; status: number; error: string }> {
  const cl = request.headers.get("content-length")?.trim();
  if (cl && /^\d+$/.test(cl) && Number(cl) > maxBytes) {
    return { ok: false, status: 413, error: "payload_too_large" };
  }
  if (!request.body) return { ok: true, text: "" };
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
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  try {
    return { ok: true, text: UTF8_DECODER.decode(merged) };
  } catch {
    return { ok: false, status: 400, error: "invalid_utf8" };
  }
}

export async function handleBrowserEnrollComplete(
  request: Request,
  options: BrowserEnrollCompleteOptions,
): Promise<Response> {
  if (request.method.toUpperCase() !== "POST") {
    return secureJson({ ok: false, error: "method_not_allowed" }, 405, { Allow: "POST" });
  }
  const ct = request.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase() ?? "";
  if (ct !== "application/json") {
    return secureJson({ ok: false, error: "unsupported_media_type" }, 415);
  }
  const bodyRes = await readBoundedText(request, options.maxBodyBytes ?? MAX_ENROLL_BODY_BYTES);
  if (!bodyRes.ok) return secureJson({ ok: false, error: bodyRes.error }, bodyRes.status);

  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyRes.text);
  } catch {
    return secureJson({ ok: false, error: "invalid_json" }, 400);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return secureJson({ ok: false, error: "invalid_json_object" }, 400);
  }
  const obj = parsed as Record<string, unknown>;
  if (
    typeof obj.code !== "string" ||
    typeof obj.codeVerifier !== "string" ||
    typeof obj.redirectUri !== "string" ||
    typeof obj.deviceId !== "string" ||
    typeof obj.alg !== "string" ||
    typeof obj.devicePubKeyB64 !== "string" ||
    typeof obj.timestampMs !== "number" ||
    typeof obj.nonceHex !== "string" ||
    typeof obj.popSignatureB64Url !== "string"
  ) {
    return secureJson({ ok: false, error: "missing_or_invalid_fields" }, 400);
  }
  if (!PKCE_VERIFIER_RE.test(obj.codeVerifier)) {
    return secureJson({ ok: false, error: "invalid_code_verifier" }, 400);
  }
  if (!isAllowedBrowserRedirectUri(obj.redirectUri)) {
    return secureJson({ ok: false, error: "invalid_redirect_uri" }, 400);
  }
  let label: string | undefined;
  if (obj.label !== undefined && obj.label !== null) {
    if (typeof obj.label !== "string" || CONTROL_CHAR_RE.test(obj.label)) {
      return secureJson({ ok: false, error: "invalid_label" }, 400);
    }
    const trimmed = obj.label.trim();
    if (trimmed.length > MAX_DEVICE_LABEL_LENGTH) {
      return secureJson({ ok: false, error: "invalid_label" }, 400);
    }
    label = trimmed || undefined;
  }

  const nowMs = options.nowMs ? options.nowMs() : Date.now();
  const grant = await options.grantStore.consume(obj.code.trim(), nowMs);
  if (!grant) {
    return secureJson({ ok: false, error: "invalid_or_expired_code" }, 401);
  }
  if (grant.redirectUri !== obj.redirectUri) {
    return secureJson({ ok: false, error: "redirect_uri_mismatch" }, 400);
  }
  const computedChallenge = await computePkceChallengeS256(obj.codeVerifier);
  if (!(await constantTimeEqualString(computedChallenge, grant.codeChallenge))) {
    return secureJson({ ok: false, error: "pkce_verification_failed" }, 401);
  }
  if (grant.deviceId && grant.deviceId !== obj.deviceId.trim().toLowerCase()) {
    return secureJson({ ok: false, error: "device_id_mismatch" }, 400);
  }

  const enrollReq: EdgeEnrollmentRequest = {
    deviceId: obj.deviceId,
    alg: obj.alg,
    devicePubKeyB64: obj.devicePubKeyB64,
    timestampMs: obj.timestampMs,
    nonceHex: obj.nonceHex,
    popSignatureB64Url: obj.popSignatureB64Url,
  };
  const popResult = await verifyEnrollmentPop(enrollReq, {
    nowMs,
    maxClockSkewMs: options.maxClockSkewMs,
    pqcVerifier: options.pqcVerifier,
  });
  if (!popResult.ok) {
    return secureJson(
      { ok: false, error: popResult.error ?? "pop_verification_failed" },
      popResult.status,
    );
  }

  const record: EnrollmentRecord = {
    deviceId: enrollReq.deviceId,
    alg: enrollReq.alg,
    devicePubKeyB64: popResult.canonicalSpkiBase64 ?? enrollReq.devicePubKeyB64,
    label,
    enrolledAtMs: nowMs,
    enrolledBySub: grant.subject,
    enrolledByEmail: grant.email,
  };
  let sinkResult;
  try {
    sinkResult = await options.sink(record);
  } catch {
    return secureJson({ ok: false, error: "sink_error" }, 500);
  }
  if (!sinkResult.ok) {
    return secureJson({ ok: false, error: sinkResult.error }, sinkResult.status);
  }
  return secureJson(
    {
      ok: true,
      deviceId: record.deviceId,
      alg: record.alg,
      enrolledAtMs: record.enrolledAtMs,
      subject: grant.subject,
      ...(grant.email ? { email: grant.email } : {}),
    },
    sinkResult.created === false ? 200 : 201,
  );
}
