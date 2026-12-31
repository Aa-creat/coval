import { constantTimeEqualBytes } from "./crypto.ts";

export const ENROLL_TRANSCRIPT_PREFIX = "coval-enroll-v5";
export const DEFAULT_JWT_SKEW_SEC = 60;
export const DEFAULT_JWKS_TTL_MS = 10 * 60 * 1000;
export const DEFAULT_JWKS_MIN_REFRESH_MS = 30_000;
export const DEFAULT_JWKS_FETCH_TIMEOUT_MS = 5_000;
export const DEFAULT_POP_SKEW_MS = 60_000;

export const SUPPORTED_ENROLL_ALGS = new Set(["ES256", "ML-DSA-65", "ML-DSA-87"]);

export interface AccessJwtConfig {
  teamDomain: string;
  audience: string;
  clockSkewSec?: number;
  jwksCacheTtlMs?: number;
}

export interface AccessJwtClaims {
  sub?: string;
  email?: string;
  iss: string;
  aud: string | string[];
  exp: number;
  nbf?: number;
  iat?: number;
}

export interface AccessJwtVerifyResult {
  ok: boolean;
  status: number;
  claims?: AccessJwtClaims;
  error?: string;
}

export interface EdgeEnrollmentRequest {
  deviceId: string;
  alg: string;
  devicePubKeyB64: string;
  timestampMs: number;
  nonceHex: string;
  popSignatureB64Url: string;
}

export interface EnrollmentPopVerifyResult {
  ok: boolean;
  status: number;
  error?: string;
}

export type PqcPopVerifier = (
  alg: string,
  spkiBytes: Uint8Array,
  transcriptBytes: Uint8Array,
  signatureBytes: Uint8Array,
) => Promise<boolean> | boolean;

export type FetchLike = (
  input: string,
  init?: { signal?: AbortSignal },
) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

interface JwkEntry {
  kid?: string;
  kty?: string;
  alg?: string;
  crv?: string;
  n?: string;
  e?: string;
  x?: string;
  y?: string;
  use?: string;
}

interface JwksCacheEntry {
  keys: JwkEntry[];
  fetchedAtMs: number;
}

const TEXT_ENCODER = new TextEncoder();
const LOWER_HEX_64 = /^[0-9a-f]{64}$/;
const LOWER_HEX_32 = /^[0-9a-f]{32}$/;
const CF_ACCESS_DOMAIN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.cloudflareaccess\.com$/;

export async function sha256Hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  let hex = "";
  for (const b of digest) hex += b.toString(16).padStart(2, "0");
  return hex;
}

function encodeStandardBase64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function encodeBase64Url(bytes: Uint8Array): string {
  return encodeStandardBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export class JwksCache {
  private readonly entries = new Map<string, JwksCacheEntry>();
  private readonly lastRefreshAttemptMs = new Map<string, number>();

  clear(): void {
    this.entries.clear();
    this.lastRefreshAttemptMs.clear();
  }

  async getKey(
    teamDomain: string,
    kid: string,
    nowMs: number,
    ttlMs: number,
    fetcher: FetchLike,
    minRefreshIntervalMs = DEFAULT_JWKS_MIN_REFRESH_MS,
  ): Promise<JwkEntry | null> {
    const cached = this.entries.get(teamDomain);
    if (cached && nowMs - cached.fetchedAtMs < ttlMs) {
      const hit = cached.keys.find((k) => k.kid === kid);
      if (hit) return hit;
    }

    const lastAttempt = this.lastRefreshAttemptMs.get(teamDomain);
    if (lastAttempt !== undefined && nowMs - lastAttempt < minRefreshIntervalMs) {
      return cached?.keys.find((k) => k.kid === kid) ?? null;
    }
    this.lastRefreshAttemptMs.set(teamDomain, nowMs);

    const certsUrl = `https://${teamDomain}/cdn-cgi/access/certs`;
    try {
      const signal =
        typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
          ? AbortSignal.timeout(DEFAULT_JWKS_FETCH_TIMEOUT_MS)
          : undefined;
      const res = await fetcher(certsUrl, signal ? { signal } : undefined);
      if (!res.ok) return null;
      const body = (await res.json()) as { keys?: unknown };
      if (!body || !Array.isArray(body.keys)) return null;

      const keys = body.keys.filter((k): k is JwkEntry => typeof k === "object" && k !== null);
      this.entries.set(teamDomain, { keys, fetchedAtMs: nowMs });
      return keys.find((k) => k.kid === kid) ?? null;
    } catch {
      return null;
    }
  }
}

const DEFAULT_JWKS_CACHE = new JwksCache();

export function normalizeTeamDomain(raw: string): string | null {
  const trimmed = raw.trim().replace(/^https:\/\//i, "").replace(/\/+$/, "").toLowerCase();
  if (!trimmed || trimmed.length > 253 || !CF_ACCESS_DOMAIN_RE.test(trimmed)) return null;
  return trimmed;
}

export function decodeBase64Url(input: string): Uint8Array<ArrayBuffer> | null {
  if (!input || !/^[A-Za-z0-9_-]+$/.test(input) || input.length % 4 === 1) return null;
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const decoded = decodeStandardBase64(padded);
  if (!decoded || encodeBase64Url(decoded) !== input) return null;
  return decoded;
}

export function decodeStandardBase64(input: string): Uint8Array<ArrayBuffer> | null {
  if (!input || !/^[A-Za-z0-9+/]+={0,2}$/.test(input) || input.length % 4 !== 0) return null;
  try {
    const bin = atob(input);
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    if (encodeStandardBase64(out) !== input) return null;
    return out;
  } catch {
    return null;
  }
}

function parseJsonObject(bytes: Uint8Array): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(new TextDecoder().decode(bytes));
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function matchesAudience(aud: unknown, expected: string): boolean {
  if (typeof aud === "string") return aud === expected;
  if (Array.isArray(aud)) return aud.some((item) => typeof item === "string" && item === expected);
  return false;
}

async function importJwkForAlg(jwk: JwkEntry, alg: "RS256" | "ES256"): Promise<CryptoKey | null> {
  if (jwk.use !== undefined && jwk.use !== "sig") return null;
  if (jwk.alg !== undefined && jwk.alg !== alg) return null;
  try {
    if (alg === "RS256") {
      if (jwk.kty !== "RSA") return null;
      return await crypto.subtle.importKey(
        "jwk",
        jwk as JsonWebKey,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
      );
    }
    if (jwk.kty !== "EC" || jwk.crv !== "P-256") return null;
    return await crypto.subtle.importKey(
      "jwk",
      jwk as JsonWebKey,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  } catch {
    return null;
  }
}

export async function verifyCloudflareAccessJwt(
  token: string,
  config: AccessJwtConfig,
  options?: { nowMs?: number; cache?: JwksCache; fetcher?: FetchLike; minRefreshIntervalMs?: number },
): Promise<AccessJwtVerifyResult> {
  const domain = normalizeTeamDomain(config.teamDomain);
  const nowMs = options?.nowMs ?? Date.now();
  const skew = config.clockSkewSec ?? DEFAULT_JWT_SKEW_SEC;
  const ttlMs = config.jwksCacheTtlMs ?? DEFAULT_JWKS_TTL_MS;
  if (
    !domain ||
    !config.audience.trim() ||
    !Number.isFinite(nowMs) ||
    !Number.isFinite(skew) ||
    skew < 0 ||
    !Number.isFinite(ttlMs) ||
    ttlMs <= 0
  ) {
    return { ok: false, status: 500, error: "access_config_invalid" };
  }

  const parts = token.trim().split(".");
  if (parts.length !== 3) {
    return { ok: false, status: 401, error: "jwt_malformed" };
  }

  const [headerB64, payloadB64, sigB64] = parts;
  const headerBytes = decodeBase64Url(headerB64);
  const payloadBytes = decodeBase64Url(payloadB64);
  const sigBytes = decodeBase64Url(sigB64);
  if (!headerBytes || !payloadBytes || !sigBytes) {
    return { ok: false, status: 401, error: "jwt_encoding_invalid" };
  }

  const header = parseJsonObject(headerBytes);
  const payload = parseJsonObject(payloadBytes);
  if (!header || !payload) {
    return { ok: false, status: 401, error: "jwt_json_invalid" };
  }

  const alg = header.alg;
  const kid = header.kid;
  if ((alg !== "RS256" && alg !== "ES256") || typeof kid !== "string" || !kid.trim()) {
    return { ok: false, status: 401, error: "jwt_header_unsupported" };
  }

  const expectedIss = `https://${domain}`;
  if (payload.iss !== expectedIss) {
    return { ok: false, status: 401, error: "jwt_issuer_mismatch" };
  }
  if (!matchesAudience(payload.aud, config.audience.trim())) {
    return { ok: false, status: 403, error: "jwt_audience_mismatch" };
  }

  const nowSec = Math.floor(nowMs / 1000);
  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
    return { ok: false, status: 401, error: "jwt_exp_missing" };
  }
  if (nowSec > payload.exp + skew) {
    return { ok: false, status: 401, error: "jwt_expired" };
  }
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf)) {
      return { ok: false, status: 401, error: "jwt_nbf_invalid" };
    }
    if (nowSec + skew < payload.nbf) {
      return { ok: false, status: 401, error: "jwt_not_yet_valid" };
    }
  }

  const sub = typeof payload.sub === "string" ? payload.sub.trim() : "";
  const email = typeof payload.email === "string" ? payload.email.trim() : "";
  if (!sub && !email) {
    return { ok: false, status: 401, error: "jwt_subject_missing" };
  }

  const cache = options?.cache ?? DEFAULT_JWKS_CACHE;
  const fetcher: FetchLike = options?.fetcher ?? ((url, init) => fetch(url, init));
  const jwk = await cache.getKey(
    domain,
    kid,
    nowMs,
    ttlMs,
    fetcher,
    options?.minRefreshIntervalMs ?? DEFAULT_JWKS_MIN_REFRESH_MS,
  );
  if (!jwk) {
    return { ok: false, status: 401, error: "jwt_key_not_found" };
  }

  const key = await importJwkForAlg(jwk, alg);
  if (!key) {
    return { ok: false, status: 401, error: "jwt_key_invalid" };
  }

  const signingInput = new Uint8Array(TEXT_ENCODER.encode(`${headerB64}.${payloadB64}`));
  const verifyAlg = alg === "RS256" ? { name: "RSASSA-PKCS1-v1_5" } : { name: "ECDSA", hash: "SHA-256" };
  const valid = await crypto.subtle.verify(verifyAlg, key, sigBytes, signingInput);
  if (!valid) {
    return { ok: false, status: 401, error: "jwt_signature_invalid" };
  }

  return {
    ok: true,
    status: 200,
    claims: {
      sub: sub || undefined,
      email: email || undefined,
      iss: expectedIss,
      aud: payload.aud as string | string[],
      exp: payload.exp,
      nbf: typeof payload.nbf === "number" ? payload.nbf : undefined,
      iat: typeof payload.iat === "number" ? payload.iat : undefined,
    },
  };
}

export async function verifyEnrollmentPop(
  req: EdgeEnrollmentRequest,
  options?: { nowMs?: number; maxClockSkewMs?: number; pqcVerifier?: PqcPopVerifier },
): Promise<EnrollmentPopVerifyResult> {
  const nowMs = options?.nowMs ?? Date.now();
  const maxSkew = options?.maxClockSkewMs ?? DEFAULT_POP_SKEW_MS;
  if (!Number.isFinite(nowMs) || !Number.isFinite(maxSkew) || maxSkew < 0) {
    return { ok: false, status: 500, error: "pop_config_invalid" };
  }
  if (!LOWER_HEX_64.test(req.deviceId)) {
    return { ok: false, status: 400, error: "invalid_device_id" };
  }
  if (!SUPPORTED_ENROLL_ALGS.has(req.alg)) {
    return { ok: false, status: 400, error: "unsupported_algorithm" };
  }
  if (!LOWER_HEX_32.test(req.nonceHex)) {
    return { ok: false, status: 400, error: "invalid_nonce" };
  }
  if (!Number.isSafeInteger(req.timestampMs) || req.timestampMs <= 0) {
    return { ok: false, status: 400, error: "invalid_timestamp" };
  }
  if (Math.abs(nowMs - req.timestampMs) > maxSkew) {
    return { ok: false, status: 409, error: "timestamp_out_of_window" };
  }

  const spkiBytes = decodeStandardBase64(req.devicePubKeyB64);
  if (!spkiBytes || spkiBytes.byteLength === 0) {
    return { ok: false, status: 400, error: "invalid_public_key" };
  }
  const sigBytes = decodeBase64Url(req.popSignatureB64Url);
  if (!sigBytes || sigBytes.byteLength === 0) {
    return { ok: false, status: 400, error: "invalid_signature_encoding" };
  }

  const spkiSha256Hex = await sha256Hex(spkiBytes);
  const idMatch = constantTimeEqualBytes(
    TEXT_ENCODER.encode(spkiSha256Hex),
    TEXT_ENCODER.encode(req.deviceId),
  );
  if (!idMatch) {
    return { ok: false, status: 403, error: "device_id_mismatch" };
  }

  const transcript = `${ENROLL_TRANSCRIPT_PREFIX}|${req.deviceId}|${req.alg}|${req.timestampMs}|${req.nonceHex}|${spkiSha256Hex}`;
  const transcriptBytes = new Uint8Array(TEXT_ENCODER.encode(transcript));

  if (req.alg === "ES256") {
    if (sigBytes.byteLength !== 64) {
      return { ok: false, status: 400, error: "invalid_es256_signature_length" };
    }
    try {
      const pubKey = await crypto.subtle.importKey(
        "spki",
        spkiBytes,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
      const valid = await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        pubKey,
        sigBytes,
        transcriptBytes,
      );
      return valid ? { ok: true, status: 200 } : { ok: false, status: 403, error: "invalid_pop_signature" };
    } catch {
      return { ok: false, status: 400, error: "invalid_spki_key" };
    }
  }

  if (!options?.pqcVerifier) {
    return { ok: false, status: 501, error: "pqc_verifier_unavailable" };
  }
  const pqcOk = await options.pqcVerifier(req.alg, spkiBytes, transcriptBytes, sigBytes);
  return pqcOk ? { ok: true, status: 200 } : { ok: false, status: 403, error: "invalid_pop_signature" };
}
