import { constantTimeEqualBytes } from "./crypto.ts";
import {
  DEFAULT_JWKS_FETCH_TIMEOUT_MS,
  DEFAULT_JWKS_MIN_REFRESH_MS,
  DEFAULT_JWKS_TTL_MS,
  JwksCache,
  decodeBase64OrBase64Url,
  decodeBase64Url,
  decodeStandardBase64,
  encodeStandardBase64,
  matchesAudience,
  normalizeTeamDomain,
  parseJsonObject,
  sha256Hex,
  type FetchLike,
  type JwkEntry,
} from "./access-jwt-codec.ts";

export {
  DEFAULT_JWKS_FETCH_TIMEOUT_MS,
  DEFAULT_JWKS_MIN_REFRESH_MS,
  DEFAULT_JWKS_TTL_MS,
  JwksCache,
  decodeBase64OrBase64Url,
  decodeBase64Url,
  decodeStandardBase64,
  encodeStandardBase64,
  normalizeTeamDomain,
  sha256Hex,
  type FetchLike,
};

export const ENROLL_TRANSCRIPT_PREFIX = "coval-enroll-v5";
export const DEFAULT_JWT_SKEW_SEC = 60;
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
  canonicalSpkiBase64?: string;
}

export type PqcPopVerifier = (
  alg: string,
  spkiBytes: Uint8Array,
  transcriptBytes: Uint8Array,
  signatureBytes: Uint8Array,
) => Promise<boolean> | boolean;

const TEXT_ENCODER = new TextEncoder();
const LOWER_HEX_64 = /^[0-9a-f]{64}$/;
const LOWER_HEX_32 = /^[0-9a-f]{32}$/;
const DEFAULT_JWKS_CACHE = new JwksCache();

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

  const spkiBytes = decodeBase64OrBase64Url(req.devicePubKeyB64);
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
      return valid ? { ok: true, status: 200, canonicalSpkiBase64: encodeStandardBase64(spkiBytes) } : { ok: false, status: 403, error: "invalid_pop_signature" };
    } catch {
      return { ok: false, status: 400, error: "invalid_spki_key" };
    }
  }

  if (!options?.pqcVerifier) {
    return { ok: false, status: 501, error: "pqc_verifier_unavailable" };
  }
  const pqcOk = await options.pqcVerifier(req.alg, spkiBytes, transcriptBytes, sigBytes);
  return pqcOk ? { ok: true, status: 200, canonicalSpkiBase64: encodeStandardBase64(spkiBytes) } : { ok: false, status: 403, error: "invalid_pop_signature" };
}
