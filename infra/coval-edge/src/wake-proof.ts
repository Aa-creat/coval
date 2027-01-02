import { decodeBase64OrBase64Url, sha256Hex } from "./access-jwt-codec.ts";
import {
  constantTimeEqualBytes,
  hexToBytes,
  isHexString,
  verifyCallerProofHex,
} from "./crypto.ts";
import { isSupportedMlDsaAlgorithm, verifyMlDsaSpkiSignature } from "./pqc-ml-dsa.ts";

export type WakeProofAlg = "HMAC-SHA256" | "ES256" | "ML-DSA-65" | "ML-DSA-87";

export const SUPPORTED_WAKE_ALGS = new Set<string>([
  "HMAC-SHA256",
  "ES256",
  "ML-DSA-65",
  "ML-DSA-87",
]);

export function parseOptionalWakeProofAlg(
  raw: unknown,
): { ok: true; alg?: WakeProofAlg } | { ok: false } {
  if (raw === undefined) return { ok: true };
  if (typeof raw !== "string" || !SUPPORTED_WAKE_ALGS.has(raw)) return { ok: false };
  return { ok: true, alg: raw as WakeProofAlg };
}

export interface WakeProofVerifyParams {
  callerAuthPubHash: string;
  targetDeviceId: string;
  timestampMs: number;
  nonceHex: string;
  callerProofHex: string;
  expectedAlg?: string;
  alg?: string;
  callerPubKeyB64?: string;
}

export interface WakeProofVerifyResult {
  ok: boolean;
  status: number;
  error?: string;
}

const TEXT_ENCODER = new TextEncoder();

export function buildWakeTranscript(
  targetDeviceId: string,
  timestampMs: number,
  nonceHex: string,
  alg?: string,
): string {
  const base = `coval-wake-v5|${targetDeviceId.toLowerCase()}|${timestampMs}|${nonceHex.toLowerCase()}`;
  if (!alg || alg === "HMAC-SHA256") {
    return base;
  }
  return `${base}|${alg}`;
}

export async function verifyWakeCallerProof(
  params: WakeProofVerifyParams,
): Promise<WakeProofVerifyResult> {
  const alg = params.alg === undefined ? "HMAC-SHA256" : params.alg;
  if (!SUPPORTED_WAKE_ALGS.has(alg)) {
    return { ok: false, status: 400, error: "unsupported_algorithm" };
  }
  if (params.expectedAlg !== undefined) {
    if (!SUPPORTED_WAKE_ALGS.has(params.expectedAlg) || alg !== params.expectedAlg) {
      return { ok: false, status: 403, error: "forbidden" };
    }
  }

  if (alg === "HMAC-SHA256") {
    const ok = await verifyCallerProofHex(
      params.callerAuthPubHash,
      params.targetDeviceId,
      params.timestampMs,
      params.nonceHex,
      params.callerProofHex,
    );
    return ok ? { ok: true, status: 200 } : { ok: false, status: 403, error: "forbidden" };
  }

  if (typeof params.callerPubKeyB64 !== "string" || params.callerPubKeyB64.trim().length === 0) {
    return { ok: false, status: 400, error: "missing_caller_public_key" };
  }
  const spkiBytes = decodeBase64OrBase64Url(params.callerPubKeyB64.trim());
  if (!spkiBytes || spkiBytes.byteLength === 0) {
    return { ok: false, status: 400, error: "invalid_caller_public_key" };
  }

  if (!isHexString(params.callerAuthPubHash, 64) || !isHexString(params.callerProofHex)) {
    return { ok: false, status: 403, error: "forbidden" };
  }

  const spkiSha256Hex = await sha256Hex(spkiBytes);
  const hashMatches = constantTimeEqualBytes(
    TEXT_ENCODER.encode(spkiSha256Hex),
    TEXT_ENCODER.encode(params.callerAuthPubHash.toLowerCase()),
  );
  if (!hashMatches) {
    return { ok: false, status: 403, error: "forbidden" };
  }

  const sigBytes = hexToBytes(params.callerProofHex);
  const transcriptBytes = new Uint8Array(
    TEXT_ENCODER.encode(
      buildWakeTranscript(params.targetDeviceId, params.timestampMs, params.nonceHex, alg),
    ),
  );

  if (alg === "ES256") {
    if (sigBytes.byteLength !== 64) {
      return { ok: false, status: 403, error: "forbidden" };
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
      return valid ? { ok: true, status: 200 } : { ok: false, status: 403, error: "forbidden" };
    } catch {
      return { ok: false, status: 403, error: "forbidden" };
    }
  }

  if (isSupportedMlDsaAlgorithm(alg)) {
    const valid = verifyMlDsaSpkiSignature(alg, spkiBytes, transcriptBytes, sigBytes);
    return valid ? { ok: true, status: 200 } : { ok: false, status: 403, error: "forbidden" };
  }

  return { ok: false, status: 400, error: "unsupported_algorithm" };
}
