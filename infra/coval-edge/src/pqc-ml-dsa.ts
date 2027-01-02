import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import type { PqcPopVerifier } from "./access-jwt.ts";

export type MlDsaAlgorithm = "ML-DSA-65" | "ML-DSA-87";

interface MlDsaSpec {
  readonly alg: MlDsaAlgorithm;
  readonly spkiPrefix: Uint8Array;
  readonly rawPublicKeyBytes: number;
  readonly spkiTotalBytes: number;
  readonly signatureBytes: number;
  readonly verifyRaw: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array) => boolean;
}

// RFC 9881 / NIST FIPS 204 SubjectPublicKeyInfo (DER, parameters MUST be absent):
// SEQUENCE (outerLen) {
//   SEQUENCE (0x0b) { OID (0x09) <id-ml-dsa-65|87> }
//   BIT STRING (1 + rawPubLen) { 0x00 || rawPublicKey }
// }
const ML_DSA_65_OID = new Uint8Array([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]);
const ML_DSA_87_OID = new Uint8Array([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]);

function buildMlDsaSpkiPrefix(oid: Uint8Array, rawPublicKeyBytes: number): Uint8Array {
  const algSeqLen = 2 + oid.byteLength;
  const bitStringLen = 1 + rawPublicKeyBytes;
  const outerSeqLen = 2 + algSeqLen + 4 + bitStringLen;
  return new Uint8Array([
    0x30, 0x82, (outerSeqLen >> 8) & 0xff, outerSeqLen & 0xff,
    0x30, algSeqLen,
    0x06, oid.byteLength, ...oid,
    0x03, 0x82, (bitStringLen >> 8) & 0xff, bitStringLen & 0xff, 0x00,
  ]);
}

const ML_DSA_65_SPKI_PREFIX = buildMlDsaSpkiPrefix(ML_DSA_65_OID, 1952);
const ML_DSA_87_SPKI_PREFIX = buildMlDsaSpkiPrefix(ML_DSA_87_OID, 2592);

const ML_DSA_SPECS: Record<MlDsaAlgorithm, MlDsaSpec> = {
  "ML-DSA-65": {
    alg: "ML-DSA-65",
    spkiPrefix: ML_DSA_65_SPKI_PREFIX,
    rawPublicKeyBytes: 1952,
    spkiTotalBytes: ML_DSA_65_SPKI_PREFIX.byteLength + 1952,
    signatureBytes: 3309,
    verifyRaw: (sig, msg, pubKey) => ml_dsa65.verify(sig, msg, pubKey),
  },
  "ML-DSA-87": {
    alg: "ML-DSA-87",
    spkiPrefix: ML_DSA_87_SPKI_PREFIX,
    rawPublicKeyBytes: 2592,
    spkiTotalBytes: ML_DSA_87_SPKI_PREFIX.byteLength + 2592,
    signatureBytes: 4627,
    verifyRaw: (sig, msg, pubKey) => ml_dsa87.verify(sig, msg, pubKey),
  },
};

export function isSupportedMlDsaAlgorithm(alg: string): alg is MlDsaAlgorithm {
  return alg === "ML-DSA-65" || alg === "ML-DSA-87";
}

function bytesEqualPrefix(data: Uint8Array, prefix: Uint8Array): boolean {
  if (data.byteLength < prefix.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < prefix.byteLength; i++) {
    diff |= data[i] ^ prefix[i];
  }
  return diff === 0;
}

/**
 * Encodes a raw FIPS 204 ML-DSA-65 or ML-DSA-87 public key into canonical RFC 9881
 * X.509 SubjectPublicKeyInfo DER bytes (matching .NET 10 MLDsa and Android JCA).
 */
export function encodeMlDsaSpkiDer(alg: MlDsaAlgorithm, rawPublicKey: Uint8Array): Uint8Array<ArrayBuffer> {
  const spec = ML_DSA_SPECS[alg];
  if (rawPublicKey.byteLength !== spec.rawPublicKeyBytes) {
    throw new Error(
      `Invalid ${alg} raw public key length: expected ${spec.rawPublicKeyBytes}, got ${rawPublicKey.byteLength}`,
    );
  }
  const out = new Uint8Array(spec.spkiTotalBytes);
  out.set(spec.spkiPrefix, 0);
  out.set(rawPublicKey, spec.spkiPrefix.byteLength);
  return out;
}

/**
 * Strictly parses a canonical RFC 9881 X.509 SPKI DER public key for the exact requested
 * ML-DSA parameter set. Rejects cross-parameter-set OIDs, non-canonical DER lengths,
 * non-zero BIT STRING unused bits, AlgorithmIdentifier parameters, and trailing bytes.
 */
export function extractMlDsaPublicKeyFromSpki(
  alg: string,
  spkiBytes: Uint8Array,
): Uint8Array | null {
  if (!isSupportedMlDsaAlgorithm(alg)) return null;
  const spec = ML_DSA_SPECS[alg];
  if (spkiBytes.byteLength !== spec.spkiTotalBytes) return null;
  if (!bytesEqualPrefix(spkiBytes, spec.spkiPrefix)) return null;
  return spkiBytes.subarray(spec.spkiPrefix.byteLength);
}

/**
 * Production FIPS 204 ML-DSA-65 / ML-DSA-87 SPKI verifier for coval-edge
 * (/v1/enroll, /v1/auth/enroll/complete, /v1/devices/rotate, and coval-edge-req-v1 PoP).
 */
export const verifyMlDsaSpkiSignature: PqcPopVerifier = (
  alg: string,
  spkiBytes: Uint8Array,
  messageBytes: Uint8Array,
  sigBytes: Uint8Array,
): boolean => {
  if (!isSupportedMlDsaAlgorithm(alg)) return false;
  const spec = ML_DSA_SPECS[alg];
  if (sigBytes.byteLength !== spec.signatureBytes) return false;
  const rawPublicKey = extractMlDsaPublicKeyFromSpki(alg, spkiBytes);
  if (!rawPublicKey) return false;
  try {
    return spec.verifyRaw(sigBytes, messageBytes, rawPublicKey);
  } catch {
    return false;
  }
};
