import {
  DEFAULT_POP_SKEW_MS,
  SUPPORTED_ENROLL_ALGS,
  decodeBase64Url,
  decodeStandardBase64,
  sha256Hex,
  type PqcPopVerifier,
} from "./access-jwt.ts";
import type { EnrolledDeviceRecord } from "./device-registry.ts";

export const DEVICE_ROTATE_TRANSCRIPT_PREFIX = "coval-device-rotate-v1";
export const MAX_ROTATE_LABEL_LENGTH = 64;
export const MAX_ROTATE_REASON_LENGTH = 128;

const LOWER_HEX_64 = /^[0-9a-f]{64}$/;
const LOWER_HEX_32 = /^[0-9a-f]{32}$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const TEXT_ENCODER = new TextEncoder();

export interface RotateDevicePayload {
  oldDeviceId: string;
  newDeviceId: string;
  newAlg: string;
  newDevicePubKeyB64: string;
  timestampMs: number;
  nonceHex: string;
  oldPopSignatureB64Url: string;
  newPopSignatureB64Url: string;
  label?: string;
  reason?: string;
}

export type ParseRotateDeviceResult =
  | { ok: true; payload: RotateDevicePayload }
  | { ok: false; status: number; error: string };

export interface DeviceRotationOptions {
  nowMs?: number;
  maxClockSkewMs?: number;
  pqcVerifier?: PqcPopVerifier;
}

export type DeviceRotationResult =
  | {
      ok: true;
      status: 200;
      nextSnapshot: EnrolledDeviceRecord[];
      oldRecord: EnrolledDeviceRecord;
      newRecord: EnrolledDeviceRecord;
    }
  | {
      ok: false;
      status: number;
      error: string;
    };

export function buildDeviceRotateTranscript(
  oldDeviceId: string,
  newDeviceId: string,
  newAlg: string,
  timestampMs: number,
  nonceHex: string,
): string {
  return `${DEVICE_ROTATE_TRANSCRIPT_PREFIX}|${oldDeviceId}|${newDeviceId}|${newAlg}|${timestampMs}|${nonceHex}|${newDeviceId}`;
}

function sanitizeOptionalText(
  raw: unknown,
  maxLength: number,
  errorCode: string,
): { ok: true; value: string | undefined } | { ok: false; error: string } {
  if (raw === undefined || raw === null) {
    return { ok: true, value: undefined };
  }
  if (typeof raw !== "string" || CONTROL_CHAR_RE.test(raw)) {
    return { ok: false, error: errorCode };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: true, value: undefined };
  }
  if (trimmed.length > maxLength) {
    return { ok: false, error: errorCode };
  }
  return { ok: true, value: trimmed };
}

export function parseRotateDevicePayload(
  obj: Record<string, unknown>,
): ParseRotateDeviceResult {
  if (
    typeof obj.oldDeviceId !== "string" ||
    typeof obj.newDeviceId !== "string" ||
    typeof obj.newAlg !== "string" ||
    typeof obj.newDevicePubKeyB64 !== "string" ||
    typeof obj.timestampMs !== "number" ||
    !Number.isFinite(obj.timestampMs) ||
    typeof obj.nonceHex !== "string" ||
    typeof obj.oldPopSignatureB64Url !== "string" ||
    typeof obj.newPopSignatureB64Url !== "string"
  ) {
    return { ok: false, status: 400, error: "missing_or_invalid_fields" };
  }

  const labelCheck = sanitizeOptionalText(obj.label, MAX_ROTATE_LABEL_LENGTH, "invalid_label");
  if (!labelCheck.ok) {
    return { ok: false, status: 400, error: labelCheck.error };
  }

  const reasonCheck = sanitizeOptionalText(obj.reason, MAX_ROTATE_REASON_LENGTH, "invalid_reason");
  if (!reasonCheck.ok) {
    return { ok: false, status: 400, error: reasonCheck.error };
  }

  return {
    ok: true,
    payload: {
      oldDeviceId: obj.oldDeviceId,
      newDeviceId: obj.newDeviceId,
      newAlg: obj.newAlg,
      newDevicePubKeyB64: obj.newDevicePubKeyB64,
      timestampMs: obj.timestampMs,
      nonceHex: obj.nonceHex,
      oldPopSignatureB64Url: obj.oldPopSignatureB64Url,
      newPopSignatureB64Url: obj.newPopSignatureB64Url,
      label: labelCheck.value,
      reason: reasonCheck.value,
    },
  };
}

async function verifySignatureWithSpki(
  alg: string,
  spkiBytes: Uint8Array<ArrayBuffer>,
  transcriptBytes: Uint8Array<ArrayBuffer>,
  signatureB64Url: string,
  pqcVerifier: PqcPopVerifier | undefined,
  failError: string,
): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
  const sigBytes = decodeBase64Url(signatureB64Url);
  if (!sigBytes || sigBytes.byteLength === 0) {
    return { ok: false, status: 403, error: failError };
  }

  if (alg === "ES256") {
    if (sigBytes.byteLength !== 64) {
      return { ok: false, status: 403, error: failError };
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
      return valid ? { ok: true } : { ok: false, status: 403, error: failError };
    } catch {
      return { ok: false, status: 403, error: failError };
    }
  }

  if (!pqcVerifier) {
    return { ok: false, status: 501, error: "pqc_verifier_unavailable" };
  }
  try {
    const valid = await pqcVerifier(alg, spkiBytes, transcriptBytes, sigBytes);
    return valid ? { ok: true } : { ok: false, status: 403, error: failError };
  } catch {
    return { ok: false, status: 403, error: failError };
  }
}

/**
 * Verifies dual-key proof-of-possession (old key authorizes succession, new key proves
 * possession) and atomically rotates the device record in a cloned snapshot without
 * increasing the subject's active device count.
 */
export async function executeDeviceRotation(
  snapshot: readonly EnrolledDeviceRecord[],
  authenticatedDeviceId: string,
  authenticatedSubject: string,
  payload: RotateDevicePayload,
  options: DeviceRotationOptions = {},
): Promise<DeviceRotationResult> {
  if (!LOWER_HEX_64.test(payload.oldDeviceId) || !LOWER_HEX_64.test(payload.newDeviceId)) {
    return { ok: false, status: 400, error: "invalid_device_id" };
  }
  if (payload.oldDeviceId !== authenticatedDeviceId.toLowerCase()) {
    return { ok: false, status: 403, error: "device_id_binding_mismatch" };
  }
  if (payload.oldDeviceId === payload.newDeviceId) {
    return { ok: false, status: 400, error: "same_device_id" };
  }
  if (!SUPPORTED_ENROLL_ALGS.has(payload.newAlg)) {
    return { ok: false, status: 400, error: "unsupported_algorithm" };
  }
  if (!LOWER_HEX_32.test(payload.nonceHex)) {
    return { ok: false, status: 400, error: "invalid_nonce" };
  }

  const nowMs = options.nowMs ?? Date.now();
  const maxSkewMs = options.maxClockSkewMs ?? DEFAULT_POP_SKEW_MS;
  if (
    !Number.isFinite(nowMs) || nowMs <= 0 ||
    !Number.isFinite(maxSkewMs) || maxSkewMs < 0
  ) {
    return { ok: false, status: 400, error: "invalid_verifier_options" };
  }
  if (
    !Number.isSafeInteger(payload.timestampMs) ||
    payload.timestampMs <= 0 ||
    Math.abs(nowMs - payload.timestampMs) > maxSkewMs
  ) {
    return { ok: false, status: 409, error: "timestamp_out_of_window" };
  }

  const newSpkiBytes = decodeStandardBase64(payload.newDevicePubKeyB64);
  if (!newSpkiBytes || newSpkiBytes.byteLength === 0) {
    return { ok: false, status: 400, error: "invalid_new_spki" };
  }
  const computedNewId = await sha256Hex(newSpkiBytes);
  if (computedNewId !== payload.newDeviceId) {
    return { ok: false, status: 403, error: "new_device_id_mismatch" };
  }

  const oldIndex = snapshot.findIndex((rec) => rec.deviceId === payload.oldDeviceId);
  if (oldIndex < 0) {
    return { ok: false, status: 404, error: "device_not_found" };
  }
  const oldExisting = snapshot[oldIndex];
  if (oldExisting.subject !== authenticatedSubject) {
    return { ok: false, status: 403, error: "forbidden_subject" };
  }
  if (oldExisting.revokedAtMs !== undefined) {
    return { ok: false, status: 403, error: "device_revoked" };
  }
  if (snapshot.some((rec) => rec.deviceId === payload.newDeviceId)) {
    return { ok: false, status: 409, error: "new_device_id_exists" };
  }

  const oldSpkiBytes = decodeStandardBase64(oldExisting.spkiBase64);
  if (!oldSpkiBytes || oldSpkiBytes.byteLength === 0) {
    return { ok: false, status: 500, error: "corrupted_device_record" };
  }

  const transcript = buildDeviceRotateTranscript(
    payload.oldDeviceId,
    payload.newDeviceId,
    payload.newAlg,
    payload.timestampMs,
    payload.nonceHex,
  );
  const transcriptBytes = TEXT_ENCODER.encode(transcript) as Uint8Array<ArrayBuffer>;

  const oldSigCheck = await verifySignatureWithSpki(
    oldExisting.alg,
    oldSpkiBytes,
    transcriptBytes,
    payload.oldPopSignatureB64Url,
    options.pqcVerifier,
    "old_pop_verification_failed",
  );
  if (!oldSigCheck.ok) {
    return oldSigCheck;
  }

  const newSigCheck = await verifySignatureWithSpki(
    payload.newAlg,
    newSpkiBytes,
    transcriptBytes,
    payload.newPopSignatureB64Url,
    options.pqcVerifier,
    "new_pop_verification_failed",
  );
  if (!newSigCheck.ok) {
    return newSigCheck;
  }

  const retiredOld: EnrolledDeviceRecord = {
    ...oldExisting,
    revokedAtMs: nowMs,
    revokeReason: payload.reason ?? "key_rotated",
  };
  const effectiveLabel = payload.label ?? oldExisting.label;
  const newRecord: EnrolledDeviceRecord = {
    deviceId: payload.newDeviceId,
    alg: payload.newAlg,
    spkiBase64: payload.newDevicePubKeyB64,
    subject: oldExisting.subject,
    enrolledAtMs: nowMs,
    ...(effectiveLabel ? { label: effectiveLabel } : {}),
  };

  const nextSnapshot = snapshot.map((rec, idx) => (idx === oldIndex ? retiredOld : { ...rec }));
  nextSnapshot.push(newRecord);

  return {
    ok: true,
    status: 200,
    nextSnapshot,
    oldRecord: retiredOld,
    newRecord,
  };
}
