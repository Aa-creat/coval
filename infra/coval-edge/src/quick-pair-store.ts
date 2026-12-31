export type QuickPairAlg = "X25519" | "X25519MLKEM768";
export type QuickPairStatus = "pending" | "accepted" | "rejected" | "cancelled";

export interface QuickPairCreateInput {
  requestId: string;
  subjectHash: string;
  callerDeviceId: string;
  targetDeviceId: string;
  alg?: string;
  callerEphemeralPubKeyB64: string;
  callerLabel?: string;
  ttlMs?: number;
}

export interface QuickPairAcceptInput {
  requestId: string;
  subjectHash: string;
  targetDeviceId: string;
  alg?: string;
  responderEphemeralPubKeyB64: string;
  kemCiphertextB64?: string;
}

export interface QuickPairRecordView {
  requestId: string;
  callerDeviceId: string;
  targetDeviceId: string;
  alg: QuickPairAlg;
  status: QuickPairStatus;
  callerLabel?: string;
  callerEphemeralPubKeyB64?: string;
  responderEphemeralPubKeyB64?: string;
  kemCiphertextB64?: string;
  createdAtMs: number;
  expiresAtMs: number;
}

export type QuickPairResult<T> =
  | { ok: true; status: number; data: T }
  | { ok: false; status: number; error: string };

interface StoredQuickPair {
  requestId: string;
  subjectHash: string;
  callerDeviceId: string;
  targetDeviceId: string;
  alg: QuickPairAlg;
  status: QuickPairStatus;
  callerLabel?: string;
  callerEphemeralPubKeyB64?: string;
  responderEphemeralPubKeyB64?: string;
  kemCiphertextB64?: string;
  createdAtMs: number;
  expiresAtMs: number;
}

const SUPPORTED_ALGS = new Set<QuickPairAlg>(["X25519", "X25519MLKEM768"]);
const HEX_32_TO_64 = /^[0-9a-f]{32,64}$/;
const HEX_64 = /^[0-9a-f]{64}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]{32,4096}$/;
const CTRL_CHARS_RE = /[\x00-\x1f\x7f]/;

export const DEFAULT_QUICK_PAIR_TTL_MS = 180_000;
const MIN_QUICK_PAIR_TTL_MS = 10_000;
const MAX_QUICK_PAIR_TTL_MS = 180_000;
const TERMINAL_RETENTION_MS = 30_000;
const MAX_GLOBAL_REQUESTS = 128;
const MAX_REQUESTS_PER_SUBJECT = 16;

function normalizeAlg(alg?: string): QuickPairAlg | null {
  const value = alg ?? "X25519";
  return SUPPORTED_ALGS.has(value as QuickPairAlg) ? (value as QuickPairAlg) : null;
}

function isValidSubjectHash(subjectHash: string): boolean {
  return subjectHash.length > 0 && subjectHash.length <= 128 && !CTRL_CHARS_RE.test(subjectHash);
}

function toView(rec: StoredQuickPair): QuickPairRecordView {
  const view: QuickPairRecordView = {
    requestId: rec.requestId,
    callerDeviceId: rec.callerDeviceId,
    targetDeviceId: rec.targetDeviceId,
    alg: rec.alg,
    status: rec.status,
    createdAtMs: rec.createdAtMs,
    expiresAtMs: rec.expiresAtMs,
  };
  if (rec.callerLabel !== undefined) view.callerLabel = rec.callerLabel;
  if (rec.callerEphemeralPubKeyB64 !== undefined) view.callerEphemeralPubKeyB64 = rec.callerEphemeralPubKeyB64;
  if (rec.responderEphemeralPubKeyB64 !== undefined) view.responderEphemeralPubKeyB64 = rec.responderEphemeralPubKeyB64;
  if (rec.kemCiphertextB64 !== undefined) view.kemCiphertextB64 = rec.kemCiphertextB64;
  return view;
}

/**
 * RAM-only state machine for same-account cross-network quick pairing (#173, #133).
 * Never persists to disk; wipes ephemeral public keys immediately on consume, reject, cancel, or expiry.
 */
export class QuickPairStore {
  private readonly records = new Map<string, StoredQuickPair>();

  get size(): number {
    return this.records.size;
  }

  pruneExpired(nowMs: number): number {
    if (!Number.isFinite(nowMs) || nowMs < 0) {
      return 0;
    }
    let removed = 0;
    for (const [id, rec] of this.records) {
      if (rec.expiresAtMs <= nowMs) {
        this.records.delete(id);
        removed++;
      }
    }
    return removed;
  }

  nextAlarmMs(): number | null {
    let earliest: number | null = null;
    for (const rec of this.records.values()) {
      if (earliest === null || rec.expiresAtMs < earliest) {
        earliest = rec.expiresAtMs;
      }
    }
    return earliest;
  }

  createRequest(input: QuickPairCreateInput, nowMs: number): QuickPairResult<QuickPairRecordView> {
    if (!Number.isFinite(nowMs) || nowMs < 0) {
      return { ok: false, status: 400, error: "invalid_timestamp" };
    }
    this.pruneExpired(nowMs);
    if (!HEX_32_TO_64.test(input.requestId)) {
      return { ok: false, status: 400, error: "invalid_request_id" };
    }
    if (!isValidSubjectHash(input.subjectHash)) {
      return { ok: false, status: 400, error: "invalid_subject" };
    }
    if (!HEX_64.test(input.callerDeviceId) || !HEX_64.test(input.targetDeviceId)) {
      return { ok: false, status: 400, error: "invalid_device_id" };
    }
    if (input.callerDeviceId === input.targetDeviceId) {
      return { ok: false, status: 400, error: "self_pair_forbidden" };
    }
    const alg = normalizeAlg(input.alg);
    if (!alg) {
      return { ok: false, status: 400, error: "unsupported_alg" };
    }
    if (!BASE64URL_RE.test(input.callerEphemeralPubKeyB64)) {
      return { ok: false, status: 400, error: "invalid_ephemeral_key" };
    }
    if (input.callerLabel !== undefined) {
      if (input.callerLabel.length > 64 || CTRL_CHARS_RE.test(input.callerLabel)) {
        return { ok: false, status: 400, error: "invalid_caller_label" };
      }
    }
    const ttlMs = input.ttlMs ?? DEFAULT_QUICK_PAIR_TTL_MS;
    if (!Number.isInteger(ttlMs) || ttlMs < MIN_QUICK_PAIR_TTL_MS || ttlMs > MAX_QUICK_PAIR_TTL_MS) {
      return { ok: false, status: 400, error: "invalid_ttl" };
    }
    if (this.records.has(input.requestId)) {
      return { ok: false, status: 409, error: "request_already_exists" };
    }
    if (this.records.size >= MAX_GLOBAL_REQUESTS) {
      return { ok: false, status: 429, error: "pair_capacity_exceeded" };
    }
    let subjectCount = 0;
    for (const rec of this.records.values()) {
      if (rec.subjectHash === input.subjectHash) subjectCount++;
    }
    if (subjectCount >= MAX_REQUESTS_PER_SUBJECT) {
      return { ok: false, status: 429, error: "subject_pair_quota_exceeded" };
    }

    const stored: StoredQuickPair = {
      requestId: input.requestId,
      subjectHash: input.subjectHash,
      callerDeviceId: input.callerDeviceId,
      targetDeviceId: input.targetDeviceId,
      alg,
      status: "pending",
      callerLabel: input.callerLabel,
      callerEphemeralPubKeyB64: input.callerEphemeralPubKeyB64,
      createdAtMs: nowMs,
      expiresAtMs: nowMs + ttlMs,
    };
    this.records.set(stored.requestId, stored);
    return { ok: true, status: 201, data: toView(stored) };
  }

  listPendingForTarget(subjectHash: string, targetDeviceId: string, nowMs: number): QuickPairRecordView[] {
    if (!Number.isFinite(nowMs) || nowMs < 0) {
      return [];
    }
    this.pruneExpired(nowMs);
    if (!isValidSubjectHash(subjectHash) || !HEX_64.test(targetDeviceId)) {
      return [];
    }
    const out: QuickPairRecordView[] = [];
    for (const rec of this.records.values()) {
      if (
        rec.status === "pending" &&
        rec.subjectHash === subjectHash &&
        rec.targetDeviceId === targetDeviceId
      ) {
        out.push(toView(rec));
      }
    }
    return out;
  }

  acceptRequest(input: QuickPairAcceptInput, nowMs: number): QuickPairResult<QuickPairRecordView> {
    if (!Number.isFinite(nowMs) || nowMs < 0) {
      return { ok: false, status: 400, error: "invalid_timestamp" };
    }
    this.pruneExpired(nowMs);
    const rec = this.records.get(input.requestId);
    if (!rec) {
      return { ok: false, status: 404, error: "pair_request_not_found" };
    }
    if (rec.subjectHash !== input.subjectHash || rec.targetDeviceId !== input.targetDeviceId) {
      return { ok: false, status: 403, error: "forbidden_pair_actor" };
    }
    if (rec.status !== "pending") {
      return { ok: false, status: 409, error: "pair_request_not_pending" };
    }
    if (input.alg !== undefined && input.alg !== rec.alg) {
      return { ok: false, status: 400, error: "alg_mismatch" };
    }
    if (!BASE64URL_RE.test(input.responderEphemeralPubKeyB64)) {
      return { ok: false, status: 400, error: "invalid_ephemeral_key" };
    }
    if (input.kemCiphertextB64 !== undefined) {
      if (rec.alg === "X25519") {
        return { ok: false, status: 400, error: "kem_ciphertext_not_allowed" };
      }
      if (!BASE64URL_RE.test(input.kemCiphertextB64)) {
        return { ok: false, status: 400, error: "invalid_kem_ciphertext" };
      }
    }
    rec.status = "accepted";
    rec.responderEphemeralPubKeyB64 = input.responderEphemeralPubKeyB64;
    if (input.kemCiphertextB64 !== undefined) {
      rec.kemCiphertextB64 = input.kemCiphertextB64;
    }
    // Target already received callerEphemeralPubKeyB64; wipe caller key from RAM now.
    delete rec.callerEphemeralPubKeyB64;
    rec.expiresAtMs = Math.min(rec.expiresAtMs, nowMs + TERMINAL_RETENTION_MS);
    return { ok: true, status: 200, data: toView(rec) };
  }

  rejectOrCancel(
    subjectHash: string,
    requestId: string,
    actorDeviceId: string,
    action: "reject" | "cancel",
    nowMs: number,
  ): QuickPairResult<QuickPairRecordView> {
    if (!Number.isFinite(nowMs) || nowMs < 0) {
      return { ok: false, status: 400, error: "invalid_timestamp" };
    }
    this.pruneExpired(nowMs);
    const rec = this.records.get(requestId);
    if (!rec) {
      return { ok: false, status: 404, error: "pair_request_not_found" };
    }
    if (rec.subjectHash !== subjectHash) {
      return { ok: false, status: 403, error: "forbidden_pair_actor" };
    }
    const expectedActor = action === "reject" ? rec.targetDeviceId : rec.callerDeviceId;
    if (actorDeviceId !== expectedActor) {
      return { ok: false, status: 403, error: "forbidden_pair_actor" };
    }
    if (rec.status !== "pending") {
      return { ok: false, status: 409, error: "pair_request_not_pending" };
    }
    rec.status = action === "reject" ? "rejected" : "cancelled";
    delete rec.callerEphemeralPubKeyB64;
    delete rec.responderEphemeralPubKeyB64;
    delete rec.kemCiphertextB64;
    rec.expiresAtMs = Math.min(rec.expiresAtMs, nowMs + TERMINAL_RETENTION_MS);
    return { ok: true, status: 200, data: toView(rec) };
  }

  getStatus(
    subjectHash: string,
    requestId: string,
    actorDeviceId: string,
    nowMs: number,
  ): QuickPairResult<QuickPairRecordView> {
    if (!Number.isFinite(nowMs) || nowMs < 0) {
      return { ok: false, status: 400, error: "invalid_timestamp" };
    }
    this.pruneExpired(nowMs);
    const rec = this.records.get(requestId);
    if (!rec) {
      return { ok: false, status: 404, error: "pair_request_not_found" };
    }
    const isCaller = rec.callerDeviceId === actorDeviceId;
    const isTarget = rec.targetDeviceId === actorDeviceId;
    if (rec.subjectHash !== subjectHash || (!isCaller && !isTarget)) {
      return { ok: false, status: 403, error: "forbidden_pair_actor" };
    }
    const view = toView(rec);
    // One-shot consumption: once caller observes accepted/rejected, wipe from RAM immediately.
    if (isCaller && (rec.status === "accepted" || rec.status === "rejected")) {
      this.records.delete(requestId);
    }
    return { ok: true, status: 200, data: view };
  }

  clear(): void {
    this.records.clear();
  }
}
