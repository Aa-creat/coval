export const DEFAULT_NONCE_TTL_MS = 120_000;
export const DEFAULT_MAX_NONCES = 10_000;
export const DEFAULT_RATE_WINDOW_MS = 60_000;
export const DEFAULT_RATE_MAX_REQUESTS = 60;
export const DEFAULT_RATE_MAX_KEYS = 5_000;

const SAFE_KEY_RE = /^[\x21-\x7e]{1,160}$/;

export interface NonceReplayGuardOptions {
  ttlMs?: number;
  maxEntries?: number;
}

export interface NonceCheckResult {
  ok: boolean;
  error?:
    | "invalid_nonce_key"
    | "invalid_timestamp"
    | "nonce_replayed"
    | "replay_cache_full";
}

export class NonceReplayGuard {
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly entries = new Map<string, number>();

  constructor(options?: NonceReplayGuardOptions) {
    const ttlMs = options?.ttlMs ?? DEFAULT_NONCE_TTL_MS;
    const maxEntries = options?.maxEntries ?? DEFAULT_MAX_NONCES;
    if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0) {
      throw new RangeError("ttlMs must be a positive safe integer");
    }
    if (!Number.isSafeInteger(maxEntries) || maxEntries <= 0) {
      throw new RangeError("maxEntries must be a positive safe integer");
    }
    this.ttlMs = ttlMs;
    this.maxEntries = maxEntries;
  }

  get size(): number {
    return this.entries.size;
  }

  clear(): void {
    this.entries.clear();
  }

  prune(nowMs: number): number {
    if (!Number.isSafeInteger(nowMs) || nowMs <= 0) return 0;
    let removed = 0;
    for (const [key, expiresAtMs] of this.entries) {
      if (expiresAtMs <= nowMs) {
        this.entries.delete(key);
        removed++;
      }
    }
    return removed;
  }

  consume(scope: string, nonce: string, nowMs = Date.now()): NonceCheckResult {
    if (
      !Number.isSafeInteger(nowMs) ||
      nowMs <= 0 ||
      nowMs > Number.MAX_SAFE_INTEGER - this.ttlMs
    ) {
      return { ok: false, error: "invalid_timestamp" };
    }
    const cleanScope = scope.trim();
    const cleanNonce = nonce.trim();
    if (!SAFE_KEY_RE.test(cleanScope) || !SAFE_KEY_RE.test(cleanNonce)) {
      return { ok: false, error: "invalid_nonce_key" };
    }

    const compositeKey = `${cleanScope.length}:${cleanScope}:${cleanNonce}`;
    const existingExpiry = this.entries.get(compositeKey);
    if (existingExpiry !== undefined) {
      if (existingExpiry > nowMs) {
        return { ok: false, error: "nonce_replayed" };
      }
      this.entries.delete(compositeKey);
    }

    if (this.entries.size >= this.maxEntries) {
      this.prune(nowMs);
      if (this.entries.size >= this.maxEntries) {
        return { ok: false, error: "replay_cache_full" };
      }
    }

    this.entries.set(compositeKey, nowMs + this.ttlMs);
    return { ok: true };
  }
}

export interface FixedWindowRateLimiterOptions {
  windowMs?: number;
  maxRequests?: number;
  maxKeys?: number;
}

export interface RateLimitDecision {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSec: number;
  error?:
    | "invalid_key"
    | "invalid_timestamp"
    | "rate_limited"
    | "capacity_exceeded";
}

interface BucketState {
  windowStartMs: number;
  count: number;
}

export class FixedWindowRateLimiter {
  private readonly windowMs: number;
  private readonly maxRequests: number;
  private readonly maxKeys: number;
  private readonly buckets = new Map<string, BucketState>();

  constructor(options?: FixedWindowRateLimiterOptions) {
    const windowMs = options?.windowMs ?? DEFAULT_RATE_WINDOW_MS;
    const maxRequests = options?.maxRequests ?? DEFAULT_RATE_MAX_REQUESTS;
    const maxKeys = options?.maxKeys ?? DEFAULT_RATE_MAX_KEYS;

    if (!Number.isSafeInteger(windowMs) || windowMs <= 0) {
      throw new RangeError("windowMs must be a positive safe integer");
    }
    if (!Number.isSafeInteger(maxRequests) || maxRequests <= 0) {
      throw new RangeError("maxRequests must be a positive safe integer");
    }
    if (!Number.isSafeInteger(maxKeys) || maxKeys <= 0) {
      throw new RangeError("maxKeys must be a positive safe integer");
    }

    this.windowMs = windowMs;
    this.maxRequests = maxRequests;
    this.maxKeys = maxKeys;
  }

  get size(): number {
    return this.buckets.size;
  }

  clear(): void {
    this.buckets.clear();
  }

  prune(nowMs: number): number {
    if (!Number.isSafeInteger(nowMs) || nowMs <= 0) return 0;
    let removed = 0;
    for (const [key, state] of this.buckets) {
      if (nowMs - state.windowStartMs >= this.windowMs) {
        this.buckets.delete(key);
        removed++;
      }
    }
    return removed;
  }

  check(key: string, nowMs = Date.now()): RateLimitDecision {
    if (
      !Number.isSafeInteger(nowMs) ||
      nowMs <= 0 ||
      nowMs > Number.MAX_SAFE_INTEGER - this.windowMs
    ) {
      return {
        allowed: false,
        limit: this.maxRequests,
        remaining: 0,
        retryAfterSec: 1,
        error: "invalid_timestamp",
      };
    }

    const cleanKey = key.trim();
    if (!SAFE_KEY_RE.test(cleanKey)) {
      return {
        allowed: false,
        limit: this.maxRequests,
        remaining: 0,
        retryAfterSec: 1,
        error: "invalid_key",
      };
    }

    const existing = this.buckets.get(cleanKey);
    if (!existing || nowMs - existing.windowStartMs >= this.windowMs) {
      if (existing) {
        this.buckets.delete(cleanKey);
      } else if (this.buckets.size >= this.maxKeys) {
        this.prune(nowMs);
        if (this.buckets.size >= this.maxKeys) {
          return {
            allowed: false,
            limit: this.maxRequests,
            remaining: 0,
            retryAfterSec: Math.ceil(this.windowMs / 1000),
            error: "capacity_exceeded",
          };
        }
      }

      this.buckets.set(cleanKey, { windowStartMs: nowMs, count: 1 });
      return {
        allowed: true,
        limit: this.maxRequests,
        remaining: Math.max(0, this.maxRequests - 1),
        retryAfterSec: 0,
      };
    }

    if (existing.count >= this.maxRequests) {
      const remainingMs = Math.min(
        this.windowMs,
        Math.max(1, existing.windowStartMs + this.windowMs - nowMs),
      );
      return {
        allowed: false,
        limit: this.maxRequests,
        remaining: 0,
        retryAfterSec: Math.ceil(remainingMs / 1000),
        error: "rate_limited",
      };
    }

    existing.count += 1;
    return {
      allowed: true,
      limit: this.maxRequests,
      remaining: Math.max(0, this.maxRequests - existing.count),
      retryAfterSec: 0,
    };
  }
}
