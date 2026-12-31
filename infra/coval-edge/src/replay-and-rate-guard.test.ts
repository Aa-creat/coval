import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  FixedWindowRateLimiter,
  NonceReplayGuard,
} from "./replay-and-rate-guard.ts";

describe("NonceReplayGuard", () => {
  it("accepts fresh nonces, rejects replays within TTL, and accepts again after expiry", () => {
    const guard = new NonceReplayGuard({ ttlMs: 10_000, maxEntries: 100 });
    const t0 = 1_770_000_000_000;

    assert.deepEqual(guard.consume("enroll", "nonce-1", t0), { ok: true });
    assert.deepEqual(guard.consume("enroll", "nonce-1", t0 + 5_000), {
      ok: false,
      error: "nonce_replayed",
    });
    assert.deepEqual(guard.consume("turn", "nonce-1", t0 + 5_000), { ok: true });
    assert.deepEqual(guard.consume("enroll", "nonce-1", t0 + 10_000), { ok: true });
  });

  it("enforces maxEntries cap and rejects malformed keys", () => {
    const guard = new NonceReplayGuard({ ttlMs: 60_000, maxEntries: 2 });
    const t0 = 1_770_000_000_000;

    assert.equal(guard.consume("req", "a", t0).ok, true);
    assert.equal(guard.consume("req", "b", t0 + 1).ok, true);
    assert.equal(guard.consume("req", "c", t0 + 2).ok, true);
    assert.equal(guard.size, 2);

    assert.deepEqual(guard.consume("req", "bad\r\nnonce", t0 + 3), {
      ok: false,
      error: "invalid_nonce_key",
    });
    assert.deepEqual(guard.consume("req", "valid", 0), {
      ok: false,
      error: "invalid_timestamp",
    });
  });
});

describe("FixedWindowRateLimiter", () => {
  it("enforces per-key quota, returns retryAfterSec, and resets after window", () => {
    const limiter = new FixedWindowRateLimiter({
      windowMs: 10_000,
      maxRequests: 2,
      maxKeys: 100,
    });
    const t0 = 1_770_000_000_000;

    const r1 = limiter.check("dev-1", t0);
    assert.equal(r1.allowed, true);
    assert.equal(r1.remaining, 1);

    const r2 = limiter.check("dev-1", t0 + 2_000);
    assert.equal(r2.allowed, true);
    assert.equal(r2.remaining, 0);

    const r3 = limiter.check("dev-1", t0 + 3_500);
    assert.equal(r3.allowed, false);
    assert.equal(r3.error, "rate_limited");
    assert.equal(r3.retryAfterSec, 7);

    const r4 = limiter.check("dev-1", t0 + 10_000);
    assert.equal(r4.allowed, true);
    assert.equal(r4.remaining, 1);
  });

  it("evicts oldest keys when maxKeys is reached and rejects unsafe keys", () => {
    const limiter = new FixedWindowRateLimiter({
      windowMs: 60_000,
      maxRequests: 5,
      maxKeys: 2,
    });
    const t0 = 1_770_000_000_000;

    assert.equal(limiter.check("k1", t0).allowed, true);
    assert.equal(limiter.check("k2", t0 + 1).allowed, true);
    assert.equal(limiter.check("k3", t0 + 2).allowed, true);
    assert.equal(limiter.size, 2);

    const bad = limiter.check("bad key with space", t0 + 3);
    assert.equal(bad.allowed, false);
    assert.equal(bad.error, "invalid_key");
  });
});
