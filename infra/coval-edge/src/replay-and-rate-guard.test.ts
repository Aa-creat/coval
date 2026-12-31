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

  it("isolates colon-containing scopes via length-prefixed composite keys", () => {
    const guard = new NonceReplayGuard({ ttlMs: 10_000, maxEntries: 10 });
    const t0 = 1_770_000_000_000;

    assert.deepEqual(guard.consume("a:b", "c", t0), { ok: true });
    assert.deepEqual(guard.consume("a", "b:c", t0 + 1), { ok: true });
    assert.deepEqual(guard.consume("a:b", "c", t0 + 2), {
      ok: false,
      error: "nonce_replayed",
    });
  });

  it("fails closed when full with unexpired entries and admits after expired entries are pruned", () => {
    const guard = new NonceReplayGuard({ ttlMs: 10_000, maxEntries: 2 });
    const t0 = 1_770_000_000_000;

    assert.deepEqual(guard.consume("req", "a", t0), { ok: true });
    assert.deepEqual(guard.consume("req", "b", t0 + 1), { ok: true });
    assert.deepEqual(guard.consume("req", "c", t0 + 2), {
      ok: false,
      error: "replay_cache_full",
    });
    assert.equal(guard.size, 2);

    assert.deepEqual(guard.consume("req", "a", t0 + 3), {
      ok: false,
      error: "nonce_replayed",
    });

    assert.deepEqual(guard.consume("req", "c", t0 + 10_000), { ok: true });
    assert.equal(guard.size, 2);
  });

  it("rejects malformed keys, unsafe timestamps, invalid options, and supports prune/clear", () => {
    assert.throws(() => new NonceReplayGuard({ ttlMs: 0 }), RangeError);
    assert.throws(() => new NonceReplayGuard({ maxEntries: -1 }), RangeError);
    assert.throws(() => new NonceReplayGuard({ ttlMs: 1.5 }), RangeError);

    const guard = new NonceReplayGuard({ ttlMs: 10_000, maxEntries: 10 });
    const t0 = 1_770_000_000_000;

    assert.deepEqual(guard.consume("req", "bad\r\nnonce", t0), {
      ok: false,
      error: "invalid_nonce_key",
    });
    for (const badTs of [0, -1, Number.NaN, Number.POSITIVE_INFINITY, 1.5, Number.MAX_SAFE_INTEGER]) {
      assert.deepEqual(guard.consume("req", "valid", badTs), {
        ok: false,
        error: "invalid_timestamp",
      });
    }

    assert.equal(guard.consume("req", "n1", t0).ok, true);
    assert.equal(guard.consume("req", "n2", t0 + 5_000).ok, true);
    assert.equal(guard.prune(t0 + 10_000), 1);
    assert.equal(guard.size, 1);
    guard.clear();
    assert.equal(guard.size, 0);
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

    const rollback = limiter.check("dev-1", t0 - 60_000);
    assert.equal(rollback.allowed, false);
    assert.equal(rollback.error, "rate_limited");
    assert.equal(rollback.retryAfterSec, 10);

    const r4 = limiter.check("dev-1", t0 + 10_000);
    assert.equal(r4.allowed, true);
    assert.equal(r4.remaining, 1);
  });

  it("fails closed when maxKeys is full with active buckets and admits after expiry", () => {
    const limiter = new FixedWindowRateLimiter({
      windowMs: 10_000,
      maxRequests: 5,
      maxKeys: 2,
    });
    const t0 = 1_770_000_000_000;

    assert.equal(limiter.check("k1", t0).allowed, true);
    assert.equal(limiter.check("k2", t0 + 1).allowed, true);

    const full = limiter.check("k3", t0 + 2);
    assert.equal(full.allowed, false);
    assert.equal(full.error, "capacity_exceeded");
    assert.equal(full.retryAfterSec, 10);
    assert.equal(limiter.size, 2);

    const afterExpiry = limiter.check("k3", t0 + 10_000);
    assert.equal(afterExpiry.allowed, true);
    assert.equal(limiter.size, 2);
  });

  it("rejects unsafe keys, bad timestamps, invalid options, and supports prune/clear", () => {
    assert.throws(() => new FixedWindowRateLimiter({ windowMs: 0 }), RangeError);
    assert.throws(() => new FixedWindowRateLimiter({ maxRequests: -2 }), RangeError);
    assert.throws(() => new FixedWindowRateLimiter({ maxKeys: 1.2 }), RangeError);

    const limiter = new FixedWindowRateLimiter({
      windowMs: 10_000,
      maxRequests: 3,
      maxKeys: 10,
    });
    const t0 = 1_770_000_000_000;

    const badKey = limiter.check("bad key with space", t0);
    assert.equal(badKey.allowed, false);
    assert.equal(badKey.error, "invalid_key");

    for (const badTs of [0, -10, Number.NaN, Number.POSITIVE_INFINITY, 2.5, Number.MAX_SAFE_INTEGER]) {
      const res = limiter.check("k1", badTs);
      assert.equal(res.allowed, false);
      assert.equal(res.error, "invalid_timestamp");
    }

    assert.equal(limiter.check("k1", t0).allowed, true);
    assert.equal(limiter.check("k2", t0 + 5_000).allowed, true);
    assert.equal(limiter.prune(t0 + 10_000), 1);
    assert.equal(limiter.size, 1);
    limiter.clear();
    assert.equal(limiter.size, 0);
  });
});
