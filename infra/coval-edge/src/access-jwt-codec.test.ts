import assert from "node:assert/strict";
import test from "node:test";
import {
  JwksCache,
  decodeBase64Url,
  decodeStandardBase64,
  matchesAudience,
  normalizeTeamDomain,
  parseJsonObject,
  sha256Hex,
  type FetchLike,
} from "./access-jwt-codec.ts";

test("normalizeTeamDomain accepts valid cloudflareaccess domains and rejects invalid ones", () => {
  assert.equal(
    normalizeTeamDomain("  HTTPS://My-Team.CloudflareAccess.com///  "),
    "my-team.cloudflareaccess.com",
  );
  assert.equal(normalizeTeamDomain("team.example.com"), null);
  assert.equal(normalizeTeamDomain("http://team.cloudflareaccess.com"), null);
  assert.equal(normalizeTeamDomain(""), null);
  assert.equal(normalizeTeamDomain(`${"a".repeat(240)}.cloudflareaccess.com`), null);
});

test("decodeBase64Url and decodeStandardBase64 enforce canonical encoding", () => {
  const b64 = decodeStandardBase64("YWJj");
  assert.deepEqual(b64, new Uint8Array([97, 98, 99]));
  assert.equal(decodeStandardBase64("YWJj="), null);
  assert.equal(decodeStandardBase64("AB=="), null); // Non-canonical trailing bits

  const b64u = decodeBase64Url("YWJj");
  assert.deepEqual(b64u, new Uint8Array([97, 98, 99]));
  assert.equal(decodeBase64Url("YWJj="), null);
  assert.equal(decodeBase64Url("a"), null); // length % 4 === 1
  assert.equal(decodeBase64Url("AB"), null); // Non-canonical trailing bits
});

test("sha256Hex computes lowercase 64-char SHA-256 digest", async () => {
  const bytes = new Uint8Array(new ArrayBuffer(3));
  bytes.set([97, 98, 99]);
  assert.equal(
    await sha256Hex(bytes),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
});

test("parseJsonObject accepts plain objects and rejects arrays, primitives, and malformed JSON", () => {
  const enc = new TextEncoder();
  assert.deepEqual(parseJsonObject(enc.encode('{"alg":"ES256"}')), { alg: "ES256" });
  assert.equal(parseJsonObject(enc.encode("[1,2,3]")), null);
  assert.equal(parseJsonObject(enc.encode('"hello"')), null);
  assert.equal(parseJsonObject(enc.encode("{bad")), null);
});

test("matchesAudience matches string or string array audiences", () => {
  assert.equal(matchesAudience("aud-1", "aud-1"), true);
  assert.equal(matchesAudience("aud-2", "aud-1"), false);
  assert.equal(matchesAudience(["aud-0", "aud-1"], "aud-1"), true);
  assert.equal(matchesAudience([123, null], "aud-1"), false);
  assert.equal(matchesAudience(undefined, "aud-1"), false);
});

test("JwksCache caches keys, throttles refreshes, handles failures, and clears cleanly", async () => {
  const cache = new JwksCache();
  let calls = 0;
  const fetcher: FetchLike = async () => {
    calls++;
    if (calls === 1) {
      return { ok: true, status: 200, json: async () => ({ keys: [{ kid: "k1", kty: "EC" }] }) };
    }
    if (calls === 2) {
      return { ok: false, status: 503, json: async () => ({}) };
    }
    return { ok: true, status: 200, json: async () => ({ keys: [{ kid: "k2", kty: "RSA" }] }) };
  };

  const k1 = await cache.getKey("t.cloudflareaccess.com", "k1", 1000, 60_000, fetcher, 30_000);
  assert.equal(k1?.kid, "k1");
  assert.equal(calls, 1);

  // Cache hit within TTL does not refetch
  const k1Cached = await cache.getKey("t.cloudflareaccess.com", "k1", 5000, 60_000, fetcher, 30_000);
  assert.equal(k1Cached?.kid, "k1");
  assert.equal(calls, 1);

  // Missing kid within minRefreshIntervalMs is throttled
  const missingThrottled = await cache.getKey("t.cloudflareaccess.com", "k2", 10_000, 60_000, fetcher, 30_000);
  assert.equal(missingThrottled, null);
  assert.equal(calls, 1);

  // Refresh after minRefreshIntervalMs hits non-OK response -> returns null
  const failedRefresh = await cache.getKey("t.cloudflareaccess.com", "k2", 40_000, 60_000, fetcher, 30_000);
  assert.equal(failedRefresh, null);
  assert.equal(calls, 2);

  // After clear(), refresh proceeds immediately and fetches k2
  cache.clear();
  const k2 = await cache.getKey("t.cloudflareaccess.com", "k2", 41_000, 60_000, fetcher, 30_000);
  assert.equal(k2?.kid, "k2");
  assert.equal(calls, 3);
});
