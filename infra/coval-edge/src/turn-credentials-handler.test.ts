import assert from "node:assert/strict";
import test from "node:test";
import {
  handleTurnCredentialsRequest,
  resetTurnCredentialsCacheForTests,
  resetTurnRateLimiterForTests,
  type TurnCredentialsEnv,
} from "./turn-credentials-handler.ts";

const ENV: TurnCredentialsEnv = {
  CF_TURN_KEY_ID: "turn-key-1",
  CF_TURN_API_TOKEN: "turn-token-1",
};

function makeTurnRequest(ip = "203.0.113.10"): Request {
  return new Request("https://edge.coval.dev/v1/turn-credentials", {
    method: "POST",
    headers: { "cf-connecting-ip": ip },
  });
}

test("handleTurnCredentialsRequest caches TURN credentials for 50 minutes and decrements remaining ttlSec", async () => {
  resetTurnRateLimiterForTests();
  const origFetch = globalThis.fetch;
  let fetchCount = 0;
  globalThis.fetch = async () => {
    fetchCount++;
    return new Response(
      JSON.stringify({
        iceServers: [
          { urls: "stun:stun.cloudflare.com:3478" },
          {
            urls: ["turns:turn.cloudflare.com:5349?transport=tcp"],
            username: `u-${fetchCount}`,
            credential: `p-${fetchCount}`,
          },
        ],
      }),
      { status: 200 },
    );
  };

  try {
    const t0 = 1_700_000_000_000;
    const r1 = await handleTurnCredentialsRequest(makeTurnRequest(), ENV, {
      cacheScope: "device:aaaa",
      nowMs: t0,
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get("x-coval-turn-cache"), "MISS");
    const j1 = (await r1.json()) as { iceUrls: string[]; ttlSec: number };
    assert.equal(j1.ttlSec, 3600);
    assert.deepEqual(j1.iceUrls, [
      "stun:stun.cloudflare.com:3478",
      "turns:u-1:p-1@turn.cloudflare.com:5349?transport=tcp",
    ]);
    assert.equal(fetchCount, 1);

    // 10 minutes later: cache hit with remaining 3000s TTL.
    const r2 = await handleTurnCredentialsRequest(makeTurnRequest(), ENV, {
      cacheScope: "device:aaaa",
      nowMs: t0 + 10 * 60 * 1000,
    });
    assert.equal(r2.status, 200);
    assert.equal(r2.headers.get("x-coval-turn-cache"), "HIT");
    const j2 = (await r2.json()) as { iceUrls: string[]; ttlSec: number };
    assert.equal(j2.ttlSec, 3000);
    assert.deepEqual(j2.iceUrls, j1.iceUrls);
    assert.equal(fetchCount, 1);

    // At 50 minutes: cache expires and refreshes upstream.
    const r3 = await handleTurnCredentialsRequest(makeTurnRequest(), ENV, {
      cacheScope: "device:aaaa",
      nowMs: t0 + 50 * 60 * 1000,
    });
    assert.equal(r3.status, 200);
    assert.equal(r3.headers.get("x-coval-turn-cache"), "MISS");
    const j3 = (await r3.json()) as { iceUrls: string[]; ttlSec: number };
    assert.equal(j3.ttlSec, 3600);
    assert.equal(j3.iceUrls[1], "turns:u-2:p-2@turn.cloudflare.com:5349?transport=tcp");
    assert.equal(fetchCount, 2);
  } finally {
    globalThis.fetch = origFetch;
    resetTurnCredentialsCacheForTests();
  }
});

test("handleTurnCredentialsRequest isolates cache entries by device scope and turn key id", async () => {
  resetTurnRateLimiterForTests();
  const origFetch = globalThis.fetch;
  let fetchCount = 0;
  globalThis.fetch = async () => {
    fetchCount++;
    return new Response(
      JSON.stringify({
        iceServers: [{ urls: "turns:turn.cloudflare.com:5349", username: `u-${fetchCount}`, credential: "pw" }],
      }),
      { status: 200 },
    );
  };

  try {
    const t0 = 1_700_000_000_000;
    const a1 = await handleTurnCredentialsRequest(makeTurnRequest(), ENV, { cacheScope: "device:dev-a", nowMs: t0 });
    const b1 = await handleTurnCredentialsRequest(makeTurnRequest(), ENV, { cacheScope: "device:dev-b", nowMs: t0 + 1000 });
    const k2 = await handleTurnCredentialsRequest(
      makeTurnRequest(),
      { CF_TURN_KEY_ID: "turn-key-2", CF_TURN_API_TOKEN: "turn-token-2" },
      { cacheScope: "device:dev-a", nowMs: t0 + 2000 },
    );
    assert.equal(a1.headers.get("x-coval-turn-cache"), "MISS");
    assert.equal(b1.headers.get("x-coval-turn-cache"), "MISS");
    assert.equal(k2.headers.get("x-coval-turn-cache"), "MISS");
    assert.equal(fetchCount, 3);

    const a2 = await handleTurnCredentialsRequest(makeTurnRequest(), ENV, { cacheScope: "device:dev-a", nowMs: t0 + 3000 });
    assert.equal(a2.headers.get("x-coval-turn-cache"), "HIT");
    assert.equal(fetchCount, 3);
  } finally {
    globalThis.fetch = origFetch;
    resetTurnCredentialsCacheForTests();
  }
});

test("handleTurnCredentialsRequest does not cache upstream errors or empty iceUrls", async () => {
  resetTurnRateLimiterForTests();
  const origFetch = globalThis.fetch;
  let step = 0;
  globalThis.fetch = async () => {
    step++;
    if (step === 1) {
      return new Response("upstream error", { status: 502 });
    }
    if (step === 2) {
      return new Response(JSON.stringify({ iceServers: [] }), { status: 200 });
    }
    return new Response(
      JSON.stringify({
        iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }],
      }),
      { status: 200 },
    );
  };

  try {
    const t0 = 1_700_000_000_000;
    const r1 = await handleTurnCredentialsRequest(makeTurnRequest(), ENV, { cacheScope: "device:err", nowMs: t0 });
    assert.equal(r1.status, 502);

    const r2 = await handleTurnCredentialsRequest(makeTurnRequest(), ENV, { cacheScope: "device:err", nowMs: t0 + 1000 });
    assert.equal(r2.status, 200);
    assert.equal(r2.headers.get("x-coval-turn-cache"), "MISS");
    const j2 = (await r2.json()) as { iceUrls: string[] };
    assert.deepEqual(j2.iceUrls, []);

    const r3 = await handleTurnCredentialsRequest(makeTurnRequest(), ENV, { cacheScope: "device:err", nowMs: t0 + 2000 });
    assert.equal(r3.status, 200);
    assert.equal(r3.headers.get("x-coval-turn-cache"), "MISS");
    const j3 = (await r3.json()) as { iceUrls: string[] };
    assert.deepEqual(j3.iceUrls, ["stun:stun.cloudflare.com:3478"]);

    const r4 = await handleTurnCredentialsRequest(makeTurnRequest(), ENV, { cacheScope: "device:err", nowMs: t0 + 3000 });
    assert.equal(r4.status, 200);
    assert.equal(r4.headers.get("x-coval-turn-cache"), "HIT");
    assert.equal(step, 3);
  } finally {
    globalThis.fetch = origFetch;
    resetTurnCredentialsCacheForTests();
  }
});

test("handleTurnCredentialsRequest evicts LRU key at 256-entry cap and refreshes hot keys", async () => {
  resetTurnRateLimiterForTests();
  const origFetch = globalThis.fetch;
  let fetchCount = 0;
  globalThis.fetch = async () => {
    fetchCount++;
    return new Response(
      JSON.stringify({
        iceServers: [{ urls: "turns:turn.cloudflare.com:5349", username: `u-${fetchCount}`, credential: "pw" }],
      }),
      { status: 200 },
    );
  };

  try {
    const t0 = 1_700_000_000_000;
    for (let i = 0; i < 256; i++) {
      const ip = `198.51.${Math.floor(i / 256)}.${i % 256}`;
      const resp = await handleTurnCredentialsRequest(makeTurnRequest(ip), ENV, {
        cacheScope: `device:k-${i}`,
        nowMs: t0 + i,
      });
      assert.equal(resp.status, 200);
      assert.equal(resp.headers.get("x-coval-turn-cache"), "MISS");
    }
    assert.equal(fetchCount, 256);

    // Touch k-0 so it moves to MRU and k-1 becomes the least-recently-used entry.
    const hotHit = await handleTurnCredentialsRequest(makeTurnRequest("198.51.1.0"), ENV, {
      cacheScope: "device:k-0",
      nowMs: t0 + 500,
    });
    assert.equal(hotHit.status, 200);
    assert.equal(hotHit.headers.get("x-coval-turn-cache"), "HIT");
    assert.equal(fetchCount, 256);

    // Inserting the 257th unique key should evict k-1 while preserving refreshed k-0.
    const overflow = await handleTurnCredentialsRequest(makeTurnRequest("198.51.1.1"), ENV, {
      cacheScope: "device:k-256",
      nowMs: t0 + 600,
    });
    assert.equal(overflow.status, 200);
    assert.equal(overflow.headers.get("x-coval-turn-cache"), "MISS");
    assert.equal(fetchCount, 257);

    const k0AfterEviction = await handleTurnCredentialsRequest(makeTurnRequest("198.51.1.2"), ENV, {
      cacheScope: "device:k-0",
      nowMs: t0 + 700,
    });
    assert.equal(k0AfterEviction.status, 200);
    assert.equal(k0AfterEviction.headers.get("x-coval-turn-cache"), "HIT");
    assert.equal(fetchCount, 257);

    const k1AfterEviction = await handleTurnCredentialsRequest(makeTurnRequest("198.51.1.3"), ENV, {
      cacheScope: "device:k-1",
      nowMs: t0 + 800,
    });
    assert.equal(k1AfterEviction.status, 200);
    assert.equal(k1AfterEviction.headers.get("x-coval-turn-cache"), "MISS");
    assert.equal(fetchCount, 258);
  } finally {
    globalThis.fetch = origFetch;
    resetTurnCredentialsCacheForTests();
  }
});
