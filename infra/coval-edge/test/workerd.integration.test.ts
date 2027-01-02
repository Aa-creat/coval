import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { after, before, describe, it } from "node:test";
import { unstable_startWorker } from "wrangler";

type StartedWorker = Awaited<ReturnType<typeof unstable_startWorker>>;

const HTTPS_PREFIX = "https" + "://";
const ORIGIN = `${HTTPS_PREFIX}coval-edge.test`;
const K_GW_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ISSUE_TOKEN = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const AUTH_HEADER = { Authorization: `Bearer ${ISSUE_TOKEN}` };
const TARGET_DEVICE_ID = "a".repeat(64);
const CALLER_AUTH_PUB_HASH = "b".repeat(64);
const RENDEZVOUS_ID = "c".repeat(64);
const ROOM_ID = "d".repeat(64);

function computeCallerProofHex(
  callerAuthPubHash: string,
  targetDeviceId: string,
  timestampMs: number,
  nonceHex: string,
): string {
  const key = Buffer.from(callerAuthPubHash, "hex");
  const msg = `coval-wake-v5|${targetDeviceId}|${timestampMs}|${nonceHex}`;
  return createHmac("sha256", key).update(msg).digest("hex");
}

describe("coval-edge real workerd runtime integration (#126)", () => {
  let worker: StartedWorker;

  before(async () => {
    worker = await unstable_startWorker({
      config: "wrangler.toml",
      dev: {
        persist: false,
        server: { hostname: "127.0.0.1", port: 0 },
      },
      bindings: {
        K_GW_HEX: { type: "plain_text", value: K_GW_HEX },
        EDGE_ISSUE_TOKEN: { type: "plain_text", value: ISSUE_TOKEN },
      },
    });
  });

  after(async () => {
    if (worker) {
      await worker.dispose();
    }
  });

  it("enforces auth on /health and returns strict security headers", async () => {
    const unauth = await worker.fetch(`${ORIGIN}/health`);
    assert.equal(unauth.status, 401);

    const okRes = await worker.fetch(`${ORIGIN}/health`, { headers: AUTH_HEADER });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get("cache-control"), "no-store, no-cache, must-revalidate");
    assert.equal(okRes.headers.get("x-content-type-options"), "nosniff");
    assert.equal(okRes.headers.get("referrer-policy"), "no-referrer");
    const body = (await okRes.json()) as { ok: boolean };
    assert.equal(body.ok, true);
  });

  it("isolates internal /v1/devices/verify and requires device PoP on /v1/pair/* & /v1/devices/rotate", async () => {
    const verifyRes = await worker.fetch(`${ORIGIN}/v1/devices/verify`, {
      method: "POST",
      headers: { ...AUTH_HEADER, "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    assert.equal(verifyRes.status, 404);

    const pairRes = await worker.fetch(`${ORIGIN}/v1/pair/request`, {
      method: "POST",
      headers: { ...AUTH_HEADER, "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    assert.equal(pairRes.status, 401);
    assert.equal(((await pairRes.json()) as { error: string }).error, "device_pop_required");

    const rotateRes = await worker.fetch(`${ORIGIN}/v1/devices/rotate`, {
      method: "POST",
      headers: { ...AUTH_HEADER, "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    assert.equal(rotateRes.status, 401);
    assert.equal(((await rotateRes.json()) as { error: string }).error, "device_pop_required");
  });

  it("issues wake ticket and executes WakeGateDO fail-closed without locking cooldown when FCM is unconfigured", async () => {
    const issueRes = await worker.fetch(`${ORIGIN}/v1/ticket/issue`, {
      method: "POST",
      headers: { ...AUTH_HEADER, "Content-Type": "application/json" },
      body: JSON.stringify({
        fcmToken: "test-fcm-token-1234567890",
        targetDeviceId: TARGET_DEVICE_ID,
        callerAuthPubHash: CALLER_AUTH_PUB_HASH,
        ttlSec: 3600,
      }),
    });
    assert.equal(issueRes.status, 200);
    const issued = (await issueRes.json()) as { wakeTicket: string; expiresAtMs: number };
    assert.ok(issued.wakeTicket.length > 20);

    const timestampMs = Date.now();
    const nonce1 = "11".repeat(16);
    const wake1 = await worker.fetch(`${ORIGIN}/v1/wake`, {
      method: "POST",
      headers: { ...AUTH_HEADER, "Content-Type": "application/json" },
      body: JSON.stringify({
        targetDeviceId: TARGET_DEVICE_ID,
        wakeTicket: issued.wakeTicket,
        timestampMs,
        nonceHex: nonce1,
        callerProofHex: computeCallerProofHex(
          CALLER_AUTH_PUB_HASH,
          TARGET_DEVICE_ID,
          timestampMs,
          nonce1,
        ),
        e2eeDoorbellB64: "AAAA",
      }),
    });
    assert.equal(wake1.status, 503);
    assert.equal(((await wake1.json()) as { error: string }).error, "fcm_not_configured");

    // Second wake attempt must still return 503 (never 429 cooldown lock after unconfigured FCM).
    const nonce2 = "22".repeat(16);
    const wake2 = await worker.fetch(`${ORIGIN}/v1/wake`, {
      method: "POST",
      headers: { ...AUTH_HEADER, "Content-Type": "application/json" },
      body: JSON.stringify({
        targetDeviceId: TARGET_DEVICE_ID,
        wakeTicket: issued.wakeTicket,
        timestampMs,
        nonceHex: nonce2,
        callerProofHex: computeCallerProofHex(
          CALLER_AUTH_PUB_HASH,
          TARGET_DEVICE_ID,
          timestampMs,
          nonce2,
        ),
        e2eeDoorbellB64: "AAAA",
      }),
    });
    assert.equal(wake2.status, 503);
  });

  it("persists and single-consumes encrypted signal box in real SQLite SignalBoxDO", async () => {
    const putRes = await worker.fetch(`${ORIGIN}/v1/signal/${RENDEZVOUS_ID}`, {
      method: "POST",
      headers: { ...AUTH_HEADER, "Content-Type": "application/json" },
      body: JSON.stringify({ role: "offer", blob: "dGVzdC1lMmVlLXNpZ25hbA==" }),
    });
    assert.equal(putRes.status, 200);
    const putBody = (await putRes.json()) as { status: string; role: string };
    assert.equal(putBody.status, "stored");
    assert.equal(putBody.role, "offer");

    const get1 = await worker.fetch(`${ORIGIN}/v1/signal/${RENDEZVOUS_ID}?role=offer`, {
      headers: AUTH_HEADER,
    });
    assert.equal(get1.status, 200);
    const payload = (await get1.json()) as { role: string; blob: string };
    assert.equal(payload.role, "offer");
    assert.equal(payload.blob, "dGVzdC1lMmVlLXNpZ25hbA==");

    const get2 = await worker.fetch(`${ORIGIN}/v1/signal/${RENDEZVOUS_ID}?role=offer`, {
      headers: AUTH_HEADER,
    });
    assert.equal(get2.status, 404);

    // Verify Typed RPC validation paths in real workerd (bad JSON + bad role).
    const badJson = await worker.fetch(`${ORIGIN}/v1/signal/${RENDEZVOUS_ID}`, {
      method: "POST",
      headers: { ...AUTH_HEADER, "Content-Type": "application/json" },
      body: "{not-json",
    });
    assert.equal(badJson.status, 400);
    assert.equal(((await badJson.json()) as { error: string }).error, "invalid_json");

    const badRole = await worker.fetch(`${ORIGIN}/v1/signal/${RENDEZVOUS_ID}?role=invalid`, {
      headers: AUTH_HEADER,
    });
    assert.equal(badRole.status, 400);
    assert.equal(((await badRole.json()) as { error: string }).error, "invalid_role_query");

    const oversized = await worker.fetch(`${ORIGIN}/v1/signal/${RENDEZVOUS_ID}`, {
      method: "POST",
      headers: { ...AUTH_HEADER, "Content-Type": "application/json" },
      body: JSON.stringify({ role: "offer", blob: "A".repeat(16 * 1024 + 1) }),
    });
    assert.equal(oversized.status, 413);
  });

  it("enforces websocket_required on /v1/relay/{roomId} and fail-closed Access routes on DeviceRegistryDO", async () => {
    const relayHttp = await worker.fetch(`${ORIGIN}/v1/relay/${ROOM_ID}`, {
      headers: AUTH_HEADER,
    });
    assert.equal(relayHttp.status, 426);

    const enrollRes = await worker.fetch(`${ORIGIN}/v1/enroll`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    assert.equal(enrollRes.status, 503);

    const pkceStart = await worker.fetch(
      `${ORIGIN}/v1/auth/enroll/start?response_type=code&redirect_uri=${encodeURIComponent("coval://edge-enroll")}&state=s1&code_challenge=${"A".repeat(43)}&code_challenge_method=S256`,
    );
    assert.equal(pkceStart.status, 503);
  });

  it("bundles FIPS 204 ML-DSA verifier cleanly in workerd and routes ML-DSA-65 PoP without 501", async () => {
    const res = await worker.fetch(`${ORIGIN}/health`, {
      method: "GET",
      headers: {
        "X-Coval-Device-Id": "e".repeat(64),
        "X-Coval-Key-Alg": "ML-DSA-65",
        "X-Coval-Timestamp": String(Date.now()),
        "X-Coval-Nonce": "33".repeat(16),
        "X-Coval-Signature": "A".repeat(4412),
      },
    });
    assert.equal(res.status, 401);
    const body = (await res.json()) as { error: string };
    assert.equal(body.error, "device_not_enrolled");
  });
});
