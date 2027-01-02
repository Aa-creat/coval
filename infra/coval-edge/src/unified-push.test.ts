import test from "node:test";
import assert from "node:assert/strict";
import {
  isUnifiedPushToken,
  parseSafeUnifiedPushEndpoint,
} from "./unified-push.ts";
import { WakeGateDO, type WakeGateStateLike } from "./wake-gate-do.ts";

const HTTPS = "https" + "://";
const HTTP = "http" + "://";

function makeMemoryState(): { state: WakeGateStateLike; alarms: number[]; deletedAll: number } {
  const tracker = { alarms: [] as number[], deletedAll: 0 };
  const state: WakeGateStateLike = {
    storage: {
      async setAlarm(ts: number) {
        tracker.alarms.push(ts);
      },
      async deleteAll() {
        tracker.deletedAll++;
      },
    },
  };
  return { state, ...tracker };
}

test("parseSafeUnifiedPushEndpoint accepts public HTTPS UnifiedPush URLs and rejects SSRF targets", () => {
  const sampleEndpoint = `${HTTPS}push.coval.test/up_coval_test_topic`;
  const validDirect = parseSafeUnifiedPushEndpoint(sampleEndpoint);
  assert.equal(validDirect.ok, true);
  assert.equal(validDirect.endpointUrl, sampleEndpoint);

  const prefixedEndpoint = `${HTTPS}push.relay.test/apps/uppush/push/abc`;
  const validPrefixed = parseSafeUnifiedPushEndpoint(`unifiedpush:${prefixedEndpoint}`);
  assert.equal(validPrefixed.ok, true);
  assert.equal(validPrefixed.endpointUrl, prefixedEndpoint);

  assert.equal(isUnifiedPushToken(sampleEndpoint), true);
  assert.equal(isUnifiedPushToken(`unifiedpush:${sampleEndpoint}`), true);
  assert.equal(isUnifiedPushToken("fcm-opaque-device-token-1234"), false);

  const validPort443 = parseSafeUnifiedPushEndpoint(`${HTTPS}push.coval.test:443/up_coval_test_topic`);
  assert.equal(validPort443.ok, true);

  const rejected = [
    `${HTTP}push.coval.test/up_insecure`,
    `${HTTPS}push.coval.test:8443/up`,
    `${HTTPS}push.coval.test:8080/up`,
    `${HTTPS}localhost/up`,
    `${HTTPS}sub.localhost/up`,
    `${HTTPS}127.0.0.1/up`,
    `${HTTPS}169.254.169.254/latest/meta-data`,
    `${HTTPS}10.0.0.1/up`,
    `${HTTPS}192.168.1.50/up`,
    `${HTTPS}[::1]/up`,
    `${HTTPS}user:pass@push.coval.test/up`,
    `${HTTPS}router.local/up`,
    `${HTTPS}metadata.google.internal/up`,
    `${HTTPS}intranet/up`,
    `${HTTPS}2130706433/up`,
    `${HTTPS}push.coval.test/` + "a".repeat(512),
  ];

  for (const bad of rejected) {
    const res = parseSafeUnifiedPushEndpoint(bad);
    assert.equal(res.ok, false, `expected SSRF/invalid rejection for ${bad}`);
  }
});

test("WakeGateDO dispatches UnifiedPush wake without FCM credentials and enforces cooldown and replay", async () => {
  const { state, alarms } = makeMemoryState();
  const wakeGate = new WakeGateDO(state, {});

  const sentCalls: Array<{
    url: string;
    method: string;
    redirect: string | undefined;
    headers: Headers;
    body: Record<string, string>;
  }> = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    sentCalls.push({
      url,
      method: init?.method ?? "GET",
      redirect: init?.redirect,
      headers: new Headers(init?.headers),
      body: JSON.parse(String(init?.body ?? "{}")) as Record<string, string>,
    });
    return new Response("ok", { status: 201 });
  }) as typeof fetch;

  try {
    // Invalid SSRF endpoint fails with 400 and does not lock cooldown or burn nonce.
    const ssrfRes = await wakeGate.dispatchWake({
      fcmToken: `${HTTPS}127.0.0.1/internal`,
      nonceHex: "aa".repeat(16),
      e2eeDoorbellB64: "AQIDBA==",
    });
    assert.equal(ssrfRes.status, 400);
    assert.equal(ssrfRes.body.error, "invalid_unifiedpush_endpoint");
    assert.equal(sentCalls.length, 0);

    // Valid UnifiedPush endpoint succeeds with zero FCM env vars configured.
    const targetEndpoint = `${HTTPS}push.coval.test/up_coval_test_1`;
    const okRes = await wakeGate.dispatchWake({
      fcmToken: `unifiedpush:${targetEndpoint}`,
      nonceHex: "aa".repeat(16),
      e2eeDoorbellB64: "AQIDBA==",
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.body.status, "dispatched");
    assert.equal(okRes.body.unifiedPushDispatched, true);
    assert.equal(okRes.body.fcmDispatched, false);
    assert.equal(okRes.body.transport, "unifiedpush");
    assert.equal(sentCalls.length, 1);
    assert.equal(sentCalls[0].url, targetEndpoint);
    assert.equal(sentCalls[0].method, "POST");
    assert.equal(sentCalls[0].redirect, "manual");
    assert.equal(sentCalls[0].headers.get("ttl"), "60");
    assert.equal(sentCalls[0].headers.get("urgency"), "high");
    assert.equal(sentCalls[0].body.type, "coval_wake_v5");
    assert.equal(sentCalls[0].body.e2eeDoorbellB64, "AQIDBA==");
    assert.equal(alarms.length, 1);

    // Replayed nonce returns 409.
    const replayRes = await wakeGate.dispatchWake({
      fcmToken: targetEndpoint,
      nonceHex: "aa".repeat(16),
      e2eeDoorbellB64: "AQIDBA==",
    });
    assert.equal(replayRes.status, 409);
    assert.equal(replayRes.body.error, "nonce_replayed");

    // Different nonce within 15-minute cooldown returns 429.
    const cooldownRes = await wakeGate.dispatchWake({
      fcmToken: targetEndpoint,
      nonceHex: "bb".repeat(16),
      e2eeDoorbellB64: "AQIDBA==",
    });
    assert.equal(cooldownRes.status, 429);
    assert.equal(cooldownRes.body.error, "wake_cooldown_active");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("WakeGateDO does not burn nonce or cooldown when UnifiedPush upstream returns 502", async () => {
  const { state } = makeMemoryState();
  const wakeGate = new WakeGateDO(state, {});
  let attempt = 0;

  const origFetch = globalThis.fetch;
  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    assert.equal(init?.redirect, "manual");
    attempt++;
    if (attempt === 1) {
      return new Response("redirect", { status: 302, headers: { Location: `${HTTPS}127.0.0.1/ssrf` } });
    }
    if (attempt === 2) {
      return new Response("upstream down", { status: 503 });
    }
    return new Response("ok", { status: 200 });
  }) as typeof fetch;

  try {
    const retryEndpoint = `${HTTPS}push.coval.test/up_coval_retry`;
    const redirectBlocked = await wakeGate.dispatchWake({
      fcmToken: retryEndpoint,
      nonceHex: "cc".repeat(16),
      e2eeDoorbellB64: "AQIDBA==",
    });
    assert.equal(redirectBlocked.status, 502);
    assert.equal(redirectBlocked.body.error, "unifiedpush_delivery_failed");

    const first = await wakeGate.dispatchWake({
      fcmToken: retryEndpoint,
      nonceHex: "cc".repeat(16),
      e2eeDoorbellB64: "AQIDBA==",
    });
    assert.equal(first.status, 502);
    assert.equal(first.body.error, "unifiedpush_delivery_failed");

    // Retry with the same nonce succeeds because upstream failure did not burn nonce or cooldown.
    const second = await wakeGate.dispatchWake({
      fcmToken: retryEndpoint,
      nonceHex: "cc".repeat(16),
      e2eeDoorbellB64: "AQIDBA==",
    });
    assert.equal(second.status, 200);
    assert.equal(second.body.unifiedPushDispatched, true);
  } finally {
    globalThis.fetch = origFetch;
  }
});
