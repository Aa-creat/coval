import type { DeviceRegistryDO } from "./device-registry-do.ts";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import worker, { QuickPairDurableObject, type Env } from "./index.ts";
import type { QuickPairDoStateLike } from "./quick-pair-do.ts";
import { computeSubjectHashHex } from "./worker-device-auth.ts";

const DEVICE_A = "a".repeat(64);
const DEVICE_B = "b".repeat(64);
const DEVICE_C = "c".repeat(64);
const REQ_ID = "0123456789abcdef0123456789abcdef";
const CALLER_PUB = "A".repeat(44);
const RESPONDER_PUB = "B".repeat(44);

function createFakeQuickPairNamespace(nowMs: () => number): {
  ns: DurableObjectNamespace<QuickPairDurableObject>;
  shards: Map<string, QuickPairDurableObject>;
  seenRequests: Array<{ shard: string; path: string; subject: string | null; deviceId: string | null }>;
} {
  const shards = new Map<string, QuickPairDurableObject>();
  const seenRequests: Array<{ shard: string; path: string; subject: string | null; deviceId: string | null }> = [];
  const ns = {
    idFromName(name: string) {
      return name as unknown as DurableObjectId;
    },
    get(id: DurableObjectId) {
      const key = String(id);
      let instance = shards.get(key);
      if (!instance) {
        const state: QuickPairDoStateLike = {
          storage: {
            async setAlarm() {},
            async deleteAlarm() {},
            async deleteAll() {},
          },
        };
        instance = new QuickPairDurableObject(state, { nowMs });
        shards.set(key, instance);
      }
      return {
        async fetch(req: Request) {
          const u = new URL(req.url);
          seenRequests.push({
            shard: key,
            path: u.pathname + u.search,
            subject: req.headers.get("X-Coval-Subject"),
            deviceId: req.headers.get("X-Coval-Device-Id"),
          });
          return instance!.fetch(req);
        },
      } as unknown as DurableObjectStub;
    },
  } as unknown as DurableObjectNamespace<QuickPairDurableObject>;
  return { ns, shards, seenRequests };
}

function createStubRegistryNamespace(
  identities: Record<string, { deviceId: string; subject: string; alg: string }>,
): DurableObjectNamespace<DeviceRegistryDO> {
  return {
    idFromName(name: string) {
      return name as unknown as DurableObjectId;
    },
    get() {
      return {
        async fetch(req: Request) {
          const payload = (await req.json()) as { deviceId?: string };
          const id = (payload.deviceId ?? "").toLowerCase();
          const match = identities[id];
          if (!match) {
            return new Response(JSON.stringify({ ok: false, error: "unauthorized" }), { status: 401 });
          }
          return new Response(JSON.stringify({ ok: true, ...match }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      } as unknown as DurableObjectStub;
    },
  } as unknown as DurableObjectNamespace<DeviceRegistryDO>;
}

function makePopHeaders(deviceId: string, extra: Record<string, string> = {}): Record<string, string> {
  return {
    "X-Coval-Device-Id": deviceId,
    "X-Coval-Key-Alg": "ES256",
    "X-Coval-Timestamp": String(Date.now()),
    "X-Coval-Nonce": "0".repeat(32),
    "X-Coval-Signature": "sig-stub",
    ...extra,
  };
}

function makeEnv(overrides: Partial<Env> = {}): Env {
  return {
    EDGE_ISSUE_TOKEN: "f".repeat(64),
    WAKE_GATE_DO: {} as unknown as Env["WAKE_GATE_DO"],
    SIGNAL_BOX_DO: {} as unknown as Env["SIGNAL_BOX_DO"],
    ...overrides,
  };
}

describe("index.ts /v1/pair/* Quick-Pair routing", () => {
  it("rejects legacy Bearer-only requests on /v1/pair/* with 401 device_pop_required", async () => {
    const qp = createFakeQuickPairNamespace(() => 1_798_000_000_000);
    const env = makeEnv({ QUICK_PAIR_DO: qp.ns });
    const res = await worker.fetch(
      new Request("https://edge.example.com/v1/pair/pending", {
        method: "GET",
        headers: { Authorization: `Bearer ${env.EDGE_ISSUE_TOKEN}` },
      }),
      env,
    );
    assert.equal(res.status, 401);
    const body = (await res.json()) as { error: string };
    assert.equal(body.error, "device_pop_required");
    assert.equal(qp.seenRequests.length, 0);
  });

  it("returns 503 when QUICK_PAIR_DO binding is missing without invoking registry DO", async () => {
    let registryCalls = 0;
    const registry = {
      idFromName(name: string) {
        return name as unknown as DurableObjectId;
      },
      get() {
        return {
          async fetch() {
            registryCalls++;
            return new Response(JSON.stringify({ ok: true }), { status: 200 });
          },
        } as unknown as DurableObjectStub;
      },
    } as unknown as DurableObjectNamespace<DeviceRegistryDO>;
    const env = makeEnv({ DEVICE_REGISTRY_DO: registry });
    const res = await worker.fetch(
      new Request("https://edge.example.com/v1/pair/pending", {
        method: "GET",
        headers: makePopHeaders(DEVICE_A),
      }),
      env,
    );
    assert.equal(res.status, 503);
    const body = (await res.json()) as { error: string };
    assert.equal(body.error, "quick_pair_not_configured");
    assert.equal(registryCalls, 0);
  });

  it("routes full create -> pending -> accept -> status lifecycle and strips spoofed X-Coval-Subject", async () => {
    let now = 1_798_000_000_000;
    const qp = createFakeQuickPairNamespace(() => now);
    const registry = createStubRegistryNamespace({
      [DEVICE_A]: { deviceId: DEVICE_A, subject: "Alice@Example.com", alg: "ES256" },
      [DEVICE_B]: { deviceId: DEVICE_B, subject: "alice@example.com", alg: "ES256" },
    });
    const env = makeEnv({ DEVICE_REGISTRY_DO: registry, QUICK_PAIR_DO: qp.ns });
    const expectedShard = await computeSubjectHashHex("alice@example.com");

    // 1. Device A creates request with spoofed X-Coval-Subject header.
    const createRes = await worker.fetch(
      new Request("https://edge.example.com/v1/pair/request", {
        method: "POST",
        headers: makePopHeaders(DEVICE_A, {
          "Content-Type": "application/json",
          "X-Coval-Subject": "evil@attacker.example",
        }),
        body: JSON.stringify({
          requestId: REQ_ID,
          targetDeviceId: DEVICE_B,
          alg: "X25519",
          callerEphemeralPubKeyB64: CALLER_PUB,
          callerLabel: "Desktop",
        }),
      }),
      env,
    );
    assert.equal(createRes.status, 201);
    assert.equal(qp.seenRequests[0].shard, expectedShard);
    assert.equal(qp.seenRequests[0].path, "/internal/pair/request");
    assert.equal(qp.seenRequests[0].subject, expectedShard);
    assert.equal(qp.seenRequests[0].deviceId, DEVICE_A);

    // 2. Device B lists pending requests.
    const pendingRes = await worker.fetch(
      new Request("https://edge.example.com/v1/pair/pending", {
        method: "GET",
        headers: makePopHeaders(DEVICE_B),
      }),
      env,
    );
    assert.equal(pendingRes.status, 200);
    const pendingBody = (await pendingRes.json()) as { ok: boolean; requests: Array<{ requestId: string }> };
    assert.equal(pendingBody.ok, true);
    assert.equal(pendingBody.requests.length, 1);
    assert.equal(pendingBody.requests[0].requestId, REQ_ID);

    // 3. Device B accepts request.
    const acceptRes = await worker.fetch(
      new Request("https://edge.example.com/v1/pair/accept", {
        method: "POST",
        headers: makePopHeaders(DEVICE_B, { "Content-Type": "application/json" }),
        body: JSON.stringify({
          requestId: REQ_ID,
          responderEphemeralPubKeyB64: RESPONDER_PUB,
        }),
      }),
      env,
    );
    assert.equal(acceptRes.status, 200);

    // 4. Device A polls status with query string preserved.
    const statusRes = await worker.fetch(
      new Request(`https://edge.example.com/v1/pair/status?requestId=${REQ_ID}`, {
        method: "GET",
        headers: makePopHeaders(DEVICE_A),
      }),
      env,
    );
    assert.equal(statusRes.status, 200);
    const statusBody = (await statusRes.json()) as {
      ok: boolean;
      status: string;
      request?: { responderEphemeralPubKeyB64?: string };
    };
    assert.equal(statusBody.ok, true);
    assert.equal(statusBody.status, "accepted");
    assert.equal(statusBody.request?.responderEphemeralPubKeyB64, RESPONDER_PUB);
    assert.equal(qp.seenRequests[3].path, `/internal/pair/status?requestId=${REQ_ID}`);
    now += 1000;
  });

  it("isolates different subjects into separate QuickPairDurableObject shards", async () => {
    const qp = createFakeQuickPairNamespace(() => 1_798_000_000_000);
    const registry = createStubRegistryNamespace({
      [DEVICE_A]: { deviceId: DEVICE_A, subject: "alice@example.com", alg: "ES256" },
      [DEVICE_C]: { deviceId: DEVICE_C, subject: "bob@example.com", alg: "ES256" },
    });
    const env = makeEnv({ DEVICE_REGISTRY_DO: registry, QUICK_PAIR_DO: qp.ns });

    await worker.fetch(
      new Request("https://edge.example.com/v1/pair/request", {
        method: "POST",
        headers: makePopHeaders(DEVICE_A, { "Content-Type": "application/json" }),
        body: JSON.stringify({
          requestId: REQ_ID,
          targetDeviceId: DEVICE_C,
          alg: "X25519",
          callerEphemeralPubKeyB64: CALLER_PUB,
        }),
      }),
      env,
    );

    const bobPending = await worker.fetch(
      new Request("https://edge.example.com/v1/pair/pending", {
        method: "GET",
        headers: makePopHeaders(DEVICE_C),
      }),
      env,
    );
    assert.equal(bobPending.status, 200);
    const bobBody = (await bobPending.json()) as { requests: unknown[] };
    assert.equal(bobBody.requests.length, 0);
    assert.equal(qp.shards.size, 2);
  });

  it("rejects oversized /v1/pair/request payloads with 413 before reaching DO", async () => {
    const qp = createFakeQuickPairNamespace(() => 1_798_000_000_000);
    const registry = createStubRegistryNamespace({
      [DEVICE_A]: { deviceId: DEVICE_A, subject: "alice@example.com", alg: "ES256" },
    });
    const env = makeEnv({ DEVICE_REGISTRY_DO: registry, QUICK_PAIR_DO: qp.ns });

    const res = await worker.fetch(
      new Request("https://edge.example.com/v1/pair/request", {
        method: "POST",
        headers: makePopHeaders(DEVICE_A, { "Content-Type": "application/json" }),
        body: "x".repeat(20_000),
      }),
      env,
    );
    assert.equal(res.status, 413);
    assert.equal(qp.seenRequests.length, 0);
  });
});
