import assert from "node:assert/strict";
import test from "node:test";
import {
  DEVICE_REGISTRY_SHARD,
  computeSubjectHashHex,
  hasDevicePopHeaders,
  isDeviceRegistryPublicPath,
  validateDevicePopHeaders,
  verifyDevicePopAuth,
  verifyDevicePopAuthWithIdentity,
} from "./worker-device-auth.ts";

function createMockRegistryDo(
  handler: (req: Request, shardName: string) => Promise<Response>,
) {
  let capturedShard = "";
  const ns = {
    idFromName: (name: string) => {
      capturedShard = name;
      return { name } as unknown as DurableObjectId;
    },
    get: () => ({
      fetch: (input: RequestInfo | URL, init?: RequestInit) => {
        const req = input instanceof Request ? input : new Request(input, init);
        return handler(req, capturedShard);
      },
    }),
  } as unknown as DurableObjectNamespace;
  return { ns, getCapturedShard: () => capturedShard };
}

function makeSignedRequest(overrides: Record<string, string | null> = {}): Request {
  const base: Record<string, string> = {
    "x-coval-device-id": "ABCDEF0123456789",
    "x-coval-key-alg": "ES256",
    "x-coval-timestamp": "1767200000000",
    "x-coval-nonce": "00112233445566778899aabbccddeeff",
    "x-coval-signature": "sig-b64url-token",
    "cf-connecting-ip": "203.0.113.42",
  };
  const headers = new Headers(base);
  for (const [key, value] of Object.entries(overrides)) {
    if (value === null) {
      headers.delete(key);
    } else {
      headers.set(key, value);
    }
  }
  return new Request("https://edge.coval.dev/v1/ticket/issue", {
    method: "POST",
    headers,
  });
}

test("hasDevicePopHeaders detects full and partial PoP headers", () => {
  assert.equal(hasDevicePopHeaders(new Request("https://edge.coval.dev/v1/ticket/issue")), false);
  assert.equal(
    hasDevicePopHeaders(
      new Request("https://edge.coval.dev/v1/ticket/issue", {
        headers: { "x-coval-device-id": "dev-1" },
      }),
    ),
    true,
  );
  assert.equal(hasDevicePopHeaders(makeSignedRequest()), true);
});

test("isDeviceRegistryPublicPath allows only public device registry endpoints", () => {
  assert.equal(isDeviceRegistryPublicPath("/v1/enroll"), true);
  assert.equal(isDeviceRegistryPublicPath("/v1/devices"), true);
  assert.equal(isDeviceRegistryPublicPath("/v1/devices/revoke"), true);
  assert.equal(isDeviceRegistryPublicPath("/v1/devices/verify"), false);
  assert.equal(isDeviceRegistryPublicPath("/v1/ticket/issue"), false);
});

test("computeSubjectHashHex normalizes case and whitespace deterministically", async () => {
  const a = await computeSubjectHashHex("  Alice@Example.COM \n");
  const b = await computeSubjectHashHex("alice@example.com");
  assert.equal(a, b);
  assert.match(a, /^[0-9a-f]{64}$/);
});

test("validateDevicePopHeaders fails closed on missing DO, missing/blank headers, or invalid timestamp", async () => {
  const { ns } = createMockRegistryDo(async () => new Response("ok"));

  const noDo = validateDevicePopHeaders(makeSignedRequest(), undefined);
  assert.equal(noDo.ok, false);
  if (!noDo.ok) {
    assert.equal(noDo.response.status, 503);
    assert.deepEqual(await noDo.response.json(), { error: "device_registry_not_configured" });
  }

  const badTs = validateDevicePopHeaders(makeSignedRequest({ "x-coval-timestamp": "123.45" }), ns);
  assert.equal(badTs.ok, false);
  if (!badTs.ok) {
    assert.equal(badTs.response.status, 401);
    assert.deepEqual(await badTs.response.json(), { error: "invalid_device_auth_headers" });
  }

  const unsafeTs = validateDevicePopHeaders(
    makeSignedRequest({ "x-coval-timestamp": "999999999999999999999" }),
    ns,
  );
  assert.equal(unsafeTs.ok, false);
  if (!unsafeTs.ok) {
    assert.equal(unsafeTs.response.status, 401);
    assert.deepEqual(await unsafeTs.response.json(), { error: "invalid_device_auth_headers" });
  }

  const requiredHeaders = [
    "x-coval-device-id",
    "x-coval-key-alg",
    "x-coval-timestamp",
    "x-coval-nonce",
    "x-coval-signature",
  ];
  for (const header of requiredHeaders) {
    for (const badVal of [null, "   "]) {
      const res = validateDevicePopHeaders(makeSignedRequest({ [header]: badVal }), ns);
      assert.equal(res.ok, false, `Expected ${header}=${String(badVal)} to fail closed`);
      if (!res.ok) {
        assert.equal(res.response.status, 401);
        assert.deepEqual(await res.response.json(), { error: "invalid_device_auth_headers" });
      }
    }
  }

  const ok = validateDevicePopHeaders(makeSignedRequest(), ns);
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.parsed.deviceId, "ABCDEF0123456789");
    assert.equal(ok.parsed.alg, "ES256");
    assert.equal(ok.parsed.timestampMs, 1767200000000);
    assert.equal(ok.parsed.nonceHex, "00112233445566778899aabbccddeeff");
    assert.equal(ok.parsed.signatureB64Url, "sig-b64url-token");
  }
});

test("verifyDevicePopAuthWithIdentity forwards payload to global shard and normalizes verified identity", async () => {
  const captured: {
    method: string | null;
    pathname: string | null;
    body: Record<string, unknown> | null;
    ip: string | null;
  } = {
    method: null,
    pathname: null,
    body: null,
    ip: null,
  };
  const { ns, getCapturedShard } = createMockRegistryDo(async (req) => {
    captured.method = req.method;
    captured.pathname = new URL(req.url).pathname;
    captured.ip = req.headers.get("CF-Connecting-IP");
    captured.body = (await req.json()) as Record<string, unknown>;
    return new Response(
      JSON.stringify({
        deviceId: "  ABCDEF0123456789  ",
        subject: "  alice@example.com  ",
        alg: " ML-DSA-65 ",
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  });

  const payload = new TextEncoder().encode('{"targetDeviceId":"peer-1"}');
  const res = await verifyDevicePopAuthWithIdentity(
    makeSignedRequest(),
    "/v1/ticket/issue",
    payload,
    ns,
  );
  assert.equal(getCapturedShard(), DEVICE_REGISTRY_SHARD);
  assert.equal(captured.method, "POST");
  assert.equal(captured.pathname, "/v1/devices/verify");
  assert.equal(captured.ip, "203.0.113.42");
  assert.equal(captured.body?.deviceId, "ABCDEF0123456789");
  assert.equal(captured.body?.alg, "ES256");
  assert.equal(captured.body?.timestampMs, 1767200000000);
  assert.equal(captured.body?.nonceHex, "00112233445566778899aabbccddeeff");
  assert.equal(captured.body?.signatureB64Url, "sig-b64url-token");
  assert.equal(captured.body?.method, "POST");
  assert.equal(captured.body?.path, "/v1/ticket/issue");
  assert.equal(captured.body?.bodyB64, btoa('{"targetDeviceId":"peer-1"}'));
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.deepEqual(res.identity, {
      deviceId: "abcdef0123456789",
      subject: "alice@example.com",
      alg: "ML-DSA-65",
    });
  }
});

test("verifyDevicePopAuthWithIdentity falls back on empty 200 body and propagates DO errors with Retry-After", async () => {
  const { ns: emptyOkNs } = createMockRegistryDo(async () => new Response("", { status: 200 }));
  const okRes = await verifyDevicePopAuthWithIdentity(
    makeSignedRequest(),
    "/v1/turn-credentials",
    new Uint8Array(),
    emptyOkNs,
  );
  assert.equal(okRes.ok, true);
  if (okRes.ok) {
    assert.deepEqual(okRes.identity, {
      deviceId: "abcdef0123456789",
      subject: "",
      alg: "ES256",
    });
  }

  const okErr = await verifyDevicePopAuth(
    makeSignedRequest(),
    "/v1/turn-credentials",
    new Uint8Array(),
    emptyOkNs,
  );
  assert.equal(okErr, null);

  const { ns: rateLimitedNs } = createMockRegistryDo(async () =>
    new Response(JSON.stringify({ error: "rate_limited" }), {
      status: 429,
      headers: { "Content-Type": "application/json", "Retry-After": "12" },
    }),
  );
  const errResponse = await verifyDevicePopAuth(
    makeSignedRequest(),
    "/v1/ticket/issue",
    new Uint8Array(),
    rateLimitedNs,
  );
  assert.notEqual(errResponse, null);
  assert.equal(errResponse?.status, 429);
  assert.equal(errResponse?.headers.get("Retry-After"), "12");
  assert.deepEqual(await errResponse?.json(), { error: "rate_limited" });

  const { ns: nonJsonErrNs } = createMockRegistryDo(async () => new Response("revoked", { status: 403 }));
  const nonJsonRes = await verifyDevicePopAuth(
    makeSignedRequest(),
    "/v1/ticket/issue",
    new Uint8Array(),
    nonJsonErrNs,
  );
  assert.equal(nonJsonRes?.status, 403);
  assert.deepEqual(await nonJsonRes?.json(), { error: "unauthorized" });
});
