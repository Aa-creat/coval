import assert from "node:assert/strict";
import test from "node:test";
import {
  VERIFIED_DEVICE_ID_HEADER,
  VERIFIED_SUBJECT_HEADER,
  authenticateQuickPairRequest,
  isQuickPairPublicPath,
} from "./quick-pair-auth-gate.ts";

const DEV_CALLER = "a".repeat(64);
const SUBJECT_HASH = "subj-verified-001";

function signedRequest(
  path: string,
  method: string,
  body?: string,
  extraHeaders: Record<string, string> = {},
): Request {
  const headers: Record<string, string> = {
    "X-Coval-Device-Id": DEV_CALLER,
    "X-Coval-Key-Alg": "ES256",
    "X-Coval-Timestamp": "1798000000000",
    "X-Coval-Nonce": "0123456789abcdef0123456789abcdef",
    "X-Coval-Signature": "sig-placeholder",
    ...extraHeaders,
  };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  return new Request(`https://edge.example.com${path}`, {
    method,
    headers,
    body,
  });
}

test("isQuickPairPublicPath matches only the 6 /v1/pair/* routes", () => {
  assert.equal(isQuickPairPublicPath("/v1/pair/request"), true);
  assert.equal(isQuickPairPublicPath("/v1/pair/pending"), true);
  assert.equal(isQuickPairPublicPath("/v1/pair/accept"), true);
  assert.equal(isQuickPairPublicPath("/v1/pair/reject"), true);
  assert.equal(isQuickPairPublicPath("/v1/pair/cancel"), true);
  assert.equal(isQuickPairPublicPath("/v1/pair/status"), true);
  assert.equal(isQuickPairPublicPath("/v1/devices"), false);
});

test("authenticateQuickPairRequest strips spoofed headers and builds sanitized internal DO request", async () => {
  let capturedBodyLen = -1;
  const res = await authenticateQuickPairRequest(
    signedRequest(
      "/v1/pair/request",
      "POST",
      JSON.stringify({ requestId: "0123456789abcdef0123456789abcdef" }),
      {
        "X-Coval-Subject": "spoofed-attacker-subject",
        "X-Coval-Device-Id": DEV_CALLER.toUpperCase(),
      },
    ),
    {
      verifyDevicePop: ({ method, pathname, bodyBytes, headers }) => {
        assert.equal(method, "POST");
        assert.equal(pathname, "/v1/pair/request");
        assert.equal(headers.deviceId, DEV_CALLER);
        capturedBodyLen = bodyBytes.byteLength;
        return { ok: true, subjectHash: SUBJECT_HASH, deviceId: DEV_CALLER };
      },
    },
  );

  assert.equal(res.ok, true);
  if (!res.ok) return;
  assert.ok(capturedBodyLen > 0);
  assert.equal(res.subjectHash, SUBJECT_HASH);
  assert.equal(res.deviceId, DEV_CALLER);
  assert.equal(new URL(res.internalRequest.url).pathname, "/internal/pair/request");
  assert.equal(res.internalRequest.headers.get(VERIFIED_SUBJECT_HEADER), SUBJECT_HASH);
  assert.equal(res.internalRequest.headers.get(VERIFIED_DEVICE_ID_HEADER), DEV_CALLER);
});

test("authenticateQuickPairRequest preserves GET query params and enforces 404/405/401/413/429 guards", async () => {
  const statusRes = await authenticateQuickPairRequest(
    signedRequest("/v1/pair/status?requestId=0123456789abcdef0123456789abcdef", "GET"),
    {
      verifyDevicePop: () => ({ ok: true, subjectHash: SUBJECT_HASH, deviceId: DEV_CALLER }),
    },
  );
  assert.equal(statusRes.ok, true);
  if (statusRes.ok) {
    assert.equal(
      resUrl(statusRes.internalRequest),
      "https://quick-pair.internal/internal/pair/status?requestId=0123456789abcdef0123456789abcdef",
    );
  }

  const notFound = await authenticateQuickPairRequest(
    signedRequest("/v1/pair/other", "GET"),
    { verifyDevicePop: () => ({ ok: true, subjectHash: SUBJECT_HASH, deviceId: DEV_CALLER }) },
  );
  assert.equal(notFound.ok, false);
  if (!notFound.ok) assert.equal(notFound.response.status, 404);

  const wrongMethod = await authenticateQuickPairRequest(
    signedRequest("/v1/pair/pending", "POST", "{}"),
    { verifyDevicePop: () => ({ ok: true, subjectHash: SUBJECT_HASH, deviceId: DEV_CALLER }) },
  );
  assert.equal(wrongMethod.ok, false);
  if (!wrongMethod.ok) {
    assert.equal(wrongMethod.response.status, 405);
    assert.equal(wrongMethod.response.headers.get("allow"), "GET");
  }

  const badCl = await authenticateQuickPairRequest(
    signedRequest("/v1/pair/request", "POST", "{}", { "Content-Length": "12.5" }),
    { verifyDevicePop: () => ({ ok: true, subjectHash: SUBJECT_HASH, deviceId: DEV_CALLER }) },
  );
  assert.equal(badCl.ok, false);
  if (!badCl.ok) assert.equal(badCl.response.status, 400);

  const oversized = await authenticateQuickPairRequest(
    signedRequest("/v1/pair/request", "POST", JSON.stringify({ pad: "x".repeat(400) })),
    {
      maxBodyBytes: 128,
      verifyDevicePop: () => ({ ok: true, subjectHash: SUBJECT_HASH, deviceId: DEV_CALLER }),
    },
  );
  assert.equal(oversized.ok, false);
  if (!oversized.ok) assert.equal(oversized.response.status, 413);

  const revoked = await authenticateQuickPairRequest(
    signedRequest("/v1/pair/pending", "GET"),
    {
      verifyDevicePop: () => ({ ok: false, status: 401, error: "device_revoked" }),
    },
  );
  assert.equal(revoked.ok, false);
  if (!revoked.ok) assert.equal(revoked.response.status, 401);

  const rateLimited = await authenticateQuickPairRequest(
    signedRequest("/v1/pair/pending", "GET"),
    {
      verifyDevicePop: () => ({ ok: false, status: 429, error: "rate_limited", retryAfterSec: 12.2 }),
    },
  );
  assert.equal(rateLimited.ok, false);
  if (!rateLimited.ok) {
    assert.equal(rateLimited.response.status, 429);
    assert.equal(rateLimited.response.headers.get("retry-after"), "13");
  }

  const invalidRetryAfter = await authenticateQuickPairRequest(
    signedRequest("/v1/pair/pending", "GET"),
    {
      verifyDevicePop: () => ({ ok: false, status: 429, error: "rate_limited", retryAfterSec: -3 }),
    },
  );
  assert.equal(invalidRetryAfter.ok, false);
  if (!invalidRetryAfter.ok) {
    assert.equal(invalidRetryAfter.response.status, 429);
    assert.equal(invalidRetryAfter.response.headers.get("retry-after"), null);
  }

  let verifyCalls = 0;
  const explicitOversizedCl = await authenticateQuickPairRequest(
    signedRequest("/v1/pair/request", "POST", "{}", { "Content-Length": "99999" }),
    {
      maxBodyBytes: 128,
      verifyDevicePop: () => {
        verifyCalls++;
        return { ok: true, subjectHash: SUBJECT_HASH, deviceId: DEV_CALLER };
      },
    },
  );
  assert.equal(explicitOversizedCl.ok, false);
  if (!explicitOversizedCl.ok) assert.equal(explicitOversizedCl.response.status, 413);
  assert.equal(verifyCalls, 0);

  const missingPop = await authenticateQuickPairRequest(
    new Request("https://edge.coval.test/v1/pair/pending", { method: "GET" }),
    {
      verifyDevicePop: () => {
        verifyCalls++;
        return { ok: true, subjectHash: SUBJECT_HASH, deviceId: DEV_CALLER };
      },
    },
  );
  assert.equal(missingPop.ok, false);
  if (!missingPop.ok) assert.equal(missingPop.response.status, 401);
  assert.equal(verifyCalls, 0);

  const malformedPop = await authenticateQuickPairRequest(
    signedRequest("/v1/pair/pending", "GET", undefined, { "X-Coval-Device-Id": "not-hex" }),
    {
      verifyDevicePop: () => {
        verifyCalls++;
        return { ok: true, subjectHash: SUBJECT_HASH, deviceId: DEV_CALLER };
      },
    },
  );
  assert.equal(malformedPop.ok, false);
  if (!malformedPop.ok) assert.equal(malformedPop.response.status, 401);
  assert.equal(verifyCalls, 0);

  const mismatchedDevice = await authenticateQuickPairRequest(
    signedRequest("/v1/pair/pending", "GET"),
    {
      verifyDevicePop: () => ({ ok: true, subjectHash: SUBJECT_HASH, deviceId: "b".repeat(64) }),
    },
  );
  assert.equal(mismatchedDevice.ok, false);
  if (!mismatchedDevice.ok) assert.equal(mismatchedDevice.response.status, 401);
});

function resUrl(req: Request): string {
  return req.url;
}
