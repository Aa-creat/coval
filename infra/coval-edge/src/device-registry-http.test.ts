import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  MAX_REASON_LENGTH,
  extractClientKey,
  isJsonContentType,
  parseRevokeDevicePayload,
  parseVerifyDevicePayload,
  readBoundedJsonObject,
  sanitizeRateKey,
} from "./device-registry-http.ts";

describe("device-registry-http helpers", () => {
  it("validates JSON content-type headers case-insensitively with parameters", () => {
    assert.equal(isJsonContentType("application/json"), true);
    assert.equal(isJsonContentType("Application/JSON; charset=utf-8"), true);
    assert.equal(isJsonContentType("text/plain"), false);
    assert.equal(isJsonContentType(null), false);
  });

  it("sanitizes rate keys and extracts client IP or anonymous fallback", () => {
    assert.equal(sanitizeRateKey(" 2001:db8::1 ", "fallback"), "2001:db8::1");
    assert.equal(sanitizeRateKey("user name\r\n!#$", "fallback"), "user_name_____");
    assert.equal(sanitizeRateKey("   ", "fallback"), "fallback");
    assert.equal(sanitizeRateKey("a".repeat(200), "fallback").length, 120);

    const withIp = new Request("https://edge.example/v1/enroll", {
      headers: { "cf-connecting-ip": "198.51.100.7" },
    });
    assert.equal(extractClientKey(withIp), "198.51.100.7");

    const withoutIp = new Request("https://edge.example/v1/enroll");
    assert.equal(extractClientKey(withoutIp), "anonymous");
  });

  it("enforces content-type, size limits, UTF-8, empty body, and JSON object rules in readBoundedJsonObject", async () => {
    const wrongType = new Request("https://edge.example/test", {
      method: "POST",
      headers: { "content-type": "text/plain" },
      body: "{}",
    });
    assert.deepEqual(await readBoundedJsonObject(wrongType, 1024), {
      ok: false,
      status: 415,
      error: "unsupported_media_type",
    });

    const emptyBody = new Request("https://edge.example/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
    });
    assert.deepEqual(await readBoundedJsonObject(emptyBody, 1024), {
      ok: false,
      status: 400,
      error: "empty_body",
    });

    const declaredTooLarge = new Request("https://edge.example/test", {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": "2048" },
      body: "{}",
    });
    assert.deepEqual(await readBoundedJsonObject(declaredTooLarge, 1024), {
      ok: false,
      status: 413,
      error: "payload_too_large",
    });

    const streamTooLarge = new Request("https://edge.example/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ data: "x".repeat(200) }),
    });
    assert.deepEqual(await readBoundedJsonObject(streamTooLarge, 64), {
      ok: false,
      status: 413,
      error: "payload_too_large",
    });

    const invalidUtf8 = new Request("https://edge.example/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: new Uint8Array([0xff, 0xfe, 0xfd]),
    });
    assert.deepEqual(await readBoundedJsonObject(invalidUtf8, 1024), {
      ok: false,
      status: 400,
      error: "invalid_utf8",
    });

    const invalidJson = new Request("https://edge.example/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{bad",
    });
    assert.deepEqual(await readBoundedJsonObject(invalidJson, 1024), {
      ok: false,
      status: 400,
      error: "invalid_json",
    });

    const jsonArray = new Request("https://edge.example/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "[1,2,3]",
    });
    assert.deepEqual(await readBoundedJsonObject(jsonArray, 1024), {
      ok: false,
      status: 400,
      error: "invalid_json_object",
    });

    const validObj = new Request("https://edge.example/test", {
      method: "POST",
      headers: { "content-type": "application/json; charset=utf-8" },
      body: JSON.stringify({ deviceId: "dev-1" }),
    });
    assert.deepEqual(await readBoundedJsonObject(validObj, 1024), {
      ok: true,
      obj: { deviceId: "dev-1" },
    });
  });

  it("validates verify device payloads including Infinity, empty bodyB64, and non-string bodyB64", () => {
    const base = {
      method: "POST",
      path: "/v1/wake",
      deviceId: "dev-1",
      alg: "ES256",
      timestampMs: 1_700_000_000_000,
      nonceHex: "deadbeef",
      signatureB64Url: "sig",
    };

    const okEmpty = parseVerifyDevicePayload(base);
    assert.equal(okEmpty.ok, true);
    if (okEmpty.ok) {
      assert.equal(okEmpty.payload.body.byteLength, 0);
    }

    const okBlankBody = parseVerifyDevicePayload({ ...base, bodyB64: "" });
    assert.equal(okBlankBody.ok, true);
    if (okBlankBody.ok) {
      assert.equal(okBlankBody.payload.body.byteLength, 0);
    }

    const okWithBody = parseVerifyDevicePayload({ ...base, bodyB64: "aGVsbG8=" });
    assert.equal(okWithBody.ok, true);
    if (okWithBody.ok) {
      assert.equal(new TextDecoder().decode(okWithBody.payload.body), "hello");
    }

    for (const badTs of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      assert.deepEqual(parseVerifyDevicePayload({ ...base, timestampMs: badTs }), {
        ok: false,
        status: 400,
        error: "missing_or_invalid_fields",
      });
    }

    assert.deepEqual(parseVerifyDevicePayload({ ...base, bodyB64: 123 }), {
      ok: false,
      status: 400,
      error: "missing_or_invalid_fields",
    });

    assert.deepEqual(parseVerifyDevicePayload({ ...base, bodyB64: "not*base64!" }), {
      ok: false,
      status: 400,
      error: "invalid_body_base64",
    });
  });

  it("validates revoke device payloads and rejects control chars, non-string, or oversized reasons", () => {
    assert.deepEqual(parseRevokeDevicePayload({}), {
      ok: false,
      status: 400,
      error: "missing_device_id",
    });
    assert.deepEqual(parseRevokeDevicePayload({ deviceId: "dev-1", reason: 42 }), {
      ok: false,
      status: 400,
      error: "invalid_reason",
    });
    assert.deepEqual(parseRevokeDevicePayload({ deviceId: "dev-1", reason: "lost\nphone" }), {
      ok: false,
      status: 400,
      error: "invalid_reason",
    });
    assert.deepEqual(
      parseRevokeDevicePayload({ deviceId: "dev-1", reason: "r".repeat(MAX_REASON_LENGTH + 1) }),
      {
        ok: false,
        status: 400,
        error: "invalid_reason",
      },
    );
    assert.deepEqual(
      parseRevokeDevicePayload({ deviceId: "dev-1", reason: "r".repeat(MAX_REASON_LENGTH) }),
      {
        ok: true,
        payload: { deviceId: "dev-1", reason: "r".repeat(MAX_REASON_LENGTH) },
      },
    );
  });
});
