import { describe, expect, it } from "vitest";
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
    expect(isJsonContentType("application/json")).toBe(true);
    expect(isJsonContentType("Application/JSON; charset=utf-8")).toBe(true);
    expect(isJsonContentType("text/plain")).toBe(false);
    expect(isJsonContentType(null)).toBe(false);
  });

  it("sanitizes rate keys and extracts client IP or anonymous fallback", () => {
    expect(sanitizeRateKey(" 2001:db8::1 ", "fallback")).toBe("2001:db8::1");
    expect(sanitizeRateKey("user name\r\n!#$", "fallback")).toBe("user_name____");
    expect(sanitizeRateKey("   ", "fallback")).toBe("fallback");
    expect(sanitizeRateKey("a".repeat(200), "fallback").length).toBe(120);

    const withIp = new Request("https://edge.example/v1/enroll", {
      headers: { "cf-connecting-ip": "198.51.100.7" },
    });
    expect(extractClientKey(withIp)).toBe("198.51.100.7");

    const withoutIp = new Request("https://edge.example/v1/enroll");
    expect(extractClientKey(withoutIp)).toBe("anonymous");
  });

  it("enforces content-type, size limits, UTF-8, and JSON object rules in readBoundedJsonObject", async () => {
    const wrongType = new Request("https://edge.example/test", {
      method: "POST",
      headers: { "content-type": "text/plain" },
      body: "{}",
    });
    expect(await readBoundedJsonObject(wrongType, 1024)).toEqual({
      ok: false,
      status: 415,
      error: "unsupported_media_type",
    });

    const declaredTooLarge = new Request("https://edge.example/test", {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": "2048" },
      body: "{}",
    });
    expect(await readBoundedJsonObject(declaredTooLarge, 1024)).toEqual({
      ok: false,
      status: 413,
      error: "payload_too_large",
    });

    const streamTooLarge = new Request("https://edge.example/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ data: "x".repeat(200) }),
    });
    expect(await readBoundedJsonObject(streamTooLarge, 64)).toEqual({
      ok: false,
      status: 413,
      error: "payload_too_large",
    });

    const invalidUtf8 = new Request("https://edge.example/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: new Uint8Array([0xff, 0xfe, 0xfd]),
    });
    expect(await readBoundedJsonObject(invalidUtf8, 1024)).toEqual({
      ok: false,
      status: 400,
      error: "invalid_utf8",
    });

    const jsonArray = new Request("https://edge.example/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "[1,2,3]",
    });
    expect(await readBoundedJsonObject(jsonArray, 1024)).toEqual({
      ok: false,
      status: 400,
      error: "invalid_json_object",
    });

    const validObj = new Request("https://edge.example/test", {
      method: "POST",
      headers: { "content-type": "application/json; charset=utf-8" },
      body: JSON.stringify({ deviceId: "dev-1" }),
    });
    expect(await readBoundedJsonObject(validObj, 1024)).toEqual({
      ok: true,
      obj: { deviceId: "dev-1" },
    });
  });

  it("validates verify device payloads including bodyB64 decoding", () => {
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
    expect(okEmpty.ok).toBe(true);
    if (okEmpty.ok) {
      expect(okEmpty.payload.body.byteLength).toBe(0);
    }

    const okWithBody = parseVerifyDevicePayload({ ...base, bodyB64: "aGVsbG8=" });
    expect(okWithBody.ok).toBe(true);
    if (okWithBody.ok) {
      expect(new TextDecoder().decode(okWithBody.payload.body)).toBe("hello");
    }

    expect(parseVerifyDevicePayload({ ...base, timestampMs: Number.NaN })).toEqual({
      ok: false,
      status: 400,
      error: "missing_or_invalid_fields",
    });

    expect(parseVerifyDevicePayload({ ...base, bodyB64: "not*base64!" })).toEqual({
      ok: false,
      status: 400,
      error: "invalid_body_base64",
    });
  });

  it("validates revoke device payloads and rejects control characters or oversized reasons", () => {
    expect(parseRevokeDevicePayload({})).toEqual({
      ok: false,
      status: 400,
      error: "missing_device_id",
    });
    expect(parseRevokeDevicePayload({ deviceId: "dev-1", reason: "lost\nphone" })).toEqual({
      ok: false,
      status: 400,
      error: "invalid_reason",
    });
    expect(
      parseRevokeDevicePayload({ deviceId: "dev-1", reason: "r".repeat(MAX_REASON_LENGTH + 1) }),
    ).toEqual({
      ok: false,
      status: 400,
      error: "invalid_reason",
    });
    expect(
      parseRevokeDevicePayload({ deviceId: "dev-1", reason: "r".repeat(MAX_REASON_LENGTH) }),
    ).toEqual({
      ok: true,
      payload: { deviceId: "dev-1", reason: "r".repeat(MAX_REASON_LENGTH) },
    });
  });
});
