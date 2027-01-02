import { secureJson } from "./crypto.ts";
import type { DeviceRegistryDO } from "./device-registry-do.ts";

type DeviceRegistryNamespace = DurableObjectNamespace<DeviceRegistryDO> | DurableObjectNamespace;

export const DEVICE_REGISTRY_SHARD = "global";

const DEVICE_POP_HEADERS = [
  "x-coval-device-id",
  "x-coval-key-alg",
  "x-coval-timestamp",
  "x-coval-nonce",
  "x-coval-signature",
] as const;

const UTF8_ENCODER = new TextEncoder();

export function hasDevicePopHeaders(request: Request): boolean {
  return DEVICE_POP_HEADERS.some((h) => request.headers.has(h));
}

export function isDeviceRegistryPublicPath(pathname: string): boolean {
  return (
    pathname === "/v1/enroll" ||
    pathname === "/v1/auth/enroll/start" ||
    pathname === "/v1/auth/enroll/complete" ||
    pathname === "/v1/devices" ||
    pathname === "/v1/devices/revoke"
  );
}

export function isDeviceSelfManagedPath(pathname: string): boolean {
  return pathname === "/v1/devices" || pathname === "/v1/devices/revoke";
}

export function isDeviceRotationPath(pathname: string): boolean {
  return pathname === "/v1/devices/rotate";
}

export function handleVerifiedDeviceRegistryRoute(
  pathname: string,
  request: Request,
  deviceRegistryDo: DeviceRegistryNamespace | undefined,
  verifiedDevice: VerifiedDeviceIdentity | null,
  bodyText: string | null,
): Response | Promise<Response> {
  const expectedMethod = pathname === "/v1/devices" ? "GET" : "POST";
  if (request.method !== expectedMethod) {
    return secureJson({ ok: false, error: "method_not_allowed" }, 405, { Allow: expectedMethod });
  }
  if (!deviceRegistryDo) {
    return secureJson({ error: "device_registry_not_configured" }, 503);
  }
  if (!verifiedDevice || !verifiedDevice.subject || !verifiedDevice.deviceId) {
    return secureJson({ error: "missing_verified_identity" }, 401);
  }
  const internalPath =
    pathname === "/v1/devices"
      ? "/internal/devices"
      : pathname === "/v1/devices/revoke"
        ? "/internal/devices/revoke"
        : "/internal/devices/rotate";
  return forwardVerifiedDeviceRegistryRequest(
    deviceRegistryDo,
    internalPath,
    expectedMethod,
    verifiedDevice,
    request,
    bodyText,
  );
}

export function forwardVerifiedDeviceRegistryRequest(
  deviceRegistryDo: DeviceRegistryNamespace,
  internalPath: "/internal/devices" | "/internal/devices/revoke" | "/internal/devices/rotate",
  method: "GET" | "POST",
  verifiedDevice: VerifiedDeviceIdentity,
  request: Request,
  bodyText: string | null,
): Promise<Response> {
  const sanitizedHeaders = new Headers();
  sanitizedHeaders.set("X-Coval-Subject", verifiedDevice.subject);
  sanitizedHeaders.set("X-Coval-Device-Id", verifiedDevice.deviceId);
  const contentType = request.headers.get("content-type");
  if (contentType) sanitizedHeaders.set("Content-Type", contentType);
  const cfIp = request.headers.get("cf-connecting-ip");
  if (cfIp) sanitizedHeaders.set("CF-Connecting-IP", cfIp);
  const stub = getNamedDurableObjectStub(deviceRegistryDo, DEVICE_REGISTRY_SHARD);
  return stub.fetch(
    new Request(`https://localhost${internalPath}`, {
      method,
      headers: sanitizedHeaders,
      body: method === "POST" ? (bodyText ?? "") : undefined,
    }),
  );
}

function toStandardBase64(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) return "";
  let bin = "";
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export async function computeSubjectHashHex(subject: string): Promise<string> {
  const normalized = subject.trim().toLowerCase();
  const digest = await crypto.subtle.digest("SHA-256", UTF8_ENCODER.encode(normalized));
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export interface ParsedDevicePopHeaders {
  deviceId: string;
  alg: string;
  timestampMs: number;
  nonceHex: string;
  signatureB64Url: string;
}

export interface VerifiedDeviceIdentity {
  deviceId: string;
  subject: string;
  alg?: string;
}

export type DevicePopHeaderCheck =
  | { ok: true; parsed: ParsedDevicePopHeaders }
  | { ok: false; response: Response };

export type DevicePopVerifyResult =
  | { ok: true; identity: VerifiedDeviceIdentity }
  | { ok: false; response: Response };

export function validateDevicePopHeaders(
  request: Request,
  deviceRegistryDo?: DeviceRegistryNamespace,
): DevicePopHeaderCheck {
  if (!deviceRegistryDo) {
    return { ok: false, response: secureJson({ error: "device_registry_not_configured" }, 503) };
  }
  const deviceId = request.headers.get("x-coval-device-id")?.trim() ?? "";
  const alg = request.headers.get("x-coval-key-alg")?.trim() ?? "";
  const tsRaw = request.headers.get("x-coval-timestamp")?.trim() ?? "";
  const nonceHex = request.headers.get("x-coval-nonce")?.trim() ?? "";
  const signatureB64Url = request.headers.get("x-coval-signature")?.trim() ?? "";
  if (!deviceId || !alg || !/^\d+$/.test(tsRaw) || !nonceHex || !signatureB64Url) {
    return { ok: false, response: secureJson({ error: "invalid_device_auth_headers" }, 401) };
  }
  const timestampMs = Number(tsRaw);
  if (!Number.isSafeInteger(timestampMs)) {
    return { ok: false, response: secureJson({ error: "invalid_device_auth_headers" }, 401) };
  }
  return {
    ok: true,
    parsed: { deviceId, alg, timestampMs, nonceHex, signatureB64Url },
  };
}

/**
 * Uses the modern Cloudflare Workers `DurableObjectNamespace.getByName(name)` API
 * when available in `workerd`, falling back to `get(idFromName(name))` for test stubs.
 */
export function getNamedDurableObjectStub<
  T extends Rpc.DurableObjectBranded | undefined = undefined,
>(
  ns: DurableObjectNamespace<T>,
  name: string,
): DurableObjectStub<T> {
  if (typeof ns.getByName === "function") {
    return ns.getByName(name);
  }
  return ns.get(ns.idFromName(name));
}

export async function verifyDevicePopAuthWithIdentity(
  request: Request,
  pathname: string,
  bodyBytes: Uint8Array,
  deviceRegistryDo?: DeviceRegistryNamespace,
  preValidated?: ParsedDevicePopHeaders,
): Promise<DevicePopVerifyResult> {
  let parsed = preValidated;
  if (!parsed) {
    const checked = validateDevicePopHeaders(request, deviceRegistryDo);
    if (!checked.ok) return { ok: false, response: checked.response };
    parsed = checked.parsed;
  }
  if (!deviceRegistryDo) {
    return { ok: false, response: secureJson({ error: "device_registry_not_configured" }, 503) };
  }

  const doHeaders: Record<string, string> = { "Content-Type": "application/json" };
  const cfIp = request.headers.get("cf-connecting-ip");
  if (cfIp) doHeaders["CF-Connecting-IP"] = cfIp;

  const stub = getNamedDurableObjectStub(deviceRegistryDo, DEVICE_REGISTRY_SHARD);
  const verifyRes = await stub.fetch(
    new Request("https://localhost/v1/devices/verify", {
      method: "POST",
      headers: doHeaders,
      body: JSON.stringify({
        method: request.method.toUpperCase(),
        path: pathname,
        bodyB64: toStandardBase64(bodyBytes),
        deviceId: parsed.deviceId,
        alg: parsed.alg,
        timestampMs: parsed.timestampMs,
        nonceHex: parsed.nonceHex,
        signatureB64Url: parsed.signatureB64Url,
      }),
    }),
  );
  if (verifyRes.ok) {
    let deviceId = parsed.deviceId.toLowerCase();
    let subject = "";
    let alg: string | undefined = parsed.alg;
    try {
      const okBody: unknown = await verifyRes.json();
      if (okBody && typeof okBody === "object" && !Array.isArray(okBody)) {
        const record = okBody as Record<string, unknown>;
        if (typeof record.deviceId === "string" && record.deviceId.trim().length > 0) {
          deviceId = record.deviceId.trim().toLowerCase();
        }
        if (typeof record.subject === "string") {
          subject = record.subject.trim();
        }
        if (typeof record.alg === "string" && record.alg.trim().length > 0) {
          alg = record.alg.trim();
        }
      }
    } catch {
      // Preserve fallback deviceId if verify endpoint returned empty body.
    }
    return { ok: true, identity: { deviceId, subject, alg } };
  }

  let errBody: Record<string, unknown> = { error: "unauthorized" };
  try {
    const parsedErr = (await verifyRes.json()) as Record<string, unknown>;
    if (parsedErr && typeof parsedErr === "object") errBody = parsedErr;
  } catch {
    // Keep generic error payload if DO returned non-JSON.
  }
  const extraHeaders: Record<string, string> = {};
  const retryAfter = verifyRes.headers.get("Retry-After");
  if (retryAfter) extraHeaders["Retry-After"] = retryAfter;
  return { ok: false, response: secureJson(errBody, verifyRes.status, extraHeaders) };
}

export async function verifyDevicePopAuth(
  request: Request,
  pathname: string,
  bodyBytes: Uint8Array,
  deviceRegistryDo?: DeviceRegistryNamespace,
  preValidated?: ParsedDevicePopHeaders,
): Promise<Response | null> {
  const result = await verifyDevicePopAuthWithIdentity(
    request,
    pathname,
    bodyBytes,
    deviceRegistryDo,
    preValidated,
  );
  return result.ok ? null : result.response;
}
