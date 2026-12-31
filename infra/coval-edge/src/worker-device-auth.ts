import { secureJson } from "./crypto.ts";

export const DEVICE_REGISTRY_SHARD = "global";

const DEVICE_POP_HEADERS = [
  "x-coval-device-id",
  "x-coval-key-alg",
  "x-coval-timestamp",
  "x-coval-nonce",
  "x-coval-signature",
] as const;

export function hasDevicePopHeaders(request: Request): boolean {
  return DEVICE_POP_HEADERS.some((h) => request.headers.has(h));
}

export function isDeviceRegistryPublicPath(pathname: string): boolean {
  return (
    pathname === "/v1/enroll" ||
    pathname === "/v1/devices" ||
    pathname === "/v1/devices/revoke"
  );
}

function toStandardBase64(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) return "";
  let bin = "";
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export interface ParsedDevicePopHeaders {
  deviceId: string;
  alg: string;
  timestampMs: number;
  nonceHex: string;
  signatureB64Url: string;
}

export type DevicePopHeaderCheck =
  | { ok: true; parsed: ParsedDevicePopHeaders }
  | { ok: false; response: Response };

export function validateDevicePopHeaders(
  request: Request,
  deviceRegistryDo?: DurableObjectNamespace,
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

export async function verifyDevicePopAuth(
  request: Request,
  pathname: string,
  bodyBytes: Uint8Array,
  deviceRegistryDo?: DurableObjectNamespace,
  preValidated?: ParsedDevicePopHeaders,
): Promise<Response | null> {
  let parsed = preValidated;
  if (!parsed) {
    const checked = validateDevicePopHeaders(request, deviceRegistryDo);
    if (!checked.ok) return checked.response;
    parsed = checked.parsed;
  }
  if (!deviceRegistryDo) {
    return secureJson({ error: "device_registry_not_configured" }, 503);
  }

  const doHeaders: Record<string, string> = { "Content-Type": "application/json" };
  const cfIp = request.headers.get("cf-connecting-ip");
  if (cfIp) doHeaders["CF-Connecting-IP"] = cfIp;

  const stub = deviceRegistryDo.get(deviceRegistryDo.idFromName(DEVICE_REGISTRY_SHARD));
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
  if (verifyRes.ok) return null;

  let errBody: Record<string, unknown> = { error: "unauthorized" };
  try {
    const parsed = (await verifyRes.json()) as Record<string, unknown>;
    if (parsed && typeof parsed === "object") errBody = parsed;
  } catch {
    // Keep generic error payload if DO returned non-JSON.
  }
  const extraHeaders: Record<string, string> = {};
  const retryAfter = verifyRes.headers.get("Retry-After");
  if (retryAfter) extraHeaders["Retry-After"] = retryAfter;
  return secureJson(errBody, verifyRes.status, extraHeaders);
}
