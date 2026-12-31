import { constantTimeEqualString, secureJson } from "./crypto.ts";
import type { VerifiedDeviceIdentity } from "./worker-device-auth.ts";

/**
 * Enforces Issue #126 P0 #4: when /v1/ticket/issue is authenticated via per-device PoP,
 * the caller may only issue a wake ticket bound to its own verified targetDeviceId.
 * Legacy shared-Bearer callers (verifiedDevice === null) remain allowed during migration.
 */
export async function enforceTicketIssueTargetBinding(
  verifiedDevice: VerifiedDeviceIdentity | null,
  targetDeviceId: string,
): Promise<Response | null> {
  if (!verifiedDevice) {
    return null;
  }
  const normalizedVerified = verifiedDevice.deviceId.trim().toLowerCase();
  const normalizedTarget = targetDeviceId.trim().toLowerCase();
  if (
    !normalizedVerified ||
    !(await constantTimeEqualString(normalizedVerified, normalizedTarget))
  ) {
    return secureJson({ error: "target_device_mismatch" }, 403);
  }
  return null;
}
