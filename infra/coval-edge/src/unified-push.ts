export interface UnifiedPushDispatchBody {
  e2eeDoorbellB64: string;
}

export interface UnifiedPushEndpointResult {
  ok: boolean;
  endpointUrl?: string;
  error?: string;
}

const UNIFIED_PUSH_PREFIX = "unifiedpush:";
const MAX_ENDPOINT_LENGTH = 512;
const UNIFIED_PUSH_TIMEOUT_MS = 5_000;
const IPV4_LITERAL_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const HEX_OR_OCTAL_IP_RE = /^(0x[0-9a-f]+|\d+)$/i;

/**
 * Returns true when a wakeTicket `fcmToken` carries a UnifiedPush endpoint URL
 * (`https://...` or `unifiedpush:https://...`) instead of an opaque FCM token.
 */
export function isUnifiedPushToken(token: string): boolean {
  const trimmed = token.trim();
  const lower = trimmed.toLowerCase();
  return (
    lower.startsWith(UNIFIED_PUSH_PREFIX) ||
    lower.startsWith("https://") ||
    lower.startsWith("http://")
  );
}

/**
 * Validates and normalizes a UnifiedPush endpoint URL with strict SSRF protection:
 * - HTTPS only, max 512 chars, no embedded credentials or control characters
 * - Rejects IPv4/IPv6 literals, localhost, .localhost, .local, .internal, .home.arpa,
 *   and single-label hostnames to prevent Workers SSRF against internal/private targets.
 */
export function parseSafeUnifiedPushEndpoint(rawToken: string): UnifiedPushEndpointResult {
  if (typeof rawToken !== "string") {
    return { ok: false, error: "invalid_unifiedpush_endpoint" };
  }
  const trimmed = rawToken.trim();
  const rawUrl = trimmed.toLowerCase().startsWith(UNIFIED_PUSH_PREFIX)
    ? trimmed.slice(UNIFIED_PUSH_PREFIX.length).trim()
    : trimmed;

  if (rawUrl.length === 0 || rawUrl.length > MAX_ENDPOINT_LENGTH) {
    return { ok: false, error: "invalid_unifiedpush_endpoint" };
  }
  for (let i = 0; i < rawUrl.length; i++) {
    const code = rawUrl.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return { ok: false, error: "invalid_unifiedpush_endpoint" };
    }
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, error: "invalid_unifiedpush_endpoint" };
  }

  if (parsed.protocol !== "https:") {
    return { ok: false, error: "invalid_unifiedpush_endpoint" };
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    return { ok: false, error: "invalid_unifiedpush_endpoint" };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, error: "invalid_unifiedpush_endpoint" };
  }

  const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (!isPublicDomainHost(host)) {
    return { ok: false, error: "invalid_unifiedpush_endpoint" };
  }

  return { ok: true, endpointUrl: parsed.toString() };
}

function isPublicDomainHost(host: string): boolean {
  if (host.length === 0 || host.length > 253) return false;
  // Reject IPv6 literals (URL.hostname preserves brackets for IPv6) or raw colons
  if (host.startsWith("[") || host.includes(":")) return false;
  // Reject IPv4 literals or integer/hex IP encodings
  if (IPV4_LITERAL_RE.test(host) || HEX_OR_OCTAL_IP_RE.test(host)) return false;
  // Require at least one dot (reject single-label internal hostnames like "localhost" or "metadata")
  if (!host.includes(".")) return false;

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".home.arpa") ||
    host.endsWith(".lan")
  ) {
    return false;
  }

  const labels = host.split(".");
  if (labels.some((l) => l.length === 0 || l.length > 63 || l.startsWith("-") || l.endsWith("-"))) {
    return false;
  }
  // Reject numeric-only TLD (e.g. dotted decimal bypasses)
  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld)) return false;

  return true;
}

/**
 * Dispatches a zero-metadata Coval v5 E2EE wake doorbell payload to a validated
 * UnifiedPush HTTP endpoint (RFC 8030 / UnifiedPush compatible headers).
 */
export async function dispatchUnifiedPushWake(
  endpointUrl: string,
  body: UnifiedPushDispatchBody,
  nowMs: number,
): Promise<Response | null> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), UNIFIED_PUSH_TIMEOUT_MS);
  try {
    return await fetch(endpointUrl, {
      method: "POST",
      redirect: "manual",
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        TTL: "60",
        Urgency: "high",
      },
      body: JSON.stringify({
        type: "coval_wake_v5",
        e2eeDoorbellB64: body.e2eeDoorbellB64,
        tsMs: String(nowMs),
      }),
    });
  } catch {
    return null;
  } finally {
    clearTimeout(timeoutId);
  }
}
