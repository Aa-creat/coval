import { secureJson } from "./crypto.ts";

export interface TurnCredentialsEnv {
  CF_TURN_KEY_ID?: string;
  CF_TURN_API_TOKEN?: string;
}

const TURN_RATE_WINDOW_MS = 60_000;
const TURN_RATE_MAX_REQUESTS = 20;
const TURN_RATE_MAX_KEYS = 256;

const turnRateBuckets = new Map<string, number[]>();

export function resetTurnRateLimiterForTests(): void {
  turnRateBuckets.clear();
}

function checkTurnRateLimit(request: Request, nowMs: number): number | null {
  const ip = request.headers.get("cf-connecting-ip")?.trim() || "default";
  const cutoff = nowMs - TURN_RATE_WINDOW_MS;
  let hits = turnRateBuckets.get(ip);
  if (hits) {
    hits = hits.filter((ts) => ts > cutoff);
    turnRateBuckets.delete(ip);
    if (hits.length > 0) {
      turnRateBuckets.set(ip, hits);
    } else {
      hits = undefined;
    }
  }
  if (hits && hits.length >= TURN_RATE_MAX_REQUESTS) {
    const oldest = hits[0];
    return Math.max(1, Math.ceil((oldest + TURN_RATE_WINDOW_MS - nowMs) / 1000));
  }
  if (!hits && turnRateBuckets.size >= TURN_RATE_MAX_KEYS) {
    const oldestKey = turnRateBuckets.keys().next().value;
    if (oldestKey !== undefined) {
      turnRateBuckets.delete(oldestKey);
    }
  }
  const nextHits = hits ? [...hits, nowMs] : [nowMs];
  turnRateBuckets.delete(ip);
  turnRateBuckets.set(ip, nextHits);
  return null;
}

export async function handleTurnCredentialsRequest(
  request: Request,
  env: TurnCredentialsEnv,
): Promise<Response> {
  const retryAfterSec = checkTurnRateLimit(request, Date.now());
  if (retryAfterSec !== null) {
    return secureJson(
      { error: "rate_limited", retryAfterSec },
      429,
      { "Retry-After": String(retryAfterSec) },
    );
  }
  if (!env.CF_TURN_KEY_ID || !env.CF_TURN_API_TOKEN) {
    return secureJson({ error: "turn_not_configured" }, 503);
  }
  let cfResp: Response;
  try {
    cfResp = await fetch(
      `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(env.CF_TURN_KEY_ID)}/credentials/generate-ice-servers`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.CF_TURN_API_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ttl: 3600 }),
      },
    );
  } catch (err) {
    console.error(JSON.stringify({
      event: "turn_upstream_error",
      errorName: err instanceof Error ? err.name : "Error",
    }));
    return secureJson({ error: "turn_upstream_failed" }, 502);
  }
  if (!cfResp.ok) {
    console.error(JSON.stringify({
      event: "turn_upstream_failed",
      status: cfResp.status,
    }));
    return secureJson({ error: "turn_upstream_failed", status: cfResp.status }, 502);
  }
  let data: {
    iceServers?: Array<{ urls?: string | string[]; username?: string; credential?: string }>;
  };
  try {
    const parsed: unknown = await cfResp.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new TypeError("turn_upstream_non_object_json");
    }
    data = parsed as {
      iceServers?: Array<{ urls?: string | string[]; username?: string; credential?: string }>;
    };
  } catch {
    console.error(JSON.stringify({
      event: "turn_upstream_invalid_json",
      status: cfResp.status,
    }));
    return secureJson({ error: "turn_upstream_failed" }, 502);
  }
  const iceUrls: string[] = [];
  for (const entry of data.iceServers ?? []) {
    const rawUrls = Array.isArray(entry.urls) ? entry.urls : entry.urls ? [entry.urls] : [];
    for (const u of rawUrls) {
      if (u.startsWith("stun:")) {
        iceUrls.push(u);
      } else if ((u.startsWith("turn:") || u.startsWith("turns:")) && entry.username && entry.credential) {
        const schemeIdx = u.indexOf(":");
        const scheme = u.slice(0, schemeIdx);
        const rest = u.slice(schemeIdx + 1);
        iceUrls.push(`${scheme}:${encodeURIComponent(entry.username)}:${encodeURIComponent(entry.credential)}@${rest}`);
      }
    }
  }
  return secureJson({ iceUrls, ttlSec: 3600 }, 200);
}
