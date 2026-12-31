import { secureJson } from "./crypto.ts";

export interface TurnCredentialsEnv {
  CF_TURN_KEY_ID?: string;
  CF_TURN_API_TOKEN?: string;
}

export interface TurnCredentialsRequestOptions {
  cacheScope?: string;
  nowMs?: number;
}

interface CachedTurnCredentials {
  iceUrls: string[];
  cacheExpiresAtMs: number;
  credentialExpiresAtMs: number;
}

const TURN_TTL_SEC = 3600;
const TURN_CACHE_TTL_MS = 50 * 60 * 1000;
const TURN_CACHE_MAX_KEYS = 256;

const TURN_RATE_WINDOW_MS = 60_000;
const TURN_RATE_MAX_REQUESTS = 20;
const TURN_RATE_MAX_KEYS = 256;

const turnRateBuckets = new Map<string, number[]>();
const turnCredentialsCache = new Map<string, CachedTurnCredentials>();

export function resetTurnCredentialsCacheForTests(): void {
  turnCredentialsCache.clear();
}

export function resetTurnRateLimiterForTests(): void {
  turnRateBuckets.clear();
  turnCredentialsCache.clear();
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

function resolveCacheKey(
  request: Request,
  turnKeyId: string,
  cacheScope?: string,
): string {
  const normalizedScope = cacheScope?.trim();
  if (normalizedScope) {
    return `${turnKeyId}|${normalizedScope}`;
  }
  const ip = request.headers.get("cf-connecting-ip")?.trim() || "default";
  return `${turnKeyId}|ip:${ip}`;
}

function readCachedTurnCredentials(
  cacheKey: string,
  nowMs: number,
): { iceUrls: string[]; ttlSec: number } | null {
  const cached = turnCredentialsCache.get(cacheKey);
  if (!cached) {
    return null;
  }
  if (nowMs >= cached.cacheExpiresAtMs || nowMs >= cached.credentialExpiresAtMs) {
    turnCredentialsCache.delete(cacheKey);
    return null;
  }
  // Touch LRU order.
  turnCredentialsCache.delete(cacheKey);
  turnCredentialsCache.set(cacheKey, cached);
  const ttlSec = Math.max(1, Math.floor((cached.credentialExpiresAtMs - nowMs) / 1000));
  return { iceUrls: [...cached.iceUrls], ttlSec };
}

function storeCachedTurnCredentials(
  cacheKey: string,
  iceUrls: string[],
  nowMs: number,
): void {
  if (iceUrls.length === 0) {
    return;
  }
  if (!turnCredentialsCache.has(cacheKey) && turnCredentialsCache.size >= TURN_CACHE_MAX_KEYS) {
    const oldestKey = turnCredentialsCache.keys().next().value;
    if (oldestKey !== undefined) {
      turnCredentialsCache.delete(oldestKey);
    }
  }
  turnCredentialsCache.delete(cacheKey);
  turnCredentialsCache.set(cacheKey, {
    iceUrls: [...iceUrls],
    cacheExpiresAtMs: nowMs + TURN_CACHE_TTL_MS,
    credentialExpiresAtMs: nowMs + TURN_TTL_SEC * 1000,
  });
}

export async function handleTurnCredentialsRequest(
  request: Request,
  env: TurnCredentialsEnv,
  options?: TurnCredentialsRequestOptions,
): Promise<Response> {
  const nowMs = options?.nowMs ?? Date.now();
  const retryAfterSec = checkTurnRateLimit(request, nowMs);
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

  const cacheKey = resolveCacheKey(request, env.CF_TURN_KEY_ID, options?.cacheScope);
  const cached = readCachedTurnCredentials(cacheKey, nowMs);
  if (cached !== null) {
    return secureJson(
      { iceUrls: cached.iceUrls, ttlSec: cached.ttlSec },
      200,
      { "X-Coval-Turn-Cache": "HIT" },
    );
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
        body: JSON.stringify({ ttl: TURN_TTL_SEC }),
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
  storeCachedTurnCredentials(cacheKey, iceUrls, nowMs);
  return secureJson(
    { iceUrls, ttlSec: TURN_TTL_SEC },
    200,
    { "X-Coval-Turn-Cache": "MISS" },
  );
}
