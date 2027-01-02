export const DEFAULT_JWKS_TTL_MS = 10 * 60 * 1000;
export const DEFAULT_JWKS_MIN_REFRESH_MS = 30_000;
export const DEFAULT_JWKS_FETCH_TIMEOUT_MS = 5_000;

export type FetchLike = (
  input: string,
  init?: { signal?: AbortSignal },
) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

export interface JwkEntry {
  kid?: string;
  kty?: string;
  alg?: string;
  crv?: string;
  n?: string;
  e?: string;
  x?: string;
  y?: string;
  use?: string;
}

interface JwksCacheEntry {
  keys: JwkEntry[];
  fetchedAtMs: number;
}

const CF_ACCESS_DOMAIN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.cloudflareaccess\.com$/;

export async function sha256Hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  let hex = "";
  for (const b of digest) hex += b.toString(16).padStart(2, "0");
  return hex;
}

export function encodeStandardBase64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function encodeBase64Url(bytes: Uint8Array): string {
  return encodeStandardBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export class JwksCache {
  private readonly entries = new Map<string, JwksCacheEntry>();
  private readonly lastRefreshAttemptMs = new Map<string, number>();

  clear(): void {
    this.entries.clear();
    this.lastRefreshAttemptMs.clear();
  }

  async getKey(
    teamDomain: string,
    kid: string,
    nowMs: number,
    ttlMs: number,
    fetcher: FetchLike,
    minRefreshIntervalMs = DEFAULT_JWKS_MIN_REFRESH_MS,
  ): Promise<JwkEntry | null> {
    const cached = this.entries.get(teamDomain);
    if (cached && nowMs - cached.fetchedAtMs < ttlMs) {
      const hit = cached.keys.find((k) => k.kid === kid);
      if (hit) return hit;
    }

    const lastAttempt = this.lastRefreshAttemptMs.get(teamDomain);
    if (lastAttempt !== undefined && nowMs - lastAttempt < minRefreshIntervalMs) {
      return cached?.keys.find((k) => k.kid === kid) ?? null;
    }
    this.lastRefreshAttemptMs.set(teamDomain, nowMs);

    const certsUrl = `https://${teamDomain}/cdn-cgi/access/certs`;
    try {
      const signal =
        typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
          ? AbortSignal.timeout(DEFAULT_JWKS_FETCH_TIMEOUT_MS)
          : undefined;
      const res = await fetcher(certsUrl, signal ? { signal } : undefined);
      if (!res.ok) return null;
      const body = (await res.json()) as { keys?: unknown };
      if (!body || !Array.isArray(body.keys)) return null;

      const keys = body.keys.filter((k): k is JwkEntry => typeof k === "object" && k !== null);
      this.entries.set(teamDomain, { keys, fetchedAtMs: nowMs });
      return keys.find((k) => k.kid === kid) ?? null;
    } catch {
      return null;
    }
  }
}

export function normalizeTeamDomain(raw: string): string | null {
  const trimmed = raw.trim().replace(/^https:\/\//i, "").replace(/\/+$/, "").toLowerCase();
  if (!trimmed || trimmed.length > 253 || !CF_ACCESS_DOMAIN_RE.test(trimmed)) return null;
  return trimmed;
}

export function decodeBase64Url(input: string): Uint8Array<ArrayBuffer> | null {
  if (!input || !/^[A-Za-z0-9_-]+$/.test(input) || input.length % 4 === 1) return null;
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const decoded = decodeStandardBase64(padded);
  if (!decoded || encodeBase64Url(decoded) !== input) return null;
  return decoded;
}

export function decodeBase64OrBase64Url(input: string): Uint8Array<ArrayBuffer> | null {
  return decodeStandardBase64(input) ?? decodeBase64Url(input);
}

export function decodeStandardBase64(input: string): Uint8Array<ArrayBuffer> | null {
  if (!input || !/^[A-Za-z0-9+/]+={0,2}$/.test(input) || input.length % 4 !== 0) return null;
  try {
    const bin = atob(input);
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    if (encodeStandardBase64(out) !== input) return null;
    return out;
  } catch {
    return null;
  }
}

export function parseJsonObject(bytes: Uint8Array): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(new TextDecoder().decode(bytes));
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export function matchesAudience(aud: unknown, expected: string): boolean {
  if (typeof aud === "string") return aud === expected;
  if (Array.isArray(aud)) return aud.some((item) => typeof item === "string" && item === expected);
  return false;
}
