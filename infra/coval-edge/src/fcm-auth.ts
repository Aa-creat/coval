export interface FcmAuthEnv {
  FCM_PROJECT_ID?: string;
  FCM_ACCESS_TOKEN?: string;
  FCM_SERVICE_ACCOUNT_JSON?: string;
}

export interface ServiceAccountCredentials {
  client_email: string;
  private_key: string;
  project_id?: string;
  token_uri?: string;
}

const DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token";
const ALLOWED_TOKEN_HOSTS = new Set([
  "oauth2.googleapis.com",
  "www.googleapis.com",
  "accounts.google.com",
]);
const FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging";
const TOKEN_REFRESH_MARGIN_MS = 60_000;
const TEXT_ENCODER = new TextEncoder();

function base64UrlEncodeBytes(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlEncodeJson(obj: unknown): string {
  return base64UrlEncodeBytes(TEXT_ENCODER.encode(JSON.stringify(obj)));
}

function pemToPkcs8Der(pem: string): Uint8Array {
  const normalized = pem
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(normalized);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function normalizeHttpsTokenUri(rawUri: unknown): string | null {
  if (rawUri === undefined || rawUri === null || rawUri === "") {
    return DEFAULT_TOKEN_URI;
  }
  if (typeof rawUri !== "string") {
    return null;
  }
  try {
    const parsed = new URL(rawUri);
    if (
      parsed.protocol !== "https:" ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.port !== "" ||
      !ALLOWED_TOKEN_HOSTS.has(parsed.hostname.toLowerCase())
    ) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export function parseServiceAccountJson(raw: string): ServiceAccountCredentials | null {
  try {
    const parsed = JSON.parse(raw) as Partial<ServiceAccountCredentials>;
    if (
      typeof parsed.client_email !== "string" ||
      parsed.client_email.length === 0 ||
      typeof parsed.private_key !== "string" ||
      parsed.private_key.length === 0
    ) {
      return null;
    }
    const tokenUri = normalizeHttpsTokenUri(parsed.token_uri);
    if (!tokenUri) {
      return null;
    }
    return {
      client_email: parsed.client_email,
      private_key: parsed.private_key,
      project_id: typeof parsed.project_id === "string" ? parsed.project_id : undefined,
      token_uri: tokenUri,
    };
  } catch {
    return null;
  }
}

export async function signServiceAccountJwt(
  sa: ServiceAccountCredentials,
  nowSec: number = Math.floor(Date.now() / 1000),
): Promise<string> {
  const tokenUri = sa.token_uri ?? DEFAULT_TOKEN_URI;
  const headerB64 = base64UrlEncodeJson({ alg: "RS256", typ: "JWT" });
  const payloadB64 = base64UrlEncodeJson({
    iss: sa.client_email,
    scope: FCM_SCOPE,
    aud: tokenUri,
    iat: nowSec,
    exp: nowSec + 3600,
  });
  const signingInput = `${headerB64}.${payloadB64}`;
  const keyDer = pemToPkcs8Der(sa.private_key);
  const cryptoKey = await crypto.subtle.importKey(
    "pkcs8",
    keyDer.buffer as ArrayBuffer,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sigBuf = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    TEXT_ENCODER.encode(signingInput),
  );
  return `${signingInput}.${base64UrlEncodeBytes(new Uint8Array(sigBuf))}`;
}

export class FcmAccessTokenProvider {
  private cachedToken: string | null = null;
  private expiresAtMs = 0;
  private inFlight: Promise<string | null> | null = null;

  resolveProjectId(env: FcmAuthEnv): string | null {
    if (env.FCM_PROJECT_ID && env.FCM_PROJECT_ID.length > 0) {
      return env.FCM_PROJECT_ID;
    }
    if (env.FCM_SERVICE_ACCOUNT_JSON) {
      const sa = parseServiceAccountJson(env.FCM_SERVICE_ACCOUNT_JSON);
      if (sa?.project_id && sa.project_id.length > 0) {
        return sa.project_id;
      }
    }
    return null;
  }

  usesServiceAccount(env: FcmAuthEnv): boolean {
    return Boolean(env.FCM_SERVICE_ACCOUNT_JSON && parseServiceAccountJson(env.FCM_SERVICE_ACCOUNT_JSON));
  }

  invalidate(): void {
    this.cachedToken = null;
    this.expiresAtMs = 0;
  }

  async getAccessToken(env: FcmAuthEnv, nowMs: number = Date.now()): Promise<string | null> {
    if (env.FCM_SERVICE_ACCOUNT_JSON) {
      const sa = parseServiceAccountJson(env.FCM_SERVICE_ACCOUNT_JSON);
      if (!sa) return null;
      if (this.cachedToken && nowMs < this.expiresAtMs - TOKEN_REFRESH_MARGIN_MS) {
        return this.cachedToken;
      }
      if (!this.inFlight) {
        this.inFlight = this.exchangeToken(sa, nowMs).finally(() => {
          this.inFlight = null;
        });
      }
      return this.inFlight;
    }
    return env.FCM_ACCESS_TOKEN && env.FCM_ACCESS_TOKEN.length > 0 ? env.FCM_ACCESS_TOKEN : null;
  }

  private async exchangeToken(sa: ServiceAccountCredentials, nowMs: number): Promise<string | null> {
    try {
      const assertion = await signServiceAccountJwt(sa, Math.floor(nowMs / 1000));
      const tokenUri = sa.token_uri ?? DEFAULT_TOKEN_URI;
      const body = new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion,
      });
      const resp = await fetch(tokenUri, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString(),
      });
      if (!resp.ok) {
        console.error(JSON.stringify({ event: "fcm_oauth_exchange_failed", status: resp.status }));
        return null;
      }
      const data = (await resp.json()) as { access_token?: unknown; expires_in?: unknown };
      if (typeof data.access_token !== "string" || data.access_token.length === 0) {
        console.error(JSON.stringify({ event: "fcm_oauth_exchange_invalid_body" }));
        return null;
      }
      const ttlSec = typeof data.expires_in === "number" && Number.isFinite(data.expires_in) && data.expires_in > 0
        ? data.expires_in
        : 3600;
      this.cachedToken = data.access_token;
      this.expiresAtMs = nowMs + ttlSec * 1000;
      return this.cachedToken;
    } catch (err) {
      const errorName = err instanceof Error && err.name ? err.name : "unknown";
      console.error(JSON.stringify({ event: "fcm_oauth_exchange_error", error_name: errorName }));
      return null;
    }
  }
}
