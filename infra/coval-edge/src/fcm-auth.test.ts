import test from "node:test";
import assert from "node:assert/strict";
import {
  FcmAccessTokenProvider,
  parseServiceAccountJson,
  signServiceAccountJwt,
  type ServiceAccountCredentials,
} from "./fcm-auth.ts";

async function generateTestRsaServiceAccount(tokenUri?: string): Promise<{
  sa: ServiceAccountCredentials;
  publicKey: CryptoKey;
}> {
  const keyPair = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", keyPair.privateKey)) as ArrayBuffer);
  let bin = "";
  for (let i = 0; i < pkcs8.length; i++) {
    bin += String.fromCharCode(pkcs8[i]);
  }
  const pem = `-----BEGIN PRIVATE KEY-----\n${btoa(bin)}\n-----END PRIVATE KEY-----`;
  return {
    sa: {
      client_email: "coval-edge@test-project.iam.gserviceaccount.com",
      private_key: pem,
      project_id: "test-project",
      token_uri: tokenUri,
    },
    publicKey: keyPair.publicKey,
  };
}

function decodeBase64Url(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((input.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

test("parseServiceAccountJson validates required fields, HTTPS, host allowlist, and default port", () => {
  assert.equal(parseServiceAccountJson("not-json"), null);
  assert.equal(parseServiceAccountJson(JSON.stringify({ client_email: "a@b.c" })), null);

  const rejectedUris: unknown[] = [
    123,
    "http://oauth2.googleapis.com/token",
    "https://user:pass@oauth2.googleapis.com/token",
    "https://evil.example/token",
    "https://oauth2.googleapis.com:8443/token",
    "https://oauth2.googleapis.com.evil.example/token",
  ];
  for (const tokenUri of rejectedUris) {
    assert.equal(
      parseServiceAccountJson(
        JSON.stringify({
          client_email: "a@b.c",
          private_key: "key",
          token_uri: tokenUri,
        }),
      ),
      null,
      `Expected token_uri=${String(tokenUri)} to be rejected`,
    );
  }

  const parsedDefault = parseServiceAccountJson(
    JSON.stringify({
      client_email: "a@b.c",
      private_key: "key",
      project_id: "proj-1",
    }),
  );
  assert.ok(parsedDefault);
  assert.equal(parsedDefault.token_uri, "https://oauth2.googleapis.com/token");
  assert.equal(parsedDefault.project_id, "proj-1");

  const parsedAllowed = parseServiceAccountJson(
    JSON.stringify({
      client_email: "a@b.c",
      private_key: "key",
      token_uri: "https://www.googleapis.com/oauth2/v4/token",
    }),
  );
  assert.ok(parsedAllowed);
  assert.equal(parsedAllowed.token_uri, "https://www.googleapis.com/oauth2/v4/token");
});

test("signServiceAccountJwt produces a valid RS256 JWT verifiable with WebCrypto", async () => {
  const { sa, publicKey } = await generateTestRsaServiceAccount();
  const nowSec = 1_767_200_000;
  const jwt = await signServiceAccountJwt(sa, nowSec);
  const parts = jwt.split(".");
  assert.equal(parts.length, 3);

  const header = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[0]))) as { alg: string; typ: string };
  const payload = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[1]))) as {
    iss: string;
    scope: string;
    aud: string;
    iat: number;
    exp: number;
  };
  assert.deepEqual(header, { alg: "RS256", typ: "JWT" });
  assert.equal(payload.iss, sa.client_email);
  assert.equal(payload.scope, "https://www.googleapis.com/auth/firebase.messaging");
  assert.equal(payload.aud, "https://oauth2.googleapis.com/token");
  assert.equal(payload.iat, nowSec);
  assert.equal(payload.exp, nowSec + 3600);

  const sigBytes = decodeBase64Url(parts[2]);
  const verified = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    sigBytes,
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
  );
  assert.equal(verified, true);
});

test("FcmAccessTokenProvider caches, refreshes near expiry, deduplicates inFlight, and fails closed with sanitized logs", async () => {
  const { sa } = await generateTestRsaServiceAccount("https://oauth2.googleapis.com/token");
  const env = { FCM_SERVICE_ACCOUNT_JSON: JSON.stringify(sa) };
  const provider = new FcmAccessTokenProvider();

  assert.equal(provider.resolveProjectId(env), "test-project");
  assert.equal(provider.resolveProjectId({ ...env, FCM_PROJECT_ID: "override-proj" }), "override-proj");
  assert.equal(provider.usesServiceAccount(env), true);

  const origFetch = globalThis.fetch;
  const origError = console.error;
  const logs: string[] = [];
  console.error = (msg?: unknown) => logs.push(String(msg ?? ""));

  let fetchCalls = 0;
  globalThis.fetch = (async () => {
    fetchCalls += 1;
    return new Response(JSON.stringify({ access_token: `tok-${fetchCalls}`, expires_in: 3600 }), { status: 200 });
  }) as typeof fetch;

  try {
    const t0 = 1_767_200_000_000;
    // Concurrent calls share a single in-flight OAuth exchange.
    const [a, b] = await Promise.all([provider.getAccessToken(env, t0), provider.getAccessToken(env, t0)]);
    assert.equal(a, "tok-1");
    assert.equal(b, "tok-1");
    assert.equal(fetchCalls, 1);

    // Cached within TTL - 60s margin.
    const cached = await provider.getAccessToken(env, t0 + 3_500_000);
    assert.equal(cached, "tok-1");
    assert.equal(fetchCalls, 1);

    // Refreshes within 60s of expiry.
    const refreshed = await provider.getAccessToken(env, t0 + 3_550_000);
    assert.equal(refreshed, "tok-2");
    assert.equal(fetchCalls, 2);

    // invalidate() forces fresh exchange; upstream 500 returns null fail-closed.
    provider.invalidate();
    globalThis.fetch = (async () => new Response("error", { status: 500 })) as typeof fetch;
    assert.equal(await provider.getAccessToken(env, t0 + 3_560_000), null);
    assert.ok(logs.some((l) => l.includes("fcm_oauth_exchange_failed")));

    // 200 response with missing/empty access_token logs fcm_oauth_exchange_invalid_body and returns null.
    globalThis.fetch = (async () => new Response(JSON.stringify({ access_token: "" }), { status: 200 })) as typeof fetch;
    assert.equal(await provider.getAccessToken(env, t0 + 3_565_000), null);
    assert.ok(logs.some((l) => l.includes("fcm_oauth_exchange_invalid_body")));

    // Network/JSON exception logs fcm_oauth_exchange_error with sanitized error_name only.
    globalThis.fetch = (async () => {
      throw new TypeError("sensitive-transport-detail");
    }) as typeof fetch;
    assert.equal(await provider.getAccessToken(env, t0 + 3_570_000), null);
    const errLog = logs.find((l) => l.includes("fcm_oauth_exchange_error"));
    assert.ok(errLog);
    assert.deepEqual(JSON.parse(errLog), { event: "fcm_oauth_exchange_error", error_name: "TypeError" });

    // No error log may ever leak private_key, access_token, JWT assertion, or raw exception message.
    for (const entry of logs) {
      assert.ok(!entry.includes(sa.private_key));
      assert.ok(!entry.includes("BEGIN PRIVATE KEY"));
      assert.ok(!entry.includes("tok-1"));
      assert.ok(!entry.includes("tok-2"));
      assert.ok(!entry.includes("eyJ"));
      assert.ok(!entry.includes("sensitive-transport-detail"));
    }

    // Static fallback works when service account is not configured.
    assert.equal(await provider.getAccessToken({ FCM_ACCESS_TOKEN: "legacy-token" }, t0), "legacy-token");
    assert.equal(await provider.getAccessToken({}, t0), null);
  } finally {
    globalThis.fetch = origFetch;
    console.error = origError;
  }
});
