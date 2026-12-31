import assert from "node:assert/strict";
import test from "node:test";
import { verifyEdgeMtlsClientAuth, type CloudflareTlsClientAuth } from "./mtls-guard.ts";

const VALID_FP = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OTHER_FP = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

function makeCfRequest(tlsClientAuth?: CloudflareTlsClientAuth): Request {
  const req = new Request("https://edge.coval.dev/health");
  if (tlsClientAuth !== undefined) {
    Object.defineProperty(req, "cf", {
      value: { tlsClientAuth },
      configurable: true,
    });
  }
  return req;
}

test("verifyEdgeMtlsClientAuth is a no-op when mTLS enforcement env vars are unset", () => {
  const res = verifyEdgeMtlsClientAuth(makeCfRequest(), {});
  assert.equal(res, null);
});

test("verifyEdgeMtlsClientAuth rejects missing, unverified, or revoked client certs when enabled", async () => {
  const env = { REQUIRE_MTLS_CLIENT_AUTH: "true" };

  const missing = verifyEdgeMtlsClientAuth(makeCfRequest(), env);
  assert.equal(missing?.status, 403);
  assert.deepEqual(await missing?.json(), { error: "mtls_client_cert_required" });

  const notPresented = verifyEdgeMtlsClientAuth(makeCfRequest({ certPresented: "0", certVerified: "NONE" }), env);
  assert.equal(notPresented?.status, 403);
  assert.deepEqual(await notPresented?.json(), { error: "mtls_client_cert_required" });

  const revoked = verifyEdgeMtlsClientAuth(
    makeCfRequest({ certPresented: "1", certVerified: "SUCCESS", certRevoked: "1" }),
    env,
  );
  assert.equal(revoked?.status, 403);
  assert.deepEqual(await revoked?.json(), { error: "mtls_client_cert_revoked" });

  const invalid = verifyEdgeMtlsClientAuth(
    makeCfRequest({ certPresented: "1", certVerified: "FAILED:self signed", certRevoked: "0" }),
    env,
  );
  assert.equal(invalid?.status, 403);
  assert.deepEqual(await invalid?.json(), { error: "mtls_client_cert_invalid" });

  const ok = verifyEdgeMtlsClientAuth(
    makeCfRequest({ certPresented: "1", certVerified: "SUCCESS", certRevoked: "0" }),
    env,
  );
  assert.equal(ok, null);
});

test("verifyEdgeMtlsClientAuth enforces SHA-256 fingerprint and Subject DN allowlists", async () => {
  const colonFp = VALID_FP.toUpperCase().match(/.{2}/g)!.join(":");
  const env = {
    MTLS_ALLOWED_CERT_FINGERPRINTS: `${OTHER_FP}, ${colonFp}`,
    MTLS_ALLOWED_SUBJECT_DN: "CN=coval-client,O=Coval",
  };

  const allowed = verifyEdgeMtlsClientAuth(
    makeCfRequest({
      certPresented: "1",
      certVerified: "SUCCESS",
      certRevoked: "0",
      certFingerprintSHA256: VALID_FP,
      certSubjectDN: "CN=coval-client,O=Coval",
    }),
    env,
  );
  assert.equal(allowed, null);

  const wrongFp = verifyEdgeMtlsClientAuth(
    makeCfRequest({
      certPresented: "1",
      certVerified: "SUCCESS",
      certRevoked: "0",
      certFingerprintSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      certSubjectDN: "CN=coval-client,O=Coval",
    }),
    env,
  );
  assert.equal(wrongFp?.status, 403);
  assert.deepEqual(await wrongFp?.json(), { error: "mtls_client_cert_not_allowed" });

  const wrongSubject = verifyEdgeMtlsClientAuth(
    makeCfRequest({
      certPresented: "1",
      certVerified: "SUCCESS",
      certRevoked: "0",
      certFingerprintSHA256: VALID_FP,
      certSubjectDN: "CN=other-client",
    }),
    env,
  );
  assert.equal(wrongSubject?.status, 403);
  assert.deepEqual(await wrongSubject?.json(), { error: "mtls_client_cert_not_allowed" });

  const malformedConfig = verifyEdgeMtlsClientAuth(
    makeCfRequest({ certPresented: "1", certVerified: "SUCCESS", certFingerprintSHA256: VALID_FP }),
    { MTLS_ALLOWED_CERT_FINGERPRINTS: "not-valid-hex" },
  );
  assert.equal(malformedConfig?.status, 503);
  assert.deepEqual(await malformedConfig?.json(), { error: "mtls_config_invalid" });
});
