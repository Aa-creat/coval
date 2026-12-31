import { constantTimeEqualBytes, hexToBytes, isHexString, secureJson } from "./crypto.ts";

export interface EdgeMtlsEnv {
  REQUIRE_MTLS_CLIENT_AUTH?: string;
  MTLS_ALLOWED_CERT_FINGERPRINTS?: string;
  MTLS_ALLOWED_SUBJECT_DN?: string;
}

export interface CloudflareTlsClientAuth {
  certPresented?: string;
  certVerified?: string;
  certRevoked?: string;
  certFingerprintSHA256?: string;
  certSubjectDN?: string;
}

type RequestWithCf = Request & {
  cf?: {
    tlsClientAuth?: CloudflareTlsClientAuth;
  };
};

function normalizeSha256Hex(raw: string): string | null {
  const cleaned = raw.trim().replace(/:/g, "").toLowerCase();
  return isHexString(cleaned, 64) ? cleaned : null;
}

function parseFingerprints(raw?: string): string[] {
  if (!raw) return [];
  return raw
    .split(/[,\n;]+/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

function parseSubjectDns(raw?: string): string[] {
  if (!raw) return [];
  // X.509 Subject DNs contain commas (e.g. "CN=coval-client,O=Coval"), so split on ';' or newline.
  return raw
    .split(/[;\n]+/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

/**
 * Defense-in-depth Cloudflare mTLS `request.cf.tlsClientAuth` guard (#126 P2 #14).
 * No-op unless `REQUIRE_MTLS_CLIENT_AUTH="true"` or an allowlist env var is configured;
 * fails closed whenever enabled.
 */
export function verifyEdgeMtlsClientAuth(request: Request, env: EdgeMtlsEnv): Response | null {
  const requireMtls = env.REQUIRE_MTLS_CLIENT_AUTH?.trim().toLowerCase() === "true";
  const rawFingerprints = parseFingerprints(env.MTLS_ALLOWED_CERT_FINGERPRINTS);
  const allowedSubjects = parseSubjectDns(env.MTLS_ALLOWED_SUBJECT_DN);

  if (!requireMtls && rawFingerprints.length === 0 && allowedSubjects.length === 0) {
    return null;
  }

  const allowedFingerprints: Uint8Array[] = [];
  for (const fp of rawFingerprints) {
    const normalized = normalizeSha256Hex(fp);
    if (!normalized) {
      return secureJson({ error: "mtls_config_invalid" }, 503);
    }
    allowedFingerprints.push(hexToBytes(normalized));
  }

  const tlsAuth = (request as RequestWithCf).cf?.tlsClientAuth;
  if (!tlsAuth || tlsAuth.certPresented !== "1") {
    return secureJson({ error: "mtls_client_cert_required" }, 403);
  }
  if (tlsAuth.certRevoked === "1") {
    return secureJson({ error: "mtls_client_cert_revoked" }, 403);
  }
  if (tlsAuth.certVerified !== "SUCCESS") {
    return secureJson({ error: "mtls_client_cert_invalid" }, 403);
  }

  if (allowedFingerprints.length > 0) {
    const presentedHex = tlsAuth.certFingerprintSHA256
      ? normalizeSha256Hex(tlsAuth.certFingerprintSHA256)
      : null;
    if (!presentedHex) {
      return secureJson({ error: "mtls_client_cert_not_allowed" }, 403);
    }
    const presentedBytes = hexToBytes(presentedHex);
    let matched = false;
    for (const candidate of allowedFingerprints) {
      if (constantTimeEqualBytes(presentedBytes, candidate)) {
        matched = true;
      }
    }
    if (!matched) {
      return secureJson({ error: "mtls_client_cert_not_allowed" }, 403);
    }
  }

  if (allowedSubjects.length > 0) {
    const presentedSubject = tlsAuth.certSubjectDN?.trim() ?? "";
    if (!presentedSubject || !allowedSubjects.includes(presentedSubject)) {
      return secureJson({ error: "mtls_client_cert_not_allowed" }, 403);
    }
  }

  return null;
}
