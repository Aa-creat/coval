# Cloudflare Zero Trust Access Setup for Coval Edge (`/v1/enroll`)

This guide covers the manual Cloudflare Zero Trust dashboard steps required to protect `coval-edge`'s device enrollment endpoint (`/v1/enroll`) so that every device key registration requires both a verified Cloudflare Access JWT (`Cf-Access-Jwt-Assertion`) and a device-signed Proof-of-Possession (PoP).

## 1. Create a Self-Hosted Access Application

1. Open **Cloudflare Zero Trust Dashboard** -> **Access** -> **Applications** -> **Add an application** -> **Self-hosted**.
2. Set the application name (e.g., `Coval Edge Enrollment`) and bind it to your Worker hostname and path:
   - **Subdomain / Domain**: `<your-coval-edge-domain>`
   - **Path**: `v1/enroll`
3. Attach an **Allow** policy restricted to your personal identity provider (e.g., Email OTP, GitHub, or Google Workspace SSO matching your account email).
4. Set a short **Session Duration** (recommended: `15m`–`1h`) because enrollment is infrequent and long-lived runtime auth uses per-device keys rather than Access cookies.
5. Save the application and copy the **Application Audience (AUD) Tag** from the application overview page.

## 2. Configure Worker Variables and Secrets

In `infra/coval-edge/`, configure the Access team domain and AUD tag (never commit real AUD values to git):

```bash
# Team domain must end with .cloudflareaccess.com (no scheme or trailing slash)
wrangler secret put ACCESS_TEAM_DOMAIN
# Example value: your-team.cloudflareaccess.com

# Paste the Application Audience (AUD) Tag copied in Step 1
wrangler secret put ACCESS_AUD
```

The Worker validates:
- `iss === "https://<ACCESS_TEAM_DOMAIN>"`
- `aud` contains `ACCESS_AUD`
- `alg` is `RS256` or `ES256` signed by a key fetched from `https://<ACCESS_TEAM_DOMAIN>/cdn-cgi/access/certs` (cached with refresh throttling)
- `exp` / `nbf` within the allowed clock-skew window (`60s` default)

## 3. Enrollment Request Contract

Clients authenticate with Cloudflare Access to obtain `Cf-Access-Jwt-Assertion`, then send `POST /v1/enroll` with `Content-Type: application/json`:

```json
{
  "deviceId": "<64-char lowercase SHA-256 hex of SPKI public key>",
  "alg": "ES256",
  "devicePubKeyB64": "<standard base64 DER SPKI>",
  "timestampMs": 1770000000000,
  "nonceHex": "<32-char lowercase hex>",
  "popSignatureB64Url": "<base64url signature over coval-enroll-v5 transcript>",
  "label": "Workstation"
}
```

The handler enforces a `16 KiB` streaming body limit, verifies the Access JWT, verifies the device PoP (`ES256` natively or `ML-DSA-65`/`ML-DSA-87` via the injected PQC verifier), and returns `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.

## 4. Per-Device Revocation Checklist

1. Delete or mark the compromised `deviceId` revoked in the Edge device registry (KV / Durable Object).
2. In **Zero Trust** -> **Users** -> select your user -> **Revoke existing tokens** if the Access session itself was exposed.
3. Re-enroll the replacement device through `POST /v1/enroll` to issue a fresh device identity keypair.
