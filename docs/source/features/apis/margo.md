# Margo trust bundle publication

Trustpoint publishes SPIFFE X.509 trust bundles and discovery documents for
selected domains through the read-only
[Margo Trust Bundle and Discovery](https://docs.margo.org/specification/identity/trust-bundle-and-discovery)
endpoints. Publication is off by default. SVID issuance and client bootstrap
trust are configured separately.

## SPIFFE settings in domain configuration

**Enable SPIFFE trust bundle publication** makes the active domain's public
trust anchors available at
`https://<public-host>/.well-known/spiffe/<domain>/bundle.json`. Use the host
configured in `TRUSTPOINT_PUBLIC_ORIGIN`. This endpoint shares the Margo
bundle format, sequence, refresh hint and rate limit. The setting is off by
default and independent of `TRUSTPOINT_MARGO_DOMAINS`. Turning it off leaves
the Margo URLs below available for domains on that list.

**Enable SPIFFE identity issuance** requires an enabled assignment for each
device and application profile, including Margo profiles. Allow the profile in
the domain and manage assignments on the domain configuration page or in
Django admin. Use the domain name as the trust domain and a relative
path such as `gateway/gateway-01`. The `spiffe_x509_svid` profile issues a
one-day certificate for that identity. Moving a device to another domain
disables its assignments.

The domain detail page shows assignments and other holders, unexpired SPIFFE
certificates, anchor fingerprints, the bundle URL and sequence, disabled
assignments with still-valid certificates, and active rollover blockers.
When the agent protocol is allowed, users with device management permission
can also see renewal and installation status, last successful certificate
observations, reported bundle sequences, and pending agent acknowledgments.

With issuance disabled, only the standard identities of the two allowed Margo
profiles described below remain available. Custom SPIFFE identities require
issuance to be enabled.

## Deployment configuration

1. Use an active Trustpoint domain whose CA chain terminates in a self-signed
   root authoritative for the SPIFFE trust domain.
2. Set `TRUSTPOINT_PUBLIC_ORIGIN` to the external HTTPS origin. Behind a
   reverse proxy, forward the host and HTTPS scheme, and forward `X-Real-IP`
   from peers listed in `TRUSTPOINT_TRUSTED_PROXY_IPS`.
3. Configure the service. In Docker Compose, place these values in `.env` and
   recreate the service; for the [generated Margo Compose package](../management/margo_deployment.md),
   pass them through a Compose override.

```text
TRUSTPOINT_PUBLIC_ORIGIN=https://trustpoint.example.com
TRUSTPOINT_MARGO_DOMAINS=domain_abc
TRUSTPOINT_MARGO_DEFAULT_DOMAIN=domain_abc
TRUSTPOINT_MARGO_REFRESH_HINT=3600
TRUSTPOINT_MARGO_RATE_PER_MINUTE=60
```

`TRUSTPOINT_MARGO_DOMAINS` is a comma-separated list of domain names. Each name
must use lowercase letters, digits, hyphens, underscores, and dots, start with
a non-dot character, and match the SPIFFE trust domain in client SVIDs. The
name is used in endpoint paths and as the discovery `trustDomain`.

Trustpoint publishes the domain CA's self-signed root. Intermediates remain in
the SVID chain. RSA, JWK-compatible EC, and ML-DSA CA public keys are
supported.

Endpoints per configured domain:

- `GET https://trustpoint.example.com/.well-known/margo/domain_abc`
- `GET https://trustpoint.example.com/.well-known/margo/domain_abc/bundle.json`

`TRUSTPOINT_MARGO_DEFAULT_DOMAIN` is optional and selects the domain for
`GET /.well-known/margo`; unset returns `404`. On a shared origin, provision
clients with their domain-specific discovery or bundle URL. Clients need
bootstrap trust for the HTTPS server certificate before contacting either
endpoint.

- `TRUSTPOINT_MARGO_REFRESH_HINT` sets `spiffe_refresh_hint` in seconds
  (default `3600`). Bundles include a persisted monotonically increasing
  `spiffe_sequence`, incremented when bundle contents change, including anchor
  rollover and refresh-hint changes.
- `TRUSTPOINT_MARGO_RATE_PER_MINUTE` defaults to `60` requests per client
  address per endpoint. Discovery and bundle have separate buckets. Limits use
  the shared file cache across workers and fail closed on cache errors.
  Exceeding the limit returns `429 Too Many Requests` with `Retry-After: 60`.
  Bundled Nginx also applies its per-client PKI limit.

## Trust anchor rotation

Trustpoint follows CA assignment changes and publishes both roots during CA
rollover preparation and transition. A shared root extends trust beyond one
issuing CA.

The bundle endpoint returns `404` when a CA chain is missing or ambiguous, or
a root certificate is unusable. Both endpoints support `ETag` revalidation.

## WFM and WFM Client certificates

Trustpoint ships two opt-in application profiles for the
[Margo WFM Identity Profile](https://docs.margo.org/specification/identity/wfm-identity-profile).

| Profile | URI Subject Alternative Name template |
| --- | --- |
| `margo_wfm` | `spiffe://{{ domain.unique_name }}/margo/wfm/wfm` |
| `margo_wfm_client` | `spiffe://{{ domain.unique_name }}/margo/wfm/wfm/client/{{ device.rfc_4122_uuid }}` |

Use operator-controlled issuance for `margo_wfm`. This profile assigns the
same WFM identity to every eligible requester in the domain. Enable it only
where enrollment is restricted to the intended WFM, and use
`margo_wfm_client` for client enrollment.

1. Enable the profile under **PKI → Domains → Allowed certificate profiles**.
   In native installations, `uv run trustpoint/manage.py create_default_cert_profiles`
   loads the shipped profiles.
2. Issue through the existing certificate workflow. Clients can request the
   selected profile via EST or CMP. The issuer is authoritative for the SPIFFE
   ID: the profile replaces the CSR URI SAN, while strict manual CSR validation
   rejects mismatches. Trustpoint-generated credentials show the resolved URI
   SAN read-only.
3. Install the SVID and intermediate chain on the principal, provide trust
   material from the domain bundle, and add the client's SPIFFE ID to the
   WFM's accepted-client policy.

The shipped profiles use WFM ID `wfm` and the device UUID as client ID. For
another WFM, create a matching profile pair under **PKI → Certificate Profiles**
with a distinct, stable WFM ID in both templates. The trust domain is the
issuing domain's name. Each profile issues one URI SAN, critical
`digitalSignature` key usage without `keyCertSign`/`cRLSign`, both TLS EKUs,
and one-day validity.

Set the **Margo MIAF** security mode (or `TP_SECURITY_MODE=MIAF`). It enforces
the [Margo SVID cryptographic requirements](https://docs.margo.org/specification/identity/svids#cryptographic-requirements)
for requests, issued certificates, and configured CAs: RSA ≥ 3072 bits with
public exponent ≥ 65537 and SHA-256 signatures; ECC P-256/SHA-256 or
P-384/SHA-384 only; ML-DSA rejected; Ed25519 accepted if the backend supports
it. Renew the SVID before expiry with the same SPIFFE ID.

## Out-of-band bootstrap and provisioning

MIAF requires an operator out-of-band channel before a principal's first
connection. Trustpoint provides this through
[manual onboarding](../devices/onboarding.md#manual-onboarding-out-of-band)
and manual credential issuance.

1. Register the device with **Manual Onboarding** (or enable **Manual** on a
   no-onboarding device) in the SPIFFE-named domain.
2. Enable `margo_wfm` or `margo_wfm_client` and issue the credential under
   **Certificate Lifecycle Management** from a Trustpoint-generated key or an
   uploaded CSR. Download and install the bundle and issuer chain out of band.
   For MIAF installed-style provisioning, supply the key as unencrypted PKCS#8
   PEM.
3. Provision trust as a static SPIFFE bundle from
   `https://<origin>/.well-known/margo/<domain>/bundle.json`, or provide
   `trustBundleUri` (and optionally the discovery URL) for authenticated HTTPS
   refresh. For HTTPS, provision PKI anchors with RFC 9525 name validation or
   SPKI SHA-256 pins (prefer a CA pin). Public-PKI clients must reject a
   `trustBundleUri` on another origin. Authenticate every retrieval; do not
   use trust on first use.

## MIAF compliance findings

Reviewed against the
[Margo Identity and Authorization Framework](https://docs.margo.org/specification/identity/identity-framework)
and its SVIDs, TLS, trust bundle, credential provisioning, WFM profile, and
security guidance.

Remaining gaps:

1. **`/margo/` namespace is not globally guarded.** URI validation applies
   only to template-based `spiffe://` values. Literal URIs or custom profiles
   can issue non-conforming `/margo/` paths. MIAF requires the MIS to reject
   SVIDs whose paths do not conform to an identity profile. An explicit
   pre-issuance namespace check is missing.
2. **Bundled Nginx enables TLS 1.2 by default.** This is permitted for MIS
   trust endpoints, which are exempt from the MIAF server-side TLS 1.2 fallback
   rule. A future MIAF mTLS interface must default to TLS 1.3 and disable TLS
   1.2 unless explicitly enabled.
3. **Rollover completion removes the old anchor immediately.** Dual-root
   publication covers preparation and transition, but finalizing rollover stops
   publishing the old root. Operators must ensure all SVIDs chaining to it have
   renewed or expired first; deployment guidance should state this.

Out of scope for the MIS-only role: Trustpoint does not serve the WFM
Management Interface, perform WFM SPIFFE-ID recognition, or maintain the WFM
accepted-client policy. WFM and WFM Client products own their principal
acquisition-mode, private-key protection, and provisioning-input declarations.
Trustpoint CA keys are protected by the configured crypto backend:
[PKCS#11/HSM](../security/pkcs11.md) or software storage with
[database encryption using KEK/DEK](../security/db_encryption.md).
