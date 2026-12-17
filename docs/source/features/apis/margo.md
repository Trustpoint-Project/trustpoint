# Margo trust bundle publication

Trustpoint can publish SPIFFE X.509 trust bundles and their discovery documents
for selected domains. Publication is off by default. This integration provides
the read-only endpoints from [Margo Trust Bundle and Discovery](https://docs.margo.org/specification/identity/trust-bundle-and-discovery).
Configure SVID issuance and client bootstrap trust separately.

## Deployment configuration

1. Make sure the Trustpoint domain is active and its CA has a complete chain
   to an authoritative root for the SPIFFE trust domain.
2. Set `TRUSTPOINT_PUBLIC_ORIGIN` to the external HTTPS origin clients use.
   If you use an external reverse proxy, forward that host and the HTTPS scheme
   to Trustpoint, and forward the client address as `X-Real-IP` from peers
   listed in `TRUSTPOINT_TRUSTED_PROXY_IPS`. The application enforces a
   per-client fixed-window limit on both trust paths; the bundled Nginx
   configuration adds its own per-client PKI limit.
3. Configure the following environment variables in the Trustpoint service.
   For Trustpoint's standard Docker Compose deployment, put them in `.env`
   and recreate the service to apply changes. If you deploy the
   [generated Margo Compose package](../management/margo_deployment.md)
   directly with Compose, pass the values to the Trustpoint service in a
   Compose override.

```text
TRUSTPOINT_PUBLIC_ORIGIN=https://trustpoint.example.com
TRUSTPOINT_MARGO_DOMAINS=domain_abc
TRUSTPOINT_MARGO_DEFAULT_DOMAIN=domain_abc
TRUSTPOINT_MARGO_REFRESH_HINT=3600
TRUSTPOINT_MARGO_RATE_PER_MINUTE=60
```

List multiple domain names with commas. Trustpoint uses each existing domain
name in the URL and as the SPIFFE trust domain in discovery. The name must
match the trust domain in the clients' SVIDs. Use lowercase letters, digits,
hyphens, underscores, and dots, with a character other than a dot at the start.
Trustpoint follows the domain's CA chain and publishes its self-signed root.
Intermediate certificates travel with the SVID. Publication supports RSA,
JWK-compatible EC, and ML-DSA CA public keys.

Each configured domain has these endpoints:

- `GET https://trustpoint.example.com/.well-known/margo/domain_abc`
- `GET https://trustpoint.example.com/.well-known/margo/domain_abc/bundle.json`

`TRUSTPOINT_MARGO_DEFAULT_DOMAIN` is optional and selects one of the listed
domains for `GET /.well-known/margo`. With it unset, the root path returns
`404`. On a shared origin, provision each client with its domain-specific
discovery or bundle URL. Clients need bootstrap trust for the HTTPS server
certificate before contacting either endpoint.

`TRUSTPOINT_MARGO_REFRESH_HINT` is the bundle's `spiffe_refresh_hint` in
seconds and defaults to `3600`. Each bundle also carries a monotonically
increasing `spiffe_sequence` that changes whenever the published bundle
contents change, including trust anchor rollover and refresh-hint changes.

`TRUSTPOINT_MARGO_RATE_PER_MINUTE` defaults to `60` requests per client
address per endpoint. Discovery and bundle endpoints use separate buckets;
exceeding the budget returns `429 Too Many Requests` with `Retry-After: 60`.
Counters use the shared file cache so limits apply across workers; a cache
failure fails closed.

## Trust anchor rotation

Trustpoint follows CA assignment changes and publishes both roots during the
preparation and transition phases of CA rollover. Use a root that is
authoritative for the SPIFFE trust domain. A shared root can extend trust
beyond a single issuing CA.

The bundle URL returns `404` if a CA chain is missing or ambiguous, or if a
root certificate is unusable. Both endpoints support ETag revalidation.

## WFM and WFM Client certificates

Trustpoint ships two opt-in application certificate profiles for the
[Margo WFM Identity Profile](https://docs.margo.org/specification/identity/wfm-identity-profile).

| Profile | URI Subject Alternative Name template |
| --- | --- |
| `margo_wfm` | `spiffe://{{ domain.unique_name }}/margo/wfm/wfm` |
| `margo_wfm_client` | `spiffe://{{ domain.unique_name }}/margo/wfm/wfm/client/{{ device.rfc_4122_uuid }}` |

1. Enable the appropriate profiles under **PKI → Domains → Allowed certificate
   profiles** for the Trustpoint domain that matches the SPIFFE trust domain.
   Use operator-controlled issuance. An enrollment caller authorized to use
   the WFM profile receives the WFM identity for that domain. In a native
   installation, `uv run trustpoint/manage.py create_default_cert_profiles`
   loads the shipped profiles.
2. Use the existing device certificate issuance workflow. Clients can request
   the selected certificate profile via EST or CMP; the profile is
   authoritative for the SPIFFE ID, so a CSR URI SAN is advisory and the
   resolved identity replaces it. For manual issuance with an uploaded CSR,
   strict validation rejects a mismatched URI SAN. For a Trustpoint-generated
   credential, the issuance form displays the resolved, read-only URI SAN.
3. Install the SVID and its intermediate CA chain on the principal. Provision
   trust through the domain's bundle and add the client's SPIFFE ID to the WFM's
   accepted-client policy.

The shipped pair uses the WFM ID `wfm` and the registered client's UUID.
To provision another WFM, create a matching profile pair in
**PKI → Certificate Profiles** with a distinct, stable WFM ID in both SAN URI
templates. The trust domain comes from the issuing domain's name. Each profile
issues a single URI SAN, critical digital signature key usage, both TLS EKUs,
and a one-day configured validity.

Select the **Margo MIAF** security mode under **Management → Settings →
Security Configuration** (or set `TP_SECURITY_MODE=MIAF`). It enforces the
[Margo SVID cryptographic requirements](https://docs.margo.org/specification/identity/svids#cryptographic-requirements)
for certificate requests, issued certificates, and configured CAs: RSA keys
must be at least 3072 bits with public exponent at least 65537 and SHA-256
signatures, ECC keys may use P-256 with SHA-256 or P-384 with SHA-384, ML-DSA
is rejected, and Ed25519 signatures are accepted if a future backend supports
them. Renew the SVID before expiry using the same SPIFFE ID.

## Out-of-band bootstrap and provisioning

MIAF requires an operator out-of-band channel before a principal's first
connection. Trustpoint supports this through
[manual onboarding](../devices/onboarding.md#manual-onboarding-out-of-band)
and manual credential issuance.

1. Register the device with **Manual Onboarding** (or enable **Manual** on a
   no-onboarding device) in the domain named by the SPIFFE Trust Domain.
2. Enable `margo_wfm` or `margo_wfm_client`. Under **Certificate Lifecycle
   Management**, issue the credential from a Trustpoint-generated key or an
   uploaded CSR, then download and install the bundle and issuer chain out of
   band. For MIAF, supply an operator-generated key as unencrypted PKCS#8 PEM.
3. Deliver trust material as a static SPIFFE bundle from
   `https://<origin>/.well-known/margo/<domain>/bundle.json`, or provision
   `trustBundleUri` (and optionally the discovery URL) for authenticated HTTPS
   refresh. For HTTPS retrieval, provision PKI anchors with RFC 9525 name
   validation or SPKI SHA-256 pins (prefer a CA pin). Public-PKI clients must
   reject a `trustBundleUri` on another origin. Authenticate every retrieval;
   never use trust on first use.

## MIAF and MIS compliance findings

Reviewed against the current
[Margo Identity and Authorization Framework](https://docs.margo.org/specification/identity/identity-framework),
[SVIDs](https://docs.margo.org/specification/identity/svids),
[TLS requirements](https://docs.margo.org/specification/identity/tls-requirements),
[Trust Bundle and Discovery](https://docs.margo.org/specification/identity/trust-bundle-and-discovery),
[Credential Provisioning and Acquisition](https://docs.margo.org/specification/identity/credential-provisioning),
[Identity Lifecycle and Operator Playbooks](https://docs.margo.org/specification/identity/identity-lifecycle),
[WFM Identity Profile](https://docs.margo.org/specification/identity/wfm-identity-profile), and
[Identity Security Considerations](https://docs.margo.org/specification/identity/identity-security-considerations).

### Already met

- The discovery and bundle endpoints are HTTPS-only on the configured public
  origin, scoped to active configured domains, return 404 for unavailable
  material, support `ETag`/`If-None-Match` revalidation, enforce an in-app
  shared-cache per-client rate limit per endpoint, and are additionally
  rate-limited by the bundled Nginx configuration.
- Bundles follow the SPIFFE JWK Set format: `keys` entries use
  `"use": "x509-svid"`, carry one self-signed root CA certificate in `x5c`,
  omit `kid`, and do not carry intermediates, which remain in the SVID chain.
  Both old and new roots are published during the preparation and transition
  phases of CA rollover. Bundles include a persisted `spiffe_sequence` and the
  configurable `spiffe_refresh_hint`.
- The shipped WFM and WFM Client profiles use the required
  `/margo/wfm/<wfm-id>` and `/margo/wfm/<wfm-id>/client/<wfm-client-id>`
  path shapes, derive the trust domain from the issuing domain, issue one
  critical URI SAN, critical `basicConstraints` with `cA=false`, critical
  `keyUsage` with `digitalSignature` only, `serverAuth` and `clientAuth`
  EKUs, and a one-day validity. Strict CSR validation rejects invalid or
  mismatched identities, and the profiles are opt-in rather than enabled by
  default.
- The **Margo MIAF** security mode enforces the MIAF cryptographic
  requirements through the central security configuration for every
  certificate request and configured CA, so the Margo profiles inherit the
  enforcement: RSA keys >= 3072 bits with public exponent >= 65537 and SHA-256
  signatures, ECC P-256/SHA-256 or P-384/SHA-384 only, SHA-224/512 and weaker
  hashes rejected, and ML-DSA rejected. Ed25519 remains dependent on crypto
  backend support.
- Manual onboarding provides an out-of-band operator channel for provisioning
  a domain credential (and manual issuance for application profiles), and this
  guidance documents the bootstrap precondition, static versus HTTPS refresh,
  initial-trust anchors/pins, authenticated retrieval, same-origin handling,
  and provisioning inputs.
- Clients can request their selected WFM or WFM Client certificate profile via
  EST or CMP. Operator-created profile pairs supply distinct stable `wfm-id`
  and `wfm-client-id` values through the profile URI templates, while the
  issuer remains authoritative over the CSR SAN.
- Trustpoint acts as the MIS only. Its CA/issuing private keys are stored and
  protected by the configured crypto backend: PKCS#11/HSM, or software storage
  with database encryption using the KEK/DEK hierarchy (see
  [HSM integration](../security/pkcs11.md) and
  [database encryption](../security/db_encryption.md)). MIAF principal
  acquisition-mode, private-key protection, and provisioning-input declarations
  for WFM and WFM Client identities belong to those principal products.

### Missing or not yet enforced

1. **The reserved `/margo/` path namespace is not globally guarded.** SPIFFE
   URI validation runs only for template-based `spiffe://` values. A literal
   URI, or a custom operator-created profile, can issue a SPIFFE ID under
   `/margo/` that does not conform to a MIAF identity profile. MIAF requires
   the MIS not to issue such SVIDs; an explicit namespace/profile check before
   issuance is still missing.
2. **Bundled Nginx enables TLS 1.2 by default.** This does not block the MIS
   trust endpoints because MIAF exempts those endpoints from the server-side
   TLS 1.2 fallback rule. It would not satisfy the MIAF mTLS baseline if
   Trustpoint later serves a MIAF mTLS interface, where TLS 1.3 must be the
   default and TLS 1.2 must be disabled unless explicitly enabled by the
   operator.
3. **Rollover completion removes the old anchor immediately.** The dual-root
   publication during preparation and transition supports the rotation
   playbook, but finalizing rollover stops publishing the old root. Operators
   must ensure all SVIDs chaining to the old root have renewed or expired
   before completing rollover; the deployment guidance should call this out.

### Out of scope for the MIS-only role

Trustpoint publishes trust bundles and issues WFM/WFM Client certificates for
an external WFM. It does not serve the WFM Management Interface, perform the
WFM's SPIFFE-ID recognition, or maintain the WFM accepted-client policy. Those
WFM requirements apply to the WFM product, not to Trustpoint in its MIS role.
