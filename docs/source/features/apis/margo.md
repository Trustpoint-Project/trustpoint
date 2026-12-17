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
   to Trustpoint and rate-limit the discovery and bundle paths. The bundled
   Nginx configuration applies its per-client PKI limit.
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
2. Use the existing device certificate issuance workflow. For a principal
   with its own key, upload its CSR. If the CSR includes a URI SAN, use the
   resolved SPIFFE ID in a critical SAN extension. For a Trustpoint-generated
   credential, the issuance form displays the resolved, read-only URI SAN.
3. Install the SVID and its intermediate CA chain on the principal. Provision
   trust through the domain's bundle and add the client's SPIFFE ID to the WFM's
   accepted-client policy.

The shipped pair uses the WFM ID `wfm` and the registered client's UUID.
To provision another WFM, use a matching pair of profiles with a distinct,
stable WFM ID in both SAN URI templates. The trust domain comes from the
issuing domain's name. Each profile issues a single URI SAN, critical digital
signature key usage, both TLS EKUs, and a one-day configured validity.

Select key material and issuing CAs that meet the
[Margo SVID cryptographic requirements](https://docs.margo.org/specification/identity/svids#cryptographic-requirements).
For the interoperable default, use ECDSA P-256 with SHA-256 for the CA chain
and the principal. Renew the SVID before expiry using the same SPIFFE ID.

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
  material, support `ETag`/`If-None-Match` revalidation, and are rate-limited
  by the bundled Nginx configuration.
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

### Missing or not yet enforced

1. **The Margo profiles do not enforce the MIAF cryptographic requirements.**
   The certificate profiles do not constrain the requester leaf key or the
   issuing CA key/signature, and the default security-policy presets are not
   MIAF-compliant: Lab and Brownfield allow RSA keys below 3072 bits, the
   built-in modes do not restrict ECC keys to P-256/P-384 (for example,
   Industrial still permits P-521 and Brainpool curves), the policy checks RSA
   key size but not the public exponent >= 65537, and the signature blocklist
   cannot enforce the required key/hash pairings. Trustpoint supports the
   mandatory ECDSA P-256 path, but enforcing MIAF cryptography currently relies
   on operator configuration and the guidance above rather than a dedicated
   MIAF policy. Ed25519 (an optional MIAF algorithm) is rejected by the
   policy evaluator, while ML-DSA is permitted by Trustpoint even though it is
   outside the current MIAF permitted algorithm set.
2. **The reserved `/margo/` path namespace is not globally guarded.** SPIFFE
   URI validation runs only for template-based `spiffe://` values. A literal
   URI, or a custom operator-created profile, can issue a SPIFFE ID under
   `/margo/` that does not conform to a MIAF identity profile. MIAF requires
   the MIS not to issue such SVIDs; an explicit namespace/profile check before
   issuance is still missing.
3. **WFM identifier handling is manual.** The shipped profiles hard-code the
   WFM ID `wfm` and derive the client ID from the registered device UUID.
   There is no first-class configuration or validation for operator-assigned,
   unique and stable `wfm-id` and `wfm-client-id` values; provisioning another
   WFM requires cloning and editing the profile JSON as described above.
4. **Deployment guidance omits the mandatory bootstrap precondition and
   client bootstrap details.** MIAF's provisioning contract requires
   deployment guidance to state that an out-of-band channel must reach each
   principal before its first connection. This document only says clients need
   bootstrap trust. It should also cover the initial-trust options (PKI-anchored
   validation with RFC 9525 name checks, or SPKI SHA-256 pins), static
   out-of-band bundle delivery versus authenticated HTTPS retrieval, the
   requirement to authenticate every retrieval and never use trust on first
   use, the public-PKI same-origin rule for `trustBundleUri`, and the required
   client provisioning inputs (static bundle, `trustBundleUri`, and discovery
   document URL).
5. **Principal-side acquisition and key-protection declarations are
   undocumented.** MIAF requires a principal's product documentation to declare
   its installed/enrolled acquisition modes, how it stores and protects its
   private key, and its provisioning input formats, and to state MIS
   independence. Trustpoint is documented here as an MIS only. That scope should
   be stated explicitly, with those declarations owned by the WFM/WFM Client
   products, or added for Trustpoint if it is also intended to act as a MIAF
   principal.
6. **Bundled Nginx enables TLS 1.2 by default.** This does not block the MIS
   trust endpoints because MIAF exempts those endpoints from the server-side
   TLS 1.2 fallback rule. It would not satisfy the MIAF mTLS baseline if
   Trustpoint later serves a MIAF mTLS interface, where TLS 1.3 must be the
   default and TLS 1.2 must be disabled unless explicitly enabled by the
   operator.
7. **Rate limiting depends on the reverse proxy.** The application itself does
   not rate-limit the trusted endpoints; the SHOULD-level requirement is met
   only by the bundled Nginx deployment or an external proxy configured with a
   suitable limit.
8. **Rollover completion removes the old anchor immediately.** The dual-root
   publication during preparation and transition supports the rotation
   playbook, but finalizing rollover stops publishing the old root. Operators
   must ensure all SVIDs chaining to the old root have renewed or expired
   before completing rollover; the deployment guidance should call this out.

### Out of scope for the MIS-only role

Trustpoint publishes trust bundles and issues WFM/WFM Client certificates for
an external WFM. It does not serve the WFM Management Interface, perform the
WFM's SPIFFE-ID recognition, or maintain the WFM accepted-client policy. Those
WFM requirements apply to the WFM product, not to Trustpoint in its MIS role.
