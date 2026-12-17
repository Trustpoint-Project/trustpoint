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
