# Truststores

A truststore is a named, ordered collection of certificates used to validate a
certificate chain. Domains, CA connections, devices, and OPC UA GDS Push use
truststores as explicit trust anchors.

Access: **PKI > Truststores**

## Intended usage

Every truststore has one intended usage:

| Usage | Typical use |
|---|---|
| `IDevID` | Verify manufacturer IDevID certificates during onboarding. |
| `TLS` | Verify TLS peers and upstream TLS servers. |
| `Generic` | General-purpose CA trust. |
| `Device Owner ID` | Verify DevOwnerID certificates for AOKI. |
| `Issuing CA Chain` | Verify an upstream CA chain. |
| `OPC UA GDS Push` | Verify an OPC UA server certificate. |

Choose the usage that matches the consumer. A truststore created for one purpose
should not be reused for another unless the consumer explicitly accepts it.

## Create a truststore

1. Open **PKI > Truststores > Add Truststore**.
2. Enter an optional unique name.
3. Select the intended usage.
4. Upload a PEM, DER, or PKCS#7 file containing one or more certificates.
5. Save.

The certificate order is preserved. The detail page shows each certificate's
subject and issuer attributes.

## Download and delete

Truststores can be downloaded individually or as an archive of selected entries.
The UI offers the supported certificate formats. Deleting a truststore is refused
while a domain, CA, device, or other object still references it.

## API

The API requires the `manage_truststores` permission and a bearer token.

| Method and path | Purpose |
|---|---|
| `GET /api/truststores/` | List truststores. Filter by `intended_usage`; search by `unique_name`. |
| `POST /api/truststores/` | Create a truststore from a multipart upload. |
| `GET /api/truststores/{id}/` | Retrieve one truststore. |
| `PATCH /api/truststores/{id}/` | Update the name or intended usage. |
| `DELETE /api/truststores/{id}/` | Delete an unused truststore. |

Creation fields are `unique_name` (optional), `intended_usage`, and
`trust_store_file` (PEM or PKCS#7). The response contains `id`, `unique_name`,
`intended_usage`, and `created_at`.
