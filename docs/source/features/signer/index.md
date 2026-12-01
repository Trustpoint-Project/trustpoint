# Signer

Trustpoint can act as a hash-signing service. A **Signer** is a credential
(private key and certificate) that signs a pre-computed digest. Every signature is
stored as a **signed message** for later review.

Access: **Signer**

## Add a signer

A signer can be created in three ways:

- **Generate with crypto backend**: Trustpoint creates a key in the configured
  crypto backend and a self-signed signer certificate.
- **Import PKCS#12**: upload a `.p12` or `.pfx` file containing the private key and
  certificate.
- **Import separate files**: upload the private key and certificate separately.

The signer list shows the unique name, certificate common name, certificate expiry,
and signature suite. Deleting a signer is refused while other objects reference it.

## Sign a hash

Open **Signer > Sign Hash**, choose a signer, and enter the digest as a hexadecimal
string. The digest length must match the signer's hash algorithm; Trustpoint rejects
a wrong-length value.

The signature is returned as a hexadecimal string and stored in the signer's
**Signed Messages** history with the signer, hash value, signature, and timestamp.
Signer creation, deletion, and hash signing are recorded in the audit log.

## API

The API requires the `manage_signer` permission and a bearer token.

| Method and path | Purpose |
|---|---|
| `GET /api/signers/` | List signers. |
| `GET /api/signers/{id}/` | Retrieve one signer. |
| `GET /api/signers/{id}/certificate/` | Return the signer certificate in PEM format. |
| `POST /api/signers/sign/` | Sign a hexadecimal digest. |
| `GET /api/signed-messages/` | List signed messages, newest first. |
| `GET /api/signed-messages/{id}/` | Retrieve one signed message. |

Sign request:

```json
{
  "signer_id": 1,
  "hash_value": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
}
```

The response contains `signer_id`, `signer_name`, `hash_algorithm`, `hash_value`,
`signature` (hexadecimal), `signed_message_id`, and `created_at`.

`/api/signed-messages/` can be filtered by `signer`. Signed messages are read-only.
