# User Authentication

Trustpoint supports multiple authentication methods for human users:

- **Password authentication**, with optional **one-time password (OTP)** verification
- **Certificate-based authentication** using TLS client certificates
- **Single sign-on** through an external OpenID Connect provider

If certificate authentication is enabled, users can use either an associated client certificate or the password-based login flow.

## Password + OTP

Password authentication remains enabled by default.

Administrators can configure the global password policy under **User Authentication → Password + OTP**. The policy includes settings such as:

- minimum password length
- password reuse prevention
- password expiry
- similarity checks
- common-password validation
- numeric-password validation
- optional OTP requirement

### OTP

OTP can be required globally for password-based logins.

When OTP is enabled:

1. The user enters their username and password.
2. If no authenticator is configured yet, Trustpoint guides the user through enrollment using a QR code.
3. The user verifies the login with a code from their authenticator application.
4. Existing users can also use an unused recovery code.

OTP applies to the **password login flow**. Certificate-based authentication is handled separately.

Human users requesting management API tokens must also provide an `otp` string
when OTP is required. They must first enroll an authenticator through the web UI.
The API accepts authenticator codes and unused recovery codes. Service-account
client credentials and refresh-token requests do not require OTP. Enabling OTP
does not invalidate existing tokens.

## Certificate-Based Authentication

Trustpoint can authenticate users with TLS client certificates.

Certificate authentication must first be configured and enabled by an administrator under:

**Management → User Authentication → Certificate**

A management CA signs the user authentication certificates. Select an existing
management CA on that page, or add a new one with the **Management CA** role.

### User Certificates

After certificate authentication has been enabled, users can manage their certificates from their profile.

A user can:

- create a new client certificate
- download the generated credential as **PKCS#12**
- enable or disable an existing certificate
- delete a certificate

The private key is generated in memory during certificate creation and is delivered to the user with the PKCS#12 file. Trustpoint stores the issued certificate and its association with the user.

Generated client certificates are intended for TLS client authentication and are linked to the corresponding Trustpoint user.

## Single Sign-On (OpenID Connect)

Trustpoint can authenticate administrators through one external OpenID Connect
provider. Local password login stays available as a fallback unless the
deployment requires single sign-on for administrators.

Configure the provider under **Management → User Authentication → External
identity provider (OIDC)**:

- issuer identifier (exact value, for example `https://idp.example.com/realms/trustpoint`; enter it
  exactly as the provider publishes it, including any trailing slash)
- client ID and client secret. Replace the secret when changing the issuer or
  client ID, or clear it while single sign-on is disabled.
- requested scopes (must contain `openid`)

Register the redirect URI shown on that page at the identity provider. The provider
must allow the authorization-code flow with PKCE (`S256`), advertise
`client_secret_post` for token endpoint authentication, and issue signed ID
tokens. Use HTTPS for the issuer and all provider endpoints. The discovery,
token, and signing-key endpoints must respond directly. Trustpoint validates the
signature against the provider's JWKS endpoint and refreshes the cached signing
keys. Issuer, audience, expiry, nonce, and authorized party are checked before login.

Accounts are linked explicitly by an administrator on the user's **Details** page
using the provider's subject identifier. Trustpoint does not create accounts at
login: an unknown or disabled subject is rejected. To change or remove a link,
edit or clear the subject on that page. Clearing the link stops new single
sign-on logins and revokes existing SSO sessions for that account.

The identity provider owns multi-factor authentication and the lifecycle of
single sign-on credentials. Trustpoint's OTP requirement and password rotation
only apply to password logins. A user still needs a Trustpoint role.

### Ending sessions and rechecking access

Use **Management → Users → Configure → Single Sign-On Sessions → Revoke sessions**
to end a user’s Trustpoint SSO sessions and cancel their pending sign-in attempts.
The user can start a new sign-in if their account and provider still allow access.
For offboarding, also disable the account or remove its access at the provider.

If the identity provider supports OpenID Connect Back-Channel Logout, register
the logout URI shown on the Trustpoint SSO configuration page. Trustpoint ends
the matching browser sessions when it receives a valid signed logout token
issued within the last five minutes. With Keycloak, configure the client’s
**Backchannel logout URL** and enable
**Backchannel logout session required** to identify individual provider sessions.
If the provider identifies only the user, Trustpoint revokes every matching
session and sign-in attempt that was already in progress when Trustpoint processed
the notification.

Trustpoint lets an SSO session use its last verified access decision for up to
15 minutes. After that, an active browser is redirected to the provider on its
next page navigation. Trustpoint needs a fresh authorization response before
granting access again, and it recalculates the role from the new ID token. If
the provider denies access, returns a different account, or is unavailable, the
old session cannot continue. A form submitted after expiry returns to the sign-in
page with a message to sign in and retry. The recheck respects the idle timeout.

Verify at the target provider that disabling a user blocks authorization and
that new ID tokens reflect group removals. The 15-minute limit applies to a
previous Trustpoint access decision. It does not shorten any claim caching at
the provider. API and MCP bearer tokens have separate revocation controls.

#### External lifecycle connectors

Set `TRUSTPOINT_OIDC_LIFECYCLE_TOKEN_FILE` to a file containing a dedicated
random token of at least 32 bytes. Over HTTPS, a trusted connector can then call
`/users/login/oidc/lifecycle/` with `Authorization: Bearer <token>`.

Treat this token as an administrator-equivalent secret. It can deactivate
accounts and, when **Sync mapped role to account** is enabled, change stored roles
including Admin. Restrict network access and rotate it like an administrator
credential.

- **GET** returns the enabled `issuer` and the `subjects` of linked active human
  users, up to 200 per page. When the response includes `next_after`, send that
  value as the URL-encoded `after` query parameter to fetch the next page. A
  response without `next_after` marks the end of the list.
- **POST** accepts JSON with the exact `issuer`, the user's `sub`, a boolean
  `active`, and an ISO 8601 `observed_at` with a time zone. Use the time the
  lookup began or the event occurred. Trustpoint accepts observations up to five
  minutes old, records the timestamp of every accepted observation, and ignores
  older ones. A delayed update cannot overwrite a newer decision. It responds with
  HTTP 204 after processing.

Send `active: false` for account disablement or removal. Trustpoint deactivates
the linked local account and revokes its browser grants. Browser, password,
certificate, REST and MCP access are refused on the next request. The account is
not reactivated automatically; an administrator must enable it again from user
management. Re-enabling revokes surviving browser grants and MCP tokens and
invalidates existing REST access and refresh tokens; the next connector poll
reconciles the account again. The designated local emergency account is not
deactivated, and issued credentials are not revoked by this interface. Before
disabling the last linked administrator, ensure another administrator or the
local emergency account can still sign in.

For an active user, include `groups` as a list of the current group names used
for role mapping. An empty list indicates that the user has no groups.
Trustpoint revokes grants whose mapped role changed or is no longer allowed.
Groups are optional when reporting account status alone. If the connector cannot
reach the provider, the normal browser access recheck still applies.

Role mapping is session-only by default. Enable **Sync mapped role to account**
to persist the mapped role on the linked account, so REST, MCP and other stored
permissions follow the connector-reported groups. If the reported groups do not
grant exactly one mapped role, the account is deactivated. The last active
administrator is not demoted or deactivated by a missing mapped role; the stored
role and local recovery access remain, the stale browser SSO grant is revoked,
and the refused change is audited. The setting takes effect on the next lifecycle
observation. Disabling it stops future updates but does not roll back stored
roles. Issued credentials remain unaffected.

### Auditing federated sign-in

Successful and failed single sign-on attempts are appended to the signed audit
log. A successful entry records the provider issuer, a hash of the subject, the
effective role used for the session, the stored role, and whether the role came
from the provider mapping. Failed entries record a bounded reason and never
store credentials, tokens, or the raw provider subject. Linking, changing, or
removing an identity on the user's **Details** page is audited with the acting
administrator. Administrator-initiated revocation, identity-link revocation,
provider back-channel logout, and connector-driven deactivation or revocation
also record the affected account and the number of ended browser sessions.

### Restricting administrators to single sign-on

A deployment can require single sign-on for administrator accounts. On the
**External identity provider (OIDC)** page, enable **Require single sign-on for
administrators** and name one active human superuser as the **Local emergency
account**. Routine administrators are then refused local password and
client-certificate sign-in, while the emergency account keeps local access.
The emergency account needs superuser access to repair the SSO configuration.
While the requirement is active, that account cannot be renamed, deleted, or
assigned another role through user management.

The deployment environment can also enforce the requirement. `TRUSTPOINT_SSO_REQUIRED_FOR_ADMINS=true`
turns it on regardless of the stored setting. `TRUSTPOINT_LOCAL_EMERGENCY_ACCOUNT`
supplies the exempt username when the stored emergency account is empty. Keep
an emergency account with a strong local password and protect its recovery
material; single sign-on and the local account are independent ways to recover
administrative access.

While the requirement is active, administrator accounts cannot obtain or use
human API bearer tokens; use a service account for automation. Existing password
sessions of affected administrators end on their next request.

### Role mapping

Optionally, the identity provider's group claim can assign a Trustpoint role for
the single sign-on session. On the same configuration page, enter the claim
name (default `groups`) and a JSON object that maps provider group names to
Trustpoint role names, for example:

```json
{"trustpoint-admins": "Admin", "trustpoint-auditors": "Security Auditor"}
```

With a mapping configured, the claim must match exactly one eligible role.
Trustpoint rejects a missing, malformed, unmapped, or ambiguous claim at sign-in.
Changing the groups claim or role mapping requires existing single sign-on
sessions to sign in again. Password and client certificate sign-ins continue
to use the role assigned in Trustpoint, as do single sign-on sessions created
without a mapping. The Service Account role is reserved for service accounts.
A mapped Admin is a full administrator for the session and can create or
promote persistent accounts; only map the Admin role to provider groups whose
members are trusted with that.

The claim name must be a top-level key of the signed ID token whose value is a
string or a list of strings. Nested claims such as Keycloak's
`realm_access.roles` are not read: add a group or role mapper at the provider
that emits a top-level claim. If the provider only exposes groups through a
userinfo endpoint, put them into the ID token or leave role mapping disabled.

MCP tokens outlive the browser session, so MCP access is always checked against
the role stored on the account. A mapped role that grants MCP access does not by
itself allow authorizing an MCP client.

### Local demo with Rauthy

`docker-compose.rauthy-demo.yml` adds a single Rauthy container with embedded
SQLite to the normal Trustpoint deployment. On first startup it creates the
confidential client `trustpoint-web`, the user `alice@example.test` and the group
`trustpoint-admins`. The client secret and user password are generated on first
startup and kept in Rauthy's encrypted bootstrap store.

1. Choose a DNS hostname such as `rauthy.example.test` and point it to the Docker
   host from the browser using DNS or a hosts file. The overlay maps the same
   name to the Docker host gateway inside Trustpoint. Rauthy uses this hostname
   as its WebAuthn relying party ID. Copy the exact callback URI from
   **Management → User Authentication → External identity provider (OIDC)**.

   ```bash
   export RAUTHY_HOST=rauthy.example.test
   export RAUTHY_TRUSTPOINT_CALLBACK=https://trustpoint.example.test/users/login/oidc/callback/
   ./docker/rauthy/generate_demo_tls.sh
   ```

   Trust `docker/rauthy/tls/ca.crt` in the browser. The overlay mounts it into
   Trustpoint for discovery, token exchange and signing-key requests. If an
   existing Keycloak container uses port 8443, stop that container or set
   `RAUTHY_HTTPS_PORT` to an available port before starting Rauthy.

2. Start the stack and check OIDC discovery:

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.rauthy-demo.yml up -d
   curl --cacert docker/rauthy/tls/ca.crt \
     "https://$RAUTHY_HOST:${RAUTHY_HTTPS_PORT:-8443}/auth/v1/.well-known/openid-configuration"
   ```

3. Read the generated client secret and the demo user's password:

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.rauthy-demo.yml exec -T rauthy \
     /app/rauthy bootstrap get --kind client --id trustpoint-web --field secret --format raw
   docker compose -f docker-compose.yml -f docker-compose.rauthy-demo.yml exec -T rauthy \
     /app/rauthy bootstrap get --kind user --id alice@example.test --field password --format raw
   ```

4. In Trustpoint's OIDC settings, set the issuer to
   `https://<rauthy-host>:<port>/auth/v1/` exactly as shown in discovery,
   including the trailing slash. Use client ID `trustpoint-web`, the generated
   client secret and scopes `openid email groups`. Enable SSO. To try role
   mapping, set the groups claim to `groups` and the mapping to
   `{"trustpoint-admins": "Admin"}`.

5. Link the local Trustpoint account on its **Details** page with the Rauthy
   subject `trustpointDemoAlice00001`. If switching from Keycloak, replace the
   old subject after saving the Rauthy issuer and client secret. Sign in with
   `alice@example.test` and the generated password.

To try provider-initiated logout, open the Rauthy admin UI at
`https://<rauthy-host>:<port>/auth/v1/admin`. Find the initial password for
`admin@localhost` in the Rauthy service logs. Set the client's back-channel
logout URL to the exact URI shown in Trustpoint. Rauthy must be able to reach
that URL and trust its HTTPS certificate.

To try directory-driven offboarding, add
`docker-compose.rauthy-lifecycle-demo.yml` to the Compose command. Save a
Rauthy API key with **Users → Read** permission to
`docker/rauthy/tls/private/rauthy_users_api_key`, generate a separate random
token in `docker/rauthy/tls/private/oidc_lifecycle_token`, and save the public CA
or self-signed certificate for Trustpoint to `docker/rauthy/tls/trustpoint_ca.crt`.
The mounted files must be readable by the connector process. Set
`TRUSTPOINT_LIFECYCLE_URL` to Trustpoint's complete HTTPS lifecycle URL
and `TRUSTPOINT_LIFECYCLE_HOST` to its hostname. The demo connector polls
Rauthy's Users API once a minute and sends the current account status and groups
to Trustpoint. Configure role mapping to use Rauthy's `groups` claim for this demo.

The Rauthy named volume keeps identities and client settings across restarts.
Keep `docker/rauthy/tls/demo.env` with that volume so Rauthy can decrypt its
data. For an existing Rauthy demo, change the client's redirect URI in Rauthy
if the Trustpoint callback moves. The bootstrap settings apply on first start.

Stop the demo with:

```bash
docker compose -f docker-compose.yml -f docker-compose.rauthy-demo.yml down
```

For an IdP with a publicly trusted certificate, configure the issuer and
client directly in Trustpoint. For an externally hosted IdP with a private CA,
mount its CA into the Trustpoint container and point `REQUESTS_CA_BUNDLE` at
that file:

```yaml
services:
  trustpoint:
    environment:
      REQUESTS_CA_BUNDLE: /run/secrets/idp_ca
    secrets:
      - idp_ca
secrets:
  idp_ca:
    file: /path/to/idp-ca.crt
```

Save that as a Compose override and start with
`docker compose -f docker-compose.yml -f <override>.yml up -d`. Merge the CA
into the usual bundle if the stack also calls other private HTTPS services.

## Management CAs

Certificates used by Trustpoint itself (user authentication client certificates and
TLS server certificates) are issued by CAs with the **Management CA** role. CAs with
the **Issuing CA** role remain reserved for endpoint certificates (domains, devices,
agents) and cannot be selected for user authentication.

Management CAs reuse all existing CA key-storage and enrollment options:

- create a self-signed management CA from a chosen key algorithm and unique name
- import a key and certificate, or generate the key in the configured crypto backend
- request the certificate through EST, CMP, or an external CSR
- configure an external CA in EST/CMP RA mode

Self-signed management CAs use the default `issuing_ca` certificate profile for
their extensions and validity, and their subject marks them as self-signed.

The CA role is selected when the CA is created and cannot be changed afterwards.
Start the add wizard under **PKI → Issuing CAs → Add** and choose either
**Issuing CA** or **Management CA** before selecting the creation method.

Under **Management → User Authentication → Certificate** an administrator selects
the management CA used for user authentication. The page shows the current CA and
its certificate status; only active management CAs with a certificate are available
for selection. Certificate authentication is enabled separately on the
**User Authentication** page.

External CAs used for user authentication must be able to sign locally through
Trustpoint (a credential and certificate are required); pure RA-mode configurations
can be stored as management CAs but are not used for local certificate signing.
