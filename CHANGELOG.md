# Changelog

## 1.0.4

Trustpoint 1.0.4 adds federated administrator sign-in, a read-only MCP server,
and preview Margo support. Read the PostgreSQL upgrade note before updating a
Compose deployment from 1.0.3.

### Changes since 1.0.3

- Added single sign-on for administrators through one external OpenID Connect provider,
  configured under **Management > User Authentication**. Accounts are linked by issuer
  and subject; ID tokens are validated against the provider's rotating signing keys,
  and local password login remains available as a fallback.
- Added administrator and provider-initiated revocation for OIDC browser sessions.
  Active SSO browsers recheck account and group access at the provider after 15 minutes.
- Federated sign-in outcomes, effective session roles, identity-link changes, and
  session revocations are now appended to the signed audit log.
- Administrators can be required to use single sign-on, with one configurable local
  emergency account retained for local password and client-certificate access.
  Deployments can enforce the same requirement with `TRUSTPOINT_SSO_REQUIRED_FOR_ADMINS`
  and `TRUSTPOINT_LOCAL_EMERGENCY_ACCOUNT`. Affected accounts cannot obtain human API
  bearer tokens, and their existing local sessions end on the next request.
- Added an optional Rauthy demo overlay (`docker-compose.rauthy-demo.yml`) with embedded
  SQLite, a preconfigured OIDC client and demo user, and a TLS helper.
- Added an optional OIDC lifecycle interface for external connectors to deactivate
  a linked account on disablement or removal and to revoke browser SSO grants when
  mapped roles change. Deactivation ends browser, password, certificate, REST and
  MCP access; the local emergency account is exempt. Administrators can re-enable
  the account from user management; re-enabling revokes surviving browser grants
  and MCP tokens and invalidates existing REST access and refresh tokens. An
  optional **Sync mapped role to account** setting persists connector-reported
  roles for stored REST and MCP permissions, deactivates users without a mapped
  role, and protects the last active administrator. Accepted observations are
  timestamped so a delayed update cannot overwrite a newer decision. The Rauthy
  demo includes a separate connector.
- Added an optional, native, read-only Model Context Protocol (MCP) server at `/mcp`,
  implemented as a thin Django adapter without new package dependencies.
- Added MCP configuration to **Management > Settings > MCP Server**. It is disabled by
  default, and only the existing Admin role can enable, disable, or configure it. An
  **MCP enabled** badge is shown in the header while the server is active.
- Added the `users.access_mcp` permission with per-category read-only tools for
  certificates, devices, domains, CAs, workflows, logs, notifications, and non-sensitive
  system information.
- Added interactive OAuth authorization-code authorization with PKCE, dynamic client
  registration for loopback clients, a browser consent page, and rotating refresh tokens
  (an old token is rejected if it is replayed), so users can connect clients such as
  OpenCode with their normal account.
- Added self-service revocation under **Profile > Account Security > MCP Access**, which
  invalidates the user's access and refresh tokens and any pending authorization codes.
- Extended `/api/token/` with form-encoded OAuth Client Credentials, HTTP Basic client
  authentication, resource indicators, resource-bound JWT audiences, and RFC 8414 /
  RFC 9728 discovery while preserving the existing JSON request and response format.
- Added MCP audit events for configuration changes, authentication denials,
  authorization and revocation, and tool calls, plus request-size, origin, and
  shared-cache rate limits.
- Added a role selector to service-account creation so an account can receive
  `users.access_mcp` without granting it to every service account.
- MCP token grants (authorization code, refresh, and client credentials) are now
  refused while the MCP server is disabled.
- Public MCP origins configured for an external reverse proxy are now also added
  to Django's host and CSRF allowlists.
- Added audit event forwarding to an external SIEM under **Management > Audit Log >
  Forwarding settings**. Pending audit entries are sent as a JSON array in sequence
  order with their chain hashes, the cursor advances only after an accepted batch, and
  failures are retried and shown on the settings page. Enabling forwards the existing
  audit history from its start, capped at 2000 events and 60 seconds per run. One
  destination, optional encrypted `Authorization` header, configurable interval and
  timeout; disabled by default. `docker-compose.siem-demo.yml` adds an OpenObserve
  receiver to the demo stack.
- Added Margo trust bundle discovery and publication, WFM and WFM Client
  certificate profiles, the MIAF security preset, and a preview Margo Compose
  deployment package.
- Added manual, out-of-band device onboarding and domain credential issuance,
  and extended credential downloads with additional formats and issuer chains.
- Added management REST endpoints for CAs, notifications, service accounts,
  and workflow instances.
- Added scheduled backups, retention and timeouts. Restoring an unverified raw
  dump now requires explicit confirmation.
- Improved CMP responses for AOKI devices, certificate validity checks against
  the issuing CA, and CRL scheduling and validation.
- Updated the container runtime to Python 3.15 and the bundled PostgreSQL server
  and client to major version 19.

### Upgrade notes

- For an application-only upgrade from 1.0.3, keep the existing PostgreSQL server,
  database volume, and original keys. Trustpoint applies pending Django migrations
  at startup. MCP remains disabled after upgrading.
- The bundled PostgreSQL image uses PostgreSQL 19. To switch an existing
  PostgreSQL 18 deployment to that image, migrate the database cluster before
  starting the new server. Follow the [Trustpoint upgrade guide](https://trustpoint.readthedocs.io/en/latest/features/management/upgrading.html).
- Existing sessions from development builds with OIDC require a fresh single sign-on.
- Development builds that already applied the earlier unreleased `mcp_api` migrations
  must drop the four `mcp_api_*` tables and their `django_migrations` rows
  (`app = 'mcp_api'`) before upgrading; the squashed initial migration creates them
  again.
- Review roles if MCP is enabled. Human users and service accounts need
  `users.access_mcp` and only the category permissions the client needs.
- Set `TRUSTPOINT_PUBLIC_ORIGIN`, `TRUSTPOINT_OAUTH_ISSUER`, and
  `TRUSTPOINT_MCP_RESOURCE_URL` when the public deployment origin differs from the
  derived TLS host/port configuration.
- MCP prompts, sampling, elicitation, SSE streaming, and stdio are not implemented.
  OAuth scopes are not used; permissions come from roles.

## 1.0.3 (2026-12-02)

Trustpoint 1.0.3 was the previous release. It keeps the existing database, keys,
and persistent state. Pending migrations apply at startup.

### Changes since 1.0.2

- Added tested PKCS#11 support for the Swissbit PU-50n iShield HSM and the
  Nitrokey HSM 2 (SmartCard-HSM), including host-attached and external proxy
  deployments.
- Added `pkcs11-proxy` compose overrides and setup documentation for hosts where
  USB passthrough is unavailable.
- Added setup-wizard discovery of the PKCS#11 token serial, so a token can be
  selected by label or slot before the serial is known.
- Fixed the completed-runtime backend check so a PKCS#11 crypto backend can use
  the software application-secret backend when HSM protection is not enforced.
- Fixed setup-wizard handling of PKCS#11 tokens without a serial: it now fails
  clearly instead of deferring the failure to startup.
- Added regression tests for the app-secret backend selection and probe serial
  persistence.
- Updated the PKCS#11 documentation with tested devices, deployment options, and
  limitations.

### Upgrade notes

- Back up the database, signing key, software or HSM KEK material, `.env`, and
  persistent volumes before upgrading. Apply migrations at startup.
- Existing PKCS#11 profiles and keys are unchanged. The token-serial discovery
  only affects new setup-wizard probes.
- The PKCS#11 fixes previously applied locally on 1.0.2 are included. If you
  applied those fixes as local code mounts, remove the mounts when upgrading to
  1.0.3.
- The 1.0.2 upgrade notes still apply.

## 1.0.2 (2026-12-02)

Trustpoint 1.0.2 updates 1.0.1 in place and keeps the existing database, keys,
and persistent state. Pending migrations apply at startup.

### Changes since 1.0.1

- OPC UA GDS Push now supports Application Credential Mappings, including
  per-group and per-type certificate profiles and independent deployment status.
- GDS Push certificate inventory, server certificate discovery/download, and
  mapped-certificate verification were added.
- GDS Push TrustList management now supports managed and authoritative modes,
  additional trust material, configurable entry and element limits, required
  CRLs, and post-deployment verification.
- GDS Push operations now use a per-device lock, queued or immediate execution,
  periodic reconciliation, retry handling, and CA-rollover TrustList deployment
  tracking.
- GDS Push can generate a new server key on renewal and can replace a server
  certificate after the new TrustList is verified.
- GDS Push certificate checks now use the central security policy for permitted
  security policies, key sizes, curves, and signature hashes, and GDS Push
  operations are recorded in the audit log.
- Service-account access tokens are bound to the credential that issued them.
  Disabling or rotating the credential immediately invalidates new and existing
  tokens that carry the binding. JWTs are also revoked after a password change.
- DRF throttle counters now use a shared file-based cache so limits are not
  multiplied by the Gunicorn worker count.
- Added the `GDS_PUSH_TASK_TIMEOUT_SECONDS` setting for long-running GDS Push
  background jobs.
- Added 1.0.2 migrations for GDS Push fields, service-account state, and audit-log
  operation types.
- Updated CI dependencies and removed internal GDS Push hardening/gap-analysis
  documents.
- Updated documentation for the 1.0.2 release and the expanded GDS Push feature
  set.

### Upgrade notes

- Back up the database, signing key, software or HSM KEK material, `.env`, and
  persistent volumes before upgrading. Apply migrations at startup.
- Review GDS Push device settings after upgrading. New TrustList modes default to
  managed; authoritative mode requires a removal preview before it can be enabled.
- Lower `GDS_PUSH_TASK_TIMEOUT_SECONDS` only when the worker and OPC UA timeouts
  also fit the shorter limit.
- The known limitations from 1.0.1 still apply, including AOKI as a proof of
  concept, incomplete SCEP polling operations, PKCS#11 ML-DSA being unavailable,
  and no automatic device trust distribution during CA rollover.

## 1.0.1 (2026-11-26)

Trustpoint 1.0.1 updates 1.0.0 in place and keeps the existing database, keys,
and persistent state. Pending migrations apply at startup.

### Changes since 1.0.0

- Audit events form a SHA-256 hash chain with optional signed checkpoints,
  integrity verification, and evidence exports. Traceability Credentials manage
  the signing identity, including rotation.
- CAs now have a role: Management CAs issue user-authentication and TLS server
  certificates, while Issuing CAs are reserved for endpoint certificates.
  Auto-generated PKI is replaced by named self-signed CAs.
- CMP adds key update (KUR/KUP) and CA certificate retrieval (`genm`/`genp`),
  with authenticated upstream responses. EST adds `csrattrs`, full discovery,
  and TLS channel binding. SCEP and AOKI enrollment fixes are included.
- Notifications add alerts for credential expiry, backend availability, account
  lockouts, workflow failures/overdue approvals, and backup failures.
- SFTP backups pin a verified server host key, and backup downloads stream.

### Security

- Security hardening covers permission checks, login lockout and OTP for API
  tokens, GDS key handling, enrollment validation, and concurrency.

### Upgrade notes

- Back up the database and preserve the 1.0.0 signing key, KEK/HSM material,
  `.env`, and volumes before upgrading.
- `pki.0003_tp_v1_0_1` aborts if saved certificate-profile labels are missing or
  ambiguous. `onboarding.0003_tp_v1_0_1` needs the application-secret keys to
  encrypt existing CMP/EST/REST secrets.
- Existing SFTP backup settings need a verified server host key.
- `DATABASE_PASSWORD` is now required, and unset `TP_SECURITY_MODE` keeps the
  stored preset.
- Prometheus metrics require `TRUSTPOINT_PROMETHEUS_METRICS_TOKEN`. The bundled
  database image is PostgreSQL 18.7.
- The default failed-login lockout is now 5 attempts.

### Known limitations

- Audit signing does not make the database write-once; retain checkpoints and
  signatures outside Trustpoint for real tamper evidence.
- The 1.0.0 limitations remain (AOKI proof of concept, incomplete SCEP polling
  operations, PKCS#11 ML-DSA, and CA rollover distribution).

## 1.0.0 (2026-10-30)

Trustpoint 1.0.0 is the first stable release of the platform.

### Initial installation

Trustpoint 1.0.0 is the first stable version and the baseline for compatibility.
Start with a fresh database and installation-specific secrets. Preserve the
resulting database, device identities, CA trust, keys, and runtime state for
subsequent updates and recovery.

Use the Linux Docker Compose deployment and complete the setup wizard. Automatic
setup and demo data are intended for disposable testing/demo environments; demo
data is optional and must not be injected into an instance holding real data.

### Capabilities

- EST, CMP, SCEP, and Trustpoint-specific REST enrollment paths, with authentication
  and certificate-profile choices determined by device/domain/security policy.
- Local managed CAs, upstream EST/CMP CA requests, and remote EST/CMP RA forwarding.
- Certificate inventory, revocation/CRL management, and local-CA rollover workflows
  using imported material or generated keys with EST/CMP certificate acquisition.
- Software and PKCS#11 cryptographic backends; application-secret envelope encryption
  using a database-held wrapped DEK and a separately retained software/HSM KEK.
- SMTP and SFTP credentials encrypted at rest, with replacement-only secret fields
  and explicit controls for clearing stored credentials.
- Device/agent management, OPC UA GDS Push, workflow approvals, webhooks, mail,
  notifications, and operational logging/metrics.

Protocol and backend availability depends on the configured security policy,
profiles, and provider mechanisms. The capability guide documents these
requirements and limitations.

### Recovery and compatible updates

Before an update, create and download a current database backup and its matching
manifest. Preserve the Django signing key, software KEK (where used), `.env`, and
bootstrap/media/HSM volumes. PKCS#11 recovery also requires the original HSM KEK,
token objects, provider configuration, and authentication credentials. SoftHSM
token/configuration volumes and original PIN files must stay together.

A database dump does not contain the external KEK or hardware-HSM state. The
manifest's SHA-256 digest checks consistency with the payload; it does not make
an untrusted backup authentic or encrypt the dump. Missing original encryption
material may permanently prevent recovery. Software KEK/DEK rotation is not
implemented and must not be attempted as part of an ordinary rebuild.

Only update between releases whose notes explicitly support the installed schema
and key format. Keep the same Compose project and persistent state. Same-image
container recreation is not evidence of cross-version database compatibility.
Do not use `docker compose down -v`, volume pruning, or token reinitialization for
routine updates.

### Known limitations

- AOKI remains a proof of concept.
- SCEP does not implement `GetNextCACert`, `GetCert`, `GetCRL`, `CertPoll`, or
  asynchronous `PENDING` responses. SCEP is not currently connected to workflow
  approval/polling processing.
- ML-DSA key generation/signing is available through the software backend;
  PKCS#11 ML-DSA key generation/signing is not implemented.
- Local-CA rollover does not automatically distribute replacement trust to every
  device. Remote-CA rollover is not available.
