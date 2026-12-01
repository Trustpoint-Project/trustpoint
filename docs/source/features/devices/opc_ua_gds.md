(opc-ua-gds)=
# OPC UA GDS

Trustpoint supports OPC UA Global Discovery Server (GDS) Push for managing
certificates and trustlists on OPC UA servers. Trustpoint connects to the server
and performs certificate management operations through its OPC UA interface.

Register these servers as **OPC UA GDS Push** devices in the **Devices** section.

## Requirements

Before configuring a device, prepare:

- An OPC UA server that supports GDS Push certificate and trustlist management.
- A network connection from Trustpoint to the server's IP address and OPC UA port.
- A Trustpoint domain with an issuing CA and suitable certificate profiles.
- A truststore for verifying the OPC UA server.
- The server's security administration credentials, if username and password
  authentication is used.

For certificate-based authentication, the server must trust Trustpoint's client
certificate and grant it the permissions required for certificate management.
Trustpoint negotiates the strongest `SignAndEncrypt` security policy the server
advertises (AES policies first, then `Basic256Sha256`).

## Register and Configure a Server

1. Create an **OPC UA GDS Push** device.
2. Enter its name and a full **OPC Server URL** such as
   `opc.tcp://192.168.1.10:4840` or `opc.tcp://public.example:4840/plant/edge`.
   The standard port is `4840`. The URL is the only connection address used for
   GDS Push and preserves DNS names, paths, and NAT, Docker or reverse-proxy
   setups.
3. Assign the device to the domain used for certificate issuance.
4. If required by the server, enter an OPC UA username and password with the
   **SecurityAdmin** role. Leave both fields blank to use certificate-based
   authentication.
5. Configure the domain to use the **OPC UA Domain Credential** profile and issue
   the device's domain credential.
6. Associate a truststore with the device to verify the OPC UA server. If the
   server certificate is not trusted yet, run **Discover Server** and download
   the discovered certificate, then import it as an OPC UA GDS Push truststore.

Use the device's certificate lifecycle management and help pages to access the
available GDS Push operations.

## Certificate and Trustlist Management

Trustpoint provides operations to:

- Discover the server's endpoints and certificate management capabilities.
- Update the server's trustlist with certificates and certificate revocation
  lists (CRLs).
- Request a certificate signing request from the server, issue a replacement
  server certificate, and push it to the server.

Trustpoint reads the server's current trustlist before every update. The root CA
is installed as the trust anchor; issuing and intermediate CAs are installed as
issuers. The server's rejected certificates are read and logged; they are not
trusted automatically. A certificate renewal applies the trustlist first.

The GDS Push help page offers **Queue Update** and **Run Now** for trustlist
changes and certificate inventory refreshes. The server certificate
confirmation page offers the same choice. Queue Update runs through the
background worker; Run Now waits for the result and reports the elapsed time.
The **Last Operation** section shows the latest result and duration after a
queued operation completes.

Two TrustList management modes are available per device:

- **Managed (default)** preserves entries Trustpoint does not own, adds or
  updates Trustpoint-managed CA material and CRLs, and removes only previously
  deployed managed entries that are no longer required. Pre-existing entries are
  not claimed automatically, so ownership must be adopted explicitly by
  deploying them through Trustpoint or by using authoritative mode.
- **Authoritative** makes Trustpoint the sole authority for the targeted
  application groups. It replaces the lists with the domain CA material, CRLs
  and any configured **Additional trust material**. Enabling it requires a
  preview of the entries that will be removed; entries outside the desired state
  are deleted.

The desired list includes certificates from the optional **Additional trust
material** truststore in both modes. After deployment Trustpoint reconnects,
verifies the resulting lists and only then records the per-group managed-state
snapshot. Untargeted certificate groups (HTTPS, UserToken) are never modified
unless an Application Credential mapping explicitly targets them.

### CA Rollover

During an active Issuing CA rollover, the desired TrustList contains the complete
old and new CA chains and CRLs. Trustpoint records a per-device deployment only
after both TrustLists have been verified on the device. Server certificate
replacement is deferred until that confirmation exists, and the replacement
certificate is then issued by the new Issuing CA. Rollover completion is blocked
until every GDS Push device in the old CA's domains has received both TrustLists
and has replaced its server certificate with one issued by the new CA.

This gate covers the GDS Push management connection only. It does not prove that
SCADA clients, engineering tools or other communication peers already trust the
new issuer. Before retiring the old CA, confirm the external peers' trust
readiness and keep both chains and CRLs available for the review period.

Before signing the server's CSR, Trustpoint verifies that it keeps the current
Common Name, ApplicationUri and DNS/IP SANs, rejects any additional SAN the
current certificate did not contain, and checks that a requested key rollover
actually produced a new key. A server that changes these values is rejected with
an explanatory error. If the server cannot generate a key, or ignores a requested
rollover, Trustpoint generates one and uploads it in a format the server
advertises (PFX, PEM or PKCS#8). It does not replace a key protected by a secure
element, and a transient `BadInvalidState` does not trigger key import. After
`ApplyChanges`, Trustpoint reconnects and verifies the expected new certificate
before replacing the pinned truststore entry. An applied but unverified change is
reported as unverified and does not complete a rollover gate.

For devices with fixed trustlist capacity, configure **Maximum entries** and
**Maximum element size** in the renewal settings. Limits count unique
certificates and CRLs; `0` disables a limit. The server's advertised
`MaxTrustListSize` is also enforced. For example, some S7-1500 firmware documents
a limit of 62 entries and 4,096 bytes per element; verify the values for your
device.

**Require CRLs in pushed trustlists** is enabled by default. Disable it only for
devices whose CA chain legitimately has no CRL; otherwise strict revocation
checks can reject later certificate updates.

Issued certificate key sizes, RSA minima, permitted ECC curves and blocked
signature hashes come from the central **Security Configuration**
(`SecurityConfig`). Trustpoint validates the server CSR and the issued
certificate against that policy before deployment. Do not duplicate those
settings per device; a stricter device validation policy must be aligned out of
band because it is not readable over OPC UA.

**OPC UA security policies** are selected from the
`SecurityConfig.permitted_opc_ua_security_policies` allow-list. Trustpoint reads
the server's SignAndEncrypt endpoints and picks the strongest permitted policy.
It never falls back to a disabled or legacy policy. `Basic256` and
`Basic128Rsa15` must be enabled explicitly and are marked as legacy. If no
permitted policy is compatible with the server's endpoints and the configured
RSA/ECC rules, the operation fails with the advertised and permitted lists.
The Python OPC UA client library does not implement the ECC SecurityPolicies, so
ECC-only endpoints are reported as incompatible rather than selected.

**Server certificate validation** defaults to pinning the certificate at
truststore order 0. Select **CA chain validation** when the server certificate
rotates: Trustpoint then reads the current certificate from the server's
discovery endpoint and accepts it only when it chains to a CA in the associated
truststore. Pinning fails closed on any change; CA validation still rejects
certificates that are expired, untrusted, issued for another ApplicationUri or
advertised endpoint host, or that do not preserve the identity of a previous
leaf stored in the truststore. Without a previous leaf, the certificate must
also contain the configured endpoint host; store the current leaf in the
truststore to authorize a planned identity or NAT hostname change.

Generate CRLs for the CAs included in the trustlist before performing a trustlist
update. Trustpoint requires CRLs for GDS Push trustlist operations, verifies each
CRL signature, rejects future-dated, expired, delta and indirect CRLs, and keeps
CRLs from two rollover CAs with the same subject DN separate by Authority Key
Identifier. A newer CRL is never replaced by an older CRL number.

## Certificate Inventory

**Refresh Certificate Inventory** reads the current certificate groups,
certificate type slots, subjects, expiry dates and SHA-256 fingerprints from the
device, together with trust-list entry counts and the server's rejected-
certificate list. The snapshot is stored on the device and shown on the help
page. Use it to confirm what the device actually holds rather than relying on the
last successful deployment.

## Application Credential Mappings

A device can manage more than one Application Credential. Open
**Application Credential Mappings** from the GDS Push help page, discover the
server's certificate groups, then map each existing Application Credential to
one certificate group and certificate type. Unmapped groups and certificates are
left untouched, so upgrading an existing installation does not enable management
of previously unmanaged groups.

The mapping page supports:

- all advertised certificate groups and types, including HTTPS, TLS server,
  TLS client, user certificates and vendor-specific types;
- one certificate per group/type slot; a second mapping to the same slot is
  rejected;
- the OPC UA management certificate slot remains owned by the normal GDS Push
  server-certificate workflow and is not available for mapping;
- a credential-specific certificate profile override;
- a group-specific default profile;
- selecting an existing Application Credential; Common Name uniqueness stays
  enforced when credentials are issued, not when an existing credential is
  mapped;
- cloning an existing profile into the standard certificate profile editor.

Profile resolution is: credential override, then group override, then the
default for the OPC UA certificate type, then the credential's own profile. Only
profiles enabled for the device domain are selectable. The selected profile must
also be compatible with the certificate type (for example a TLS-server type
requires `server_auth`), and its key/signature policy is still checked by
`SecurityConfig`.

Default type-to-profile mappings:

| OPC UA certificate type | Default profile |
|---|---|
| Application, RSA, ECC application types | `opc_ua` |
| HTTPS server, TLS server | `tls_server` |
| TLS client | `tls_client` |
| User certificate | `user_client` |
| Vendor-specific type | credential profile or explicit override |

Mapped credentials are evaluated and verified independently. Deployment status
is stored per mapping, and the mapping advances to the latest Application
Credential created by a mapped renewal. Revoked or expired mapped credentials
are not renewed. The client certificate slot is verified through
`GetCertificates`; when **HTTPS Endpoint URL** is configured, an activated HTTPS
server certificate is also compared with the certificate presented by that
endpoint. If `GetCertificates` is unavailable, a recent mapped deployment is not
reissued again until the configured renewal interval has passed and the result
is reported as unverified. HTTPS and TLS mappings do not apply OPC UA
ApplicationUri/SAN continuity rules. TrustList verification uses non-application
groups and a fresh connection after activation; ownership is recorded per mapped
certificate group only after verification.

Use **Update mapped credentials** to run the mapped slots immediately, or leave
periodic reconciliation enabled to renew them with the device's threshold.

## Advanced Certificate Manager operations

- A server truststore can pin more than one server leaf. During validation the
  endpoint certificate is matched against that pinned set, allowing several
  active certificate slots to be renewed without replacing the local trust pin
  with a single unrelated leaf.
- `CreateSelfSignedCertificate` is available for an empty certificate slot. It
  is an explicit operation and is not used for ordinary CA-managed renewal.
- Managed applications under `Resources/ManagedApplications` can be discovered
  with their application URI, enabled state and certificate groups/types.
- Configuration files can be read and updated through the standard
  `ConfigurationFile` Open/Read/Write/CloseAndUpdate/ConfirmUpdate sequence.
- Certificate inventory reports the server clock and time skew; Trustpoint never
  changes the PLC clock.

## Permissions

Every push, inventory refresh and renewal-settings action requires the
`users.manage_gds_push` permission in addition to the action's own permission
(`manage_devices` for trust lists and settings, `issue_certificates` for server
certificates). Grant it only to roles that should be able to change the device's
certificates. The built-in Device Operator and PKI Admin roles include it.

## Periodic Reconciliation

Periodic reconciliation can be enabled for a device. Configure the interval in
hours; the minimum interval is one hour. Scheduled operations require a running
Trustpoint task worker. The interval controls how often the task reconciles
state; it does not force a certificate renewal.

Each cycle evaluates the two sides independently:

- **Certificate groups** are checked slot by slot against the device's actual
  inventory. Only installed slots whose certificate expires within the
  configured **Certificate renewal threshold (days)** (default 30) are
  considered; a healthy slot and an empty slot in the same group are left alone.
  Trustpoint renews every due managed slot in the group in one run. The pinned
  truststore keeps one pin per renewed leaf, and the endpoint certificate is
  matched against that pinned set.
  Servers without the optional `GetCertificates` method use the authenticated
  endpoint certificate when there is a single application group; otherwise the
  slot state is reported as unknown and automatic renewal is not inferred.
- **Trust lists** are compared with the desired contents. Unchanged lists are
  skipped and no `ApplyChanges` is sent. Changes to CA certificates, CRLs or
  managed trust relationships trigger a synchronisation.

Trustpoint-managed CA certificates and CRLs that are no longer in the desired
list are pruned; entries not managed by Trustpoint are preserved. If a
certificate must be renewed, the trust list is brought up to date first so the
issuer certificates and CRLs are present before activation.

The periodic run is also the fallback for missed events, offline devices and
configuration drift. To renew a certificate immediately, use **Update Server
Certificate**; that action remains an explicit forced renewal independent of the
expiry threshold. Device operations are serialised by a database-backed
per-device lock with an owner token, so multiple task workers do not push to
the same device concurrently and a late worker cannot release a newer lock.

By default the server's existing private key is reused for each renewal. Enable
**Generate a new server private key on renewal** to roll the key; this is
required only when the old key must be replaced, and may not be possible on
servers with secure elements or non-exportable keys.

Domain credential renewal is configured separately. When enabled, Trustpoint
replaces the domain credential and revokes its predecessor at the configured
interval.

## Troubleshooting

If an operation fails, check that the server is reachable at the configured IP
address and port, supports the requested GDS Push operation, and grants the
configured identity the required permissions. Verify the associated truststore
and the availability of CRLs for trustlist updates.

See [Onboarding Mechanisms](onboarding.md) for other device enrollment options
and [Domains](../pki/domains.md) for domain configuration.

## Local open62541 Demo

`docker-compose.demo.yml` includes an opt-in open62541 `ci_server` built with
the GDS receiver driver. It is not started by the normal demo command because
the image is built from source. Run these commands from the Trustpoint
repository root. Start Trustpoint first so the shared network exists, then start
the demo:

```sh
docker compose -p trustpoint-demo -f docker-compose.demo.yml --profile open62541 up -d --build open62541
```

The first build compiles open62541 and takes several minutes. The server listens
on `opc.tcp://127.0.0.1:4840` from the host and `opc.tcp://open62541:4840` from
the Trustpoint container. On first start it generates a self-signed RSA server
certificate in the `open62541_pki` volume with `DNS:open62541`,
`DNS:localhost`, `IP:127.0.0.1` and the `urn:open62541.unconfigured.application`
URI SAN.

1. Create an **OPC UA GDS Push** device with:
   - OPC Server URL: `opc.tcp://open62541:4840` (or
     `opc.tcp://127.0.0.1:4840` when Trustpoint runs on the host)
   - OPC User: `peter`
   - OPC Password: `peter123`
2. Run **Discover Server** and import the discovered certificate as the device's
   OPC UA GDS Push truststore.
3. Export the domain root CA in DER format to `docker/open62541/trust/`. This
   lets the demo server trust the domain credential that Trustpoint presents.
   The directory is bind-mounted read-only at `/trust` inside the container, so
   copying the file on the host is enough.

4. Restart the demo server and issue the device's **OPC UA Domain Credential**
   using the OPC UA Domain Credential profile:

```sh
docker compose -p trustpoint-demo -f docker-compose.demo.yml --profile open62541 restart open62541
docker compose -p trustpoint-demo -f docker-compose.demo.yml --profile open62541 logs --tail=20 open62541
```

The logs should contain `[open62541] Loading 1 trust anchor(s) from /trust`.

Then use the GDS Push operations on the device. The demo server accepts the
username and password above as SecurityAdmin. The trustlist and any pushed
server certificate are kept in memory: restarting the container returns it to
the generated server certificate and the anchors in `docker/open62541/trust/`.
The certificate is only regenerated when the `open62541_pki` volume is removed.

If you use another host name or IP, set `OPEN62541_SUBJECT_ALT_NAME` before the
first start, keeping exactly one `URI:` entry, for example
`URI:urn:open62541.unconfigured.application,DNS:open62541,DNS:demo.example,IP:10.0.0.5`.
Remove the `open62541_pki` volume to regenerate the certificate after changing
it. Set `OPEN62541_PORT` to change the host port.

The demo uses a fixed username and password and a self-signed certificate. Do
not expose it outside an isolated development or demo network.

## Conformance Testing

The `GDS Push / open62541 conformance` GitHub workflow builds open62541 with
its GDS receiver driver and runs Trustpoint against the real stack. It exercises
security-policy negotiation, a SignAndEncrypt secure channel, TrustList
read/write/apply, post-deployment verification and idempotent reconciliation.
The harness is `tests/scripts/gds_push_open62541_conformance.py` and can be run
locally by setting `OPEN62541_CI_SERVER` to a built `ci_server` binary.
