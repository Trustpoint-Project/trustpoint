# OPC UA GDS Push — Gap Analysis and Implementation Backlog

**Status:** working document, basis for implementation
**Date:** 2026-11-26
**Standard:** OPC UA Part 12, v1.05.07
**Implementation baseline:** `trustpoint/request/gds_push/gds_push_service.py`, `trustpoint/devices/tasks.py`, `trustpoint/devices/models.py`, `trustpoint/devices/views/gds_push.py`, `trustpoint/pki/default_certificate_profiles/opc_ua*.json`

> The map in §7 uses function and class names because line numbers drift as the code changes.

## 1. Scope and positioning

The linked standard section (Part 12 §6) defines the **Global Discovery Server**:
application directory, registration methods and discovery. Certificate
distribution via PushManagement is defined in **§7.4, §7.7 and §7.10**, with
trust lists in **§7.8** and certificate requirements in **Part 6 §6.2.2**.

Trustpoint currently implements only the **CertificateManager client** half of
PushManagement. It has no OPC UA server and therefore cannot act as a GDS.

Two deployment interpretations are possible, and the answer changes the backlog:

- **A. Trustpoint replaces the GDS** (direct CertificateManager → server push).
  §6 registration/discovery is out of scope; §7.7/§7.10 conformance is the goal.
- **B. Trustpoint integrates with an existing GDS.** Then §6 registration,
  `ApplicationId` persistence, directory browsing and GDS-side discovery are
  required as well.

The backlog below marks §6 items as **conditional** on decision B.

### Legend

| Status | Meaning |
|---|---|
| Implemented | Meets the requirement for the supported happy path |
| Partial | Works in some paths or for some servers, not consistently |
| Missing | Not implemented |
| Non-conformant | Violates an explicit `shall` in the standard |
| N/A | Server-side or otherwise not applicable to a CertificateManager |

Priority and completion:

| Priority | Meaning |
|---|---|
| P0 | Correctness, security or explicit non-conformance; fix first |
| P1 | Required workflow or interoperability gap; blocks real servers |
| P2 | Important capability or robustness gap |
| P3 | Optional, hardening or low-risk improvement |
| — | Already implemented; no action |

`Done` is `[ ]` while open and `[x]` when implemented or verified. Update it as work lands.

## 2. Summary

Trustpoint correctly implements the core single-certificate sequence:

```
CreateSigningRequest -> sign CSR -> UpdateCertificate -> ApplyChanges (if required)
```

and the trust-list write sequence:

```
Open(Write|EraseExisting) -> Write chunks -> CloseAndUpdate -> ApplyChanges (if required)
```

It works with servers that:

- accept `Basic256Sha256` + `SignAndEncrypt`,
- generate their own private key without a nonce,
- expose a single application certificate group with `ApplicationCertificateType`,
- already trust Trustpoint's issuing CA.

Baseline findings by priority: **P0 = 6 (all done)**, **P1 = 15**, **P2 = 25**, **P3 = 9**, **already implemented/N/A = 7** — 53 of 62 baseline items were done before the 2026-11-28 hardening review. That review reopened four completed items (WF-01, WF-02, METH-09, OPS-07) and added HARD-01…10 and OPS-09…20. After the corrections in §10 the reopened implementation items are closed except WF-02, whose per-slot detection and multi-pin support are done but periodic reconciliation still renews only one due slot per group per run; the remaining open items are the documented product decisions, hardware/real-stack verification and the residual recovery limits listed in §10.

The main remaining gaps are:

1. conditional §6 GDS directory/discovery and `ManagedApplications` features,
2. no warning for hardware-configuration vs runtime-managed certificate conflicts (WF-12),
3. optional `CreateSelfSignedCertificate` and Create Endpoint workflows
   (WF-05/WF-07),
4. durable recovery after a lost response/worker crash at activation and the
   remaining fleet/maintenance-window operations (OPS-09, OPS-11…18),
5. real-device and independent-stack certificate-renewal evidence (OPS-03).

## 3. Findings

### 3.1 §6 — GDS role, registration and discovery

| ID | Priority | Requirement | Status | Evidence / current behavior | Required change | Done |
|---|---|---|---|---|---|---|
| GDS-01 | P2 | GDS is an OPC UA server exposing `Directory`, registration and discovery (§6.1–§6.5) | Missing | No OPC UA server exists in Trustpoint; `gds_push_service.py` only creates `asyncua.Client` instances. | Conditional on decision B. Either document "Trustpoint is a CertificateManager, not a GDS", or implement a §6 server (large, separate project). | [ ] |
| GDS-02 | P2 | Application registration: `FindApplications`, `RegisterApplication`, `UpdateApplication`, `UnregisterApplication`, `GetApplication` (§6.4, §6.5.4–6.5.9); `ApplicationAdmin` grants (v1.05.07, §7.2) | Missing | No calls to these methods anywhere. No `ApplicationId` is persisted and no per-user application grants exist. | Conditional on decision B. Add a GDS client service, persist `ApplicationId` per device/application, and map `ApplicationAdmin` to a configured subset of applications. | [ ] |
| GDS-03 | P2 | Persist `ApplicationRecordDataType`: `ApplicationUri`, `ProductUri`, `DiscoveryUrls`, `ServerCapabilities`, `ApplicationNames` (§6.5.5) | Missing | `OpcUaGdsPushConfig` has only IP, port, OPC user/password, truststore and renewal settings (`devices/models.py` `OpcUaGdsPushConfig`). | Conditional on decision B. Add fields; use discovery to populate them. | [ ] |
| GDS-04 | P3 | Browse `Directory/CertificateGroups` and persist selected `CertificateGroupIds` (§6.4) | Missing | Trustpoint browses the server's own `ServerConfiguration/CertificateGroups` directly (`gds_push_service.py` `_discover_certificate_groups`). | Conditional on decision B. Otherwise keep direct browsing (current behavior is valid for interpretation A). | [ ] |
| GDS-05 | — | Minimise connection time; disconnect after each sequence (§6.3) | Implemented | New client/session per operation in `devices/tasks.py`. | Keep. | [x] |
| GDS-06 | P2 | Credentials must have the server's `SecurityAdmin` role (§6.2, §7.2) | Implemented | The role cannot be read over OPC UA, but failures are classified: `BadUserAccessDenied` names the SecurityAdmin/certificate-management role, and identity-token, signature, security-policy and certificate-URI/use status codes get specific hints. | Done for error classification; the role itself still must be granted out of band. | [x] |
| GDS-07 | P2 | LDS/GDS discovery and autopopulation: `FindServersOnNetwork`/`FindServers` scan, admin approval, GDS self-registration with an LDS, mDNS (§4, §6.1, Annex C) | Missing | Devices are added manually by IP and port. No LDS scan, `FindServers`, or approval staging. The .NET GDS sample implements a scan → stage → `DiscoveryAdmin` approval → `RegisterApplication` flow. | Conditional on interpretation A/B. Add a scan-and-stage flow only if automatic discovery is in scope; never auto-register without an approval gate. | [ ] |

### 3.2 §7.4 / §7.7 — PushManagement workflows

| ID | Priority | Requirement | Status | Evidence / current behavior | Required change | Done |
|---|---|---|---|---|---|---|
| WF-01 | P1 | Update the TrustList before updating a certificate (§7.4, §7.7.2) | Implemented | The combined manual and periodic workflows stage the TrustList first and stop before the certificate if any targeted trust-list write fails. The lower-level `update_server_certificate` method is not used by the UI/task paths and now performs a read-only preflight: it refuses to replace the certificate unless every targeted TrustList already contains the required issuer/CRL material. .NET issue #2552 confirms that strict revocation checking needs the CRL in the trust list before `UpdateCertificate`. | Done for both the combined product path and the standalone method. | [x] |
| WF-02 | P2 | For each CertificateType, determine whether an update is required (§7.7.2) | Partial | Discovery models every installed slot. Manual certificate updates process all installed slots; periodic reconciliation renews one due slot per group per run. Pinned validation supports multiple server leaves and preserves unrelated healthy pins. | Extend periodic reconciliation to process every due slot in one run; manual multi-slot selection is covered by the slot helper. | [ ] |
| WF-03 | P0 | Only `ApplicationCertificateType` groups are considered (§7.7.2); use `CertificateTypes`/`Purpose` (§7.8.3.1) | Implemented | `_discover_certificate_groups` reads `Purpose`/`CertificateTypes`, skips HTTPS/UserToken/unknown non-application groups, and selects a permitted type. Name fallback only when both properties are unavailable. | Done; covered by discovery tests. | [x] |
| WF-04 | P1 | `ApplyChanges` completes the workflow; handle forced renegotiation (§7.7.2, §7.10.9) | Implemented | New `update_trustlist_and_certificate` stages the trust list and certificate in one session, applies once after all groups succeed, updates the local truststore, and verifies the reconnect. The periodic and manual certificate-renewal tasks use it. | Done; combined-workflow and task tests added. Standalone methods remain for targeted operations. | [x] |
| WF-05 | P3 | Use `CreateSelfSignedCertificate` when no usable certificate exists (§7.7.4) | Implemented | `GdsPushService.create_self_signed_certificate()` calls the standard method with group/type, subject, DNS/IP SANs, lifetime and key size, then applies changes. | Unit test covers method invocation and activation. | [x] |
| WF-06 | P2 | CertificateManager generates the private key when the server cannot (§7.7.4) | Implemented | On `Bad_NotSupported`/`Bad_InvalidState` from `CreateSigningRequest`, Trustpoint generates an RSA or supported EC key, builds a CSR from the current subject/SANs, signs it, and uploads the key. If a server ignores a requested rollover, a new key is generated and uploaded. | Done; tests cover missing key generation and ignored rollover. | [x] |
| WF-07 | P3 | Create Endpoint / Update Configuration workflows (§7.7.5/§7.7.6) | Implemented for configuration file transfer | `read_configuration_file()` and `update_configuration_file()` implement Open/Read/Write/CloseAndUpdate with byte-string clamping. `ConfirmUpdate` is deliberately deferred until after caller-controlled reconnect via `confirm_configuration_update()`. | Service methods added; real-server endpoint creation remains device-specific. | [x] |
| WF-08 | P2 | CertificateManager needs a `DiscoveryUrl`; NAT/hostnames supported (§7.7.2) | Implemented | `opc_server_url` is an optional full endpoint URL (including resource path) that overrides IP/port; discovery returns advertised endpoint URLs unchanged. node-opcua's Erlangen IOP findings drove the separation of connection address and advertised URL. | Done; service/model/form tests added. | [x] |
| WF-09 | P0 | Workflow consistency | Implemented | `update_trustlist` and `update_server_certificate` now require every targeted group to succeed; partial updates return `False` with a per-group message and do not replace the local truststore. | Done; partial-success tests added. | [x] |
| WF-10 | P1 | `ApplyChanges` completion and session teardown (§7.10.9, §7.7.2) | Implemented | `BadServerHalted` is treated as an activation acknowledgement. After a certificate update Trustpoint reconnects with the exact expected new leaf before replacing the pinned truststore entry; the expected fingerprint, not merely "any reachable endpoint", is verified. TrustList read-back is separate. A reconnect/verification failure does not persist the new pin, advance managed ownership, or complete a rollover gate. | Done; hardening tests cover expected-certificate verification failure and uncommitted ownership. Remaining: crash after remote activation but before the local truststore commit (OPS-09). | [x] |
| WF-11 | P1 | A timeout during `ApplyChanges` must not re-issue a certificate or apply twice | Implemented | The service records when `ApplyChanges` was sent; the retry wrapper stops retrying the whole workflow once that flag is set. Failures before the apply can still be retried, so a lost response cannot silently create a second certificate. | Done; task test covers an apply-time timeout with no retry. | [x] |
| WF-12 | P2 | Hardware-configuration downloads can conflict with runtime-managed GDS certificates (STEP 7 V21) | Partial | The inventory shows the device's actual certificate slots, but Trustpoint does not compare them with an expected hardware configuration or warn about the conflict. It never restarts or memory-resets equipment. | Add a conflict warning based on the inventory snapshot; document the STEP 7 recovery procedure and keep it manual. | [ ] |

### 3.3 §7.10 — method-level conformance

| ID | Priority | Requirement | Status | Evidence / current behavior | Required change | Done |
|---|---|---|---|---|---|---|
| METH-01 | P0 | `CreateSigningRequest`: Nonce shall be at least 32 bytes when `RegeneratePrivateKey=TRUE` (§7.10.10) | Implemented | Passes `os.urandom(32)` when rollover is requested; unit test asserts the nonce and the test server rejects a missing/short nonce. | Done. | [x] |
| METH-02 | P0 | `CertificateTypeId` must be one permitted by the group's `CertificateTypes` (§7.10.5, §7.8.3.1) | Implemented | `_select_application_certificate_type` reads `CertificateTypes`, filters RSA/ECC types by `SecurityConfig`, prefers RSA, then named ECC curves, and retains the currently assigned type when it is still permitted. Groups with no permitted application type are skipped. | Done; discovery and SecurityConfig policy tests added. | [x] |
| METH-03 | — | `UpdateCertificate` arguments: group, type, DER cert, issuer list, key format/key (§7.10.5) | Implemented | Correct for the server-generated-key case (`_update_single_certificate`). `IssuerCertificates` is redundant for application certificates per the standard and is ignored by the server. | Keep; extend for METH-04. | [x] |
| METH-04 | P2 | Upload an externally generated private key (PKCS#8/PKCS#12) (§7.7.4, §7.10.5) | Implemented | Generated keys are uploaded only when the server advertises a supported format: PFX (PKCS#12), PEM (PKCS#8), or PKCS8 DER (base64). RSA key size and ECC curve are selected from `SecurityConfig`; Curve25519/448 is rejected. A server with `HasSecureElement=true` is never sent an external key, and `BadInvalidState` is treated as transient rather than an unsupported-key signal. | Done; hardening tests cover secure-element and transient-state fallback denial. | [x] |
| METH-05 | — | TrustList write sequence: `Open(Write\|EraseExisting)`, `Write`, `CloseAndUpdate`, `ApplyChanges` (§7.7.3, §7.8.2.2) | Implemented | Correct modes and order (`_write_trustlist`). | Keep. Verify the expected `CloseAndUpdate` status codes against Mantis 9851 (possible incorrect status code in the specification/stack). node-opcua's Part 12 fixes (#1776/#1779) cover `AddCertificate`/`RemoveCertificate` status codes, chain completeness and CRL cleanup; relevant if those methods are added. | [x] |
| METH-06 | P3 | Write block size must not exceed `MaxByteStringLength` (§7.7.3) | Implemented | `_read_server_capabilities` reads `MaxByteStringLength`; `_effective_chunk_size` clamps both the write block and the TrustList read block to it (0 = no limit, 1024 default for writes, 8192 for reads). | Done; clamping tests cover writes; read uses the same clamp. | [x] |
| METH-07 | P1 | Read `ServerConfiguration` capabilities: `MaxTrustListSize`, `SupportedPrivateKeyFormats`, `SupportsTransactions`, `InApplicationSetup`, `HasSecureElement`, `ServerCapabilities` (§7.10.3) | Implemented | `_read_server_capabilities` probes all six properties after connect (browse path for `SupportsTransactions`) and stores them on the service. `MaxTrustListSize` is enforced during preflight. Security-policy selection also uses the server's advertised SignAndEncrypt endpoints. | Done; tests cover property reads, policy selection and max-size rejection. | [x] |
| METH-08 | P2 | Use `GetCertificates`, `GetRejectedList`, `TrustList.Read`, `TransactionDiagnostics`, and the staged `DeleteCertificate`/`CreateSelfSignedCertificate` (§7.10.7/8/12/17, §7.8.2.4) | Implemented | `GetCertificates` reads the per-type certificate slots and returns `None` when unavailable, distinct from a known empty group; `reconcile` uses the slot inventory. `GetRejectedList` and `TrustList.Read` are used; `TransactionDiagnostics` is appended to `ApplyChanges` failures. The inventory shows groups, per-slot subjects/expiry/SHA-256, unknown inventory, unpermitted active types, trust-list counts and rejected certificates. `DeleteCertificate`/`CreateSelfSignedCertificate` remain intentionally unused. | Done for the CA-based push workflow; legacy fallback is covered by `test_legacy_single_group_uses_authenticated_endpoint_certificate`. | [x] |
| METH-09 | P2 | Transaction model: `CancelChanges`, single active transaction, `Bad_TransactionPending` (§7.10.2, §7.10.11) | Implemented | One ApplyChanges per combined workflow. `_supports_transactions` now defaults to false when the property is absent and only controls rollback cancellation; it no longer suppresses `ApplyChanges`. Every modifying method's `ApplyChangesRequired` result is honored, including on non-transactional servers. A closing session discards staged changes per §7.10.9. Failures call `CancelChanges` only where rollback exists; retry/backoff handles transient status codes. | Reopened in the hardening review (transaction support was conflated with activation); fixed and covered by `test_apply_changes_required_without_transactions_is_honored`, `test_apply_changes_runs_even_without_transaction_support` and `test_transactions_are_absent_not_assumed`. | [x] |
| METH-10 | P3 | `ManagedApplications` / `ApplicationConfigurationType` (§7.10.14–16) | Implemented for discovery | `discover_managed_applications()` browses Resources/ManagedApplications and returns each configuration's application URI, enabled state and certificate groups/types. Certificate inventory is read from the managed application configuration node, not the local ServerConfiguration. | Discovery is implemented; proxy-managed endpoint configuration remains caller/device-specific. | [x] |
| METH-11 | P2 | Audit events `CertificateUpdateRequested` / `CertificateUpdated` (§7.10.26/27) | Implemented | Manual push operations create a `GDS_PUSH_UPDATE` audit entry with actor, device, result and message; periodic operations are recorded with a system actor. The server-side OPC UA audit events remain the server's responsibility. | Done; task audit test added. | [x] |
| METH-12 | P1 | Reuse the server's existing private key (`RegeneratePrivateKey=FALSE`) (§7.10.10, §7.7.4) | Implemented | New `opc_gds_push_regenerate_server_key` setting defaults to false; `CreateSigningRequest` now sends `False` with an empty nonce unless rollover is enabled, and the nonce is sent only when a new key is requested. UI checkbox added to the renewal settings. | Done; covered by service/config tests. | [x] |
| METH-13 | P2 | Verify that key rollover actually happened | Implemented | When `regenerate_private_key` is true, `_validate_csr_identity` compares the CSR public key with the current certificate and rejects a reused key. Traeger-style servers that ignore the flag now fail with a clear error instead of silently reusing the key. | Done; tests cover reused and new keys. | [x] |
| METH-14 | P3 | Handle concatenated DER server certificates (`ExtraData` parse errors) | Implemented | Discovery stores only the leading certificate; CA validation and the secure-client path both peel the leaf before parsing. A chained endpoint no longer produces an invalid downloaded certificate. | Done; regression test uses a leaf+root DER blob. | [x] |
| METH-15 | P3 | `GetRejectedList` is not scoped to a certificate group | Implemented | The rejected list is read globally and labelled as such in the inventory; it is never attributed to the selected application group. It is only logged/counted. | Done; inventory test. | [x] |

### 3.4 §7.8 — TrustList content and semantics

| ID | Priority | Requirement | Status | Evidence / current behavior | Required change | Done |
|---|---|---|---|---|---|---|
| TL-01 | — | `SpecifiedLists` mask and four lists (§7.8.2.8) | Implemented | `All` with all four lists populated (`_build_trustlist_for_server`). | Keep. | [x] |
| TL-02 | P1 | List semantics: trusted anchors vs issuers (§7.8.2.8) | Implemented | The root CA and its CRL go to `TrustedCertificates`/`TrustedCrls`; issuing and intermediate CAs and their CRLs go to `IssuerCertificates`/`IssuerCrls`. Merge also removes a trusted certificate from the issuer list. | Done; tests assert root-only trust anchors and cross-list de-duplication. Verify against a strict server with a multi-level chain. | [x] |
| TL-03 | — | Provide all issuers/CRLs needed for the new certificate (§7.7.2) | Implemented | Domain CA chain + CRLs. | Keep; include the server's new issuer after selection. | [x] |
| TL-04 | P0 | Do not destroy unrelated trust entries | Implemented | Managed mode (default) preserves entries Trustpoint does not own and prunes only previously deployed managed entries. Authoritative mode is explicitly selected through a removal preview and replaces only the targeted application groups. HTTPS/UserToken groups remain untouched. | Done; mode, preview and per-group preservation tests added. | [x] |
| TL-05 | P2 | CRLs | Implemented | A CRL is required by default for every CA; `opc_gds_push_require_crls` (default true) can be disabled per device to continue without a CRL. Expired CRLs are still rejected. .NET issue #2552 remains the reason the default is strict. | Done; config/UI/tests added. | [x] |
| TL-06 | P2 | Respect `MaxTrustListSize` (§7.10.3) | Implemented | `_read_server_capabilities` reads `MaxTrustListSize`; `_validate_trustlist_limits` rejects a serialized trust list above it before writing. Device entry/element limits are separate (TL-08). | Done. | [x] |
| TL-07 | P1 | Read the current TrustList and rejected list before pushing (§7.8.2.4, §7.10.12, §7.7.3) | Implemented | `_read_trustlist` reads the current list; managed mode merges after pruning only known-owned entries, authoritative mode uses the desired list. The resulting list is verified after deployment before the per-group ownership snapshot is persisted. `GetRejectedList` is read and counted. | Done; normalized comparison, verification and per-group state tests added. | [x] |
| TL-08 | P1 | Device trust-list capacity and element-size preflight | Implemented | Configurable `opc_gds_push_max_trustlist_entries` and `opc_gds_push_max_trustlist_element_size` (0 = no limit) preflight the merged list, counting unique DER objects across all four lists (shared certificates count once) and checking each element size. UI fields and the combined migration 0003_tp_v1_0_2 added. | Done; tests cover shared entries, excess count and oversized elements. Aggregate size remains in TL-06. | [x] |
| TL-09 | P2 | Remove stale CA certificates and CRLs after CA removal/rollover | Implemented | `opc_gds_push_managed_trustlist_state` records ownership per certificate group and list type. Managed reconciliation prunes only obsolete owned entries; authoritative mode removes everything outside the desired state. During CA rollover, old and new CA chains/CRLs are both deployed first; CRLs are merged by issuer key (Authority Key Identifier) so two CAs with the same subject DN do not displace each other, and a lower CRL number never replaces a higher one. Per-device deployment is recorded only after verification; rollover completion waits for every GDS Push device. | Done; prune, authoritative, same-subject CRL and rollover-gate tests added. This gate covers GDS Push devices only; external peer readiness is a separate decision (§10). | [x] |

### 3.5 Security and certificate interoperability

| ID | Priority | Aspect | Status | Evidence / current behavior | Required change | Done |
|---|---|---|---|---|---|---|
| SEC-01 | P1 | Security policy negotiation | Implemented | `_select_security_policy` reads the server's SignAndEncrypt endpoints and selects the strongest policy in `permitted_opc_ua_security_policies`. The allow-list comes from `SecurityConfig`; legacy Basic256/Basic128Rsa15 must be explicit. Discovery failure or no permitted/compatible policy fails closed; there is no silent fallback. | Done; tests cover allow-list filtering, legacy downgrade prevention, RSA-forbidden and ECC-only endpoints. | [x] |
| SEC-02 | P2 | Server authentication and rotation | Implemented | Pinning remains the default. The new `CA chain validation` mode reads the current server certificate from discovery, peels the leaf out of a chained DER response, checks validity and verifies the signature path to a certificate in the truststore. It additionally binds the leaf to the expected identity: the ApplicationUri advertised by the endpoint, the endpoint host, and a previous non-CA leaf in the truststore when present. Rotation therefore works without editing the truststore first. Failures are fail-closed. | Done; pinned and CA modes covered by tests including wrong ApplicationUri and wrong hostname. Server-leaf revocation is not checked by this helper (remaining limit). | [x] |
| SEC-03 | P1 | Trust bootstrap / TOFU (Annex G.2) | Implemented | Discovery captures the endpoint certificate (base64 in `server_info`), sets `server_certificate_available`, and exposes a download on the truststore-association page for import via the existing truststore modal. `GetRejectedList` is read/logged. Capabilities include `InApplicationSetup` with a warning. | Done; manual import is intentional. Vendor-specific provisioning modes are documented in §8.8. | [x] |
| SEC-04 | P3 | Client certificate profile (Part 6 §6.2.2) | Implemented | The domain credential profile has RSA key usages and `clientAuth`; runtime validation now also requires `content_commitment` (nonRepudiation), matching the profile. | Done; test certificate updated. | [x] |
| SEC-05 | P2 | Trustpoint RBAC for push operations | Implemented | Audit entries attribute manual operations to the initiating user. A dedicated `manage_gds_push` permission is now required on top of `MANAGE_DEVICES`/`ISSUE_CERTIFICATES` for every push, inventory and renewal-settings action, so push access can be granted or revoked independently. Four-eyes approval remains a product decision (see open question 6). | Done for the permission split; approval workflow not implemented. | [x] |
| SEC-06 | P2 | Domain credential renewal | Implemented | The replacement is issued, then used to verify a fresh connection, and only then is the previous credential revoked. A failed verification rolls back the replacement and keeps the old identity. The callback runs inside the renewal transaction (documented shortcut). | Done; direct and task tests cover success/failure. | [x] |
| SEC-07 | — | Secrets at rest | Implemented | `EncryptedCharField` for the OPC password. | Keep. | [x] |
| SEC-08 | P2 | Issued certificate must satisfy the server's configured validation policy | Implemented | CSR and issued-certificate keys/signatures are evaluated against the central `SecurityConfig` `CryptographicPolicy`, and `_sign_csr` verifies that the issued certificate contains the exact public key from the validated CSR before upload. The old per-device key-size/SHA-1 fields were removed and folded into `SecurityConfig` by migration. The server's own policy is still not readable and must be aligned out of band. | Done for client-side preflight; cross-check the device policy out of band. | [x] |
| SEC-09 | P0 | Validate and preserve the CSR/issued certificate identity (SAN, ApplicationUri, CN) | Implemented | `parse_csr` verifies the CSR proof of possession and signature. `_validate_csr_identity` requires exactly one ApplicationUri SAN, at least one DNS/IP SAN, and a CN; it compares URI, CN and all current DNS/IP SANs with the server's current certificate before signing. Additional URI/DNS/IP SANs not present in the current certificate are rejected as unauthorized identity changes. Missing/changed identity values fail with actionable errors. | Done; tests cover valid identity, missing URI, changed CN, missing DNS SAN and an extra unauthorized SAN. Verify against real vendor CSRs. | [x] |
| SEC-10 | P2 | Validate CA certificates before deploying them in a trust list | Implemented | `_validate_ca_material` requires `BasicConstraints.ca`, `keyCertSign`, and `cRLSign` when a CRL is included. `_validate_crl` additionally verifies the CRL signature, rejects future `thisUpdate`, expired `nextUpdate`, delta and indirect CRLs before any trust-list write. Invalid CA material is rejected before any write. | Done; tests cover non-CA certificates, missing keyCertSign, wrong CRL signature, future/delta CRLs. | [x] |
| SEC-11 | — | Sessions must not remain usable after a client certificate is removed from the trust list | N/A | Trustpoint is the push client; session invalidation is a server-side policy. Trustpoint reconnects after each update and does not assume stored trust changes terminate existing sessions. | Document that trust removal is not a revocation mechanism for live sessions. | [x] |

### 3.6 Testing and operational robustness

| ID | Priority | Aspect | Status | Evidence / current behavior | Required change | Done |
|---|---|---|---|---|---|---|
| OPS-01 | P1 | Unit tests cover real protocol strictness | Implemented | Tests now cover nonce length, group/type filtering, partial results, trust-list limits, SAN/CN identity, policy selection, apply-once and status-code hints. Stack interactions are still mocked; OPS-03 covers real-stack interop. | Done for unit-level strictness. | [x] |
| OPS-02 | P1 | Integration server behaves like a strict server | Implemented | The test server now rejects a missing/short nonce when key rollover is requested and rejects non-application certificate types. Group filtering is covered by discovery tests. | Done; negative tests added. | [x] |
| OPS-03 | P1 | Real-stack conformance | Implemented | The `GDS Push / open62541 conformance` workflow builds open62541 with the GDS receiver driver and runs Trustpoint against it: policy negotiation, secure connection, TrustList read/write/apply, post-deployment verification and idempotent reconciliation. Certificate renewal and ECC-only endpoints remain outside this job. | Done for the open62541 TrustList/policy path; extend the job when certificate renewal or ECC endpoints are in scope. | [x] |
| OPS-04 | P2 | Timeouts, retries, concurrency | Implemented | Channel/session timeouts are configurable via `GDS_PUSH_CHANNEL_TIMEOUT_MS` / `GDS_PUSH_SESSION_TIMEOUT_MS`; all tasks share a per-device lock with an owner token. The combined workflow retries once on transaction-pending, timeout, communication/connection/secure-channel errors unless `ApplyChanges` or the CSR/certificate mutation stage may already have run (WF-11, HARD-04). | Done; retry tests cover apply-time and certificate-mutation stops. | [x] |
| OPS-05 | P3 | Discovery documentation matches behavior | Implemented | Discovery now captures the endpoint certificate and exposes it for truststore import; the user guide documents policy negotiation, identity validation, trust-list merge and reconnect verification. | Done. | [x] |
| OPS-06 | P2 | Preserve OPC UA status codes and distinguish auth/trust/config failures | Implemented | `_status_error` keeps the symbolic name and hex code and adds actionable hints for access denied, insufficient security, untrusted/invalid/revocation-unknown certificates, hostname mismatch, signature failure, security-check failure and pending transactions. | Done; status-code test added. | [x] |
| OPS-07 | P1 | Per-device operation lock must work across worker processes | Implemented | `GdsPushOperationLock` is a database row acquired with `select_for_update().get_or_create()` and shared by all Q workers. Acquisition returns an owner token (the acquisition timestamp); release is conditional on that token, so a worker whose lease expired cannot delete a newer worker's lock. Expiry takeover remains possible for crashed workers. | Reopened in the hardening review for the late-release race; fixed and covered by `test_expired_owner_cannot_release_a_newer_lock`. Residual: a live worker whose lease expires can still overlap a takeover because remote OPC UA calls cannot be fenced (OPS-10). | [x] |
| OPS-08 | P2 | Diagnose `BadSecurityChecksFailed` and related Siemens failures | Implemented | The hint now names clock skew, signature chain, issuer trust and ApplicationUri; `BadNotSupported` points at key-format support and `BadInvalidArgument` at group/type selection. | Done; hints are covered by the status-code test path. | [x] |

### 3.7 Reference implementation cross-check (.NET GDS samples)

Source: [OPCFoundation/UA-.NETStandard-Samples — Samples/GDS](https://github.com/OPCFoundation/UA-.NETStandard-Samples/blob/master/Samples/GDS/README.md),
especially [`Client/Model/TrustListModel.cs`](https://github.com/OPCFoundation/UA-.NETStandard-Samples/blob/master/Samples/GDS/Client/Model/TrustListModel.cs)
and [`Client/Model/CertificateModel.cs`](https://github.com/OPCFoundation/UA-.NETStandard-Samples/blob/master/Samples/GDS/Client/Model/CertificateModel.cs).

The sample implements v1.05.07 and exposes behavior that is easy to miss from the specification text alone. The following are now captured above:

- **Everything is staged until `ApplyChanges`.** `UpdateCertificate`, `DeleteCertificate`, `CreateSelfSignedCertificate` and trust-list writes change nothing until the transaction is committed; `CancelChanges` discards it. The client shows Server Status, Apply and Cancel as separate steps, then **disconnects and reconnects with the new certificate to verify**. See WF-04/WF-10/METH-09.
- **`BadServerHalted` is expected.** Applying changes may restart the server; it answers `BadServerHalted` and drops the connection. The reference treats that as success and closes the session. See WF-10.
- **Trust list is read, merged and pushed.** The reference reads the current trust list (with masks) plus `GetRejectedList`, merges the GDS CA/list, and pushes the result. It does not blindly replace it. See TL-07/TL-04.
- **Reuse the existing private key by default.** The push client calls `CreateSigningRequest` with `RegeneratePrivateKey=false` and an empty nonce; it only rolls the key when intended. This matters for secure elements and non-exportable keys. See METH-12.
- **Per-slot certificate management.** `GetCertificates` returns one row per CertificateType and identifies the current slot; `DeleteCertificate` and `CreateSelfSignedCertificate` are staged operations. `GetCertificates` is the one method that does **not** accept a null group as the default. See METH-08/METH-02.
- **Optional `ServerConfiguration` surface.** `SupportsTransactions` has no well-known singleton NodeId (browse path), and `HasSecureElement`, `InApplicationSetup` and `TransactionDiagnostics` statuses drive the UI. See METH-07/METH-08.
- **Trust bootstrap uses the endpoint certificate.** For push, the reference seeds the application certificate from the connected endpoint's `ServerCertificate`; rejected client certificates are recovered through `GetRejectedList`/the rejected store. See SEC-03.
- **GDS-side features not applicable to a pure CertificateManager:** `ManagedApplications` (METH-10), `ApplicationAdmin` grant mapping (GDS-02/SEC-05), LDS scan/autopopulation (GDS-07), Part 17 AliasNames merging and Part 21 onboarding tickets. The last two are outside certificate push and are not gaps for Trustpoint.

## 4. Implementation plan

### Milestone 1 — Conformance and correctness (must do)

- [x] **METH-01** Pass a ≥ 32-byte nonce to `CreateSigningRequest`.
- [x] **WF-03 / METH-02** Select certificate groups by `Purpose`/`CertificateTypes`; select a permitted certificate type instead of the hard-coded base type.
- [x] **WF-03 / TL-04** Restrict trust-list updates to the relevant application group(s); stop writing the application trust list into HTTPS/UserToken groups.
- [x] **WF-01** Ensure every certificate update is preceded by the required trust-list update (or combine them in one workflow).
- [x] **WF-09** Return structured per-group results; do not report partial success as success.
- [x] **SEC-09** Validate and preserve CSR/issued-certificate SANs, ApplicationUri and CN before deployment.
- [x] **OPS-01 / OPS-02** Extend the test server and unit tests to catch these regressions.

**Exit criteria:** the workflow succeeds against a strict test server that enforces a nonce, permits only `RsaSha256ApplicationCertificateType`, and exposes separate HTTPS/UserToken groups; a partial group failure is reported as failure.

### Milestone 2 — Interoperability and server capabilities

- [x] **SEC-01** Negotiate the security policy from the server's endpoints (AES + Basic256Sha256).
- [x] **METH-07** Read `MaxTrustListSize`, `SupportedPrivateKeyFormats`, `SupportsTransactions` (browse path), `InApplicationSetup`, `HasSecureElement`, `ServerCapabilities`.
- [x] **TL-06** Enforce the server `MaxTrustListSize`.
- [x] **METH-06** Read `MaxByteStringLength` and clamp the write chunk size.
- [x] **METH-12** Reuse the existing server key by default; make rollover opt-in.
- [x] **WF-06 / METH-04** Add the CM-generated-key fallback and private-key upload.
- [x] **WF-04** Stage trust list + certificate per workflow and apply once.
- [x] **METH-09** Support `CancelChanges`, `SupportsTransactions`, retry/backoff and `Bad_TransactionPending` handling.
- [x] **WF-10** Reconnect and verify after `ApplyChanges`; handle `BadServerHalted`.
- [x] **TL-07** Read the current trust list and rejected list; merge before pushing.
- [x] **TL-02** Correct trusted-vs-issuer list content.
- [x] **TL-08** Add configurable per-device trust-list capacity and element-size preflight.
- [x] **SEC-08** Preflight issued certificates against the configured key-size/SHA-1 policy.

**Exit criteria:** certificate replacement works on a server that does not generate keys and on a server that only offers `Aes256Sha256RsaPss`; an existing server key can be kept; apply/restart is treated as success and the new certificate is verified after reconnect; a trust-list push preserves or explicitly replaces the existing list.

### Milestone 3 — Trust bootstrap, diagnostics and operations

- [x] **SEC-03** Capture the server certificate during discovery and offer it for truststore creation/import; fix or remove the dead `server_certificate_available` path.
- [x] **METH-08** Add `GetCertificates` inventory, `GetRejectedList`, `TransactionDiagnostics` error reporting and an inventory UI.
- [x] **WF-02** Add a state-driven reconciliation task for trust-list drift and per-group certificate expiry.
- [x] **METH-11** Add per-operation audit records and user attribution.
- [x] **SEC-05** Add a dedicated `manage_gds_push` permission split; four-eyes approval remains a product decision.
- [x] **SEC-06** Verify the replacement domain credential before revoking the previous one.
- [x] **METH-13** Verify that key rollover actually changed the public key (or fail/warn).
- [x] **OPS-06** Preserve OPC UA status codes and separate auth/trust/configuration failures.
- [x] **SEC-10** Validate CA BasicConstraints, keyCertSign and cRLSign before deployment.
- [x] **METH-14** Reduce chained DER server certificates to the leaf during discovery and validation.
- [x] **METH-15** Treat `GetRejectedList` as global and never attribute it to a selected group.
- [x] **OPS-08** Diagnose clock, signature, issuer, URI, key-format and group/type failures.
- [x] **WF-11** Do not retry after `ApplyChanges` may already have been applied.
- [x] **OPS-07** Make the per-device operation lock effective across worker processes.
- [x] **TL-09** Prune stale Trustpoint-managed CA certificates and CRLs during reconciliation.
- [ ] **WF-12** Warn about hardware-configuration vs runtime-managed certificate conflicts.
- [x] **OPS-04** Add configurable timeouts, bounded retries and a per-device operation lock.
- [x] **OPS-03** Run the open62541 GDS receiver conformance workflow against the PushManagement client.

**Exit criteria:** a fresh server can be onboarded from discovery without manual certificate export; failures show the server's transaction diagnosis and the rejected-certificate list.

### Milestone 4 — Optional standard features (only if required; deferred to a separate branch)

- [ ] **WF-05** `CreateSelfSignedCertificate` when no certificate exists.
- [ ] **METH-10** `ManagedApplications` / `ApplicationConfigurationType`.
- [ ] **WF-07** Create Endpoint / Update Configuration workflows.
- [ ] **GDS-01 … GDS-04** §6 GDS role and registration (only for interpretation B).
- [ ] **GDS-07** Add LDS/GDS scan-and-stage discovery with `DiscoveryAdmin` approval (conditional).

Already done in this branch, not deferred: TL-05 (configurable CRL requirement) and WF-08 (configurable discovery/endpoint URL, see §3.2).

## 5. Decisions needed

1. **GDS or CertificateManager?** Does Trustpoint replace the GDS (interpretation A) or integrate with one (B)? This decides whether §6 is in scope. This branch assumes A (CertificateManager only); §6 work is deferred (Milestone 4).
2. **Trust-list authority.** Resolved: managed mode is the default and never claims pre-existing entries; authoritative mode is opt-in after a removal preview. Ownership is persisted per certificate group only after verification.
3. **Target servers.** Resolved: `SecurityConfig` is the central authority. The client supports the RSA OPC UA SecurityPolicies it implements; ECC SecurityPolicies are reported as unsupported by the Python client library. Legacy policies require explicit opt-in.
4. **Renewal policy.** Resolved: the configured interval schedules reconciliation, and `opc_gds_push_renewal_threshold_days` decides whether a certificate is renewed (WF-02).
5. **Managed applications.** Must Trustpoint manage client/non-UA applications behind a proxy? (METH-10, open.)
6. **Audit and approval.** Audit records are implemented (METH-11); the open part is four-eyes approval for certificate/trust-list replacement.

## 6. Verification checklist

Before closing the core conformance work, verify each item against a strict server. An unchecked box is not an implementation status: several requirements are covered by unit/integration tests but have not been exercised against an external strict server. Use §3 for implementation status.

- [ ] `CreateSigningRequest` rejects a missing nonce (proves Trustpoint sends one).
- [ ] Group with only `RsaSha256ApplicationCertificateType` is updated successfully.
- [ ] HTTPS and UserToken groups are untouched by application trust-list updates.
- [ ] Certificate update fails cleanly if the trust list was not updated first and the issuer is unknown.
- [ ] Partial group failure is surfaced as a failure, not success.
- [ ] AES-only server is manageable.
- [x] Server without key generation is manageable via uploaded private key.
- [ ] Oversize trust list is rejected before writing, with a clear message.
- [x] New certificate is usable after `ApplyChanges` (reconnect check).
- [x] `BadServerHalted` from `ApplyChanges` is treated as success and the session is closed.
- [x] An existing server key can be reused (`RegeneratePrivateKey=false`); a secure-element server is not forced to roll its key.
- [x] The current trust list is read and merged; rejected certificates are read and logged.
- [ ] `GetCertificates` is called with an explicit group and returns the current type per slot.
- [x] Discovery shows the server certificate and it can be imported into the truststore.
- [x] Trust-list entry count and per-element DER size are checked against the configured device limits before writing.
- [x] Aggregate serialized size is checked against `MaxTrustListSize` before writing.
- [x] No CA certificate is duplicated between trusted and issuer lists.
- [x] Only one `ApplyChanges` is sent per transaction; a timeout after the apply is not retried as a new issuance (WF-11). Repeated apply is exercised by the open62541 conformance workflow.
- [x] The standalone certificate update applies the trust list first.
- [ ] `UpdateCertificate` succeeds with strict revocation checking when the trust list with CRLs was applied first.
- [x] The issued certificate is preflighted against the configured key-size/SHA-1 policy (the device policy itself remains out-of-band).
- [x] The issued server certificate has the ApplicationUri and DNS/IP SANs required by clients; the CN matches the vendor's rule.
- [x] A requested key rollover is verified by comparing public keys; an ignored rollover is detected.
- [x] Failure messages preserve the original OPC UA StatusCode and distinguish auth, trust, hostname and configuration errors.
- [x] Advertised endpoint URLs preserve host and resource path, and the connection address is configurable separately.
- [x] Certificate inventory is read from the device (`GetCertificates`) and shown in the help page.
- [x] A replacement domain credential is verified before the previous credential is revoked.
- [x] A chained DER endpoint certificate is reduced to its leaf before storing or parsing it.
- [x] CA material is rejected unless it is a CA and permits certificate and CRL signing.
- [x] A timeout after `ApplyChanges` does not trigger a second certificate issuance or apply.
- [x] Reconciliation skips unchanged trust lists and makes no `ApplyChanges` call when nothing is due.
- [x] Reconciliation renews only a certificate slot whose actual inventory is within the expiry threshold; unknown inventory is reported instead of inferred as due.
- [ ] Simultaneous renewal of multiple due certificate slots in one group (periodic reconciliation still renews one due slot per group).
- [x] Trust-list changes are evaluated independently from certificate expiry.
- [x] Stale Trustpoint-managed CA certificates/CRLs are pruned while external entries are preserved.
- [x] Two worker processes cannot run GDS Push for the same device concurrently (OPS-07).
- [x] CA removal/rollover does not leave stale Trustpoint-managed CA certificates or CRLs on the device (TL-09).
- [x] CA rollover deploys both old and new TrustLists before certificate replacement, and finalization requires both TrustLists plus the replacement certificate.
- [x] `ApplyChanges` is honored when a non-transactional or property-less server returns `ApplyChangesRequired=true` (HARD-01).
- [x] Out-of-band renewal evaluates each installed certificate slot and leaves healthy or empty slots alone (HARD-03).
- [x] A server without `GetCertificates` with one application group falls back to the authenticated endpoint certificate; multiple groups stay unknown (HARD-02).
- [x] CA validation binds the discovered certificate to the expected ApplicationUri, host and previous leaf identity (HARD-07).
- [x] CSR proof of possession and issued-certificate public-key equality are verified before upload (HARD-08).
- [x] CRL signatures/freshness are checked and same-subject rollover CRLs are not collapsed by DN (HARD-09).
- [x] Secure-element and transient `BadInvalidState` paths never trigger an unrequested external key (HARD-10).
- [x] A late worker cannot release a newer per-device operation lock (OPS-10).
- [ ] A hardware-configuration vs runtime-managed certificate conflict is detected and reported (WF-12).

## 7. File and symbol map

| Topic | Location |
|---|---|
| Device connection settings, renewal settings | `trustpoint/devices/models.py` (`OpcUaGdsPushConfig`) |
| Scheduled renewal, trust list then certificate | `trustpoint/devices/tasks.py` (`perform_gds_push_update`, `_run_combined_update`) |
| Standalone trust-list push | `trustpoint/devices/tasks.py` (`update_gds_push_trustlist`) |
| Standalone certificate push | `trustpoint/devices/tasks.py` (`update_gds_push_server_certificate`) |
| Trust-list construction (CA chain + CRLs) | `trustpoint/request/gds_push/gds_push_service.py` (`_build_trustlist_for_server`) |
| Secure client and policy selection | `trustpoint/request/gds_push/gds_push_service.py` (`_create_secure_client`, `_select_security_policy`) |
| Server certificate pinning | `trustpoint/request/gds_push/gds_push_service.py` (`_get_server_certificate`, `_validate_server_certificate_chain`, `_validate_discovered_server_identity`) |
| Endpoint discovery | `trustpoint/request/gds_push/gds_push_service.py` (`discover_server`, `_analyze_endpoints`) |
| Certificate group discovery | `trustpoint/request/gds_push/gds_push_service.py` (`_discover_certificate_groups`) |
| Trust-list group discovery (application groups only) | `trustpoint/request/gds_push/gds_push_service.py` (`_discover_trustlist_nodes`) |
| Trust-list write sequence | `trustpoint/request/gds_push/gds_push_service.py` (`_write_trustlist`) |
| TrustList read | `trustpoint/request/gds_push/gds_push_service.py` (`_read_trustlist`) |
| Trust-list limits preflight | `trustpoint/request/gds_push/gds_push_service.py` (`_validate_trustlist_limits`) |
| TrustList merge (certs/CRLs) | `trustpoint/request/gds_push/gds_push_service.py` (`_merge_trustlists`, `_merge_crls`, `_validate_crl`, `_crl_issuer_key`) |
| Server capability read | `trustpoint/request/gds_push/gds_push_service.py` (`_read_server_capabilities`) |
| Status-code error rendering | `trustpoint/request/gds_push/gds_push_service.py` (`_status_error`) |
| Reconnect verification | `trustpoint/request/gds_push/gds_push_service.py` (`_verify_server_connection`) |
| Write chunk clamp | `trustpoint/request/gds_push/gds_push_service.py` (`_effective_chunk_size`) |
| Rejected list read | `trustpoint/request/gds_push/gds_push_service.py` (`_read_rejected_certificates`) |
| Combined trust-list + certificate workflow | `trustpoint/request/gds_push/gds_push_service.py` (`update_trustlist_and_certificate`) |
| Per-group certificate due decision | `trustpoint/request/gds_push/gds_push_service.py` (`_due_certificate_slots`, `_certificate_group_due`, `_renewal_slots`) |
| Reconciliation (trust-list drift + per-slot expiry) | `trustpoint/request/gds_push/gds_push_service.py` (`reconcile`) |
| Per-device database lock | `trustpoint/devices/models.py` (`GdsPushOperationLock`), `trustpoint/devices/tasks.py` (`_acquire_device_lock`, `_release_device_lock`) |
| Standalone trust-material preflight | `trustpoint/request/gds_push/gds_push_service.py` (`_required_trust_material_present`) |
| Trust-list mode, ownership state and additional material | `trustpoint/devices/models.py` (`OpcUaGdsPushConfig`), `trustpoint/request/gds_push/gds_push_service.py` (`_effective_trustlist`, `opc_gds_push_managed_trustlist_state`) |
| Managed trust-list pruning | `trustpoint/request/gds_push/gds_push_service.py` (`_effective_trustlist`, `_prune_stale_managed_entries`) |
| Rollover TrustList deployment tracking | `trustpoint/pki/models/ca_rollover.py` (`CaRolloverTrustlistDeployment`) |
| Certificate update (CSR, nonce, type) | `trustpoint/request/gds_push/gds_push_service.py` (`update_server_certificate`, `_update_single_certificate`) |
| CSR signing / certificate issuance | `trustpoint/request/gds_push/gds_push_service.py` (`_sign_csr`) |
| Local truststore replacement | `trustpoint/request/gds_push/gds_push_service.py` (`_update_truststore_with_new_certificate`) |
| Discovery view (server-certificate import) | `trustpoint/devices/views/credential_issuance.py` (`server_certificate_available`) |
| Client certificate profile | `trustpoint/pki/default_certificate_profiles/opc_ua_domain_credential.json` |
| Server certificate profile | `trustpoint/pki/default_certificate_profiles/opc_ua.json` |
| Test server | `trustpoint/request/gds_push/asyncua-gds-push-test/server.py` |
| OPC UA policy metadata | `trustpoint/pki/opc_ua_security_policy.py` |
| Security policy allow-list and mode defaults | `trustpoint/management/models/security.py` |
| Policy negotiation | `trustpoint/request/gds_push/gds_push_service.py` (`_select_security_policy`) |
| Policy-aware key/type selection | `trustpoint/request/gds_push/gds_push_service.py` (`_generate_server_key_and_csr`, `_select_application_certificate_type`) |
| open62541 conformance harness | `tests/scripts/gds_push_open62541_conformance.py` |
| open62541 GitHub workflow | `.github/workflows/gds-push-open62541.yml` |
| User documentation | `docs/source/features/devices/opc_ua_gds.md` |

## 8. Sources and research entry points

These sources are **implementation aids, not normative requirements**. Part 12 remains authoritative. Verify every issue, forum note and vendor statement against the current specification revision and the target device firmware before relying on it. Keep vendor-specific limits and workarounds in configuration; do not hard-code them into the generic GDS protocol layer.

### 8.1 Source priority

| Priority | Source | Purpose |
|---|---|---|
| P0 | OPC UA Part 12 v1.05.07 | Normative requirements |
| P0 | OPC Foundation Mantis | Ambiguities and specification corrections |
| P0 | .NET GDS reference implementation | Practical client/server behavior |
| P0 | .NET GDS issues, PRs and regression tests | Known edge cases and fixes |
| P1 | open62541 implementation and tests | Independent implementation |
| P1 | OPC Foundation CTT | Conformance expectations and negative cases (access required) |
| P1 | Vendor documentation (Siemens, Unified Automation, Prosys, Softing, …) | Device limits and interoperability |
| P2 | Working-group minutes and release candidates | Design rationale and future changes |
| P2 | IOP workshop results | Real-world cross-vendor failures (confidential) |

### 8.2 OPC Foundation Mantis

Base: <https://mantis.opcfoundation.org/>

| Issue | Subject | Relevance to Trustpoint |
|---|---|---|
| [9850](https://mantis.opcfoundation.org/view.php?id=9850) | Inconsistency in the Push Management transaction diagram | Interpret the intended transaction sequence against WF-04/METH-09; confirm which methods share one transaction. |
| [9851](https://mantis.opcfoundation.org/view.php?id=9851) | Incorrect status code for `CloseAndUpdate()` | Verify the expected success/failure codes in the trust-list write path (METH-05/WF-10). |
| [9852](https://mantis.opcfoundation.org/view.php?id=9852) | Potential deadlock when manipulating TrustLists via the File API | Add retry/backoff and avoid overlapping read/write sessions (METH-09/OPS-04). Trustpoint now reads and writes the trust list on the same connection (TL-07). |
| [9853](https://mantis.opcfoundation.org/view.php?id=9853) | Concurrent read access to TrustLists | Serialize trust-list reads/writes per device and handle contention (TL-07/OPS-04). |
| [9854](https://mantis.opcfoundation.org/view.php?id=9854) | Missing TrustList validation for `RemoveCertificate()` | Not used by Trustpoint; relevant only if `RemoveCertificate` is added. |

These were raised by an implementer in September 2024. **Resolution status was not independently verified**; check the current specification and the target stack before coding around them.

### 8.3 OPC Foundation developer forum

Base: <https://forum.opcfoundation.org/>

Thread: **“Issues found in the GDS Push Management”** (Marcel Patzlaff / Randy Armstrong). Read for the rationale behind transaction handling and the proposal of batch update operations. Useful for interpreting ambiguous requirements, but treat conclusions as discussion input, not normative text.

### 8.4 GitHub issues, pull requests and regression tests

Issue states below were checked via the GitHub API on **2026-11-26**. “Closed” does not guarantee a fix in the version you target; check the fix commit and release notes.

| Item | State | Relevance |
|---|---|---|
| [UA-.NETStandard #2552](https://github.com/OPCFoundation/UA-.NETStandard/issues/2552) — IOP: `BadCertificateRevocationUnknown` when calling `ApplyChanges` after a certificate update | Closed | Strict revocation checking fails when the updated certificate's CRL is not in the trust list. Reinforces WF-01/TL-05: apply the trust list with CRLs before `UpdateCertificate`. |
| [UA-.NETStandard #3795](https://github.com/OPCFoundation/UA-.NETStandard/pull/3795) — GDS Part 12 Full Compliance | Closed PR | A concrete checklist of 57 gaps across authorization, audit, push/pull, `CreateSelfSignedCertificate`, audit redaction, `ApplicationAdmin` and LDS. Use as a review checklist for METH-08, METH-10 and GDS-02. |
| [UA-.NETStandard #3931](https://github.com/OPCFoundation/UA-.NETStandard/issues/3931) — GDS Push validation needs to honor security configuration | Closed | The server's certificate validation policy (minimum key size, SHA-1, unknown revocation) is not necessarily the default. Trustpoint cannot read it over OPC UA; see SEC-08. |
| [open62541 #8093](https://github.com/open62541/open62541/issues/8093) — GDS PushManagement double-`ApplyChanges` use-after-free | Closed | Two `ApplyChanges` calls in one `CallRequest` crash the server. Reinforces “apply once per transaction” (WF-04/METH-09) and avoiding repeated apply loops. |

Additional research entry points:

- .NET Standard GDS Push issues: <https://github.com/OPCFoundation/UA-.NETStandard/issues?q=gds+push>
- .NET Standard GDS Pull requests: <https://github.com/OPCFoundation/UA-.NETStandard/pulls?q=gds+push>
- .NET Samples GDS issues: <https://github.com/OPCFoundation/UA-.NETStandard-Samples/issues?q=gds>
- open62541 GDS issues: <https://github.com/open62541/open62541/issues?q=gds+push>
- python-asyncua GDS issues: <https://github.com/FreeOpcUa/opcua-asyncio/issues?q=gds>

### 8.5 Vendor-specific limits and behavior

Vendor documentation describes limits the specification does not define. Treat these as **per-device configuration**, not protocol constants.

- **Siemens S7-1500 GDS Push configuration limits** (verify against the firmware/STEP 7 documentation for the exact model): a maximum of **62 trust-list entries**, including resources consumed by certificate-based services; a maximum **element size of 4,096 bytes**; CRLs also consume entries; a certificate shared between services counts only once.
  - Impact: check the number of certificates **and CRLs** per list, each DER element size, and the aggregate before pushing (TL-08). Merging existing entries (TL-07) makes overflow more likely; duplicated CA entries in trusted+issuer lists (TL-02) can consume extra slots.
- **Other vendors:** Unified Automation, Prosys, Softing and others publish support notes, firmware release notes and SDK changelogs. Use them for capacity limits, supported security policies, certificate-type support and known regressions. Keep the generic layer vendor-neutral.

### 8.6 Internal / membership-only sources

These were **not accessed** and must not be presented as evidence in this document. If Trustpoint has OPC Foundation membership access, they are worth reviewing:

- UA working-group minutes and technical decisions.
- Release candidates and pre-publication changes.
- CTT test scripts and negative test cases.
- Interoperability workshop test database and results (confidential).
- Certification laboratory findings.

The most valuable next step for Trustpoint would be to participate in an IOP workshop as a certificate-management client, and to run the CTT against a real GDS Push target. Both expose interoperability defects that the specification text and unit tests do not.

### 8.7 How these sources map to the backlog

| Source | Backlog items |
|---|---|
| #2552 (strict revocation / missing CRL) | WF-01, TL-05 |
| #3795 (full Part 12 compliance) | METH-08, METH-10, GDS-02; audit and `CreateSelfSignedCertificate` |
| #3931 (server validation policy) | SEC-08 |
| open62541 #8093 (double apply) | WF-04, METH-09 |
| Mantis 9852/9853 (File-API deadlock/concurrency) | METH-09, TL-07, OPS-04 |
| Mantis 9850/9851 (transaction/status codes) | WF-04, METH-05, METH-09 |
| Siemens S7-1500 limits | TL-02, TL-06, TL-08 |
| Forum thread on GDS Push issues | WF-04, METH-09 (transaction interpretation) |

### 8.8 Additional sources from the second research pass

These sources were added after the first backlog review. Items marked **verified** were checked against the linked page on 2026-11-26; the others are leads and must be checked against the target firmware/version.

#### Traeger OPC UA SDK — GDS Push limitations (verified)

Source: <https://www.traeger.de/en/docs/development/opcua/security/gds-push> · [version history](https://www.traeger.de/en/docs/development/opcua/version-history)

Check the SDK version history before relying on a limitation: some of these were fixed in later releases, and the target firmware determines the actual behavior.

| Traeger behavior | Implication for Trustpoint |
|---|---|
| `CreateSigningRequest` always uses the existing key and **ignores `regeneratePrivateKey` and `nonce`**. | If rollover is requested, verify the resulting public key changed; otherwise the flag was silently ignored (METH-13). Keep the default “reuse existing key” behavior. |
| The new certificate's **CN must match the previous CN** (case-insensitive); other subject parts may differ. | Validate/preserve the CN during renewal; do not silently change it (SEC-09). |
| Only **PEM and PFX** private-key formats are accepted. | Use `SupportedPrivateKeyFormats` instead of assuming PKCS#8 (METH-04/METH-07). |
| With a single certificate type in a group, the certificate type may be omitted. | Passing an explicit type is safe; test servers that ignore/refuse optional arguments (METH-02). |
| `ApplyChanges` **disconnects all sessions** and switches to the new certificate. | Treat the disconnect as expected; reconnect and verify with the new identity (WF-10). |
| Do not pass issuer certificates with a **self-signed** certificate. | Build issuer lists according to the certificate being installed; relevant if `CreateSelfSignedCertificate` is added (WF-05). |
| GDS Push requires a `SecurityAdmin` ACL entry, `SignAndEncrypt`, and a non-anonymous session. | Keep the current secure-channel requirements; map `BadUserAccessDenied` to a clear permissions/ACL diagnostic (SEC-03/OPS-06). |

#### node-opcua — Erlangen IOP findings (verified)

Source: [node-opcua v2.187.3 release notes](https://github.com/node-opcua/node-opcua/releases/tag/v2.187.3)

| IOP finding | What Trustpoint should test / change |
|---|---|
| A push-renewed certificate came back from a real GDS **without any SAN**; hostname-verifying clients rejected it. | Require/preserve ApplicationUri and DNS/IP SANs when signing the server CSR (SEC-09). |
| A **CA-issued certificate chain** broke `ActivateSession` for a client that signed the whole chain. | Verify leaf-first and chain signatures; test leaf-only and chained certificate layouts (SEC-02). |
| A containerized server advertised an **unreachable container hostname**; `FindServers` returned the configured host instead of the client-used host. | Separate the connection address from advertised URLs; preserve the URL the client used (WF-08). |
| An advertised endpoint **lost its resource path** and URLs differing only by path were deduplicated. | Preserve the complete endpoint URL including path (WF-08). |
| Connection failures reached the application as “disconnected by third party” instead of the original StatusCode. | Preserve protocol status codes and symbolic names (OPS-06). |
| Certificate rotation disrupted existing sessions. | Reconnect and verify after `ApplyChanges`; handle `BadServerHalted`/normal disconnects (WF-10). |
| Part 12 TrustList deviations: `AddCertificate`/`RemoveCertificate` status codes, issuer-removal checks, chain completeness, CRL cleanup, `GetRejectedList` scope, and two self-signed certificates with the same key misread as issuers. | Add negative tests if Add/Remove are implemented; for Read/Write, check chain completeness and CRL cleanup; treat `GetRejectedList` as the default-group shortcut (METH-05/METH-08). |
| A server in `NoConfiguration` auto-trusted every client and never left setup state. | Detect `InApplicationSetup`; require an explicit exit from setup/TOFU state (SEC-03). |
| `ServerProfileArray` did not advertise the GlobalCertificateManagement profile after installing push management. | Use `ServerCapabilities`/profile data to verify push support during discovery (METH-07). |
| HSM/KMS-held keys and rotation without immediate session termination are supported. | Keep key reuse as default; do not assume the key is exportable (METH-12/METH-04). |

Related PRs worth reading: [#1756](https://github.com/node-opcua/node-opcua/pull/1756), [#1770](https://github.com/node-opcua/node-opcua/pull/1770), [#1771](https://github.com/node-opcua/node-opcua/pull/1771), [#1772](https://github.com/node-opcua/node-opcua/pull/1772), [#1775](https://github.com/node-opcua/node-opcua/pull/1775), [#1776](https://github.com/node-opcua/node-opcua/pull/1776), [#1779](https://github.com/node-opcua/node-opcua/pull/1779), [#1761](https://github.com/node-opcua/node-opcua/pull/1761), [#1762](https://github.com/node-opcua/node-opcua/pull/1762), [#1767](https://github.com/node-opcua/node-opcua/pull/1767).

#### Unified Automation — UaGDS troubleshooting

Source: <https://documentation.unified-automation.com/uagds/1.2.0/html/ts_push_error_sec.html>

- Initial push fails when the UaGDS is not yet trusted by the OPC UA server.
- The guide separates authentication/role problems from certificate-trust problems and points at the GDS status/configuration.
- Unified Automation's SDK documentation states there is no special provisioning mode: the server must explicitly trust the GDS before Push management is possible.
- Use this to improve onboarding diagnostics and the auth-vs-trust distinction (SEC-03/OPS-06).

#### Cloud Initiative Reference Solution — embedded push

Source: <https://github.com/OPCFoundation/Cloud-Initiative-Reference-Solution>

- Implements GDS Push embedded in a larger publisher application, with on-demand push and a `PushCertsBeforePublishing` toggle.
- Replaces the server certificate with one issued by the publisher's CA; requires a role allowed to update certificates (typically `SecurityAdmin`).
- Falls back to manual certificate exchange when push is unsupported or admin credentials are rejected.
- Useful as an architectural reference for Trustpoint: certificate management is a workflow inside a larger product, not a standalone GDS.
- Inspect its trust-list inspection/management UI and failure handling.

#### Fraunhofer IOSB — independent GDS

Source: <https://www.iosb.fraunhofer.de/en/projects-and-products/global-discovery-server-for-opc-ua.html>

- open62541-based GDS with Push and Pull management, automatic application registration and PKI integration.
- An open-source release is planned; the complete source was **not verified as publicly available**.
- Fraunhofer announced commercialization with o6 Automation in November 2026 and reports IOP interoperability testing.
- Use as a third independent implementation target when it becomes available; do not treat marketing/IOP claims as verified behavior.

#### Siemens — GDS Push and TIA Portal certificates

Sources:

- [Dynamic certificate management with SIMATIC S7-1500: OPC UA GDS Push](https://support.industry.siemens.com/cs/attachments/109799888/109799888_OPCUA_GDSPush_DOC_V1_1_en.pdf)
- [Using certificates with TIA Portal](https://support.industry.siemens.com/cs/attachments/109769068/109769068_UsingCertificatesWithTIAPortal_DOC_V2_1_en.pdf)

- S7-1500 uses a provisioning state and initial trust-list/certificate load before regular GDS Push updates.
- TIA Portal V19+/FW 3.1 can download certificates at runtime via hardware configuration; certificates must keep the same certificate ID.
- Siemens errata (as reported) note that certificates downloaded through hardware configuration may not be registered while runtime-managed certificates are still present. Treat the device's actual certificate inventory, not the last successful deployment, as authoritative (METH-08).
- Trust-list limits from TL-08 remain vendor/firmware-specific.

#### Research publications (not reviewed)

Fraunhofer IOSB's secure OPC UA research references:

| Year | Publication | Relevance |
|---|---|---|
| 2022 | Secure Provisioning of OPC UA Applications Using the Asset Administration Shell | Automated commissioning |
| 2021 | On the Security of IIoT Deployments: An Investigation of Secure Provisioning Solutions for OPC UA | Security weaknesses, initial trust |
| 2020 | Portable Trust Anchor for OPC UA Using Auto-Configuration | Trust anchors, automated configuration |
| 2022 | IUNO2PAKT — Tools for securing automation and communication technologies | Practical industrial security |

These inform onboarding architecture, not individual method conformance. They were not downloaded or reviewed for this document.

#### Consolidated repositories for local analysis

| Repository | Language | Purpose |
|---|---|---|
| [UA-.NETStandard](https://github.com/OPCFoundation/UA-.NETStandard) | C# | Primary stack reference |
| [UA-.NETStandard-Samples](https://github.com/OPCFoundation/UA-.NETStandard-Samples) | C# | GDS client workflows |
| [UA-Nodeset](https://github.com/OPCFoundation/UA-Nodeset) | XML | Information model and identifiers |
| [open62541](https://github.com/open62541/open62541) | C | Independent Push receiver |
| [node-opcua](https://github.com/node-opcua/node-opcua) | TypeScript | Independent implementation and IOP findings |
| [opcua-asyncio](https://github.com/FreeOpcUa/opcua-asyncio) | Python | Python stack behavior/limitations |
| [Cloud-Initiative-Reference-Solution](https://github.com/OPCFoundation/Cloud-Initiative-Reference-Solution) | C# | Embedded certificate-management workflows |

When reviewing these, inspect the **git history, closed issues, pull requests and regression tests**, not only the current source. The regression tests show which edge cases the maintainers had to fix in the field.

### 8.9 Proposed engineering backlog from the sources

The following is the consolidated backlog suggested by the vendor/IOP sources. It is an investigation list, not a claim that every item is a confirmed Trustpoint defect. Status refers to this document.

| Priority | Topic | Mapped items | Status |
|---|---|---|---|
| P0 | Secure initial trust establishment | SEC-03, GDS-07 | Partial (SEC-03 done; GDS-07 conditional) |
| P0 | CSR and issued-certificate validation | SEC-09 | Done |
| P0 | ApplicationUri and SAN preservation | SEC-09 | Done |
| P0 | Transaction lifecycle and failure recovery | WF-04, WF-10, METH-09, WF-11 | Done |
| P0 | Certificate-chain construction and validation | TL-02, SEC-02, SEC-10 | Done |
| P0 | TrustList merging and preservation | TL-07, TL-04 | Done |
| P0 | Certificate activation verification after `ApplyChanges` | WF-10 | Done |
| P1 | Dynamic certificate-group/type discovery | WF-03, METH-02 | Done |
| P1 | Independent certificate/trust-list/CRL scheduling | WF-02 | Done (single reconciliation task) |
| P1 | Idempotent operations and retry handling | OPS-04, METH-09, WF-11 | Done |
| P1 | Server-side vs externally generated keys | METH-04, WF-06, METH-12 | Done |
| P1 | Concurrent certificate-management operations | OPS-04, OPS-07 | Done |
| P1 | Vendor-specific resource limitations | TL-08, TL-06 | Done |
| P1 | Support for older Part 12 implementations | — | Not yet specified; add if older servers are in scope |
| P2 | `CertificateExpirationAlarm` integration | WF-02 | Open |
| P2 | `TransactionDiagnostics` integration | METH-08 | Done |
| P2 | `ApplicationConfiguration` proxy support | METH-10 | Open |
| P2 | Part 21 automated provisioning | — | Out of scope for certificate push |

**Reading rule:** sources explain failures and vendor behavior; they do not override the normative specification. Keep vendor limits and workarounds in configuration, not in the generic GDS protocol layer.

## 9. Additional defect validation (2026-11-27)

This pass validated the defect catalogue below against the current implementation.
`Covered` means existing code/tests already handle the case, `Fixed` means this
pass added a guard or test, `Open` maps to a new finding above, and `N/A` means
the defect is server-side or outside a CertificateManager client. Upstream
issue states are as reported by the catalogue and were not independently
re-checked.

### 9.1 Certificate issuance and validation

| Reported defect | Source | Result | Trustpoint evidence / action |
|---|---|---|---|
| Strict revocation checking prevents activation when the CRL is missing | .NET #2552 | Covered | WF-01 builds the trust list with CRLs before the certificate and applies both in one transaction; TL-05 requires CRLs by default. |
| `UpdateCertificate` ignores the configured security policy | .NET #3931 / PR #3936 | Covered | SEC-08 evaluates CSR and issued-certificate key/signature against the central `SecurityConfig`; the server's own policy is not readable and remains an out-of-band alignment item. |
| Insufficient CA `KeyUsage` validation | .NET PR #3948 | Fixed | SEC-10 validates `BasicConstraints.ca`, `keyCertSign` and `cRLSign` before a trust-list write. |
| Application-certificate renewal ignores configured trust stores | .NET PR #4678 | Covered | Renewal uses the same `opc_trust_store`; CA mode validates the current server certificate against that store. |
| Incorrect certificate-store resolution in scoped operations | .NET PR #4726 | N/A | Trustpoint addresses discovered `ServerConfiguration/CertificateGroups`, not Windows certificate stores; WF-03/METH-02 select the group/type. |
| Windows certificate-store private keys are not exportable | .NET Samples #644 | Covered | METH-12/WF-06 reuse the server key and use CSR-based issuance; no export of a device-private key is required. |

### 9.2 Transactions, concurrency and state management

| Reported defect | Source | Result | Trustpoint evidence / action |
|---|---|---|---|
| Ambiguous TrustList transaction start around `Open`/`CloseAndUpdate` | Mantis #9850 | Partial | WF-04/METH-09 use one session and one `ApplyChanges`; add a strict-server test for the Open → Write → CloseAndUpdate → Apply boundary. |
| Specification references a nonexistent status code | Mantis #9851 | Partial | Status codes are preserved and `BadInvalidState`/`BadBusy`/timeouts are retryable; the exact `CloseAndUpdate` code expected by each stack is still vendor-checked at runtime. |
| Concurrent TrustList operations can deadlock | Mantis #9852 | Fixed | OPS-07: a database-backed lock now serializes operations across Q workers, with expiry takeover. |
| Concurrent reads / file-handle cleanup | Mantis #9853 | Covered | `_read_trustlist` always closes the handle in `finally`, retries transient file-API errors, and the DB lock serializes same-device operations. |
| `RemoveCertificate` can leave an inconsistent TrustList | Mantis #9854 | N/A | Trustpoint does not call `RemoveCertificate`; `UpdateCertificate` replaces the active slot. Revisit if removal is added. |
| Repeated `ApplyChanges` causes a server memory-management failure | open62541 #8093 | Fixed | WF-11 records that `ApplyChanges` was attempted and stops the retry wrapper from issuing/applying a second certificate. |
| Failed keep-alive causes a GDS client deadlock | .NET PR #4623 | Partial | Channel/session timeouts are configurable and reconnect verification is performed, but there is no real-stack keep-alive interruption test (OPS-03). |

### 9.3 CSR, ApplicationUri and endpoint handling

| Reported defect | Source | Result | Trustpoint evidence / action |
|---|---|---|---|
| `CreateSigningRequest` omits DNS/IP SANs | node-opcua IOP | Covered | SEC-09 validates and preserves URI/DNS/IP SANs; the locally generated CSR fallback includes ApplicationUri, IP and DNS. |
| A CA-issued certificate chain breaks `ActivateSession` | node-opcua IOP / asyncua | Fixed | METH-14 peels the leading certificate from concatenated DER in discovery and CA validation; the client chain is built separately. |
| Containerized server advertises an unreachable hostname | node-opcua IOP | Covered | WF-08: `opc_server_url` overrides the connection address while certificate identity remains verified. |
| Advertised endpoint loses its resource path | node-opcua IOP | Covered | WF-08 preserves full endpoint URLs including `/application/server`. |
| Connection failure hides the actual status code | node-opcua IOP | Covered | OPS-06 keeps the symbolic name and hex code and adds operation-stage hints. |
| TrustList operations return incorrect status codes | node-opcua IOP | Partial | Method-specific errors are preserved and classified; Mantis 9851 is not independently resolved for every stack. |
| Incomplete certificate chains are accepted into the TrustList | node-opcua IOP | Fixed | SEC-10 rejects CA material that cannot sign certificates; TL-03 builds the full chain from the issuing CA to the root. |
| CRLs are not cleaned up after CA removal/rollover | node-opcua IOP | Fixed | TL-09: previous managed fingerprints are pruned before merge; external entries are preserved. |
| `GetRejectedList` returns certificates outside the intended scope | node-opcua IOP | Covered | METH-15 reads it globally, labels it as global and never attributes entries to the selected group. |
| Concatenated DER causes an `ExtraData` parse error | asyncua | Fixed | METH-14 applies leaf extraction to discovery and CA validation. |

### 9.4 User-reported symptoms

| Reported problem | Source | Result | Trustpoint evidence / action |
|---|---|---|---|
| No communication after apparently successful enrollment | OPC Foundation forum, 2022 | Covered | WF-10 reconnects with the new truststore and reports verification failure without marking an applied update as failed. |
| Private key missing after an upgrade; key generation exception | OPC Foundation forum, 2024 | Covered | WF-06/METH-12 use CSR-based issuance and key reuse; the server key is never assumed to be exportable. |
| Null-value exception when registering an application | .NET Samples #702 | N/A | Trustpoint does not register applications (GDS-02 is conditional). Validate metadata if a GDS client is added. |

### 9.5 Siemens S7-1500 validation failures

Source: Siemens *Dynamic certificate management with SIMATIC S7-1500: OPC UA GDS Push, V1.1* (March 2026).

| Symptom | Status | Trustpoint evidence / action |
|---|---|---|
| Incorrect CPU/client clock | Partial | OPS-08 names clock skew in the `BadSecurityChecksFailed` hint; Trustpoint does not synchronize the device clock. Document NTP/time-sync as an installation prerequisite. |
| Invalid certificate signature | Covered | OPS-08 hint; SEC-09/`_validate_csr_identity` reject changed identity before signing. |
| Missing issuer certificate | Covered | WF-01/TL-03 push the full issuer chain and CRLs before the certificate. |
| ApplicationUri mismatch | Covered | SEC-09 compares the CSR ApplicationUri with the current certificate; OPS-08 hints the cause. |
| Unsupported private-key format | Covered | WF-06 selects an advertised format (PFX, PEM, PKCS#8) and OPS-08 hints `BadNotSupported`. |
| Incorrect certificate group or type | Covered | WF-03/METH-02 filter by `Purpose`/`CertificateTypes`; OPS-08 hints `BadInvalidArgument`. |
| Insufficient permissions | Covered | GDS-06 maps `BadUserAccessDenied` to the SecurityAdmin/certificate-management role. |
| Hardware-config download does not activate while runtime GDS certificates exist | Open | WF-12: inventory shows the actual slots, but no conflict warning or automatic reset; recovery remains manual. |

### 9.6 Additional implementation defects

| Reported defect | Source | Result | Trustpoint evidence / action |
|---|---|---|---|
| TrustList writes append instead of replacing the masked lists | node-opcua #1761 / #1776 | Covered by design | TL-07 intentionally merges with existing entries; `SpecifiedLists=All`. Add a read-back assertion to verify the resulting contents against the mask. |
| Sessions remain active after the client certificate is removed from the TrustList | node-opcua | N/A | SEC-11: session invalidation is server policy; Trustpoint reconnects after updates and does not treat trust removal as live-session revocation. |
| CA-signed client certificate rejected despite permissive provisioning | .NET #2020 | N/A | Trustpoint does not assume provisioning/auto-accept modes trust arbitrary CA hierarchies; the server must trust the domain CA explicitly. |
| Certificates pushed by Unified Automation UaGDS are not accepted by open62541 | open62541 #5831 | Conditional | Verify actual Push capabilities with `GetCertificates`/`SupportsTransactions` before pushing; root cause is unconfirmed. Inventory helps diagnose. |
| Incorrect `ServerConfiguration` URI values | .NET PR #4592 | Partial | Discovery captures endpoint URLs and metadata but does not validate the server's ApplicationUri/ProductUri. Add validation if configuration management is in scope. |

### 9.7 Sources added by this pass

| Source | Relevance |
|---|---|
| [.NET #3936](https://github.com/OPCFoundation/UA-.NETStandard/pull/3936) / [PR #3948](https://github.com/OPCFoundation/UA-.NETStandard/pull/3948) | Server policy handling and CA `KeyUsage` validation (SEC-08, SEC-10). |
| [.NET #4678](https://github.com/OPCFoundation/UA-.NETStandard/pull/4678) / [PR #4726](https://github.com/OPCFoundation/UA-.NETStandard/pull/4726) | Renewal trust stores and scoped certificate-store resolution (WF-08, METH-02). |
| [.NET #4623](https://github.com/OPCFoundation/UA-.NETStandard/pull/4623) | Keep-alive failure handling (OPS-04, OPS-07). |
| [.NET #4592](https://github.com/OPCFoundation/UA-.NETStandard/pull/4592) | `ServerConfiguration` metadata correctness (METH-07). |
| [.NET #2020](https://github.com/OPCFoundation/UA-.NETStandard/issues/2020) | Permissive provisioning does not imply CA-hierarchy trust (N/A). |
| [.NET Samples #644](https://github.com/OPCFoundation/UA-.NETStandard-Samples/issues/644) / [#702](https://github.com/OPCFoundation/UA-.NETStandard-Samples/issues/702) | Non-exportable keys and registration metadata (WF-06, N/A). |
| [node-opcua #1761](https://github.com/node-opcua/node-opcua/issues/1761) / [#1776](https://github.com/node-opcua/node-opcua/pull/1776) / [#1779](https://github.com/node-opcua/node-opcua/pull/1779) | Trust-list mask/append behavior, status codes, chain completeness and CRL cleanup (TL-07/TL-09/METH-05). |
| [open62541 #5831](https://github.com/open62541/open62541/issues/5831) | Cross-vendor Push capability mismatch (OPS-03). |
| Siemens *Dynamic certificate management with SIMATIC S7-1500: OPC UA GDS Push, V1.1* (March 2026) | Clock, signature, issuer, URI, key-format, group/type and permission failures (OPS-08, SEC-09, WF-03, GDS-06). |
| STEP 7 V21 readme | Hardware-configuration vs runtime-managed certificate conflict (WF-12). |

**Rule:** these are field reports and regression-test leads, not normative
requirements. Confirm each against the target firmware and Part 12 before
changing the generic protocol layer; keep vendor-specific workarounds in
configuration.

## 10. Production-hardening verification (2026-11-28)

This pass reviewed the supplementary `GDS_PUSH_PRODUCTION_HARDENING.md` findings against the local implementation, the pinned `asyncua` 2.1.0 stack and the normative Part 12 v1.05.07 text. Normative text used as the deciding source:

- §7.10.3: `SupportsTransactions` FALSE **or absent** means no rollback transaction, but changes may still be delayed until `ApplyChanges`.
- §7.7.2: the CertificateManager determines update necessity **for each CertificateType in a group**, and `ApplyChanges` is required whenever a method returns `ApplyChangesRequired=TRUE`.
- §7.10.8: `GetCertificates` is optional and requires an authenticated SecurityAdmin session.
- §7.10.9: closing/abandoning the Session discards pending changes; activation may close SecureChannels.
- §7.10.10: a repeated `CreateSigningRequest` for the same group/type discards an unactivated generated key pair.
- §7.10.3: supported private-key format identifiers are PEM, PFX and PKCS8; the array is empty when external key import is not allowed.

### 10.1 HARD findings

| Finding | Classification | Evidence and change | Regression | Remaining limit |
|---|---|---|---|---|
| HARD-01 / METH-09, WF-04, WF-10, WF-11 | Confirmed defect — fixed | `_supports_transactions` defaulted to true when the property was absent, and `_apply_changes` returned early when transactions were unsupported even if a method returned `ApplyChangesRequired=true`. `_supports_transactions` now defaults to false (§7.10.3) and only governs `CancelChanges`; `_apply_changes` always runs when required. Closing the session discards staged changes on non-transactional/absent-property servers. | `test_apply_changes_required_without_transactions_is_honored`, `test_apply_changes_runs_even_without_transaction_support`, `test_cancel_skips_when_transactions_are_unsupported`, `test_transactions_are_absent_not_assumed` — pass. | A server that advertises transactions but is non-compliant still depends on its own rollback behaviour; Trustpoint never assumes cancellation undoes completed writes. |
| HARD-02 / WF-02, METH-02, METH-08, OPS-03 | Confirmed defect — fixed | `_read_group_certificates` returns `None` for an unavailable `GetCertificates` and `{}` for a known empty group; an authorization or security-mode failure raises a GDS error with its status code instead of being treated as an older server. A single application group on a legacy server falls back to the authenticated endpoint leaf; multiple groups do not infer each other's slots. Unknown inventory is reported and does not trigger an automatic renewal. | `test_read_group_certificates_distinguishes_unknown_from_empty`, `test_get_certificates_access_denied_is_not_treated_as_legacy`, `test_legacy_single_group_uses_authenticated_endpoint_certificate`, `test_unknown_inventory_is_not_inferred_as_due` — pass. | Fallback still requires a single application group; multiple legacy groups without `GetCertificates` remain explicitly unknown. |
| HARD-03 / WF-02, WF-03, METH-02, METH-08 | Partly fixed — periodic selection remains limited | Discovery builds a slot per installed `CertificateType`; periodic renewal skips healthy and known-empty slots but selects only one due slot per group per run. Manual updates process all installed slots, and the pinned truststore supports multiple server leaves. Active types forbidden by `SecurityConfig` are exposed as `unpermitted_certificate_types` in the inventory. | `test_due_slots_ignore_healthy_and_empty_slots`, `test_renewal_selects_all_due_slots_per_group` (slot helper), `test_discovery_prefers_current_certificate_type`, `test_refresh_certificate_inventory_returns_json_safe_summary` cover the respective helpers and inventory. | The all-slot helper is used by manual updates; periodic reconciliation still selects one candidate. ECC SecureChannel support remains an `asyncua` capability limit. |
| HARD-04 / WF-06, WF-11, METH-01, METH-12, METH-13, OPS-04, OPS-17 | Confirmed defect — fixed for automatic retry; residual recovery | `_certificate_mutation_started` is set before `CreateSigningRequest`; the task retry wrapper stops once the CSR/issuance stage has begun, in addition to the existing stop after `ApplyChanges`. This avoids discarding a pending server key (§7.10.10). Issued certificates are checked for the exact CSR public key before upload. | `test_manual_certificate_update_stops_after_certificate_mutation`, `test_sign_csr_rejects_issued_certificate_with_different_key` — pass. | A process crash or lost CA response after issuance still lacks a durable pending-issuance record; next reconciliation may reissue. No unencrypted key material is persisted or logged. |
| HARD-05 / WF-04, WF-09, WF-10, WF-11, TL-07, TL-09 | Confirmed defect — fixed for verification/gating | Reconnect verification can now pin the exact expected new leaf. The pinned truststore is replaced only after that verification succeeds; managed ownership and rollover certificate completion are committed only when reconnect and TrustList read-back both succeed. An applied-but-unverified certificate returns failure without replacing the local pin or marking onboarding complete. Reconciliation also recognizes a replacement certificate that is already active from an interrupted earlier run and records it without reissuing. | `test_unverified_certificate_is_not_persisted_to_truststore`, `test_trustlist_reconnect_failure_does_not_commit_managed_state`, existing combined/apply-once tests — pass. | A crash after remote activation but before the local truststore commit can leave the local pin on the old certificate. Recovery is manual or via CA validation; durable pending-activation state remains open (OPS-09). |
| HARD-06 / WF-01, WF-04, TL-03, TL-05 | Confirmed defect — fixed for reachable paths | The combined manual and periodic paths already stopped before the certificate when any TrustList write failed. The standalone `update_server_certificate` path is not used by the UI/tasks; it now refuses to proceed unless every targeted TrustList already contains the required issuer/CRL fingerprints. | `test_standalone_certificate_update_requires_existing_trust_material`, `test_combined_update_stops_on_trustlist_failure`, existing reconcile trust-list failure tests — pass. | A non-transactional server can still have partial writes if its connection drops mid-TrustList; the failure is reported and the next reconciliation re-reads actual state. |
| HARD-07 / SEC-02, SEC-03, SEC-08 | Confirmed defect — fixed for identity binding | CA mode previously accepted any discovered leaf that chained to the truststore. `_validate_discovered_server_identity` requires exactly one ApplicationUri, matches the endpoint's advertised ApplicationUri and host, preserves a previous non-CA leaf identity from the truststore, and without a previous leaf requires the configured endpoint host in the certificate. Pinned mode remains exact-match through `asyncua`. | `test_ca_mode_rejects_certificate_for_another_application`, `test_ca_mode_rejects_wrong_hostname`, `test_ca_mode_preserves_previous_leaf_identity`, `test_ca_mode_without_previous_leaf_checks_configured_host` — pass. | Server-leaf revocation and full RFC 5280 path constraints are not checked by this helper. A planned NAT hostname change requires the previous leaf in the truststore. |
| HARD-08 / SEC-08, SEC-09, METH-01, METH-13 | Partly covered, partly fixed | Proof of possession already existed via `parse_csr` → `verify_csr_signature`; profile validation and `SecurityConfig` preflight already existed. Added rejection of extra URI/DNS/IP SANs not present in the current certificate and explicit final-certificate public-key equality with the CSR. | `test_validate_csr_identity_rejects_extra_application_uri`, `test_sign_csr_rejects_issued_certificate_with_different_key`, existing invalid-CSR/SAN tests — pass. | Real vendor CSRs and all RSA/ECC profile combinations still need field testing. Subject changes beyond CN are profile-controlled rather than individually authorized. |
| HARD-09 / TL-02, TL-05, TL-07, TL-09, SEC-10 | Confirmed defect — fixed | CRLs are merged by issuer key using Authority Key Identifier, so same-DN/different-key rollover CAs keep both CRLs; a lower CRL number never replaces a newer one, and an unnumbered incoming CRL does not replace a numbered existing CRL. `_validate_crl` verifies the CRL signature, rejects future `thisUpdate`, expired `nextUpdate`, delta and indirect CRLs before writing. | `test_crl_merge_keeps_same_subject_different_keys`, `test_crl_merge_does_not_replace_newer_information`, `test_crl_merge_keeps_numbered_crl_over_unnumbered_incoming`, `test_crl_validation_rejects_wrong_signature`, `test_crl_validation_rejects_future_and_delta_crls` — pass. | CRLs without AKI and identical subject DNs cannot be distinguished by name alone; such material is a documented interoperability limit and should carry AKI. |
| HARD-10 / WF-06, METH-04, METH-07, METH-12, METH-13 | Confirmed defect — fixed | Automatic external-key fallback now occurs only for `BadNotSupported` with at least one advertised key format and `HasSecureElement=false`. `BadInvalidState` is reported as transient and does not trigger key replacement; an ignored rollover on a secure-element server is not forced. Formats remain exactly the advertised PEM/PFX/PKCS8 identifiers. | `test_secure_element_blocks_external_key_fallback`, `test_transient_invalid_state_does_not_trigger_external_key`, existing generated-key upload tests — pass. | A server that advertises a format but enforces a stricter vendor key-origin policy still rejects the upload; the error is surfaced. |

### 10.2 OPS findings

| Finding | Classification | Status and evidence | Remaining limit |
|---|---|---|---|
| OPS-09 | Confirmed gap, partially covered | Inventory-based reconciliation and expected-certificate verification reduce blind reissuance after a crash. No durable pending-activation/pending-issuance record is added. | Crash between remote activation and local truststore/ownership commit can require manual recovery. |
| OPS-10 | Confirmed defect — fixed for release race | `_acquire_device_lock` returns the acquisition timestamp as owner token; `_release_device_lock` deletes only a matching owner. `test_expired_owner_cannot_release_a_newer_lock` passes. | A live worker whose lease expires can still overlap a takeover because remote OPC UA Method calls cannot be fenced. Lease renewal and shorter conservative timeouts are future work. |
| OPS-11 | Confirmed gap — documented product decision | Duplicate management targets are not detected by application identity. | Requires an explicit product workflow; IP/URI alone is not globally unique. |
| OPS-12 | Partial | Post-write TrustList verification detects an external change; ownership is not committed on mismatch. | No conditional TrustList update exists in Part 12, so a read/write race cannot be eliminated; it is only detected. |
| OPS-13 | Confirmed gap — not implemented | No proactive expiry alert or blocked/recovery state beyond the renewal threshold and failed reconciliation audit. | Add using existing notification infrastructure if required; never bypass authentication. |
| OPS-14 | Confirmed gap — not implemented | No fleet-wide concurrency bound or scheduling jitter; each device task is independent. | Product/operations decision; avoid synchronized retries at deployment scale. |
| OPS-15 | Confirmed gap — product decision | No maintenance-window deferral. TrustPoint warns about expected disconnect/restart only through the operation result. | New scheduling policy would be a separate product feature; revocation urgency must remain immediate. |
| OPS-16 | Partial | Inventory is read from the device on each reconciliation; identity is not auto-adopted after drift. | Persistence after engineering download/restart must be verified on real hardware. |
| OPS-17 | Partial — overlaps HARD-04 | Automatic task retries no longer restart CSR/key generation; pending issuance is not durably correlated. | A lost CA response with an undiscoverable issued certificate remains an operator/CA reconciliation case. |
| OPS-18 | Covered — diagnostic only | `refresh_certificate_inventory()` reads `ServerStatus.CurrentTime` as `ns=0;i=2258`, stores `server_time` and `time_skew_seconds`, and warns above 60 seconds. PLC time is never changed. | Skew is diagnostic only. |
| OPS-19 | Partial — improved | Write chunks and TrustList reads are clamped to `MaxByteStringLength`; aggregate size still uses `MaxTrustListSize`, configured entry/element limits and serialized size. | No test for interrupted transfer cleanup or negotiated transport message limits beyond the byte-string limit. |
| OPS-20 | Covered | `GetRejectedList` is read globally, labelled global and never attributed to a selected group; an empty response is not treated as proof that no certificates were rejected. | Scope remains server-wide/default-group per §7.10.12. |

### 10.3 Reopened baseline items

| Original ID | Why reopened | Result |
|---|---|---|
| WF-02 | Per-group expiry hid an expiring non-selected certificate type in the same group. | Per-slot due detection and multi-pin support added. Manual updates process all installed slots; periodic reconciliation still selects one due slot per group per run. |
| METH-09 | `SupportsTransactions=false` wrongly suppressed required `ApplyChanges`. | Transaction support and activation separated; closed again. |
| OPS-07 | Unconditional lock deletion allowed an expired worker to delete a newer worker's lock. | Owner-token conditional release; closed again. |
| WF-01 | The baseline described a standalone certificate path continuing without trust material. | Product paths already use the combined workflow; standalone path now preflights existing trust material. |
| SEC-02 / SEC-09 / SEC-10 | CA trust alone did not bind identity; CSR extra SANs and CRL signatures/freshness were not fully checked. | Identity binding, extra-SAN rejection, CRL signature/freshness/AKI merge added. |

### 10.4 Commands and observed results

Run in this workspace on 2026-11-28 with the local `.venv`:

| Command | Result |
|---|---|
| `.venv/bin/python -m pytest trustpoint/request/tests/test_gds_push_service.py -q --no-header --disable-warnings` | 174 passed |
| `.venv/bin/python -m pytest trustpoint/request/tests/test_gds_push_authentication.py trustpoint/request/tests/integration/test_gds_push_workflow.py trustpoint/devices/tests/test_tasks.py trustpoint/devices/tests/test_opc_ua_gds_push_config.py trustpoint/devices/tests/test_gds_push_audit_regressions.py trustpoint/devices/tests/test_gds_push_domain_renewal.py trustpoint/pki/tests/test_ca_rollover_model.py trustpoint/pki/tests/test_ca_rollover_service.py trustpoint/pki/tests/test_rollover_tasks.py trustpoint/pki/tests/test_views_ca_rollover.py -q --no-header --disable-warnings` | 161 passed, 2 skipped |

These are mocked/unit tests. The open62541 workflow was not executed in this pass; certificate renewal against an independent real stack and Siemens/Beckhoff physical devices remains unverified (OPS-03). No CTT, IOP or confidential source result is claimed.

### 10.5 Material issues that remain open

1. **Durable activation/issuance recovery (OPS-09/OPS-17):** a crash after remote mutation or a lost CA response is reconciled from inventory where possible, but there is no persistent pending-operation record. A lost response can therefore still require operator action and may lead to one reissuance.
2. **CA rollover peer readiness (§6 of the hardening review):** the rollover gate proves GDS Push deployment and certificate replacement only. Independent SCADA/engineering peers must be confirmed before retiring the old issuer; this is a product/operations decision, not silently assumed.
3. **Server-leaf revocation and full path constraints (HARD-07):** CA validation checks chain-to-truststore, validity, identity and host, but does not evaluate CRLs for the remote server leaf or enforce every RFC 5280 path constraint. Do not claim that as implemented.
4. **Legacy multiple-group inventory (HARD-02):** without `GetCertificates`, only a single application group can be inferred from the authenticated endpoint. Multiple groups remain unknown and may be reported as due rather than silently skipped.
5. **Hardware and independent-stack evidence:** no new Siemens S7-1500, Beckhoff TwinCAT, .NET GDS or CTT result was produced. Existing vendor limits remain configuration inputs, not protocol constants.
6. **Periodic renewal of multiple active certificate slots per group (HARD-03/WF-02):** due detection is per slot and the truststore supports multiple server leaves. Manual updates process all installed slots, but periodic reconciliation still selects only one due slot per group per run. Processing all due slots in periodic reconciliation remains open.

## 11. Application Credential mapping extension (2026-11-28)

This extension adds multi-credential management on top of the existing GDS Push
workflow. It reuses `IssuedCredentialModel`, the certificate profile editor,
domain profile allow-lists, `SecurityConfig`, issuance processors, audit records
and renewal scheduling. It does not add ManagedApplications or a GDS server.

### 11.1 Backlog and implementation

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| AC-01 | Discover all certificate groups, purposes and certificate types, including HTTPS/TLS | Implemented | `GdsPushService._discover_certificate_groups(application_only=False)` and `refresh_certificate_groups()` store `opc_gds_push_certificate_groups` on the device. |
| AC-02 | Configure group/type per Application Credential | Implemented | `GdsPushCertificateMapping` (one-to-one with `IssuedCredentialModel`) plus the mapping page and form. |
| AC-03 | Default profile mapping for OPC UA types | Implemented | `CertificateTypes.DEFAULT_PROFILE_BY_TYPE_ID`: application types → `opc_ua`, HTTPS/TLS server → `tls_server`, TLS client → `tls_client`, user → `user_client`. |
| AC-04 | Group-specific and credential-specific profile overrides | Implemented | `OpcUaGdsPushConfig.opc_gds_push_group_profile_overrides` and `GdsPushCertificateMapping.profile_override`; resolution order documented in §11.2. |
| AC-05 | Select/clone/adapt profiles in the existing editor | Implemented | Mapping page links to the certificate profile editor; `CertProfileConfigView` supports `?clone=<id>` to prefill a copy. |
| AC-06 | Restrict to domain-enabled profiles | Implemented | Mapping form and model `clean()` use `DomainModel.get_allowed_cert_profile_names()`; deployment re-checks. |
| AC-07 | Validate type/security compatibility | Implemented | `validate_profile_for_certificate_type` checks EKU compatibility; CSR key family is checked against RSA/ECC certificate types; `SecurityConfig` still validates key/signature policy. |
| AC-08 | Independent issuance, renewal, deployment status and verification | Implemented | `update_mapped_credentials()` evaluates each mapping against its actual slot, applies once, verifies via `GetCertificates`, stores per-mapping status/message/fingerprint and advances the mapping to the latest issued credential. Revoked/expired mapped credentials are rejected. Aggregate success is false for failures, unverified results and unavailable inventory; recent unknown-inventory deployments are not reissued again within the configured renewal interval. |
| AC-09 | TrustList ownership and synchronization per certificate group | Implemented | Mapped groups reuse `_read_trustlist`, `_effective_trustlist`, `_write_trustlist`; verification uses a fresh client and non-application groups, then records the per-group managed state using the existing helpers. |
| AC-10 | Prevent conflicting slot mappings | Implemented | DB unique constraint `unique_gds_push_certificate_slot_mapping` plus form validation. The management certificate slot is rejected because it remains owned by the existing pinned server-certificate workflow. |
| AC-11 | Preserve unmapped groups/certificates | Implemented | Only explicitly mapped groups/types are updated; discovery does not auto-enable groups. Migration only adds nullable/default-empty configuration. |
| AC-12 | HTTPS without OPC UA identity rules, verified through configured endpoint | Implemented | Mappings for HTTPS/TLS types pass `require_opcua_identity=False`; optional `opc_gds_push_https_endpoint_url` is compared to the deployed leaf fingerprint. |
| AC-13 | Preserve existing GDS Push configurations through migration | Implemented | `devices/0004_gds_push_application_credentials.py` adds empty mapping/config fields and the mapping table only. |
| AC-14 | Common Name uniqueness retained | Implemented | Existing credential issuance keeps its Common Name uniqueness rules. Mapping an already-issued credential does not recheck historical duplicate CNs created by earlier renewals. |
| AC-15 | Initial scope: OPC UA application, HTTPS, TLS server/client, vendor-specific types | Implemented for configured mappings | Default items AC-03; vendor-specific types use the credential profile or an explicit override. |
| AC-16 | Full simultaneous multi-slot renewal per group | Partial | The pinned truststore supports multiple server leaves. Manual updates process all installed slots, but periodic reconciliation renews only one due slot per group per run. |

### 11.2 Profile resolution

1. `GdsPushCertificateMapping.profile_override`
2. `OpcUaGdsPushConfig.opc_gds_push_group_profile_overrides[group_node_id]`
3. `CertificateTypes.DEFAULT_PROFILE_BY_TYPE_ID[type_id]`
4. `IssuedCredentialModel.certificate_profile`

Only profiles enabled for the device's domain are accepted. The profile's EKU
must match the slot kind, and the issued key/signature is checked by
`SecurityConfig`.

### 11.3 Tests

Added in `trustpoint/request/tests/test_gds_push_service.py`:

- all-group discovery includes HTTPS and the TLS profile default;
- default OPC UA/HTTPS/TLS profile mapping;
- profile/type EKU incompatibility;
- credential override precedence;
- conflicting slot mapping rejection;
- HTTPS mapping skips OPC UA identity and uses the TLS profile;
- duplicate Common Name rejection;
- profile not enabled for the domain;
- two credentials on one device renew independently;
- mapping an existing credential after normal renewals created duplicate CNs;
- rejection of the management certificate slot;
- aggregate failure and unknown-inventory no-reissue behaviour.

Observed:

- Combined GDS/task/config/audit/help/CA-rollover suite:
  `.venv/bin/python -m pytest trustpoint/request/tests/test_gds_push_service.py trustpoint/devices/tests/test_tasks.py trustpoint/devices/tests/test_opc_ua_gds_push_config.py trustpoint/devices/tests/test_gds_push_audit_regressions.py trustpoint/devices/tests/test_gds_push_domain_renewal.py trustpoint/devices/tests/test_forms/test_base_credential_forms.py trustpoint/help_pages/tests/test_devices_help_views.py trustpoint/pki/tests/test_ca_rollover_model.py trustpoint/pki/tests/test_ca_rollover_service.py trustpoint/pki/tests/test_rollover_tasks.py trustpoint/pki/tests/test_views_ca_rollover.py -q --no-header --disable-warnings`
  → 404 passed.

### 11.4 Remaining limits

- Manual OPC UA management certificate updates support multiple installed slots
  and multiple pinned server leaves. Periodic reconciliation still renews only one
  due slot per group per run; simultaneous periodic renewal remains open.
- Mapped issuance uses the device `CreateSigningRequest` flow. A credential
  whose private key cannot be generated by the target server still depends on the
  server's supported key import formats and secure-element policy. The mapping
  advances to the latest issued credential; earlier credential records remain in
  CLM history.
- HTTPS endpoint verification is a fingerprint comparison against the configured
  URL; it is not a full application-level health check.
- No real HTTPS/TLS target, Siemens/Beckhoff hardware or CTT run was performed
  in this pass.
