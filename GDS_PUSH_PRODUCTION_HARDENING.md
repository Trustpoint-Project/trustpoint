# Trustpoint OPC UA GDS Push — Production hardening review

**Date:** 2026-11-28  
**Status:** Review and implementation task for the local coding agent  
**Baseline:** `GDS_PUSH_GAP_ANALYSIS.md` (revision reporting 53 of 62 items done)  
**Normative baseline:** OPC UA Part 12 v1.05.07, plus relevant Parts 4 and 6  
**Scope:** Direct CertificateManager-to-server PushManagement, not a full GDS.

## 1. Task

Review the current Trustpoint GDS Push implementation against the findings below. Concentrate on production failure modes, interoperability with older and constrained devices, security validation, recovery, and lifecycle correctness rather than adding optional OPC UA features.

Read the current `GDS_PUSH_GAP_ANALYSIS.md`, relevant implementation files, callers, models, migrations, certificate profiles, tests, documentation and CI workflows before modifying code. The baseline document describes the intended implementation; it is not proof that the implementation behaves as described. Some findings may already be fixed in the current branch.

For every finding:

1. Read the referenced normative requirements and upstream sources. Verify the applicable revision and target stack/firmware. Do not treat a reference implementation or forum post as normative.
2. Locate the actual code path and its callers. Record evidence with file/symbol/line references and an observed or reproducible failure case.
3. Classify the finding as confirmed defect, missing test/evidence, documented limitation, already covered, or not applicable.
4. Fix confirmed defects with the smallest safe change. Add focused regression tests. Do not implement speculative features simply because they are listed here.
5. Update the existing backlog and verification checklist, including previously closed items if their completion claims are not justified. Preserve traceability to the original IDs.

Priorities below are proposed investigation priorities, not assertions that Trustpoint contains all of these bugs. For larger product decisions or architectural changes, document the alternatives and blockers instead of introducing a large unapproved refactor.

## 2. Established product decisions and constraints

- Trustpoint is a direct CertificateManager client. Full Part 12 §6 GDS directory/discovery services, proxy `ManagedApplications`, and unrelated optional endpoint configuration features are deferred.
- `SecurityConfig` is the authoritative cryptographic policy. Reuse its policy metadata, validators, certificate utilities and existing models. No duplicate security-policy configuration or silent fallback to disallowed algorithms.
- Select compatible advertised endpoints, certificate types and key algorithms; distinguish certificate issuance support from SecureChannel support in the installed `asyncua` version.
- Reconciliation is scheduled periodically; renewal is based on actual certificate expiry and explicit policy/manual requests. TrustList changes are evaluated independently. Skip unchanged state.
- Managed TrustList mode is the default. Preserve externally managed material and prune only positively identified obsolete Trustpoint-owned entries. Authoritative mode is opt-in with a removal preview. Preserve unrelated certificate groups.
- Use existing domain, TrustStore, CA rollover, RBAC and audit functionality. Do not confuse the local TrustStore used to authenticate a remote server with the TrustList deployed to that server.
- Keep device-specific limits and workarounds in explicit device/firmware capabilities or configuration, not in generic protocol logic.
- Do not automatically reset/restart PLCs, bypass certificate validation, weaken revocation checks, truncate CRLs, or silently adopt a changed device identity to recover a connection.
- Prefer testable, incremental corrections to new generic frameworks. Do not add a separate scheduler or persistent subscription service solely for optional alarms.

## 3. P0/P1 correctness and protocol interoperability

### HARD-01 — Separate transaction support from activation requirements [P0]

**Existing items:** METH-09, WF-04, WF-10, WF-11.

**Evidence in baseline:** METH-09 states that `SupportsTransactions=false` skips `ApplyChanges` and `CancelChanges`. This conflates transaction semantics with activation. Part 12 describes non-transactional servers that may still defer changes and return `ApplyChangesRequired=true`; batching changes without transaction support can have undefined results.

**Required investigation/fix:**

- Interpret the result of each modifying method (`UpdateCertificate`, `CloseAndUpdate`, etc.) according to the applicable method contract. Honor `ApplyChangesRequired` even if transactions are unsupported.
- For a server with verified transaction support, stage compatible changes and commit according to the transaction rules. For a legacy/non-transactional server, use individual operations and activation/verification boundaries as required; do not assume cancellation will roll back earlier writes.
- If `SupportsTransactions` is absent, use a conservative capability-dependent path. Do not infer support merely because `ApplyChanges` exists.
- Keep necessary issuer certificates and CRLs available before certificate activation. Determine whether an older server needs trust material activated before accepting the next certificate update.
- Preserve the original status code and distinguish immediate activation, staged changes, incomplete operations and unknown results.

**Acceptance tests:** transaction-enabled server; non-transactional server returning true; non-transactional server returning false; property absent; failure after one non-transactional operation succeeded; no redundant commit when no changes require it.

**Sources:** [Part 12 §7.10.2](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10.2), [§7.10.3](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10.3), [§7.10.5](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10.5), [§7.10.9](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10.9), [§7.8.2](https://reference.opcfoundation.org/specs/OPC-10000-12/7.8.2).

### HARD-02 — Handle missing GetCertificates and older information models [P1]

**Existing items:** WF-02, METH-02, METH-08, OPS-03.

`GetCertificates` is optional in the current model. A server may offer PushManagement but not inventory methods introduced in newer revisions. Treat method absence differently from authorization or transport failure.

- Prefer authenticated `GetCertificates` data where available. Pass the correct explicit group identifier.
- Where justified, fall back to the authenticated endpoint certificate for a known matching application certificate slot. An unauthenticated discovery response is not authoritative inventory.
- If the exact slot or certificate cannot be established, report unknown state and do not silently conclude that renewal is unnecessary. Do not use one endpoint's certificate to infer all other slots.
- Test legacy application groups advertising the base `ApplicationCertificateType`, optional fields absent, and vendor-specific nodes. Resolve namespace URIs and NodeIds correctly across connections.
- Keep legacy compatibility separate from relaxing cryptographic or identity validation.

**Acceptance:** renewal of a known single application slot without `GetCertificates`; distinguish empty inventory, unknown inventory and access denied; explicit unsupported/unknown slots; namespace-index change between connections.

**Sources:** [Part 12 §7.10.3](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10.3), [§7.10.8](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10.8), [§7.8.3](https://reference.opcfoundation.org/specs/OPC-10000-12/7.8.3), [UA NodeSets](https://github.com/OPCFoundation/UA-Nodeset). Verify exact method numbering and optionality in the pinned revision.

### HARD-03 — Reconcile each certificate slot, not only each group [P1]

**Existing items:** WF-02, WF-03, METH-02, METH-08; `_certificate_group_due`, `_discover_certificate_groups`, `_select_application_certificate_type`.

A group may contain several active certificate types. A healthy preferred RSA slot does not imply a healthy ECC slot in the same group. The specification's update workflow determines whether an update is needed for each certificate type.

- Model renewal decisions by device + stable certificate group + certificate type, retaining the existing type where allowed.
- Only issue for installed/explicitly required slots, not every advertised supported type. Distinguish an empty slot from an expiring or unknown slot.
- Report disallowed or unsupported active slots explicitly. Do not claim a healthy device/group when one active slot is unmanageable.
- Separate support for signing an ECC CSR from support for using an ECC SecureChannel; only promise combinations verified on the installed client and target server.

**Acceptance:** one valid RSA certificate, one expiring ECC certificate, one unpopulated slot; renew only the due/manageable slot; report any unsupported due slot. Verify the intended slot after activation.

**Source:** [Part 12 §7.7.2](https://reference.opcfoundation.org/specs/OPC-10000-12/7.7.2), [§7.8.3](https://reference.opcfoundation.org/specs/OPC-10000-12/7.8.3).

### HARD-04 — Make CSR generation and issuance retry-safe [P0]

**Existing items:** WF-06, WF-11, METH-01, METH-12, METH-13, OPS-04; `_sign_csr`, `_update_single_certificate`, `_run_combined_update`.

A second `CreateSigningRequest` for the same group/type can replace a pending generated key. A failure after CSR creation or issuance but before activation can therefore make a previously issued certificate unusable. The baseline only explicitly blocks whole-operation retries after `ApplyChanges` has been sent.

- Inspect every retry boundary, including the path before `ApplyChanges`, CA timeouts and worker crashes. Do not restart CSR/key generation and issuance blindly.
- Correlate the operation, certificate slot, CSR or CSR hash, public-key fingerprint, issued certificate ID/fingerprint and remote stage. Reuse existing issuance records/operation state where possible.
- Retry only a safe stage; reuse pending issuance when its key and server state can be verified. If regeneration is necessary, record the old issuance as abandoned/superseded and apply the existing revocation/cleanup policy as appropriate.
- A lost response is not proof that the remote call failed. Reconcile before another mutation. Never store unencrypted external private keys or log private-key/credential material in retry state.

**Acceptance:** timeout after CSR, after CA request, after issuance, during `UpdateCertificate`; process crash before activation; device replaced pending key; no duplicate issuance for a recoverable operation; no installation of a certificate that does not match the key.

**Source:** [Part 12 §7.10.10](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10.10), [§7.10.5](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10.5).

### HARD-05 — Verify the actual activated certificate and TrustList [P0]

**Existing items:** WF-04, WF-09, WF-10, WF-11, TL-07, TL-09; `_verify_server_connection`, `_update_truststore_with_new_certificate`.

Successful reconnection does not prove that the expected certificate is active. The server may continue presenting the old certificate, use a different slot, or have applied only some requested changes. WF-10 states that reconnect failure is reported without failing the applied update.

- Distinguish issuance, staging, activation acknowledgement, verification pending, verified deployment, partial application, and recovery required. Reuse existing result/audit models if suitable; exact enum naming is not prescribed.
- Verify the expected leaf certificate fingerprint (or matching authenticated slot inventory) and normalized TrustList contents per targeted slot/group. Verify the corresponding endpoint when possible, not just any reachable endpoint.
- Treat `BadServerHalted` or a dropped connection at activation as an outcome requiring verification, not unconditional proof of success. Keep activation acknowledgement separate from observed activation.
- A reconnect failure must not mark deployment as verified, commit managed ownership, complete a rollover gate, or trigger unconditional new issuance. Where verification cannot yet be completed, preserve enough durable state to resume safely.
- Update local pinned trust carefully across a planned rotation; retain the ability to authenticate the expected old/new identity during controlled recovery without trusting arbitrary new certificates.

**Acceptance:** old certificate still presented; different slot served; apply response lost but change active; reboot delay; reconnect fails; partial application; successful verification followed by local DB commit failure; resumed verification confirms prior issuance without reissuing.

**Sources:** [Part 12 §7.7.2](https://reference.opcfoundation.org/specs/OPC-10000-12/7.7.2), [§7.10.9](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10.9), [.NET GDS sample](https://github.com/OPCFoundation/UA-.NETStandard-Samples/tree/master/Samples/GDS).

### HARD-06 — Stop dependent certificate updates when required trust material is unavailable [P0]

**Existing items:** WF-01, WF-04, TL-03, TL-05.

WF-01 explicitly says the standalone certificate update continues if a TrustList update fails. This is safe only when the necessary trust material is independently known to be present or will be correctly staged in a supported transaction. Do not confuse issuing a new certificate with successful deployment.

- Before changing the certificate, establish that required issuer certificates, CRLs and continued CertificateManager access will be available at the appropriate validation/activation stage.
- On TrustList update failure, proceed only when verified existing trust material is sufficient and no other dependent change is outstanding. Otherwise stop and report the dependency failure.
- On a server that validates `UpdateCertificate` against active trust material, verify whether staging both changes in one transaction is sufficient or whether the TrustList must be applied first.
- Exercise the actual manual and periodic task paths; a successful mocked method-order test is not sufficient.

**Acceptance:** missing CRL, unknown issuer, failed trust update with sufficient existing trust, failed trust update with missing required trust, strict revocation checking, legacy non-transactional server.

**Sources:** [Part 12 §7.4](https://reference.opcfoundation.org/specs/OPC-10000-12/7.4), [§7.7.2](https://reference.opcfoundation.org/specs/OPC-10000-12/7.7.2), [.NET issue #2552](https://github.com/OPCFoundation/UA-.NETStandard/issues/2552).

## 4. Security-sensitive verification

### HARD-07 — Bind CA validation to the intended OPC UA identity [P0]

**Existing items:** SEC-02, SEC-03, SEC-08; `_create_secure_client`, `_get_server_certificate`, `_validate_server_certificate_chain`, `_select_security_policy`.

A valid chain to a trusted CA is not proof that a server is the intended device. Verify actual behavior of the pinned `asyncua` version, not just the presence of a validation helper. A validation callback must fail closed on invalid results.

- Validate the full certificate path and applicable certificate constraints, validity, revocation and algorithm policy using existing Trustpoint validators/SecurityConfig.
- Bind the application certificate's ApplicationUri and DNS/IP identity to independently established expected device identity and configured endpoint identity. A NAT connection-address override must not disable identity checks.
- Verify consistency of certificate/identity between discovery, SecureChannel and `CreateSession` as required by Part 4. Treat unauthenticated discovery metadata only as input, not a new trust anchor.
- Consider the complete endpoint tuple: URL, transport, policy, mode, server certificate and suitable `UserTokenPolicy`. Select the correct user authentication/token security policy without insecure fallback. A supported policy URI alone is insufficient.
- Do not silently adopt new identities after a factory reset, IP reuse, hardware replacement or engineering download. Recovery requires authenticated re-enrollment or explicit authorization.

**Acceptance:** trusted CA signs the wrong application; same URI but wrong hostname; revoked/expired leaf or intermediate; invalid path constraints; certificate mismatch between discovery and secure session; duplicate endpoint policy with different token types; secure connection via an explicitly configured address override; validation callback errors actually abort the operation.

**Sources:** [Part 4](https://reference.opcfoundation.org/specs/OPC-10000-4/full), [Part 6 §6.2.2](https://reference.opcfoundation.org/specs/OPC-10000-6/6.2.2), [asyncua client.py](https://github.com/FreeOpcUa/opcua-asyncio/blob/master/asyncua/client/client.py), [asyncua crypto](https://github.com/FreeOpcUa/opcua-asyncio/tree/master/asyncua/crypto), [asyncua #1430](https://github.com/FreeOpcUa/opcua-asyncio/issues/1430).

### HARD-08 — Validate CSR proof of possession and the final issued certificate [P0]

**Existing items:** SEC-08, SEC-09, METH-01, METH-13; `_validate_csr_identity`, `_sign_csr`.

Preserving existing CN, URI and SAN entries does not establish that the CSR is valid or that additional requested identities are authorized.

- Verify CSR signature/proof of possession and key parameters before issuing.
- Compare identities to the authorized identity set, not just check that old entries remain present. Reject unexpected extra URI, DNS or IP SAN entries, subject changes or identity escalation unless explicitly authorized by an enrollment/profile workflow.
- Enforce applicable Part 6 application certificate requirements and the existing profile, including subject attributes, SAN, BasicConstraints, KeyUsage, EKU, AKI/SKI as applicable, signature and key constraints. Review RSA/ECC distinctions against the actual certificate type; do not apply RSA-only extensions to all certificates.
- Never copy arbitrary requested CSR extensions. Verify the final issued certificate independently, including public-key equality with the validated CSR, issuer, validity and profile compliance, before upload.
- Check that key reuse/rekey behavior is correct. Keep subject/hostname changes as explicit authorized identity changes rather than silently accepting them during ordinary renewal.

**Acceptance:** invalid CSR signature; unauthorized extra SAN; CA=true or inappropriate KU/EKU request; final certificate missing mandatory profile extension; wrong public key; key reuse when rekey requested; permitted and forbidden SecurityConfig algorithm combinations; RSA and supported ECC profiles.

**Sources:** [Part 6 §6.2.2](https://reference.opcfoundation.org/specs/OPC-10000-6/6.2.2), [Part 12 §7.10.10](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10.10), [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280).

### HARD-09 — CRL identity, scope, freshness and same-DN CA rollover [P0]

**Existing items:** TL-02, TL-05, TL-07, TL-09, SEC-10; `_merge_crls`, `_validate_ca_material`, `_effective_trustlist`.

When two CAs share the same subject DN but use different signing keys, they can produce CRLs with the same issuer DN. A merge keyed only by issuer name can discard a necessary CRL during rollover.

- Associate each CRL with its actual issuing key and applicable scope, using AKI where present, signature verification and appropriate issuer matching. Do not collapse distinct issuing keys or distribution scopes by name alone.
- Verify CRL signature, applicability, `thisUpdate`, `nextUpdate`, and freshness/ordering (CRL number where applicable). Prevent accidental replacement by older information. Handle unsupported delta/indirect CRLs explicitly rather than treating them as complete CRLs.
- Maintain both old and new CA revocation information through the overlap phase, including where both CA certificates have the same subject. Prune only when retirement is authorized and no dependency remains.
- Keep all four TrustList categories and external ownership distinct. Do not silently replace external CRLs with a Trustpoint CRL for a different CA/scope.
- Verify that any existing configurable missing-CRL exception does not disable unrelated validation, or allow expired/invalid CRLs to masquerade as fresh ones.

**Acceptance:** same subject/different CA keys; same subject/same key reissued CA certificate; both old/new CRLs during overlap; wrong signature; future thisUpdate; expired nextUpdate; stale CRL number; different CRL scope; ownership preservation; oversized CRL failure without truncation.

**Sources:** [Part 12 §7.8](https://reference.opcfoundation.org/specs/OPC-10000-12/7.8), [Part 6](https://reference.opcfoundation.org/specs/OPC-10000-6/full), [RFC 5280 §§5–6](https://www.rfc-editor.org/rfc/rfc5280), [.NET #2552](https://github.com/OPCFoundation/UA-.NETStandard/issues/2552).

### HARD-10 — Respect private-key origin and import restrictions [P0]

**Existing items:** WF-06, METH-04, METH-07, METH-12, METH-13.

The baseline describes fallback to local key generation on `Bad_NotSupported`/`Bad_InvalidState` or ignored rekey. An invalid state can be transient; it is not by itself proof that device-side CSR generation is impossible. A server with no supported import formats must not be sent an externally generated key. Hardware-backed keys may be subject to additional policy.

- Determine whether import is supported for the targeted slot and permitted by local key-origin policy before generating an external key. Consider `HasSecureElement` and vendor capabilities; do not infer key import permission from server-side CSR failure.
- Do not override a server-local/non-exportable key policy or convert a temporary protocol failure into an unexpected key replacement. Report a clear unsupported/recovery condition if compliant rekey is impossible.
- Verify the actual supported private-key format identifiers and encoding against Part 12 and the target server. Do not assume a generic base64 PKCS#8 representation is a standard OPC UA format.
- Handle transient `BadInvalidState` separately from unsupported functionality. Avoid accidental plaintext key exposure in logs, audit records, task arguments or persistence.

**Acceptance:** empty `SupportedPrivateKeyFormats`; secure element with import forbidden; transient invalid state; ignored regenerate flag; permitted PFX/PEM path; unrecognized format; key-origin policy forbids fallback.

**Sources:** [Part 12 §7.10.3](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10.3), [§7.10.5](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10.5), [§7.10.10](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10.10), [Traeger GDS Push SDK documentation](https://www.traeger.de/en/docs/development/opcua/security/gds-push).

## 5. Production recovery, concurrency and scale

Use the existing lock, task scheduler and reconciliation implementation. Introduce persistent recovery information only where needed for correctness. Do not create a second generic job engine.

| Proposed ID | Priority | Failure scenario | Expected behavior / regression test |
|---|---|---|---|
| OPS-09 | P0 | Worker/process crashes after remote mutation and before saving local result | Recover actual remote state on the next attempt; preserve certificate issuance correlation and do not blindly reissue. Cover HARD-04/HARD-05. |
| OPS-10 | P0 | DB lock expires while original worker is alive | Review owner tokens, lease renewal, conditional release, deadlines and takeover. A stale worker must not be able to delete a newer lock or begin another mutation. If server calls cannot be fenced, use conservative timeouts and reconciliation; do not claim perfect remote fencing. Test slow operations, expired owner, takeover and late completion. |
| OPS-11 | P1 | Same OPC UA application configured multiple times via aliases/URLs | Detect or explicitly coordinate duplicate management targets using verified application identity and relevant server/group identity. Avoid assuming IP or URI alone is globally unique. |
| OPS-12 | P1 | External admin or another manager writes the TrustList between read and write | Detect conflicting changes where possible, re-read/reconcile and preserve unmanaged material. Document residual races where the server provides no conditional update. Test changes before commit and after commit. |
| OPS-13 | P1 | Offline device crosses certificate expiry | Alert well before expiration; show a blocked/recovery-needed state; do not bypass authentication. Test return after expiry and authenticated recovery. |
| OPS-14 | P1 | Many devices become due together or a CA is temporarily unavailable | Bounded fleet concurrency, scheduling jitter, bounded backoff and actionable aggregate status; avoid synchronized retries or repeated issuance. |
| OPS-15 | P1 | Production outage/maintenance window cannot accommodate activation | Review whether existing scheduling/workflow capabilities can defer normal activation; warn about expected disconnect/restart. Distinguish urgent revocation updates from ordinary renewal. Treat new maintenance-window policy as a product decision if not already available. |
| OPS-16 | P1 | Server accepts changes but loses them after restart or engineering download | Test persistence on real devices; detect inventory drift on next reconciliation without auto-trusting new identity. |
| OPS-17 | P1 | CA/RA unavailable or issuance response lost after CSR generation | Preserve/reconcile pending issuance state; retry safely without discarding server-generated key. Cover HARD-04. |
| OPS-18 | P2 | Device clock significantly differs from manager clock | Use authenticated `ServerStatus.CurrentTime` if available, show time-skew diagnostic, never silently change PLC time. |
| OPS-19 | P2 | TrustList transfer exceeds negotiated message/chunk limits | Respect transport message/chunk limits as well as `MaxByteStringLength`, serialized size and device object limits. Bound reads, writes and decoding; test short reads, interrupted transfers and cleanup. |
| OPS-20 | P2 | Rejected list omitted or truncated by server | Label scope and completeness accurately; do not infer absence of rejected connections from an empty/incomplete response. |

OPS-10 specifically reopens verification of existing OPS-07: the baseline documents a DB-backed expiring lock and tests expiry takeover, but does not establish that a slow former owner cannot overlap with a new one. Check both the acquisition and release paths and every remote mutation boundary.

**Sources:** [Part 6 §7.1.2](https://reference.opcfoundation.org/specs/OPC-10000-6/7.1.2), [Part 12 §7.10](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10), [Mantis #9852](https://mantis.opcfoundation.org/view.php?id=9852), [Mantis #9853](https://mantis.opcfoundation.org/view.php?id=9853), [.NET PR #4623](https://github.com/OPCFoundation/UA-.NETStandard/pull/4623), [open62541 #8093](https://github.com/open62541/open62541/issues/8093).

## 6. CA rollover across the communication network [P0 review]

**Existing items:** TL-09, WF-02, SEC-06; `CaRolloverTrustlistDeployment` and existing CA rollover services.

The baseline now deploys both CA chains during overlap and gates completion on verified deployments to GDS Push devices. That does not establish that unmanaged OPC UA clients, engineering tools or other communication peers trust the new issuer. A PLC can successfully present a new certificate to Trustpoint while its SCADA client can no longer communicate with it.

- Separate verified GDS deployment, peer readiness and completion of the wider CA rollover. Define the scope of any completion claim explicitly.
- Before changing server certificates to a new issuer, ensure known dependent peers have the required trust material, or provide an explicit operator-confirmed external dependency/readiness step using existing rollover/workflow mechanisms.
- Maintain both old/new chains and CRLs for the required overlap. Before pruning old trust, check known remaining certificate dependencies and recorded external readiness. Do not retire trust needed by the CertificateManager itself.
- Handle partial deployments, unavailable/decommissioned devices, shared trust anchors, and old/new CA keys with identical subject DNs. A permanently unreachable device must have an explicit resolution, not silently vanish from the completion gate.
- Do not claim actual production communication is healthy based only on the management connection; test with an independent ordinary OPC UA client.

**Acceptance:** managed PLC plus unmanaged SCADA client trusting only old CA; trust readiness blocks unsafe transition or is explicitly confirmed; peer connection works with new issuer; rollback/recovery path retains needed trust; unavailable device and verification-pending cases cannot mark the rollover complete. Keep automated peer inventory/topology discovery out of scope unless already supported or requested.

## 7. Additional vendor limitations and field reports

These are research leads and documented examples, not generic guarantees for every firmware/SDK. Verify the exact device and version before adding workarounds.

| Source / limitation | Practical consequence | Review target |
|---|---|---|
| Siemens S7-1500 certificate storage is shared with other services; nominal entry limit and available capacity are not necessarily the same | A TrustList below the nominal entry limit may still fail when other service certificates/keys occupy resources | TL-06/TL-08: report configured limits versus known available capacity; do not claim exact remaining space without evidence |
| Siemens individual element limit of 4,096 bytes in the referenced configuration | A growing CRL or large certificate can no longer fit, regardless of chunk size | TL-05/TL-08/HARD-09: preflight actual encoded object size, warn before exceeding capacity, include overlap size |
| Siemens engineering/memory-card operations and runtime-managed certificate stores | Existing GDS-managed identities may be lost, overridden or conflict with downloaded configuration | WF-12/OPS-16: detect drift; document manual recovery, no automatic reset or identity adoption |
| Beckhoff TwinCAT GDS Push administration prerequisites | Connectivity does not imply permission to change certificates | GDS-06/OPS-06: readiness checks distinguish secure connection, auth, role and method capability |
| Unified Automation UaGDS 1.2.0 documented one-certificate-type-per-group restriction | Commercial implementations may support a narrower subset than the information model | HARD-03: distinguish normative per-slot correctness from supported product combinations |
| Unified Automation additional application trust material and Push target configuration | A domain CA chain is not necessarily the complete desired trust state | TL-04/TL-07: explicit group/target scope and reuse existing additional TrustStore associations |
| Rockwell FactoryTalk centralized certificate management | Vendor-specific management support is not proof of interoperable third-party PushManagement | Compatibility documentation: verify actual method support for the exact target; no blanket product claims |
| `asyncua` ECC support limitations | An ECC certificate/profile can be supported by PKI while the client cannot establish an ECC SecureChannel | SEC-01/METH-02: check installed version and actual policy implementations; explicit unsupported state |
| `asyncua` certificate validation/authentication reports | Warnings, optional callbacks and token-selection behavior may differ across versions | HARD-07: enforce actual validation behavior using real-stack negative tests |

### CRL growth and constrained devices

Review capacity over the entire PKI lifecycle, not only initial commissioning. A CRL that fits today can exceed a device's maximum element size as revocations accumulate. CA rollover can also temporarily require both chains and both sets of CRLs, exceeding entry or aggregate limits.

- Add an actionable warning when actual or projected overlap material approaches configured device limits, if existing status/notification infrastructure is suitable. Do not invent a universal threshold or unsupported remaining-space measurement.
- Identify devices affected by an oversized CRL before distributing it; keep the CA's revocation information intact. Suggest operator review of CA segmentation and supported CRL lifecycle policies, rather than silently dropping revocations or changing CRL validity.
- If the server exposes no reliable capacity information, label the preflight as approximate and handle returned limits/errors accurately.
- Test aggregate size, unique entry count, per-object size, shared external entries and overlapping CA material independently.

**Vendor sources:**

- [Siemens S7-1500 GDS Push configuration limits](https://docs.tia.siemens.cloud/r/en-us/v20/configuring-automation-systems/using-opc-ua-communication-s7-1200-s7-1500-s7-1500t/security-at-opc-ua-s7-1200-s7-1500-s7-1500t/certificate-management-via-global-discovery-server-gds-s7-1500-s7-1500t/configuration-limits-for-gds-push-function-s7-1500-s7-1500t).
- [Siemens communication function manual](https://support.industry.siemens.com/cs/attachments/59192925/s71500_communication_function_manual_en-US_en-US.pdf).
- [Siemens Dynamic certificate management with SIMATIC S7-1500: OPC UA GDS Push, V1.1](https://support.industry.siemens.com/cs/attachments/109799888/109799888_OPCUA_GDSPush_DOC_V1_1_en.pdf).
- [STEP 7 V21 readme: OPC UA functions](https://docs.tia.siemens.cloud/r/en-us/v21/readme-step-7/editing-devices-and-networks/information-about-opc-ua-functions/information-about-opc-ua-functions).
- [Beckhoff TwinCAT GDS Push](https://infosys.beckhoff.com/content/1033/tf6100_tc3_opcua_server/15617765131.html).
- [Unified Automation UaGDS 1.2.0 limitations](https://documentation.unified-automation.com/uagds/1.2.0/html/limitations.html), [application configuration](https://documentation.unified-automation.com/uagds/1.2.0/html/sec_config_app.html), [initial push troubleshooting](https://documentation.unified-automation.com/uagds/1.2.0/html/ts_push_error_sec.html).
- [Rockwell Literature Library](https://literature.rockwellautomation.com/): locate and verify the applicable FactoryTalk Linx Gateway centralized certificate management documentation before making any compatibility claim. Specific document/version not established in this review.
- [asyncua issue #2014](https://github.com/FreeOpcUa/opcua-asyncio/issues/2014) (ECC), [#1430](https://github.com/FreeOpcUa/opcua-asyncio/issues/1430) (certificate validation reports), [#1921](https://github.com/FreeOpcUa/opcua-asyncio/issues/1921) (authentication/encryption configuration); check status, installed version and related PRs/tests.

## 8. Smaller specification details to check

Do not turn every optional property or method into a new feature. First determine whether the current behavior makes a wrong assumption or produces inaccurate diagnostics.

| Detail | Investigation / minimal improvement |
|---|---|
| `GetRejectedList` | Distinguish server-wide/default-group method from group-specific method where exposed. Check exact scope of each in the applicable revision; do not label a group-specific or truncated list as a complete global list. |
| `ApplicationCertificateType` | The current type model defines a base/abstract type; verify legacy nodes advertising it and choose a valid concrete type where appropriate. |
| `TrustList.LastUpdateTime` | Useful diagnostic but not proof that expected trust contents are present. |
| `TrustList.UpdateFrequency` | Consider expected refresh interval in stale-state warnings, if available. |
| `TrustListOutOfDateAlarmType`, `CertificateExpirationAlarmType` | Optional hints for faster reconciliation; not a replacement for periodic checks. Defer continuous alarm subscriptions unless justified. |
| `ResetToServerDefaults` | Do not use for automatic recovery. Potentially disruptive and security-sensitive. |
| `UserTokenPolicy` | See HARD-07; test actual user token type and security policy in addition to the SecureChannel policy. |
| Namespace indexes | Resolve stable namespace URI and node identity before addressing previously stored group/slot state. |
| `HasSecureElement` | See HARD-10; respect hardware/key-origin constraints. |
| `TransactionDiagnostics` | Use when available to diagnose uncertain outcomes; not proof of remote commit status. |

**Sources:** [Part 12 §7.8](https://reference.opcfoundation.org/specs/OPC-10000-12/7.8), [§7.10](https://reference.opcfoundation.org/specs/OPC-10000-12/7.10), [Part 4](https://reference.opcfoundation.org/specs/OPC-10000-4/full), [UA NodeSets](https://github.com/OPCFoundation/UA-Nodeset).

## 9. Additional regression test checklist

Add tests where coverage is absent; link to existing tests where coverage is already adequate. Mark each scenario as unit, real-stack, physical-device, or not applicable with reasoning. Do not mark hardware interoperability complete based on a mock server.

### Protocol and compatibility

- [ ] Legacy server without `SupportsTransactions`.
- [ ] Legacy server without `GetCertificates`.
- [ ] Immediate activation without transactions.
- [ ] Deferred activation without transactions, requiring `ApplyChanges`.
- [ ] Multiple installed certificate types in one group, including an unsupported slot.
- [ ] Empty certificate slot versus unavailable inventory.
- [ ] Server refusing external key import; temporary `BadInvalidState`.
- [ ] Namespace indexes change on reconnect; correct group still addressed.
- [ ] Different user-token policies for otherwise similar endpoints.
- [ ] TrustList transfer limits, partial reads/writes and interrupted-file cleanup.

### Security and trust management

- [ ] Trusted CA issues valid certificate for the wrong device.
- [ ] Revoked server certificate or invalid chain; validation errors fail closed.
- [ ] Discovery and authenticated endpoint return inconsistent certificates/identities.
- [ ] CSR with invalid signature or unauthorized additional SAN.
- [ ] Final issued certificate has mismatching public key or missing required profile attributes.
- [ ] Two rollover CAs with identical subject DNs but different keys and CRLs.
- [ ] Expired, future-dated, older or incorrectly signed CRL; different CRL scopes.
- [ ] Required TrustList update fails before dependent certificate activation.
- [ ] Managed ownership snapshot not advanced after partial/unverified deployment.
- [ ] External administrator changes TrustList during reconciliation.

### Failure recovery and operations

- [ ] Connection lost after `CreateSigningRequest`.
- [ ] CA request/issuance response lost; no uncontrolled duplicate issuance.
- [ ] Connection lost during `UpdateCertificate` or `ApplyChanges`.
- [ ] Worker crashes after activation but before local state commit.
- [ ] Successful reconnect to wrong certificate or certificate slot; no false verified status.
- [ ] Expired lock with original worker still running; late release cannot delete new lock.
- [ ] Device returns after certificate expiry; explicit recovery required.
- [ ] Duplicate management target registered via two endpoint URLs.
- [ ] Large fleet due at same time; bounded concurrency/backoff.
- [ ] Device time skew; actionable diagnostic without time modification.

### Real-stack and physical-device tests

- [ ] Extend existing open62541 CI from TrustList path to full CSR/issuance/activation/verification/renewal.
- [ ] Exercise strict revocation validation with required issuer CRLs (including active-before-update path if needed).
- [ ] Full certificate renewal against a pinned OPC Foundation .NET implementation and/or node-opcua server independent of the test double.
- [ ] Real RSA/AES endpoint negotiation and policy-denial tests.
- [ ] Test ECC-only endpoint limitation or support based on the actual installed client implementation; do not claim ECC interoperability without evidence.
- [ ] Full Siemens S7-1500 renewal on explicitly recorded CPU model, firmware and TIA Portal configuration.
- [ ] Full Beckhoff TwinCAT renewal on explicitly recorded server/runtime version and configuration.
- [ ] Certificate/TrustList persistence after device restart or relevant engineering download.
- [ ] Shared storage capacity and oversized CRLs on a constrained target.
- [ ] CA rollover with external SCADA client and ordinary production communication during/after activation.

## 10. Relevant code and evidence locations

Start with the symbol map in the existing gap analysis. These are reported locations from that baseline; confirm current names/paths locally.

| Location | Review focus |
|---|---|
| `trustpoint/request/gds_push/gds_push_service.py` | `_create_secure_client`, `_validate_server_certificate_chain`, `_discover_certificate_groups`, `_select_application_certificate_type`, `_certificate_group_due`, `reconcile`, `_sign_csr`, `_update_single_certificate`, `_validate_csr_identity`, `_verify_server_connection`, `_update_truststore_with_new_certificate`, `_merge_crls`, `_effective_trustlist`, `_read_trustlist`, `_write_trustlist`, `update_trustlist_and_certificate` |
| `trustpoint/devices/tasks.py` | `perform_gds_push_update`, `_run_combined_update`, standalone push tasks, acquisition/release/retry and result handling |
| `trustpoint/devices/models.py` | `OpcUaGdsPushConfig`, `GdsPushOperationLock`, managed ownership and durable operation state |
| `trustpoint/pki/models/ca_rollover.py` | `CaRolloverTrustlistDeployment`, related rollover gates/services |
| `trustpoint/management/models/security.py`, `trustpoint/pki/opc_ua_security_policy.py` | Central policy metadata, validation and compatibility; no redundant device-level policies |
| `trustpoint/pki/default_certificate_profiles/opc_ua*.json` | Application certificate profiles and issuance constraints |
| `trustpoint/devices/views/gds_push.py` and related forms | Explicit scope, mode selection, diagnostics, manual operation result and recovery UI |
| `trustpoint/request/gds_push/asyncua-gds-push-test/server.py` | Strict test server and failure injection |
| `tests/scripts/gds_push_open62541_conformance.py`, `.github/workflows/gds-push-open62541.yml` | Extend existing real-stack coverage and inspect actual CI logs/results |
| `docs/source/features/devices/opc_ua_gds.md` | Accurate support limitations, provisioning/recovery instructions and compatibility matrix |

Additional references already present in the baseline are still relevant: [.NET GDS Part 12 compliance PR #3795](https://github.com/OPCFoundation/UA-.NETStandard/pull/3795), [.NET validation issue #3931](https://github.com/OPCFoundation/UA-.NETStandard/issues/3931), [OPC Foundation forum on GDS Push management](https://opcfoundation.org/forum/opc-ua-standard/issues-found-in-the-gds-push-management/), [open62541 GDS receiver](https://open62541.org/doc/master/driver_gds_receiver.html), [node-opcua v2.187.3 IOP findings](https://github.com/node-opcua/node-opcua/releases/tag/v2.187.3). Inspect the actual diffs, associated tests and subsequent fixes where relevant.

## 11. Implementation order and exit criteria

1. **Correctness/security:** HARD-01, HARD-04–HARD-10; OPS-09/10 and rollover readiness. Start with the explicit transaction contradiction and trust-dependency failure path; confirm the rest before changing code.
2. **Legacy and slot interoperability:** HARD-02/03, actual endpoint/token compatibility, capabilities and constraints.
3. **Operational robustness:** remaining OPS scenarios, vendor diagnostics and capacity warnings. Reuse existing facilities; document unresolved product decisions separately.
4. **Verification:** complete certificate renewal against independent real stacks, then versioned physical-device tests. Avoid new optional GDS features until these paths are demonstrated.

A supported happy path is not a production-readiness guarantee. Do not label the open62541 TrustList-only job as full Part 12 or certificate-renewal conformance. Distinguish source-level review, mocked tests, independent integration tests, actual CTT results and hardware/firmware compatibility. Record the pinned dependency versions, device models, test configurations and observed results.

## 12. Required output from the coding agent

Update the existing `GDS_PUSH_GAP_ANALYSIS.md` with findings and evidence rather than maintaining a second conflicting status list. Keep the original backlog IDs and map the HARD/OPS IDs to them where they overlap.

For each investigated item, provide:

| Field | Required information |
|---|---|
| Finding ID / priority | Original and supplementary IDs; revise severity if evidence warrants |
| Classification | Confirmed defect / missing evidence or test / limitation / covered / N/A |
| Evidence | Actual code location, caller/test, normative clause or field report; reproducible case |
| Change | Smallest effective correction, or reason no change is needed |
| Regression | Test path/name and actual pass/fail/not-run result |
| Remaining limits | Unsupported stack/device/firmware, external dependency, unverified requirement or approval needed |

Run relevant tests, report exact commands and actual results, and identify any tests that cannot be run. Do not fabricate CTT or hardware results, claim confidential sources were accessed, or treat a green mocked test as physical interoperability evidence. Preserve established decisions, avoid unrelated refactors, and explicitly report material issues that remain open.

**Evidence boundary:** This supplementary document consolidates the latest review of the uploaded gap analysis and public specification/vendor/upstream research. The local branch, current dependency versions, CI results and physical-device behavior were not independently inspected in that review. The cited issue/PR links are investigation entry points; confirm exact status and applicability. Except for contradictions explicitly identified in the baseline text, these items are review hypotheses and proposed acceptance criteria, not confirmed source-code defects. New IDs and priorities are proposed, not previously approved product requirements.
