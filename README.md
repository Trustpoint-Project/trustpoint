![Trustpoint](.github-assets/trustpoint_github_banner.svg)

<div align="center">

# Trustpoint

### Open-source machine identity management for industrial systems

**Automate certificate onboarding, renewal, and lifecycle management for machines and industrial devices.**

Trustpoint is an open-source PKI and machine identity platform built for operational technology (OT). It helps machine builders, operators, and integrators manage X.509 identities across long-lived, segmented, and heterogeneous industrial environments.

[**Get Started**](#quickstart) · [**Documentation**](https://trustpoint.readthedocs.io/en/latest/) · [**Latest Release**](https://github.com/Trustpoint-Project/trustpoint/releases/latest) · [**Website**](https://industrial-security.io)

[![GitHub stars](https://img.shields.io/github/stars/Trustpoint-Project/trustpoint?style=social)](https://github.com/Trustpoint-Project/trustpoint/stargazers)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)
[![Read the Docs](https://img.shields.io/readthedocs/trustpoint)](https://trustpoint.readthedocs.io)
[![Docker](https://img.shields.io/docker/automated/trustpointproject/trustpoint)](https://hub.docker.com/r/trustpointproject/trustpoint)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/11535/badge)](https://www.bestpractices.dev/projects/11535)

[![Pytest](https://github.com/Trustpoint-Project/trustpoint/actions/workflows/pytest.yml/badge.svg?branch=main)](https://github.com/Trustpoint-Project/trustpoint/actions/workflows/pytest.yml)
[![codecov](https://codecov.io/gh/Trustpoint-Project/trustpoint/graph/badge.svg?token=0N31L1QWPE)](https://codecov.io/gh/Trustpoint-Project/trustpoint)
[![MyPy](https://github.com/Trustpoint-Project/trustpoint/actions/workflows/mypy.yml/badge.svg?branch=main)](https://github.com/Trustpoint-Project/trustpoint/actions/workflows/mypy.yml)
[![Ruff](https://github.com/Trustpoint-Project/trustpoint/actions/workflows/ruff.yml/badge.svg?branch=main)](https://github.com/Trustpoint-Project/trustpoint/actions/workflows/ruff.yml)

</div>

<p align="center">
  <img src=".github-assets/trustpoint_demo.gif"
       alt="Trustpoint machine identity demo"
       width="900">
</p>

## Why Trustpoint?

Industrial systems increasingly depend on digital identities, but certificate management in OT is often still manual, fragmented, and difficult to automate.

Machines may remain in service for decades. Networks are segmented. Devices vary widely in capability. Existing IT-centric identity workflows do not always translate cleanly to the factory floor.

Trustpoint provides a unified, open platform for **machine identity and certificate lifecycle management in OT**.

| The challenge | With Trustpoint |
| --- | --- |
| Manual certificate provisioning | Automated onboarding, enrollment, renewal, and re-enrollment |
| Fragmented certificate silos | Centralized identity and certificate lifecycle management |
| Different device capabilities | Multiple enrollment protocols and authentication methods |
| Vendor-specific workflows | Open standards, APIs, and an open-source foundation |
| PKI complexity | Web-based workflows and abstractions for industrial users |
| Long-lived devices | Lifecycle-oriented certificate management and renewal automation |

Trustpoint is designed to help you:

- **Onboard machines securely** using zero-touch, semi-automated, or operator-driven workflows.
- **Automate certificate lifecycles** from initial enrollment through renewal, rekeying, and revocation.
- **Integrate with existing PKI** by operating as a Certificate Authority (CA) or Registration Authority (RA).
- **Use open protocols** including EST, CMP, and OPC UA GDS Push.
- **Automate industrial workflows** through REST APIs, agents, webhooks, and approval steps.
- **Protect cryptographic keys** with PKCS#11-compatible HSM integration.
- **Avoid vendor lock-in** through interoperable protocols and an MIT-licensed open-source codebase.

## Quickstart

Deploy Trustpoint with **Docker or Podman Compose on a Linux host**. The web setup wizard configures the application.

### Prerequisites

- Docker 20.10+ with Docker Compose 2.32.4+, or Podman 5+ with the Docker Compose provider
- Git and Python 3

### Start Trustpoint

> [!IMPORTANT]
> Trustpoint is installed from the current release. Start with a fresh database
> and installation-specific secrets, or back up the database, keys, and runtime
> state before upgrading.
> See the [release notes](CHANGELOG.md) for the version and upgrade notes, and
> [upgrade guide](https://trustpoint.readthedocs.io/en/latest/features/management/upgrading.html).

```bash
git clone https://github.com/Trustpoint-Project/trustpoint.git
cd trustpoint
cp .env.example .env
# Set database credentials and TLS names in .env.
sudo python3 docker/init_secret.py --type all
docker compose up -d --build
```

For rootless Podman 5 on Linux, set `TP_HTTP_PORT=8080` and `TP_HTTPS_PORT=8443` in
`.env`. Replace the initializer and startup commands above with:

```bash
podman unshare python3 docker/init_secret.py --type all
systemctl --user enable --now podman.socket
podman compose up -d --build
```

Run these commands on the Linux host. `podman unshare` is unavailable in the
macOS/Windows remote client used by Podman Machine.

Open `https://<your-server>/`. The shipped application services keep
`NoNewPrivileges` enabled. See the [deployment guide](https://trustpoint.readthedocs.io/en/latest/features/management/docker_deployment.html)
for user mappings, SELinux, and startup after reboot.

The one-time initializer creates an installation-specific Django signing key and
an independent software database key-encryption key (KEK). Preserve
`secrets/django_secret_key`, `secrets/trustpoint_software_kek`, `.env`, and all
deployment volumes when updating a compatible 1.0 installation. A database backup
alone cannot recover encrypted credentials. PKCS#11 installations instead need
their original HSM KEK/token, provider configuration, and authentication material;
SoftHSM also needs its token/configuration volumes and original PIN files.



The initial setup wizard generates a TLS certificate.

> [!NOTE]
> The temporary bootstrap login is printed in the Docker logs. The setup wizard then asks you to choose the operational administrator credentials.

Want the full setup flow? See the **[Quickstart Setup Guide](https://trustpoint.readthedocs.io/en/latest/getting_started/quickstart_setup.html)**.

## What can Trustpoint do?

### Machine identity lifecycle

Trustpoint manages digital identities and X.509 certificates across the device lifecycle:

```text
Device / Machine
      │
      ▼
  Onboarding
      │
      ▼
Initial Device Identity
      │
      ▼
Application Certificates
      │
      ├──► Renewal / Rekeying
      │
      ├──► Revocation
      │
      └──► Decommissioning
```

### Enrollment and onboarding protocols

| Method | Typical use | Authentication / trust | Lifecycle capabilities |
| --- | --- | --- | --- |
| **AOKI** *(proof of concept)* | Zero-touch industrial device onboarding | IDevID / DevOwnerID based trust | Initial device onboarding and identity establishment |
| **EST** | Standards-based certificate enrollment | Username/password, IDevID, client certificate | Onboarding, application certificates, renewal, re-enrollment |
| **CMP** | Flexible enrollment for industrial or constrained devices | Shared secret, IDevID, client certificate | Onboarding, enrollment, renewal, rekeying |
| **SCEP** | Certificate enrollment for industrial and other devices | Per-device challengePassword for initial enrollment, client certificate for renewal | Application certificate enrollment and renewal |
| **OPC UA GDS Push** | OPC UA certificate and trust-list distribution | Secure device registration and certificate authentication | Server certificate and trust-anchor distribution, cyclic updates |
| **Manual / remote download** | Operator-driven or browser-assisted issuance | Operator workflow / one-time password | PKCS#12 or PEM credential delivery |

Learn more:

- [AOKI — Automated Onboarding Key Infrastructure](https://trustpoint.readthedocs.io/en/latest/features/aoki/index.html)
- [EST API documentation](https://trustpoint.readthedocs.io/en/latest/features/apis/est.html)
- [CMP API documentation](https://trustpoint.readthedocs.io/en/latest/features/apis/cmp.html)
- [SCEP API documentation](https://trustpoint.readthedocs.io/en/latest/features/apis/scep.html)
- [OPC UA GDS Push specification](https://reference.opcfoundation.org/GDS/v105/docs/7.4)

## Core capabilities

### Automated certificate management

- Certificate enrollment and issuance
- Renewal and re-enrollment
- Rekeying
- Certificate revocation
- Cyclic CRL generation
- JSON-based certificate profiles
- Network and certificate discovery
- Hash-and-sign signing service with signed-message history

### Trustpoint Agents

Trustpoint Agents automate certificate lifecycle workflows on or near industrial devices.

Agents can:

- automate enrollment and renewal,
- communicate with Trustpoint using mTLS,
- execute reusable deployment workflows,
- deploy renewed certificates to target systems, and
- integrate with operational monitoring through structured logs.

See the **[Trustpoint Agents documentation](https://trustpoint.readthedocs.io/en/latest/features/devices/agents.html)**.

### PKI integration

Trustpoint supports multiple operating models:

**Certificate Authority mode**

- Import an existing issuing CA
- Create an auto-generated CA for testing
- Provide CA certificates to devices through EST or CMP
- Support CA rollover workflows

**Registration Authority mode**

- Forward EST enrollment requests to an external CA
- Integrate Trustpoint workflows with an existing PKI

### HSM and key protection

Trustpoint supports **PKCS#11-based HSM integration** for cryptographic key storage and operations.

For local development, Trustpoint can use a dedicated SoftHSM container through the setup wizard.

### APIs and headless integration

Trustpoint provides REST APIs for machine identity and certificate workflows, including:

- certificate enrollment,
- device and identity lifecycle operations,
- onboarding configuration,
- workflow definitions, and
- system integration.

This makes it possible to integrate Trustpoint into automation pipelines, MES/ERP systems, IAM processes, or custom industrial applications.

### Workflow engine

The workflow engine supports industrial processes that require more than a simple certificate request:

- manual approval steps,
- reusable workflow definitions,
- webhook integrations,
- email notifications, and
- agent-driven certificate deployment.

### Operations and observability

Trustpoint includes:

- web-based management UI,
- dashboards,
- audit logging,
- users, roles, and organizations,
- Prometheus metrics,
- mDNS-based local service discovery,
- Docker-based deployment, and
- multi-language support.

## Built for industrial environments

Trustpoint focuses on the realities of operational technology:

- long machine and device lifecycles,
- segmented or locally connected networks,
- mixed generations of equipment,
- limited device resources,
- different levels of automation,
- existing enterprise PKI infrastructure, and
- the need to introduce machine identities without coupling them to a single vendor.

The goal is to make strong machine identities practical across brownfield and greenfield industrial environments.

## Security and compliance engineering

Security is a core part of the project.

The repository includes:

- a [Security Policy](SECURITY.md),
- OpenSSF Best Practices tracking,
- automated testing and static analysis,
- HSM integration,
- audit logging, and
- documentation related to the EU Cyber Resilience Act, including a [CRA Conformity Assessment](https://trustpoint.readthedocs.io/en/latest/cra/CRA_COMPLIANCE.html), [Threat Model](https://trustpoint.readthedocs.io/en/latest/cra/THREAT_MODEL.html), [Risk Register](https://trustpoint.readthedocs.io/en/latest/cra/RISK_REGISTER.html), and [Security Controls](https://trustpoint.readthedocs.io/en/latest/cra/CONTROLS.html).



See the **[Trustpoint documentation](https://trustpoint.readthedocs.io/en/latest/)** for the current security architecture and CRA-related material.

## Documentation

| Resource | Description |
| --- | --- |
| [Documentation](https://trustpoint.readthedocs.io/en/latest/) | Complete Trustpoint documentation |
| [Quickstart Setup](https://trustpoint.readthedocs.io/en/latest/getting_started/quickstart_setup.html) | Install and start Trustpoint |
| [Quickstart Operation](https://trustpoint.readthedocs.io/en/latest/getting_started/quickstart_operate.html) | Explore Trustpoint and issue a first certificate |
| [Trustpoint Agents](https://trustpoint.readthedocs.io/en/latest/features/devices/agents.html) | Automated certificate lifecycle management |
| [AOKI](https://trustpoint.readthedocs.io/en/latest/features/aoki/index.html) | Zero-touch device onboarding |
| [Docker Hub](https://hub.docker.com/r/trustpointproject/trustpoint) | Published Trustpoint container images |
| [Releases](https://github.com/Trustpoint-Project/trustpoint/releases) | Release notes and project milestones |

## Current release

The [release notes](CHANGELOG.md) describe the current release's capabilities,
upgrade notes, key-recovery requirements, and known limitations. See the
[capability and limitations guide](https://trustpoint.readthedocs.io/en/latest/features/capabilities.html)
for available operations and backend-specific deployment requirements.

See **[GitHub Releases](https://github.com/Trustpoint-Project/trustpoint/releases)**
for published version notes.

## Development

Contributions are welcome.

Start with:

- [CONTRIBUTING.md](CONTRIBUTING.md)
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- [SECURITY.md](SECURITY.md)
- [Development documentation](https://trustpoint.readthedocs.io/en/latest/)

If you are new to the project, check the current **[issues](https://github.com/Trustpoint-Project/trustpoint/issues)** and **[discussions](https://github.com/orgs/Trustpoint-Project/discussions)**.


## Community and support

Have a question, idea, use case, or integration proposal?

- Join the **[Trustpoint Discord](https://discord.gg/6fyr3fGH)**
- Contact us at **trustpoint@campus-schwarzwald.de**
- Visit **[industrial-security.io](https://industrial-security.io)**

We are especially interested in feedback from machine builders, factory operators, system integrators, PKI teams, security researchers, and developers working on industrial identity.

## License

Trustpoint is licensed under the **[MIT License](LICENSE)**.

---

<div align="center">

### Building machine identity infrastructure for the open industrial ecosystem.

If Trustpoint is useful to your work, **[star the repository](https://github.com/Trustpoint-Project/trustpoint)** to help other industrial security developers discover it.

**[⭐ Star Trustpoint](https://github.com/Trustpoint-Project/trustpoint)**

</div>
