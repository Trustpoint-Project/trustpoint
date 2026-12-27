(trustpoint-agents)=
# Trustpoint Agents

Trustpoint Agents enable automated certificate lifecycle management for devices in industrial environments. Agents can manage certificates for standalone devices (1-to-1).

## Overview

Agents are lightweight Python (as of now) applications that run within production environments and communicate with Trustpoint via secure mTLS connections. They automate certificate enrollment, renewal, and deployment workflows, reducing manual intervention and ensuring devices always have valid credentials.

### Key Features

- **Automated Certificate Renewal**: Agents poll Trustpoint for due certificate renewals and automatically execute the renewal workflow
- **Flexible Deployment**: Support for 1-to-1 (single device) architectures
- **Secure Communication**: All API communication uses mutual TLS (mTLS) with domain credentials
- **Workflow Automation**: Execute custom workflows for certificate deployment, including web-based management (WBM) interactions
- **Resilient Operation**: Built-in retry logic and error handling for transient failures
- **Structured Logging**: JSON or text logging for integration with monitoring systems

## Agent Types

### 1-to-1 Agents

A 1-to-1 agent runs directly on the target device. The agent process and the device are one and the same, using the device's domain credential for authentication.

**Use Cases:**
- Linux servers or embedded devices with sufficient resources
- Devices that need to manage their own certificates
- Standalone industrial controllers with network connectivity

**Example:**
```bash
python trustpoint/agents/examples/agent.py --profile agent_setup.json
```

## Workflow Definitions

Workflow definitions (also called "profiles") describe the automation steps an agent should execute to deploy a certificate to a device. These are reusable templates that can be assigned to multiple agents or devices.

### Profile Structure

A workflow profile contains:

- **Metadata**: Agent type, version, description
- **Device Information**: Vendor, device family, firmware version
- **Local storage**: Onformation on where files are located and stored
- **Certificate Request**: Profile name, enrollment URL, subject/SAN parameters

Passwords and other credentials must not be written into the profile JSON. Put
them in the encrypted **Secret Values** object instead, and reference them from
a step as `{{ secret:name }}`. After upgrading an installation that already has
literal password values in a profile, run:

```bash
uv run trustpoint/manage.py encrypt_agent_profile_secrets
```

Use `--dry-run` first to list affected profiles.

Renewal dates from older versions are based on a fixed interval. After upgrading,
recompute them from the issued certificate expiry so short-lived certificates do
not expire before the first new acknowledgement:

```bash
uv run trustpoint/manage.py recalculate_agent_renewal_schedules --dry-run
uv run trustpoint/manage.py recalculate_agent_renewal_schedules
```

The bundled agent adds the assignment ID to non-domain credential filenames
(`<certificate-profile>-<assignment-id>-certificate.pem`, and so on) so two
assignments cannot overwrite each other's key material. Update any service
that reads the old filenames directly.


### Example Workflow

```json
{
  "type": "agent_profile",
  "name": "TLS Webserver Certificate",
  "profile": {
    "metadata": {
      "agent_type": "1-to-1",
      "version": "1.0",
      "description": "Request policy for a 1-to-1 agent TLS webserver certificate. Used for HTTPS servers, web interfaces, and other TLS-enabled services."
    },
    "device": {
      "vendor": "Generic",
      "device_family": "Webserver",
      "firmware_hint": "1.0"
    },
    "local_storage": {
      "os_path": "/etc/trustpoint/certs",
      "certificate_path": "{{ os_path }}/{{ certificate_profile }}-certificate.pem",
      "certificate_chain_path": "{{ os_path }}/{{ certificate_profile }}-full-chain.pem",
      "csr_path": "{{ os_path }}/{{ certificate_profile }}-csr.pem",
      "private_key_path": "{{ os_path }}/{{ certificate_profile }}-key.pem",
      "crl_path": "{{ os_path }}/{{ certificate_profile }}-crl.pem"
    },
    "certificate_request": {
      "certificate_profile": "tls_server",
      "url": "{{ endpoint }}",
      "path": "{{ path }}",
      "subject": "{{ subject }}",
      "subject_alt_name": "{{ subject_alt_name }}",
      "public_key_algorithm_oid": "{{ public_key_algorithm_oid }}",
      "key_parameter": "{{ key_parameter }}"
    }
  }

```

## Agent API

Agents communicate with Trustpoint through REST API endpoints using mTLS
authentication. The TLS terminator must validate the client certificate and pass
it to Django as a URL-encoded PEM in the `SSL-Client-Cert` header. The direct peer
must be listed in `TRUSTPOINT_TRUSTED_PROXY_IPS`.

| Method and path | Purpose |
|---|---|
| `GET /api/agents/jobs/` | Claim one due renewal job. Returns `agent_id`, `poll_interval_seconds`, and a `jobs` list. |
| `POST /api/agents/jobs/result/` | Report the outcome of a claimed job. |

A job entry contains `profile_id`, `workflow_definition_id`,
`workflow_definition_name`, `workflow_profile`, `next_certificate_update`, and a
`job_token`. Keep the token and return it in the result request.

Result request:

```json
{
  "profile_id": 42,
  "success": true,
  "job_token": "6f3f1e0e-5b8a-4c1f-9f3a-3f1c2b7a9d10",
  "observed_certificate_sha256": "A1B2...64 lowercase or uppercase hex characters",
  "observed_spiffe_id": "spiffe://plant.example/gateway/gateway-01",
  "reload_verified": true,
  "trust_bundle_sequences": {
    "plant.example": 3
  }
}
```

The example agent reports success after installing the certificate files.
For SPIFFE jobs, it reads the installed certificate and sends its SHA-256
fingerprint and SPIFFE ID. Trustpoint checks both against the issued
certificate. Missing or mismatched values count as a failed attempt.

Reload verification is optional. Omit `reload_verified` or send `null` if
you only checked the files. Trustpoint records the renewal as successful
and displays **Reload not checked**. If you also check the running service,
send the fingerprint and SPIFFE ID from the certificate it presents.
Set `reload_verified` to `true` if the check succeeds or `false` if it
fails. A failed check counts as a failed attempt.

Optionally, send `trust_bundle_sequences` to record the installed bundle
sequence for each trust domain.

SPIFFE credentials are also written in SPIFFE Filesystem Delivery layout in a
per-assignment folder (`<os_path>/spiffe/<certificate-profile>-<profile_id>` or
the job's `spiffe.credential_folder`):

- `credential-bundle.private-key.x509.pem`
- `<trust-domain>.spiffe-trust-bundle.x509.pem`

The example agent writes the assignment ID to `.trustpoint-assignment` on delivery.
During polling it refreshes folders immediately under the configured credential
root and reports the sequence for each marked folder it refreshed. The optional
`bundle_sequences` query parameter on `GET /api/agents/jobs/` is a JSON object
keyed by assignment ID, for example `{"42":{"plant.example":3}}`. Omitted
assignments and domains keep their last reported sequence. Existing folders
receive a marker on their next renewal. Custom folders outside the credential
root report their sequence through the renewal result.

Optional
`spiffe.reload_command` and `spiffe.verify_command` hooks run after delivery;
the agent reports `reload_verified` only when `verify_command` is configured
and succeeds. A `404` or `410` from the bundle endpoint overwrites the local
trust-bundle file with empty content so services unload it.

On failure, send `"success": false` and an optional `error_message`. The response
returns `profile_id`, `last_certificate_update`, and `next_certificate_update`.
A stale claim token returns `409`; poll again for the current job.


## Agent Onboarding

Before an agent can start managing certificates, it must be onboarded to Trustpoint:

1. **Create Agent Record**: Register the agent in Trustpoint (Devices → Agents)
2. **Generate Agent Profile**: Trustpoint generates an `agent_setup.json` file with:
   - Onboarding credentials (device name and shared secret)
   - Trustpoint TLS certificate
   - Enrollment endpoint URL
   - Certificate request parameters
   - Local file paths for key/certificate storage

3. **Initial Enrollment**: The agent uses the profile to:
   - Generate a private key
   - Create a certificate signing request (CSR)
   - Authenticate with HTTP Basic Auth (device name + secret)
   - Receive domain credential from Trustpoint

4. **Start Polling**: With the domain credential, the agent enters its polling loop

## Assigned Profiles

For each agent, you can assign one or more workflow profiles that define which certificates should be managed and when they should be renewed.

### Profile Assignment

- **Renewal Threshold**: Days before expiry to trigger renewal
- **Subject/SAN**: Certificate subject and subject alternative names
- **Scheduling**: Next scheduled renewal time
- **Enable/Disable**: Toggle profile execution without deletion

### Renewal Logic

Trustpoint automatically schedules renewals based on:
- Certificate expiration date
- Configured renewal threshold
- Last successful update timestamp
- Manual override schedules
