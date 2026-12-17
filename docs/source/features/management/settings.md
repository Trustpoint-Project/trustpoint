# Settings

Trustpoint settings define global behavior for the web interface, security defaults, workflows, email delivery, logging, notifications, and metrics.

Access: **Management > Settings**

## Internationalization

Configure how Trustpoint displays regional information.

| Setting | Description |
|---|---|
| Date Format | Format used for dates and timestamps in the UI. |
| System Language | Default language used by the application. |
| Timezone | Timezone used for displayed timestamps. |

## User Interface

Configure the appearance and navigation behavior of the Trustpoint interface.

| Setting | Description |
|---|---|
| View Mode | Switch between the standard view and a simplified view. |

## Security

Configure global security defaults and restrictions.

Security level presets provide predefined configurations, for example for lab setups, brownfield-compatible environments, industrial standard deployments, hardened production systems, and critical infrastructure.

Advanced settings include:

- local auto-generated PKI
- minimum RSA key size
- maximum certificate validity (application and domain certificates)
- maximum CRL validity
- CA certificate issuance
- self-signed CA import
- private key import
- permitted onboarding protocols
- permitted non-onboarding PKI protocols

Use stricter presets for production environments. Use relaxed settings only when required for compatibility with existing devices.

## Workflow Execution

Configure how background workflows are executed.

| Setting | Description |
|---|---|
| Mode | Defines whether workflows run through a worker, inline, or automatically depending on worker availability. |
| Worker stale after seconds | Time after which a worker is treated as unavailable if no heartbeat was received. |

When automatic or inline execution is enabled, the web process can process queued workflow jobs if no worker is available.

## SMTP Email

Configure outgoing email delivery for workflow and system messages.

| Setting | Description |
|---|---|
| Use SMTP server | Enables SMTP delivery. If disabled, email is written to Django's console backend. |
| SMTP host / port | Address and port of the SMTP server. |
| Default sender address | Sender address used when no specific sender is configured. |
| STARTTLS / SSL/TLS | Transport security mode. |
| Username / Password | Optional SMTP authentication credentials. |
| Test recipient | Address used to send a test email. |

The saved SMTP password is encrypted using the configured application-secret
backend and is never displayed in the form. Leave the password field blank to
keep its stored value, enter a replacement to change it, or select **Clear stored
password** to remove it. Test emails use the same keep/replace/clear choices
without saving changes to the database.

## Logging

Configure the application log level.

Available levels:

- `DEBUG`
- `INFO`
- `WARNING`
- `ERROR`
- `CRITICAL`
- `MIAF` (Margo Identity and Authorization Framework cryptographic profile)

Higher verbosity can help during troubleshooting. Secrets, raw key material, and signatures are not logged.

## Notifications

Configure global notification behavior and expiry warning thresholds.

| Setting | Description |
|---|---|
| Enabled | Enables or disables notifications globally. |
| Certificate expiry warning days | Days before a certificate expires to trigger a warning. |
| Issuing CA expiry warning days | Days before an Issuing CA certificate expires to trigger a warning. |
| CRL expiry warning days | Days before a CRL expires to trigger a warning. |

The page also shows the next scheduled notification check.

## Metrics

Configure Prometheus metrics export and view basic runtime metrics.

| Area | Description |
|---|---|
| Prometheus export | Enables the `/prometheus/metrics` endpoint for scraping. Scrapers must send `Authorization: Bearer $TRUSTPOINT_PROMETHEUS_METRICS_TOKEN`. |
| Application metrics | Shows uptime, start time, and database size. |
| Container metrics | Shows memory usage, disk I/O, and network I/O. |

Container metrics are updated when the page is refreshed.

## MCP Server

Configure the optional read-only Model Context Protocol endpoint. Access to this section
and every configuration change is restricted to human users assigned to the built-in
**Admin** role; service accounts cannot configure it.

| Setting | Description |
|---|---|
| Enable MCP server | Activates `https://<trustpoint-host>/mcp`. Disabled by default. |
| Permitted tool categories | Select which read-only tool groups are advertised and callable: certificates, devices, domains and CAs, workflows, and system information. |

The section also shows the current status, the deployment-generated MCP endpoint URL with
a copy button, the token and discovery endpoints, a link to service account management,
and a security notice explaining that external MCP clients may transfer returned data to
external AI providers.

Interactive clients such as OpenCode authenticate by signing in through the browser with
a regular Trustpoint user account that holds `users.access_mcp`; service accounts are only
needed for unattended automation. While MCP is enabled, an **MCP enabled** warning badge
is shown in the header on every authenticated page as a reminder that the endpoint is
active.

Changes take effect immediately in all application workers. When disabled, the MCP
endpoint and discovery documents return HTTP 404. See the [MCP Server guide](../apis/mcp.md)
for authentication, tool details, client examples, and limitations.
