# Trustpoint APIs Overview

Trustpoint provides two REST API interfaces and an optional MCP interface for different purposes:

## 1. Certificate Management APIs (PKI Protocols)

Certificate enrollment and lifecycle management using industry-standard PKI protocols and a simplified REST interface.

### Available Protocols

| Protocol | Base URL | Purpose | Standard |
|----------|----------|---------|----------|
| **CMP** | `/.well-known/cmp/` | Configured certificate lifecycle operations | RFC 4210, RFC 9480 |
| **EST** | `/.well-known/est/` | Simple enrollment over TLS | RFC 7030 |
| **SCEP** | `/.well-known/scep/` | Certificate enrollment and renewal for devices and legacy systems | RFC 8894 |
| **REST PKI** | `/rest/` | JSON-based enrollment (Trustpoint-specific) | Custom |

---

## 2. Trustpoint Management API

RESTful API for managing Trustpoint resources, configuration, and administration.

### Base URL

```
https://<trustpoint-host>/api/
```

### Features

- **Certificate Authority Management**: Manage CAs, domains, and certificate profiles
- **Device Management**: Device registration, onboarding, and monitoring
- **User Management**: User accounts, authentication, and authorization
- **Workflow Management**: Workflow definition CRUD; approvals and runs are managed in the web UI
- **System Configuration**: Logging, TLS, backups, and system health

### Authentication

The Management API uses JWT (JSON Web Tokens) for human-user authentication:

```bash
# Obtain access token
curl -X POST https://trustpoint.example.com/api/token/ \
  -H "Content-Type: application/json" \
  -d '{"username": "<api-enabled-user>", "password": "<your-password>"}'

# Use token in requests
curl -X GET https://trustpoint.example.com/api/domains/ \
  -H "Authorization: Bearer <access_token>"
```

For API-only automation, Trustpoint also supports service accounts using OAuth 2.0 `client_credentials`.
See the dedicated [Service Accounts guide](service_accounts.md) for setup and token examples.

---

## 3. Model Context Protocol Server

The optional [MCP server](mcp.md) exposes a read-only tool interface for external AI
assistants and agents at `https://<trustpoint-host>/mcp`. It is disabled by default,
reuses API service accounts and OAuth Client Credentials, and supports the MCP
`2025-06-18` revision over streamable HTTP with synchronous JSON responses.

### OpenAPI Documentation

The complete API specification is available in **OpenAPI (Swagger)** format:

- **Schema**: `https://<trustpoint-host>/schema/`
- **Swagger UI**: `https://<trustpoint-host>/swagger/`
- **ReDoc**: `https://<trustpoint-host>/redoc/`

Authentication does not by itself grant every administrative action. Consult
the endpoint's permission requirements and the
[capability and limitations guide](../capabilities.md) before integration.

---

```{toctree}
:maxdepth: 2

est
rest
cmp
scep
rest_api
service_accounts
mcp
margo
```
