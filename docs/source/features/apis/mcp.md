# MCP Server

Trustpoint includes an optional, native Model Context Protocol (MCP) server. It exposes
read-only PKI metadata to external MCP clients through a thin protocol adapter inside
the existing Django application. It does not contain an LLM, a separate service, a new
database, or an additional package dependency.

## Purpose and architecture

The MCP endpoint is:

```
https://<trustpoint-host>/mcp
```

The adapter is implemented by the `mcp_api` Django app. It terminates at the existing
Gunicorn/Nginx HTTPS deployment, uses the existing Django database, and reuses:

- Trustpoint API service accounts and the existing `/api/token/` endpoint.
- The existing JWT signing key, access-token lifetime, and credential binding.
- Existing role permissions and the existing service-account credential checks.
- The existing chained `AuditLog` model.
- The existing shared cache for rate limiting.

MCP traffic is synchronous JSON-RPC 2.0 over Streamable HTTP. The implementation is
stateless: no MCP session ID, server-side session, SSE stream, or long-running task is
created.

### Protocol revision

The implementation targets the stable MCP revision **2025-06-18**. It advertises only
the `tools` capability with `listChanged: false`. Older or newer revisions are not
implemented; `initialize` returns the supported revision when a client requests a
different one, as permitted by the specification.

## Enabling and disabling MCP

1. Sign in with a human account assigned to the built-in **Admin** role.
2. Open **Management > Settings > MCP Server**.
3. Select **Enable MCP server** and the permitted tool categories.
4. Save.

The setting is stored in the database and takes effect on the next request in every
Gunicorn worker; no restart is required. MCP is **disabled by default** on new
installations and after an upgrade. When disabled, `/mcp` and the OAuth discovery
documents return HTTP 404. Previously issued access tokens do not bypass the disabled
state, and the token endpoint refuses MCP authorization-code, refresh, and
client-credentials grants until MCP is enabled again.

Only the existing Admin role can enable, disable, or configure MCP. Django
`is_staff`/`is_superuser` alone is not sufficient, and service accounts can never apply
MCP configuration changes. The backend rejects unauthorized configuration requests even
if the form controls are manipulated.

## Service accounts and authorization

Machine-to-machine MCP clients authenticate with an existing API service account:

1. An administrator creates a service account under
   **Management > Service Accounts** and stores the one-time client secret.
2. The administrator assigns a role that contains:
   - **Can access the MCP server** (`users.access_mcp`), and
   - the permissions required by the enabled tool categories.
3. The client obtains a short-lived access token from `/api/token/`.
4. The client sends `Authorization: Bearer <ACCESS_TOKEN>` on every MCP request.
5. Trustpoint checks the current account, credential, permission, and enabled state on
   every request. Revoking the permission, disabling the account, disabling the
   credential, or disabling MCP takes effect immediately for existing tokens.

The MCP client does **not** need the Admin role. MCP access is an ordinary permission
that can be assigned through the existing role management UI.

Interactive clients such as OpenCode can instead use the browser authorization-code
flow. Any active human account whose role grants `users.access_mcp` can approve a client
and receives a resource-bound access token; the same permission and account checks run
on every request, so removing the permission, disabling the account, or disabling the
credential takes effect immediately for existing tokens. A human REST token is not
accepted by `/mcp`; only tokens issued by the MCP flow carry the MCP audience.

### Tool category permissions

| Category | Required existing permission |
|---|---|
| Certificates | `users.issue_certificates` |
| Devices | `users.manage_devices` |
| Domains and certificate authorities | `users.manage_domains` for domain tools; `users.manage_cas` for CA and CRL tools; `users.manage_truststores` for truststore tools |
| Workflows | `users.manage_workflows` |
| System | `users.view_metrics` (including the PKI overview); logs additionally require `users.view_system_logs`, notifications require `users.manage_notifications`, audit events require `users.view_audit_log`, documentation requires `users.view_help_pages` |

A tool is listed only when its category is enabled, its permission is currently held,
and the service account holds `users.access_mcp`. The same checks run again on
`tools/call`; knowing a tool name is not sufficient.

## OAuth Client Credentials authentication

Trustpoint uses the standard OAuth 2.0 Client Credentials grant with a resource
indicator (RFC 8707):

```text
POST /api/token/
Content-Type: application/x-www-form-urlencoded
Authorization: Basic <BASE64(client_id:client_secret)>

grant_type=client_credentials&resource=https%3A%2F%2Ftrustpoint.example.com%2Fmcp
```

`client_secret_post` is also supported:

```text
POST /api/token/
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials
&client_id=sa_...
&client_secret=...
&resource=https%3A%2F%2Ftrustpoint.example.com%2Fmcp
```

Standard requests return:

```json
{
  "access_token": "<JWT_ACCESS_TOKEN>",
  "token_type": "Bearer",
  "expires_in": 300
}
```

`expires_in` is the actual configured access-token lifetime.

The existing JSON request format remains supported for REST API compatibility and
continues to return the existing `access` field:

```json
{
  "grant_type": "client_credentials",
  "client_id": "sa_...",
  "client_secret": "..."
}
```

Legacy REST tokens have no MCP audience and are rejected by `/mcp`. MCP tokens carry an
explicit MCP audience and resource claim and are rejected by the REST API. MCP tokens
must be requested with the configured MCP resource URL; other resource indicators are
rejected with `invalid_target`.

## Authorization Code with PKCE (interactive clients)

OpenCode and other MCP clients that support interactive OAuth can sign in through the
browser instead of storing a service-account secret:

1. The client reads the protected-resource metadata and the RFC 8414 metadata.
2. It registers itself with the dynamic client registration endpoint
   (`POST /.well-known/oauth-registration`, RFC 7591). Only public clients
   (`token_endpoint_auth_method: none`) with loopback redirect URIs
   (`http://127.0.0.1:PORT/...`, `http://localhost:PORT/...`) are accepted.
3. It opens `/oauth/authorize` with `response_type=code`, its `client_id`,
   `redirect_uri`, `state`, `resource`, and an S256 PKCE `code_challenge`. The user signs
   in with a human account and approves or denies the request.
4. The client exchanges the single-use code at `/api/token/` with
   `grant_type=authorization_code` and its `code_verifier`. The response includes an
   `access_token`, `expires_in`, and a `refresh_token`.
5. It refreshes with `grant_type=refresh_token`; the new access token stays bound to the
   MCP resource and to the user's current permissions. Every refresh also returns a new
   refresh token, and the old one is rejected if it is presented again. MCP refresh
   tokens are rejected by the REST refresh endpoint (`/api/token/refresh/`), so they
   cannot be traded for a REST access token.

Authorization codes expire after five minutes and every code is single use. Unregistered
redirect URIs, non-loopback redirect URIs, missing or non-S256 PKCE, and accounts without
`users.access_mcp` are rejected. Client registrations are kept for 30 days.

A signed-in user can end all MCP authorization for their account under
**Users > Profile > Account Security > MCP Access > Revoke**. This immediately invalidates
the access and refresh tokens already issued to them and discards pending authorization
codes. The client must be authorized again to reconnect.

### Discovery endpoints

When MCP is enabled, these public discovery documents and endpoints are available:

| Document | URL |
|---|---|
| RFC 8414 authorization-server metadata | `https://<host>/.well-known/oauth-authorization-server` |
| RFC 9728 protected-resource metadata | `https://<host>/.well-known/oauth-protected-resource/mcp` |
| RFC 7591 dynamic client registration | `https://<host>/.well-known/oauth-registration` |
| Authorization endpoint | `https://<host>/oauth/authorize` |

A missing or invalid token receives an RFC 6750 `WWW-Authenticate` challenge pointing at
the protected-resource metadata. The issuer, resource, and token endpoint are generated
from deployment configuration (`TRUSTPOINT_PUBLIC_ORIGIN`,
`TRUSTPOINT_OAUTH_ISSUER`, `TRUSTPOINT_MCP_RESOURCE_URL`), never from request headers.

### Deployment configuration

The defaults derive an HTTPS origin from the configured TLS DNS names/IP addresses and
the configured HTTPS port. Set these environment variables when the public origin differs
from that derived value, for example behind an external reverse proxy. These values
are also added to Django's host and CSRF allowlists:

| Variable | Purpose |
|---|---|
| `TRUSTPOINT_PUBLIC_ORIGIN` | Public HTTPS origin, e.g. `https://trustpoint.example.com`. No path, query, or fragment. |
| `TRUSTPOINT_OAUTH_ISSUER` | OAuth issuer; defaults to the public origin. No path, query, or fragment. |
| `TRUSTPOINT_MCP_RESOURCE_URL` | Protected MCP resource URI; defaults to `<origin>/mcp`. The path must be `/mcp`, without query or fragment. |
| `TRUSTPOINT_MCP_RATE_PER_MINUTE` | Per-account request budget; defaults to 300. The file cache makes this approximate across workers. |
| `TRUSTPOINT_MCP_AUTH_FAILURE_RATE_PER_MINUTE` | Per-source-address failed-auth audit budget; defaults to 30. |
| `TRUSTPOINT_TRUSTED_PROXY_IPS` | Direct proxy addresses allowed to set `X-Real-IP`; defaults to loopback. Every listed proxy must overwrite the header. |

Do not derive these values from forwarded host headers.

## Available tools

All tools are read-only. They return allowlisted metadata only and never return private
keys, passwords, enrollment secrets, API credentials, signing keys, HSM PINs, database or
SMTP credentials, raw configuration dumps, or unrestricted model data.

Certificate metadata includes the subject and issuer common names, serial number,
validity, status, public-key algorithm and size, signature algorithm OID, SHA-256
fingerprint, CA flag, self-signed flag, and associated device/domain where available.

| Tool | Inputs | Returns |
|---|---|---|
| `list_certificates` | `limit`, `offset`, `status`, `domain`, `device`, `search`, `sort` | Bounded certificate page; `search` matches common name or serial number. |
| `get_certificate` | `fingerprint` (SHA-256) | One certificate. |
| `check_certificate_chain` | `fingerprint` (SHA-256) | Stored issuer chain, signature checks, validity status, root status, and truststore membership. |
| `list_expiring_certificates` | `within_days`, `limit`, `offset` | Unrevoked certificates expiring in the window. |
| `list_devices` | `limit`, `offset`, `domain`, `search`, `sort` | Registered devices, domain, onboarding state, certificate count. |
| `get_device` | `identifier` (UUID or common name) | One device. |
| `list_device_certificates` | `identifier`, `limit`, `offset` | Issued credentials and their certificate metadata for a device. |
| `list_domains` | `limit`, `offset`, `is_active`, `search`, `sort` | Domains, issuing CA, organization, allowed profiles, device count. |
| `get_domain` | `unique_name` | One domain. |
| `list_cas` | `limit`, `offset`, `is_active`, `search`, `sort` | CAs, role, type, parent, domain count, CA certificate metadata. |
| `get_ca` | `unique_name` | One CA with parent/child relationships and its stored certificate chain. |
| `get_crl_status` | `limit`, `offset`, `unique_name` | Per-CA active CRL status (`ok`/`expired`/`missing`/`not_applicable`), number, update times, and days left. |
| `get_truststore_status` | `limit`, `offset`, `unique_name` | Truststore usage, certificate counts, expired/revoked/expiring counts, and certificate metadata. |
| `list_workflows` | `limit`, `offset`, `enabled`, `search`, `trigger_on`, `sort` | Workflow definitions with safe step count/types, without YAML or compiled data. |
| `get_workflow_status` | exactly one of `run_id`, `instance_id` | Run or instance status and non-sensitive diagnostics. |
| `get_pki_overview` | none | Certificate status counts, device/domain totals, nested CA hierarchy, and CRL freshness summary. |
| `get_system_health` | none | Coarse health, version, database reachability, timestamp. |
| `get_server_capabilities` | none | Protocol revision, transport, capabilities, categories, limits. |
| `get_recent_logs` | `limit`, `level` | Newest application log entries from the active log file. |
| `list_notifications` | `limit`, `offset`, `type`, `unread_only`, `search` | Notifications with type, source, status, title, detail, linked identifiers; `search` matches title, detail, or event. |
| `list_audit_events` | `limit`, `offset`, `operation_type`, `actor`, `target_type`, `since`, `until` | Audit entries newest first with sequence, timestamp, operation, actor, target, and details. |
| `search_documentation` | `query`, `limit`, `offset`, `path_prefix`, `match` | Matching documentation sections with page path, title, heading, excerpt, and canonical docs URL. |
| `read_documentation` | `path`, `heading`, `offset`, `limit` | One Markdown documentation page or section, with URL and continuation metadata. |

Pagination is capped at 100 items. Responses include `total`, `limit`, `offset`, and
`has_more`. Tool results are returned as MCP `content` plus `structuredContent`.

`get_recent_logs` reads only the active `trustpoint.log` (rotated backups are not
included), returns at most 100 entries from the last 256 KiB, caps each message at 500
characters, and redacts credential-like values (`password`, `secret`, `token`, API keys,
`Authorization` headers, private keys) before returning them. It does not expose file
paths or host details.

`list_notifications` is read-only and never marks, acknowledges, or deletes anything.
Linked objects are reduced to identifiers (domain unique name, device common name, CA
unique name, certificate fingerprint); no full model records are returned.

`get_pki_overview` combines coarse certificate, device, domain, and CA counts with a
nested CA hierarchy and CRL freshness summary. `get_crl_status` reports active CRL state
per CA; keyless and remote RA CAs that cannot sign CRLs are `not_applicable`.
`get_truststore_status` reports truststore certificate counts and expiry health; `status`
is `attention` when any certificate is expired, revoked, not yet valid, or expiring within
30 days. `check_certificate_chain` follows stored issuer links and verifies signatures and
validity without changing certificate state. `list_audit_events` is gated by
`users.view_audit_log`, validates filter values, and returns bounded pages newest first;
oversized `details` objects are replaced with a bounded preview. Workflow summaries
expose only derived step counts and step types, never YAML or compiled execution data.

`search_documentation` searches the shipped `docs/source/**/*.md` files by keyword.
`match` defaults to `all` and can be set to `any`; `path_prefix` limits results to a
relative directory or page path such as `features/pki` or `features/apis/mcp.md`. Paths
outside `docs/source` and non-Markdown files are rejected. `read_documentation` reads a
page or, when `heading` is given, the matching section by its exact heading text
(case-insensitive). Both tools return a canonical ReadTheDocs URL and read results are
bounded with `offset`, `total_chars`, and `next_offset` for continuation. These tools
are exposed as MCP tools, not MCP resources; no documentation build is required.

Tool annotations are advisory only and are not authorization controls. Trustpoint does
not execute instructions found in stored data such as device names, descriptions,
certificate subjects, or workflow names; those values are returned as data. External
clients and AI providers may interpret or transfer that data outside Trustpoint.

## Client examples

### OpenCode (browser sign-in)

```json
{
  "mcp": {
    "servers": {
      "trustpoint": {
        "type": "remote",
        "url": "https://trustpoint.example.com/mcp",
        "protocol": "legacy"
      }
    }
  }
}
```

OpenCode registers itself, opens the browser, and asks the signed-in user to approve the
request. Leave `oauth` at its default so the built-in flow is used; do not add an
`Authorization` header.

> **Note**: OpenCode's Bun runtime does not use the operating system trust store. For a
> self-signed Trustpoint certificate, point `NODE_EXTRA_CA_CERTS` at the certificate the
> server presents: download the active one under **Management > TLS**, or use
> `docker/trustpoint/nginx/tls/nginx-tls-server-cert.pem` in a compose deployment. Set it
> on the OpenCode background service (for example
> `opencode service set env NODE_EXTRA_CA_CERTS /path/to/nginx-tls-server-cert.pem`, then
> `opencode service start`; setting service configuration stops the service, so the
> `start` is what applies it). The file is read at startup, so restart the service after
> replacing it. It is added to the built-in trust store, not used to replace it, and must
> be a file rather than a directory; several certificates can be concatenated in it. If
> you run `opencode --standalone`, `opencode --server`, or disabled the shared service,
> export `NODE_EXTRA_CA_CERTS` in the shell that starts OpenCode instead.

### Automatic OAuth Client Credentials

The official MCP TypeScript SDK v2 supports machine authentication through
`ClientCredentialsProvider`. Replace the endpoint, issuer, client ID, and secret:

```ts
import {
  Client,
  ClientCredentialsProvider,
  StreamableHTTPClientTransport,
} from '@modelcontextprotocol/client';

const authProvider = new ClientCredentialsProvider({
  clientId: 'sa_placeholder_client_id',
  clientSecret: 'placeholder_client_secret',
  expectedIssuer: 'https://trustpoint.example.com',
});

const client = new Client({ name: 'trustpoint-ops', version: '1.0.0' });
const transport = new StreamableHTTPClientTransport(
  new URL('https://trustpoint.example.com/mcp'),
  { authProvider },
);

await client.connect(transport);
const tools = await client.listTools();
```

The provider discovers the protected resource and authorization server metadata, posts
the client credentials grant with the resource indicator, and attaches the bearer token
to each request.

### Externally acquired bearer token

If your client or gateway already owns the token, implement only the SDK `AuthProvider`
`token()` method:

```ts
const authProvider = {
  token: async () => process.env.TRUSTPOINT_MCP_TOKEN,
};
const transport = new StreamableHTTPClientTransport(
  new URL('https://trustpoint.example.com/mcp'),
  { authProvider },
);
```

### curl diagnostics

Obtain a token:

```bash
TOKEN=$(curl -sS \
  --cacert /path/to/trustpoint-server-ca.pem \
  -X POST 'https://trustpoint.example.com/api/token/' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' \
  --data-urlencode 'client_id=sa_placeholder_client_id' \
  --data-urlencode 'client_secret=placeholder_client_secret' \
  --data-urlencode 'resource=https://trustpoint.example.com/mcp' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
```

Discover tools:

```bash
curl -sS --cacert /path/to/trustpoint-server-ca.pem \
  -X POST 'https://trustpoint.example.com/mcp' \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'MCP-Protocol-Version: 2025-06-18' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Call a read-only tool:

```bash
curl -sS --cacert /path/to/trustpoint-server-ca.pem \
  -X POST 'https://trustpoint.example.com/mcp' \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'MCP-Protocol-Version: 2025-06-18' \
  -d '{
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {
      "name": "list_expiring_certificates",
      "arguments": {"within_days": 30, "limit": 10}
    }
  }'
```

The same examples can be used with a token requested through the existing JSON client
credentials format, but that legacy token is not valid for MCP.

## Complete example

The following sequence uses placeholders only.

1. **Create the service account.** Open **Management > Service Accounts**, create
   `mcp-readonly`, and save the one-time client ID (`sa_placeholder_client_id`) and
   secret (`placeholder_client_secret`). Revoke the credential when it is no longer
   needed.
2. **Assign permissions.** Edit the service account's role or create a dedicated role
   containing **Can access the MCP server** (`users.access_mcp`) and, for this example,
   `users.issue_certificates`. Do not grant Admin, `manage_system_configuration`, or
   write permissions.
3. **Activate MCP.** As an Admin-role user, open **Management > Settings > MCP Server**,
   enable the server, select **Certificates** (and only the categories you need), and
   save. Confirm the status badge shows **Enabled**.
4. **Obtain a resource-bound token.**
   ```bash
   curl -sS --cacert /path/to/trustpoint-server-ca.pem \
     -X POST 'https://trustpoint.example.com/api/token/' \
     -H 'Content-Type: application/x-www-form-urlencoded' \
     --data-urlencode 'grant_type=client_credentials' \
     --data-urlencode 'client_id=sa_placeholder_client_id' \
     --data-urlencode 'client_secret=placeholder_client_secret' \
     --data-urlencode 'resource=https://trustpoint.example.com/mcp'
   ```
   Store the returned `access_token` as `$TOKEN`.
5. **Discover tools.**
   ```bash
   curl -sS --cacert /path/to/trustpoint-server-ca.pem \
     -X POST 'https://trustpoint.example.com/mcp' \
     -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
   ```
   The response must contain `list_certificates` but must not contain device, CA,
   workflow, or system tools unless those categories were enabled and permitted.
6. **Execute a read-only tool.**
   ```bash
   curl -sS --cacert /path/to/trustpoint-server-ca.pem \
     -X POST 'https://trustpoint.example.com/mcp' \
     -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{
       "jsonrpc": "2.0",
       "id": 2,
       "method": "tools/call",
       "params": {"name": "list_expiring_certificates", "arguments": {"within_days": 30, "limit": 10}}
     }'
   ```

## Security considerations

- MCP is an untrusted external interface. Disabled state, authentication, account status,
  credential status, permissions, tool category, and tool permission are all checked
  server-side on each request. Failures are closed.
- Requests require an explicit Bearer token. Browser session authentication is not
  accepted. The endpoint is CSRF-exempt only because it never uses cookie
  authentication; browser management CSRF protection is unchanged.
- Cross-origin browser requests are rejected unless the `Origin` is the configured
  Trustpoint origin or an existing trusted origin. Django's host validation remains in
  force. No permissive CORS headers are added.
- Request bodies are capped at 1 MiB. Only `application/json` is accepted for MCP
  requests. Tool argument objects are validated against explicit JSON Schemas with
  additional properties rejected.
- Per-account rate limiting uses Trustpoint's shared file cache; the fixed-window counter is approximate across workers. Failed authentication audit writes are separately bounded per source address so unauthenticated traffic cannot fill the permanent audit log. If the cache cannot count, MCP requests fail closed and unbounded audit writes are skipped.
- Audit entries use dedicated `MCP_*` operation types and record MCP activation,
  deactivation, configuration changes, role changes that grant or remove MCP access,
  authentication denials, and tool-call outcomes. Successful read calls are sampled once
  per account and tool per minute; denied and failed calls use a bounded per-minute
  budget. Tokens, authorization headers, client secrets, private keys, and unrestricted
  payloads are never audited.
- No PKI state is changed by read-only tools. Each call produces an audit entry subject
  to the sampling above. No generic ORM, SQL, shell, filesystem, or REST proxy endpoint
  is exposed. The documentation tools read only Markdown files resolved inside
  `docs/source`.
- External MCP clients, and any AI providers they use, may process or transfer returned
  information outside the Trustpoint deployment. Enable MCP only for trusted clients and
  least-privilege service accounts.

## Known limitations

- MCP is not available during the bootstrap setup wizard.
- Only MCP revision `2025-06-18` is implemented.
- Only Streamable HTTP with synchronous JSON responses is implemented. SSE streaming,
  legacy HTTP+SSE, stdio, MCP sessions, resources, prompts, sampling, elicitation,
  subscriptions, and long-running tasks are not implemented.
- Interactive OAuth is limited to public clients with loopback redirect URIs.
  Confidential clients, `private_key_jwt`, and non-loopback redirect URIs are not
  supported. Machine clients can still use `client_credentials` with
  `client_secret_basic` or `client_secret_post`.
- Authorization uses Trustpoint's existing global role permissions. Per-object and
  per-domain ACLs are not part of the current authorization model, so any service account
  holding a category permission can read all objects in that category.
- Successful read calls are audited at most once per account and tool per minute; denied
  and failed calls use a bounded per-minute budget. There is no separate high-volume audit
  stream, so very high call rates are not recorded individually. The chained audit log is
  permanent; use dedicated, low-rate service accounts and the rate limit.
- Documentation tools use simple case-insensitive keyword matching over Markdown source;
  there is no semantic search, embedding index, or HTML rendering.
- `check_certificate_chain` reports stored issuer links, signatures, validity, and root
  truststore membership; it is not a full RFC 5280 path-validation engine.
  `get_truststore_status` includes at most 20 certificate summaries per truststore and
  sets `certificates_truncated` when more exist.
- No external MCP client interoperability test is part of the default test suite. The
  OAuth and protocol behavior is covered with Django HTTP tests; the SDK example above
  uses the documented v2 machine-auth API but was not executed as part of the repository
  test run.

## Troubleshooting

| Symptom | Check |
|---|---|
| `/mcp` returns 404 | MCP is disabled, or configuration lookup failed. Enable it under **Settings > MCP Server**. |
| 401 with `resource_metadata` challenge | Token is missing, expired, issued for REST only, or issued for a different resource. Request a token with the configured MCP resource. |
| `invalid_target` at the token endpoint | The `resource` value must exactly match the configured MCP resource URL. |
| `invalid_client` with `Service account is not authorized for MCP` | The service account's role does not grant `users.access_mcp`. Edit the role under **Management > Roles**, add **Can access the MCP server**, and save. Also assign the permissions for the enabled tool categories. |
| `invalid_client` for a valid client | The service account lacks `users.use_rest_api` (for legacy REST tokens), is disabled, or its credential is disabled/expired. |
| Tool missing from `tools/list` | Its category is disabled or the service account lacks the category permission. |
| 429 response | The per-minute MCP request budget was exceeded. Wait and retry, or adjust `TRUSTPOINT_MCP_RATE_PER_MINUTE`. |
| Discovery document returns 404 | MCP is disabled. |
| Browser fetch fails with 403 | The `Origin` header is not a trusted Trustpoint origin. Use a non-browser MCP client or the correct deployment origin. |
