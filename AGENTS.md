# AGENTS.md

Trustpoint is a modular Django monolith for PKI and machine-identity lifecycle
management. `trustpoint/trustpoint/` is the Django project package (settings,
URLs, middleware); `trustpoint/manage.py` is the entrypoint. Application code
lives in sibling Django apps under `trustpoint/`.

## Setup

- Use `uv`, not a manually activated virtualenv. `uv run` selects the project
  environment.
- Minimum Python is 3.13, but Docker and CI use 3.15. Match CI with:
  `uv sync --locked --python 3.15`.
- Native development defaults to SQLite at `trustpoint/db.sqlite3`; containers
  default to PostgreSQL. Override with `TRUSTPOINT_OPERATIONAL_DATABASE=sqlite`
  or `postgresql`. There is no automatic fallback when PostgreSQL is unreachable.
- For a fresh local database, from the repo root:
  `uv run trustpoint/manage.py migrate`, then `create_organization`,
  `create_builtin_groups`, `create_default_cert_profiles`,
  `create_default_agent_profile_definitions`, `seed_discovery_ports`,
  `sync_security_config`.
- Dev server: `uv run trustpoint/manage.py runserver 127.0.0.1:8000`.
  Native servers auto-create `var/development/software_kek`; Docker requires
  `sudo python3 docker/init_secret.py --type all`.
- Detailed environment and database setup:
  `docs/source/development/index.md`.

## Tests

- Run both pytest roots: `uv run pytest trustpoint/ tests/`. App tests live in
  `trustpoint/<app>/tests/`; root tests cover CI/utilities/security checks.
- Single test: `uv run pytest trustpoint/<app>/tests/test_file.py::test_name -q`.
- BDD scenarios: `uv run trustpoint/manage.py behave trustpoint/features/`.
- Database tests need a synthetic software KEK. CI creates one with
  `docker/init_secret.py --type kek`; locally set `TRUSTPOINT_SOFTWARE_KEK_FILE`
  to a persistent test key. Never point it at a deployment's real KEK.
- Tests that need a real PKCS#11 provider are marked `hsm`; GDS workflow tests
  need `RUN_GDS_INTEGRATION=1`. Use `-m "not hsm"` only when you intentionally
  skip hardware-dependent coverage, and inspect skip reasons.
- SQLite cannot test PostgreSQL row locks. The PostgreSQL-only suites are listed
  in `.github/workflows/pytest.yml`; run them against PostgreSQL when touching
  service accounts, MCP, GDS audit, or workflow dispatch/recovery.
- Tests starting local HTTP/CMP/OPC UA servers need loopback socket access.

## Quality checks

Run these before handing off, in this order:

```bash
uv sync --frozen   # once, before using --frozen commands
uv run --frozen ruff check .
uv run --frozen mypy .
uv run trustpoint/manage.py check
uv run trustpoint/manage.py makemigrations --check --dry-run
```

- Format only files you changed:
  `uv run --frozen ruff format path/to/file.py`. Repository-wide
  `ruff format --check .` is a known backlog and is expected to fail; do not mix
  a mass reformat into functional changes.
- Ruff selects `ALL` with exclusions in `pyproject.toml`; mypy is strict with
  django-stubs settings in `mypy.ini`. Keep annotations and Google-style
  docstrings; single quotes, line length 120.
- Do not hand-edit Django migrations or merge/delete published migration history.
  Create migrations with `makemigrations`, inspect them, then `migrate`.
- Name migration files `<number>_tp_v<major>_<minor>_<patch>` for the release
  they ship in, for example `0009_tp_v1_0_4.py`; do not use `makemigrations`'
  default descriptive name.

## Architecture notes

- `pki` owns domains, CAs, certificates, credentials, CRLs, and certificate
  profiles. `devices` and `onboarding` own device records and onboarding config.
- `est`, `cmp`, `scep`, `aoki`, `agents`, and `rest_pki` are protocol/API
  adapters. They feed the shared enrollment pipeline in `request` rather than
  duplicating validation or issuance logic.
- `crypto` and `appsecrets` handle provider abstraction, PKCS#11, key storage,
  and encrypted application secrets.
- `workflows2` is the workflow/job/approval engine; `management` holds system
  settings, notifications, backup, and logging.
- Bootstrap and operational modes differ: `TRUSTPOINT_PHASE` selects URLs,
  settings, and a separate bootstrap SQLite database. `setup_wizard` is active
  only in bootstrap mode.
- Generated architecture docs under
  `docs/source/development/architecture/generated/` are refreshed from models,
  URLs, and app configs by CI. Edit the sources, not the generated files.

## Frontend design

- `docs/source/development/STYLE_GUIDE.md` is the authoritative UI design
  specification. `docs/source/development/DESIGN_TEMPLATE.md` is the template for
  updating that guide; do not create a competing design guide.
  `docs/source/development/trustpoint_view_design_guidelines.md` is superseded.
- Design tokens live only in `trustpoint/static/css/tokens.css`; shared
  components and layout rules live in `trustpoint/static/css/trustpoint.css`
  and `topology.css`. Reuse semantic tokens/components instead of hardcoded
  colors, sizes or duplicate styles.
- The shell is sidebar-free with breadcrumb-based hierarchy
  (`trustpoint/templates/trustpoint/base.html`,
  `shared/templatetags/breadcrumbs.py`). Preserve overview entry points,
  contextual links, existing URLs and permission checks.
- Keep assets local for isolated deployments (Open Sans is bundled, no external
  CDNs). Preserve both light and dark themes, focus states, reduced motion,
  responsive behavior and CSRF/escaping/validation behavior.
- When changing shared tokens or components, verify affected pages in both
  themes at desktop, tablet and mobile widths where browser tooling is
  available, and document new reusable tokens/components in `STYLE_GUIDE.md`.

## Repo conventions

- Prefer minimal patches and symbol-level exploration over repo-wide analysis.
  Avoid unsolicited refactors, `# type: ignore`, and `# noqa` unless necessary.
- Never commit `.env`, `secrets/`, `var/development/`, or generated private keys.
  Files under `tests/data/x509/` are public test fixtures, not production
  identities.
- Documentation builds are strict. Install the docs group first
  (`uv sync --locked --group docs`), then run `uv run sphinx-build -b html -n -W
  --keep-going docs/source docs/build/html`; warnings fail the build.

## Deliberate decisions

These look wrong at first glance and are not. They come up in reviews and
audits; do not "fix" them without changing the trust model and its tests.

- **Outbound CMP uses `verify=False`**
  (`trustpoint/request/clients/cmp_client.py`, `send_pki_message`). Only
  PBM (shared-secret MAC) protected upstream CMP is supported. The shared
  secret is the MAC key and is never transmitted, and every response is
  authenticated by verifying the HMAC over the protected header and body and by
  binding it to the request (transactionID, nonces, certReqId). CMP message
  protection is the trust boundary; TLS is transport only, so the configured
  CMP truststore is not used to authenticate the peer. A network attacker can
  block or corrupt traffic and cause a failed enrollment, but cannot forge an
  accepted response.

- **Workflow webhooks may target private networks**
  (`trustpoint/util/validation.py`, `validate_webhook_url`). Workflow authors
  hold `manage_workflows` and are expected to deliver to internal services; the
  demo stack posts to `webhook-echo`. Loopback, link-local, CGNAT, multicast,
  reserved and documentation ranges are rejected, and RFC 1918 plus IPv6 ULA
  ranges are allowed by design. Do not "fix" this by blocking private ranges
  without providing an explicit allowlist for internal endpoints.


