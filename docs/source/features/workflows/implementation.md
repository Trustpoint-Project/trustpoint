# Workflow engine implementation

This page describes the code implementing the authoring and execution behavior
covered in the [workflow engine guide](index.md). All paths are relative to
`trustpoint/workflows2/` unless explicitly prefixed with a repository path.

## Compilation and persistence

`WorkflowDefinitionService` in `services/definitions.py` formats YAML, compiles it,
and saves `Workflow2Definition`. `compile_workflow_yaml` in
`compiler/compiler.py` loads the document, applies `SchemaLinter`, compiles
conditions, templates, expressions, steps, and transitions, and validates trigger
policy, flow completeness, reachability, and variable availability. The IR stores
`workflow.transitions` derived from YAML `workflow.flow`, plus source/IR hashes
and a compiler version in `meta`.

| Module | Responsibility |
| --- | --- |
| `compiler/lint.py` | Reject unknown schema keys and step types. |
| `compiler/yaml_loader.py`, `compiler/yaml_format.py` | YAML loading and canonical formatting. |
| `compiler/expr.py`, `compiler/templates.py` | Allowed expression roots/functions and `${...}` templates. |
| `compiler/conditions.py` | Compile condition trees. |
| `compiler/hashing.py` | Stable source and IR hashing. |
| `events/registry.py`, `events/builtin.py` | Register trigger metadata. |
| `events/context_catalog.py`, `events/policies.py` | Advertise event context and allowed steps. |
| `catalog/steps.py`, `catalog/build.py` | Step-field and expression metadata consumed by the editor. |

Top-level keys are `schema`, `name`, `enabled`, `trigger`, `apply`, and `workflow`.
There is no `description` field; use comments for authoring notes. The demo loader
in `services/demo.py` compiles YAML from `demo_workflows/` and preserves its source
comments on initial import. UUIDs derived from filenames allow reruns to skip
existing definitions even after users rename them. The only initialization hook
is the explicit `pki` command `add_domains_and_devices`.

## Durable execution

| Model in `models.py` | Responsibility |
| --- | --- |
| `Workflow2Definition` | YAML, compiled IR, hashes, enabled flag, and trigger index. |
| `Workflow2Run` | Event emission, source snapshot, aggregate status, and idempotency metadata. |
| `Workflow2Instance` | One definition's event/vars, current step, status, and reason/message. |
| `Workflow2StepRun` | Step execution audit records. |
| `Workflow2Approval` | Pending/approved/rejected/expired decision, expiry, actor, and comment. |
| `Workflow2Job` | Queued/running/done/failed/cancelled work, leases, attempts, and errors. |
| `Workflow2WorkerHeartbeat` | Worker presence. |
| `Workflow2DefinitionUiState` | Layout snapshot model; the current draft editor computes its layout client-side. |

`services/dispatch.py` selects enabled matching definitions, reuses idempotent
runs when appropriate, persists runs and instances, and enqueues jobs.
`services/worker.py` claims and executes jobs, normally advancing one step per job.
`services/runtime.py` checkpoints instance progress, records step runs and
approvals, and aggregates run status. `services/transitions.py` centralizes state
changes; `services/request_decision.py` translates them into enrollment decisions.

`engine/executor.py` evaluates steps against the `RuntimeContext` event and vars.
`engine/eval.py` evaluates conditions and expressions. `engine/adapters.py`
isolates email, HTTP, and Trustpoint notification side effects. Tests can inject
adapter doubles without contacting external services.

## Enrollment integration and final certificate snapshots

`trustpoint/request/workflows2_handler.py` builds protocol event payloads.
`trustpoint/request/enrollment.py` preserves the pre-issuance decision gate and
calls `Workflow2CertificateRequestHandler.handle_issued` after successful
processing. CMP polling calls the same handler on its finalized replay context.
`events/payloads.py:build_enrollment_request_snapshot` extracts the supported
subject/SAN fields from the final `cryptography.x509.Certificate`.

The handler captures fresh JSON before registering a transaction `on_commit`
callback. Post-issuance dispatch uses `issued:<certificate SHA-256 fingerprint>`
as a separate idempotency key. Both the run and its instances persist the event
snapshot. Capture/dispatch failures are logged without changing the pre-issuance
authorization outcome or reversing issuance. This dispatch is best effort: there
is no transactional outbox protecting the interval between commit and dispatch.

## Editor and HTTP interfaces

The Django page is `trustpoint/templates/workflows2/definition_editor.html`.
`frontend/src/workflow_editor/index.js` boots the workspace. The frontend parses
raw YAML into a tolerant draft graph; graph and guide actions mutate the YAML
through shared document operations. Backend compilation remains authoritative.

| Frontend directory under `frontend/src/workflow_editor/` | Responsibility |
| --- | --- |
| `page/`, `editor/` | Workspace, DOM wiring, and CodeMirror controller. |
| `document/`, `document/operations/` | YAML mutations, flow/condition helpers, variable availability. |
| `graph/` | Draft parsing, automatic layout, SVG rendering, canvas interactions, and overlays. |
| `guide/` | Semantic context, catalog-driven guide rendering, and insertion actions. |
| `logic/`, `steps/`, `variables/` | Structured condition/step controls and scoped runtime picker. |
| `ui/`, `shared/` | Drawer, graph expansion, issues panel, DOM, and HTTP utilities. |

`urls.py` and `views/` expose the following APIs under `/workflows2/`:

| Path | Purpose |
| --- | --- |
| `api/triggers/` | Trigger catalog. |
| `api/context-catalog/` | Event, step, expression, and DSL metadata. |
| `api/graph-from-yaml/` | Compile supplied YAML to a graph without saving. |
| `api/definitions/<uuid>/graph/` | Graph derived from stored IR. |

`services/graph.py` adapts IR for backend graph consumers; it does not replace the
client-side draft graph. Definition views in `views/definitions.py` save through
the definition service. Runtime controls are in `views/runs.py`,
`views/instances.py`, and `views/approvals.py`.

## Workflow definitions API

The management API exposes workflow definition CRUD at
`/api/workflow2-definitions/`. It requires the `manage_workflows` permission.

Create and update requests send the whole workflow as raw YAML, not JSON:

```text
POST /api/workflow2-definitions/
Content-Type: application/yaml

schema: trustpoint.workflow.v2
name: Minimal workflow
enabled: true
trigger:
  on: certificate.issued
  sources:
    trustpoint: true
apply: []
workflow:
  start: done
  steps:
    done:
      type: set
      vars: {}
  flow: []
```

`PUT` and `PATCH` both replace the YAML document. The server formats and compiles
it before saving; invalid YAML or a failed compile returns `400` with a `detail`
message. List and retrieve responses contain `id`, `name`, `enabled`, `trigger_on`,
`yaml_text`, `ir_json`, `ir_hash`, and `created_at`.

This API manages definitions only. Runs, instances, and approval decisions are
handled in the web UI; there is no public API for them.

## Extending the engine

Keep YAML as the only authoring source, preserve tolerant draft rendering, and
keep frontend `document/variable_availability.js` consistent with backend
`WorkflowCompiler._compute_available_vars_before_step`. A later `compute`
assignment can use an earlier assignment in the same step; `set` cannot.

| Extension | Code to update |
| --- | --- |
| Step type | `compiler/step_types.py`, `compiler/lint.py`, `compiler/compiler.py`, `catalog/steps.py`, `engine/executor.py`; variable analysis and structured controls when relevant. |
| Expression function | `compiler/expr.py` function metadata/arity, `engine/eval.py`, and frontend `document/expression_insertions.js`. |
| Condition operator | `compiler/conditions.py`, `engine/eval.py`, frontend condition operations and controls. |
| Trigger | `events/triggers.py`, registry bootstrapping, context metadata, policies, and the integration that actually emits it. |

Update documentation and test both compiler rejection and runtime behavior for an
extension. Catalog registration alone does not cause application events to fire.

## Verification commands

From the repository root:

```sh
python -m pytest trustpoint/workflows2/tests trustpoint/request/tests/test_workflows2_handler.py trustpoint/request/tests/test_workflow2_issuance.py
```

The tests cover compilation, expression evaluation, dispatch, persistence,
approvals, worker/crash recovery, protocol enrollment, and the demo definitions.
`trustpoint/workflows2/tests/test_enrollment_events.py` also compiles the complete
final-certificate webhook example in the [workflow engine guide](index.md). Its
local HTTP integration test needs permission to bind a loopback socket.

Rebuild the browser bundle after frontend changes:

```sh
cd trustpoint/workflows2/frontend
npm ci
npm run build
```

`frontend/build.mjs` writes `trustpoint/static/js/workflows2/editor_bundle.js`.
Build the published documentation from the repository root with:

```sh
python -m sphinx -b html docs/source /tmp/trustpoint-docs-html
```
