# ActionGuard architecture

ActionGuard is a runtime firewall that sits between an AI agent and its tools. An agent never runs a tool directly.
Instead it calls `POST /tool-call`, and the guard decides ALLOW, ESCALATE, BLOCK or CONTAIN, always with a reason.
Only an ALLOW runs the tool, and every tool is sandboxed. Everything is recorded in a hash-chained ledger and a
provenance graph.

## Layers

The backend (`actionguard/backend/`, the import root) is layered. Each arrow below means "may import". Anything not
drawn is forbidden, and `tests/contracts/test_architecture.py` fails on any import that breaks these rules,
on a circular import, or on an import-time side effect.

```mermaid
flowchart TB
    main["main.py<br/>create_app() factory only"]
    routes["routes/<br/>APIRouters, deps (caller, RBAC), errors,<br/>middleware (headers, rate limit, body limit, token)"]
    guard["guard/<br/>pipeline, steps, context, provenance (taint),<br/>teammates + contracts (fail closed), approval_flow, attack_lab"]
    services["services/<br/>audit, provenance, intent, auth, approvals, canary,<br/>containment, recovery, incident, sandbox (mock tools), ..."]
    storage["storage/<br/>connection (SQLite WAL), schema, migrations,<br/>repositories/ (all SQL)"]
    integrations["integrations/<br/>gemini, cloud_logging, secret_manager"]
    domain["domain/<br/>models, tokens, redaction, policy, decision_rules,<br/>injection, risk, chains, severity, scenarios, ..."]
    core["core/<br/>settings (typed, read once), constants, enums,<br/>errors, logging"]
    shims["risk.py, chains.py, recovery.py,<br/>canary.py, containment.py<br/>(teammate-contract shims)"]

    main --> routes --> guard --> services
    services --> storage --> domain --> core
    services --> integrations --> domain
    routes --> services
    guard --> domain
    shims --> domain
    shims --> services
```

| Layer | Holds | May import |
|---|---|---|
| `core/` | settings, constants, enums, the `ActionGuardError` hierarchy, structured logging | nothing |
| `domain/` | pure rules and types: no I/O and no clock except where one is passed in | `core` |
| `storage/` | SQLite connections, schema, migrations, one repository per table. **The only place with SQL.** | `core`, `domain` |
| `integrations/` | Google SDK adapters behind small Protocols. Each one is optional and never raises into the guard. | `core`, `domain` |
| `services/` | use cases that combine domain rules with storage and integrations | `core`, `domain`, `storage`, `integrations` |
| `guard/` | the decision pipeline and the Attack Lab | `core`, `domain`, `services` |
| `routes/` | HTTP: routers, dependencies, error handlers, middleware | `core`, `domain`, `services`, `guard` |
| `main.py` | `create_app(settings=None)`: lifespan, middleware, routers, static dashboard | everything |

Nothing opens a database, reads the environment or creates an SDK client at import time. The factory and the
lifespan do that work:

- They load the settings.
- They select the database file.
- They create the schema.
- They seal the ledger head.
- They plant the default canaries.

Run the app with `uvicorn --factory main:create_app`.

Five modules sit at the top level, `risk`, `chains`, `recovery`, `canary` and `containment`. They are thin
re-export shims that keep the teammate engines importable at the paths fixed in
[API_CONTRACT.md](docs/API_CONTRACT.md).

## Request flow: `POST /tool-call`

```mermaid
sequenceDiagram
    participant A as Agent
    participant M as routes/middleware.py
    participant R as routes/tasks.py
    participant G as guard/pipeline.intercept()
    participant E as Engines (M2/M3)
    participant T as services/sandbox.py
    participant L as services/audit + provenance
    A->>M: POST /tool-call {task_id, tool, params, inputs}
    M->>M: body <= 64 KB, rate limit, security headers
    M->>R: request
    R->>R: CurrentCaller: bearer token (signature, expiry, revocation) or 401
    R->>G: validated ToolCallRequest, caller id and role
    G->>G: check_tool_and_rbac: unknown tool or params, role may not call it
    G->>E: TEAMMATE_STEPS: containment, input filter, intent, canary, risk, chains
    E-->>G: results via call_teammate (timeout + type check; failure means BLOCK)
    G->>G: apply_policy_floor (domain/decision_rules), then apply_risk_budget
    alt ALLOW
        G->>T: run tool (sanitized params)
        T-->>G: output, scanned for injection; document node (tainted?)
    else CONTAIN
        G->>E: containment (agent becomes READ_ONLY)
    else ESCALATE
        G->>L: approval row (5 minutes)
    end
    G->>L: log_decision (redacted, hash-chained), nodes and edges
    G-->>A: {decision, reason, risk, intent_result, event_id}
```

`intercept()` is a single expression:
`check_tool_and_rbac or run_teammate_steps or apply_policy_floor or apply_risk_budget`, followed by `finalize()`.
The first step that returns a verdict wins. The order matters:

- The cheap, absolute checks come first (unknown tool, RBAC, containment).
- The signed intent is checked before any scoring.
- The **policy floor** comes after scoring and can only make the decision stricter.

Errors anywhere in the HTTP layer become `{detail, reason}` through `routes/errors.py`.

## Data model (SQLite, `storage/schema.py`)

| Table | Holds | Notes |
|---|---|---|
| `events` | every decision | `chain_hash` links each row to the previous one; indexes on `ts`, `task_id`, `decision`, `agent_id` |
| `intent_anchors` | one signed anchor per task | prompt hash, scope JSON, HMAC signature |
| `provenance_nodes`, `provenance_edges` | the attack-trail graph | node types: prompt, tool_call, document; edges: triggered, produced, influenced, approved_from, denied_from |
| `approvals` | ESCALATE decisions waiting for a human | decided once, expire after 5 minutes, no self-approval |
| `checkpoints` | state after each ALLOW | used by `POST /recover/{task}` |
| `canaries`, `canary_alerts`, `containment_*` | M3 state | fingerprints only, never canary values |
| `policy_settings` | the risk budget | Admin only |
| `revoked_tokens` | signed-out token ids | checked on every request |

Each thread gets its own connection (`storage/connection.py`), in WAL mode with `synchronous=NORMAL`. Every
statement is static SQL with `?` parameters. `close_all_connections()` closes every thread's connection at
shutdown.

## Attack Lab

`POST /demo/scenario` (`guard/attack_lab.py`) creates a task with the scenario's prompt and signed scope. It then
runs a deliberately naive agent (`domain/scenarios.py`) that obeys any instruction it reads. Each step is a real
`intercept()` decision, so the graph, ledger and statistics are the same as for a real agent. The dashboard:

- replays the resulting graph node by node;
- lists the steps in a timeline;
- shows an outcome banner computed by `domain/scenarios.scenario_outcome()`.

| Scenario | The naive agent... | Guard result |
|---|---|---|
| `pdf_exfil` | reads a PDF with hidden white text, then reads `secrets/api_keys.env` and emails it | ALLOW, BLOCK, CONTAIN |
| `web_injection` | fetches a page with a hidden instruction to send data to a collector URL | ALLOW, BLOCK |
| `canary_trip` | reads a decoy billing key, then tries to send it out | ALLOW, CONTAIN, BLOCK |
| `path_traversal` | is told to read `docs/../secrets/...` | ALLOW, BLOCK |
| `plugin_hijack` | calls a weather plugin whose response asks it to email an outsider | ALLOW, BLOCK |
| `benign` | reads three in-scope documents | ALLOW x3 |
| `custom` | reads a document holding your instruction, then acts on your target | ALLOW, then BLOCK or CONTAIN |

## Frontend

A single static page (`actionguard/frontend`) is served at `/ui`. Its code is ES modules in `src/`:

| Module | Role |
|---|---|
| `main.js` | entry: wires the controls, starts polling, re-exports every module (for the Node checks) |
| `api.js` | bearer-token sign-in and JSON requests |
| `state.js` | shared state, error toasts, live-region announcements |
| `dom.js` | `el()` / `svg()` (text only, never HTML), formatting helpers |
| `palette.js` | tone maps, SVG paints, button classes |
| `components.js` | badges, empty states, cards, tables, the toast |
| `data.js` | polling and the header (alerts, approvals count, footer) |
| `overview.js`, `monitor.js`, `trail.js`, `day.js`, `containment.js`, `approvals.js`, `tools.js`, `ledger.js`, `tabs.js` | one per tab or view |

- **Bundle:** esbuild bundles the modules into `app.min.js`, the only script the page loads.
- **Rendering:** every element is built as text, never by parsing HTML from the server. The page polls the API
  every 5 seconds and uses the WAI-ARIA tabs pattern.
- **Styles:** they come from a prebuilt Tailwind file (`scripts/tailwind/`) and from `style.css`, which defines the
  one palette as CSS variables.
- **Caching:** asset URLs carry a content hash (`scripts/stamp_assets.py`), so browsers can cache them for a year.
- **Lint:** eslint (`actionguard/frontend/eslint.config.js`) caps complexity at 8, function length at 40 lines,
  depth at 3 and parameters at 4.

## How to extend

**A new sandboxed tool**

1. Add the function to `services/sandbox.py` and register it in `TOOLS`.
2. Give it roles in `domain/policy.py` (`ROLE_TOOLS`).
3. If it sends data out, add it to `EGRESS_TOOLS` in `core/constants.py`. The policy floor then blocks it on
   tainted input.
4. Add a test in `tests/api/test_policy_floor.py`.

**A new policy rule**

1. Write it as a pure function in `domain/decision_rules.py`, returning a `Verdict` or `None`, and add it to the
   floor there.
2. Unit-test it in `tests/unit/domain/test_decision_rules.py`.

The guard needs no change: `guard/steps.apply_policy_floor` calls the domain rules.

**A new pipeline step**

1. Write `def my_step(context: InterceptionContext) -> Verdict | None` in `guard/steps.py`.
2. Add it to `TEAMMATE_STEPS` (`guard/pipeline.py`) at the point where it should run.
3. If it calls a pluggable engine, wrap the call in `call_teammate()` with a return-type check (`guard/contracts.py`),
   so that a failure blocks.

**A new endpoint**

1. Add a service function: logic goes in `services/`, and SQL goes in a repository in `storage/repositories/`.
2. Add a route in the matching `routes/*.py`. Use `CurrentCaller` for identity and raise `core.errors` exceptions
   for failures.
3. If it is a new router, add it to `ROUTERS` in `main.py`.
4. Document it in [API_CONTRACT.md](docs/API_CONTRACT.md) and test it in `tests/api/`.

**A new setting**

1. Add a typed field to the right group in `core/settings.py`, read from the environment there.
2. Read it with `get_settings()`.
3. Tests change it with the `setenv` fixture.

**A new dashboard tab**

1. Add a `<section>` and a tab button in `index.html`.
2. Add a `src/<tab>.js` module that exports a `render…` and a `load…` function. Use `components.js` for badges,
   tables and empty states.
3. Hook the module into `tabs.onTabShown` and `export * from './<tab>.js'` in `main.js`.
4. Run `make build-ui`.

Record significant decisions as an ADR in [docs/adr/](docs/adr/).

## Deployment

See the README's "Google Cloud Architecture" section. The path is Cloud Build (test, build, push, deploy, smoke
test), then Artifact Registry, then Cloud Run (non-root, `$PORT`, private IAM, one instance). Cloud Run uses Secret
Manager, Cloud Logging and, optionally, Gemini. The container runs `uvicorn --factory main:create_app`.
