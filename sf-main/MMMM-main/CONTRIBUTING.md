# Contributing to ActionGuard

## Setup

```bash
make install     # Python venv with requirements-dev.txt, plus npm ci (esbuild, tailwindcss, eslint, jsdom, axe-core)
make run         # http://localhost:8000/ui  (uvicorn --factory main:create_app)
pre-commit install   # optional: ruff, mypy, eslint and the asset check on every commit
```

You need Python 3.12 or later and Node.js 20 or later. Node is only used for tooling and tests; the server is pure Python.

## Before you open a pull request

```bash
make check       # lint (ruff + eslint), typecheck (mypy --strict), bandit, pip-audit, asset hashes, tests (coverage >= 96%)
make e2e         # real server + real dashboard: axe-core on every view and every Attack Lab scenario
```

| Target | What it runs |
|---|---|
| `make lint` | `ruff check` (rules E, F, I, B, UP, SIM, C90, N, D, PL, RUF, S, ERA) and `eslint` on `actionguard/frontend/src` |
| `make typecheck` | `mypy --strict` on the backend |
| `make test` | the whole suite (unit, api, contracts, e2e) with coverage |
| `make check` | all of the above, plus bandit, pip-audit and the asset-hash check |
| `make build-ui` | esbuild bundle, Tailwind CSS and content hashes stamped into `index.html` |
| `make bench` | 1000 guarded tool calls: p50 / p95 / p99 |

CI (`.github/workflows/tests.yml`) runs the same checks on Python 3.12 and 3.13 and blocks the merge if any fails.

## Where code goes

The backend is layered. Each layer imports only from the layers listed for it, and
`tests/contracts/test_architecture.py` enforces this:

| Layer | Holds | May import |
|---|---|---|
| `core/` | settings, constants, enums, errors, logging | nothing |
| `domain/` | pure rules and types (no I/O) | `core` |
| `storage/` | SQLite: connections, schema, repositories (**all SQL**) | `core`, `domain` |
| `integrations/` | Google SDK adapters | `core`, `domain` |
| `services/` | use cases over domain + storage | `core`, `domain`, `storage`, `integrations` |
| `guard/` | the decision pipeline | `core`, `domain`, `services` |
| `routes/` | FastAPI routers and HTTP middleware | `core`, `domain`, `services`, `guard` |
| `main.py` | the app factory only | everything |

[ARCHITECTURE.md](ARCHITECTURE.md), "How to extend", walks through adding a tool, a rule, an endpoint and a
dashboard tab. Architecture decisions are recorded in [docs/adr/](docs/adr/).

## Rules the code follows

1. **Every decision returns a reason.** Any function or endpoint that allows, blocks, escalates or contains returns a
   human-readable reason (tested by `tests/api/test_rbac_and_reasons.py`).
2. **Fail closed.** A call into a pluggable engine goes through `guard.teammates.call_teammate()`. An error, a timeout or
   the wrong return type means BLOCK.
3. **Fixed engine signatures.** The M2 engines (`risk`, `chains`, `recovery`) and the M3 engines (`canary`,
   `containment`) keep the signatures in [API_CONTRACT.md](docs/API_CONTRACT.md). They stay importable at their old
   paths through thin shims in `actionguard/backend/`, and `tests/contracts/` checks them.
4. **SQL only in `storage/`.** Use static SQL only: no f-strings and no concatenation. Use `?` parameters, `json_each(?)` for lists
   and `? IS NULL OR col = ?` for optional filters.
5. **One settings object.** Read configuration through `core.settings.get_settings()`. It is typed and reads the
   environment once. Never call `os.environ` elsewhere.
6. **Logging, not print.** Use `core.logging.get_logger(__name__)` and pass structured data with
   `extra={"fields": {...}}`.
7. **Types and docs.** The code is clean under mypy strict: there is no `Any` in public signatures and no unexplained
   `type: ignore`. Every module, class and function has a docstring, and public ones use the Google style (`Args:`,
   `Returns:`, `Raises:`).
8. **Small functions.** Backend functions have at most 30 lines, 4 parameters, cyclomatic complexity 8 and nesting
   depth 3 (ruff and `tests/contracts/test_code_quality.py`). Dashboard functions have at most 40 lines, complexity 8,
   depth 3 and 4 parameters (eslint). Put magic numbers and strings in `core/constants.py` or `core/enums.py`.
9. **Exceptions.** Catch specific exceptions. `except Exception` is allowed only at the documented fail-closed
   boundaries listed in `tests/contracts/test_code_quality.py` (`BROAD_EXCEPT_ALLOWED`). Each one says "boundary",
   logs only `type(e).__name__` (never the message or the parameters) and returns a reason.
10. **One error model.** Raise an `ActionGuardError` subclass from `core/errors.py` (`NotFoundError`,
    `ConflictError`, `InvalidRequestError`, ...). `routes/errors.py` turns every error into `{detail, reason}`.
    Request models use `extra="forbid"` and bounded, patterned fields. Never log or store a parameter without
    passing it through `domain/redaction.py`.
11. **Auth.** Routes get the caller from `routes.deps.CurrentCaller` (the verified token). Never read identity from
    headers.
12. **Frontend.**
    - Use one module per tab, plus the shared `api.js`, `state.js`, `dom.js`, `palette.js` and `components.js`
      (badges, cards, tables, empty states and the toast). Every module is re-exported from `main.js`.
    - Exported functions have JSDoc.
    - Use one palette (the tokens in `style.css`) and no emoji.
    - Never put server data in `innerHTML`: use `el()` or `textContent`.
    - Don't use inline `onclick` or `style=` attributes, because the CSP forbids them.
    - Label every control, keep text contrast at 4.5:1 or more, never convey meaning by colour alone, and respect
      `prefers-reduced-motion` in animations.
13. **Assets.**
    - After you change `src/`, `index.html` or `style.css`, run `make build-ui`.
    - Commit the resulting `app.min.js`. CI rebuilds it and fails if it, or any hash, differs.

## Tests

- **Layout:** the tests mirror the code.
  - `tests/unit/domain/` and `tests/unit/services/` hold the unit tests.
  - `tests/api/` holds the HTTP tests.
  - `tests/e2e/` holds the real-server and dashboard tests.
  - `tests/contracts/` holds the teammate contracts, the architecture rules and the code-quality rules.
  - The folder sets the tier marker (`unit`, `api`, `e2e`).
- **Names:** use `test_<unit>_<condition>_<expected>`, for example
  `test_policy_floor_tainted_sensitive_read_blocks`.
- **Fixtures and factories:** use the ones in `tests/conftest.py`.
  - `client` gives a TestClient with a fresh database.
  - `setenv` sets a variable and reloads the settings.
  - `make_event` builds an audit event.
  - Never depend on test order.
- **Network:** mock Google services. Tests must never reach the network.
- **Weakening tests:** never weaken a test to make a change pass.

## Commits and pull requests

Make small, focused commits with an imperative subject ("Add path-traversal scenario"). In the pull request,
describe what changed, why, and how you tested it. Add an entry to [CHANGELOG.md](CHANGELOG.md) under "Unreleased".
