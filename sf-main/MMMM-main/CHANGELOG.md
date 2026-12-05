# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.3.0] - 2026-12-05

A code-quality release. The API, the URLs, the responses and the dashboard behave exactly as in 1.2. The full test
suite passed after every step.

### Changed
- **Repository layout:** the project moved from `Securityfirewall/` to the repository root. `examples/` moved to
  `docs/examples/`, `tools/tailwind/` to `scripts/tailwind/`, and `API_CONTRACT.md` to `docs/API_CONTRACT.md`.
- **Backend layers:**
  - The backend is now split into the layers `core/`, `domain/`, `storage/`, `integrations/`, `services/`,
    `guard/` and `routes/`.
  - `main.py` is now an app factory only: `create_app()`, run with `uvicorn --factory main:create_app`.
  - The old flat modules (`models`, `audit`, `interception`, `intent`, `db`, `settings`, `errors`, `logconfig`,
    `redact`, `mocks`, `auth`, `security`, `incident`, `guard/policy`, `guard/injection`) were moved into the
    layers. The teammate engines `risk`, `chains`, `recovery`, `canary` and `containment` stay importable at their
    old paths through re-export shims.
- **Settings and errors:**
  - One typed, frozen `Settings` object reads the environment once.
  - One error model (`ActionGuardError` and its subclasses) is rendered as `{detail, reason}` by
    `routes/errors.py`.
  - All logging goes through `core/logging.py`.
- **Storage:** all SQL now lives in `storage/repositories/`, one repository per table.
- **Function limits:** every backend function is at most 30 lines long, takes at most 4 parameters, and has
  complexity at most 8 and nesting depth at most 3. Every public function has a Google-style docstring.
  Constants and enums are in `core/constants.py` and `core/enums.py`.
- **Typing:** mypy `--strict` passes with no `Any` in public signatures and no `type: ignore`.
- **Dashboard:**
  - The new `api.js` holds the API client, and the new `components.js` holds the badges, empty states, cards,
    tables and the toast.
  - Every function is at most 40 lines long with complexity at most 8 (eslint).
  - Every export has JSDoc.
- **Tests:**
  - The tests now mirror the code: `tests/unit/{domain,services}`, `tests/api`, `tests/e2e` and `tests/contracts`.
  - Fixtures and factories live in `tests/conftest.py`.
  - The Node checks moved to `tests/e2e/`.
- **Scripts:** `tests/member3_demo.py` became `scripts/containment_demo.py`.

### Added
- **Structural tests:**
  - layer imports, with no cycles and no side effects at import (`tests/contracts/test_architecture.py`);
  - function length, parameter count and nesting depth, and docstrings (`tests/contracts/test_code_quality.py`).
- **Unit tests** for the domain rules (policy floor, tokens, ledger hashing, severity, risk budget).
- **Tooling:**
  - ruff rules C90, N, D, PL and ERA;
  - eslint (`actionguard/frontend/eslint.config.js`);
  - `.editorconfig` and `.pre-commit-config.yaml`;
  - the Makefile targets `typecheck`, `check` and `build-ui`.
- **Docs:** `docs/adr/` (architecture decision records), "How to extend" in ARCHITECTURE.md, this changelog, and an
  MIT `LICENSE`.
