# 0001: A layered backend with import rules enforced by a test

**Status:** Accepted

## Context

The backend grew as a flat set of modules: `audit.py` held both the ledger SQL and the provenance logic, and
`interception.py` mixed HTTP models, policy and storage. As a result, a change to one concern touched several files,
pure rules could not be tested without a database, and import cycles had to be broken with local imports.

## Decision

The backend is split into these layers: `core`, `domain`, `storage`, `integrations`, `services`, `guard` and
`routes`. `main.py` holds only the app factory. A layer may import only from the layers below it (see the table in
ARCHITECTURE.md). `tests/contracts/test_architecture.py` parses every module and fails on:

- a forbidden import;
- an import cycle;
- a module that has side effects at import time.

## Consequences

- Domain rules (the policy floor, risk, tokens, redaction) are pure. Their unit tests need neither a database nor
  HTTP.
- SQL changes stay inside `storage/`, and SDK changes stay inside `integrations/`.
- A new module must go in the layer that matches its dependencies. The test points to the offending import.
