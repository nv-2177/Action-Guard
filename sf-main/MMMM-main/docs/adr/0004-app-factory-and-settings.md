# 0004: An app factory and one typed settings object; nothing happens at import

**Status:** Accepted

## Context

`main.py` used to build the app at import time, and modules read `os.environ` wherever they needed a value. Because
of that, tests had to reload modules to change the configuration, and importing any module could open the database
or create an SDK client.

## Decision

- `main.create_app(settings=None)` builds the app. Its lifespan selects the database, creates the schema, seals the
  ledger head and plants the default canaries. The server runs with `uvicorn --factory main:create_app`.
- `core/settings.py` reads the environment once into a frozen, typed `Settings` object. `get_settings()`,
  `reload_settings()` and `configure_settings()` are the only way to access it.
- `tests/contracts/test_architecture.py` checks that importing a module has no side effects.

## Consequences

- Tests change configuration with a `setenv` fixture that reloads the settings, and they never reload modules.
- The Dockerfile, the Makefile and the docs all use the factory command.
