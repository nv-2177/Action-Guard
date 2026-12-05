# Architecture decision records

Each record states a decision we made, the context it was made in, and what follows from it. To add a record, copy
the structure of an existing one, give it the next number, and set its status to "Accepted". If a later record
replaces it, set the old record's status to "Superseded by NNNN".

| ADR | Decision |
|---|---|
| [0001](0001-layered-backend.md) | A layered backend with import rules enforced by a test |
| [0002](0002-fail-closed-teammate-engines.md) | Pluggable engines are called through a fail-closed wrapper, kept at their contract paths |
| [0003](0003-sqlite-repositories.md) | SQLite with per-thread WAL connections; all SQL in repositories |
| [0004](0004-app-factory-and-settings.md) | An app factory and one typed settings object; nothing happens at import |
| [0005](0005-dashboard-without-framework.md) | A framework-free dashboard: ES modules bundled by esbuild, text-only DOM |
