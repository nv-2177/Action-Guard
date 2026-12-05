# 0002: Pluggable engines are called through a fail-closed wrapper, kept at their contract paths

**Status:** Accepted

## Context

Teammates own the risk, chain, recovery, canary and containment engines. Their signatures are fixed in
`docs/API_CONTRACT.md`. An engine may be slow, may raise an exception, or may return the wrong type. A firewall
that allowed a call in those cases would not be a firewall.

## Decision

- Every call into an engine goes through `guard.teammates.call_teammate()`. The wrapper applies a timeout and a
  return-type check from `guard/contracts.py`. Any failure raises `TeammateFailure`, and `run_teammate_steps`
  turns it into BLOCK with a CRITICAL risk.
- The engines now live in their layers (`domain/risk.py`, `domain/chains.py`, `services/recovery.py`,
  `services/canary.py`, `services/containment.py`).
- Thin shims re-export the engines at their old top-level paths (`risk.py`, `chains.py`, ...), so the contract tests
  and teammates' code keep working.

## Consequences

- An engine bug can make the guard stricter, never more permissive.
- The guard calls engines through module attributes, so tests patch the real modules (for example
  `domain.risk.score`), not the shims.
