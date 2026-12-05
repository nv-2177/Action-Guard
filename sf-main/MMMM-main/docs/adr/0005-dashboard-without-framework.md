# 0005: A framework-free dashboard: ES modules bundled by esbuild, text-only DOM

**Status:** Accepted

## Context

The dashboard displays attacker-controlled text: tool parameters, reasons, paths and email addresses. It must run
under a strict Content-Security-Policy with no inline script or style, and it must stay accessible.

## Decision

- Write plain ES modules in `actionguard/frontend/src/`: one per tab, plus the shared `api`, `state`, `dom`,
  `palette` and `components` modules. Bundle them with esbuild into `app.min.js`, the only script the page loads.
- Build every element with `el()` or `svg()`, which use only `textContent` and `createElement`. Never parse HTML
  from the server.
- Lint the modules with eslint: complexity 8, function length 40 lines, depth 3 and 4 parameters.
- Stamp content hashes into `index.html`. CI rebuilds the bundle and fails if it, or a hash, differs.

## Consequences

- The dashboard has no runtime dependencies, and the XSS check (`tests/e2e/frontend_xss_check.js`) can feed
  payloads to every builder.
- A change to the dashboard must be followed by `make build-ui`, and the bundle must be committed.
