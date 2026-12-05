# Security Policy

## Reporting a vulnerability

Please report security issues privately through GitHub's **"Report a vulnerability"** button (Security tab →
Advisories) on this repository, not in a public issue. Include the affected endpoint or file, steps to reproduce,
and the impact you expect. We aim to acknowledge reports within 3 working days and to ship a fix or mitigation
for confirmed high-severity issues within 14 days.

## Supported versions

| Version | Supported |
|---|---|
| 1.3.x (`main`) | yes |
| older | no (1.2 and earlier trusted `X-Role` headers) |

## Threat model

ActionGuard sits between an AI agent and its tools. It assumes the **agent is compromised or confused** (prompt
injection, a malicious plugin), that **every document, web page and tool response is attacker-controlled**, and
that **any network client may be hostile** (it can send any header and any body).

| Asset | Threat | Control | Tested in |
|---|---|---|---|
| Who the caller is | A client claims a role it does not have | Short-lived HMAC-signed bearer tokens; identity and role come only from a verified token; `X-Role` / `X-User-Id` are ignored | `api/test_auth.py` |
| Admin actions | Privilege escalation (an Analyst calls admin routes, edits a token's role) | RBAC from the token's role; a changed claim breaks the signature (401); a lower role gets 403 | `api/test_auth.py` |
| Secrets the agent can reach | Injected instruction reads and exfiltrates them | Signed intent scope, sensitive-path policy floor, taint tracking, attack-chain detection, canaries, containment | `api/test_policy_floor.py`, `e2e/test_attack_lab.py` |
| Secrets in the evidence | A secret the agent tried to send lands in the ledger, logs or checkpoints | Redaction (`domain/redaction.py`) before anything is hashed, stored or exported | `api/test_hardening.py` |
| The user's intent | Injection widens what the agent is allowed to do | HMAC-SHA256 intent anchor, constant-time verification, tampered anchor = VIOLATION | `api/test_intent.py` |
| The audit trail | An attacker edits, deletes or re-chains past decisions | SHA-256 hash chain plus an HMAC-signed head (`GET /audit/verify`); recovery appends, never edits | `api/test_ledger_and_tools.py`, `api/test_hardening.py` |
| The guard itself | A broken or slow engine lets calls through | `call_teammate()`: 200 ms timeout, return-type checks, fail closed (BLOCK) | `api/test_guard_fail_closed.py`, `contracts/test_teammate_contracts.py` |
| The dashboard | Stored XSS through tool parameters and reasons | `textContent` / `createElement` only, no `innerHTML`; CSP without `unsafe-inline`; tested with attacker payloads | `frontend_xss_check.js` |
| The API | Abuse, malformed or oversized input, password guessing | Strict Pydantic models (422), rate limit (429, includes `/auth/token`), 64 KB body limit (413) | `api/test_hardening.py`, `api/test_http_security.py` |
| The signing key | A guessable or default key lets anyone mint tokens | No built-in key: a 32+ byte secret is required in production; a random per-process key otherwise | `unit/services/test_settings_secrets_storage.py` |

## Authentication

Every API route except `GET /health`, `POST /auth/token` and the static `/ui` needs `Authorization: Bearer <token>`.
A missing, malformed, forged, expired or wrong-role token gets **401** with `WWW-Authenticate: Bearer` and a
`reason`; a valid token whose role may not do something gets **403**. There is no default user or role.

- **Token format** (`domain/tokens.py`): `agt1.<payload>.<signature>`. The payload is JSON with exactly `sub`, `role`,
  `iat`, `exp`, `jti`; the signature is HMAC-SHA256 with a key derived from `ACTIONGUARD_SECRET` and a fixed
  label, so a token signature can never be reused as an intent-anchor or ledger signature. Checks, in order:
  shape, signature (constant-time), exact claim set and types, expiry, issue time (60 s clock skew) and maximum
  lifetime, known role, subject pattern.
- **Lifetime:** 15 minutes (`ACTIONGUARD_TOKEN_TTL`, clamped to 1-60 minutes). The dashboard renews the token
  before it expires and retries once after a 401.
- **Sign-in** (`POST /auth/token`, rate limited):
  - `grant: "password"`: the bootstrap admin, `ACTIONGUARD_ADMIN_USER` (default `admin`) with
    `ACTIONGUARD_ADMIN_PASSWORD` (environment or Secret Manager `actionguard-admin-password`), compared in constant
    time. The admin may ask for a token with any role.
  - `grant: "demo"`: a token for the role picked in the dashboard's role switcher. Only when
    `ACTIONGUARD_DEMO_AUTH` is on: the default outside production, **off in production** unless set explicitly.
    With `ACTIONGUARD_DEMO_PASSCODE` (or the `actionguard-demo-passcode` secret) the request must carry it.
- **Storage:** the dashboard keeps the token in memory only; a demo passcode is kept for the browser tab
  (`sessionStorage`). Nothing is stored in a cookie.
- **CSRF:** a bearer token in a header is never attached by the browser on its own, so a page on another site
  cannot make an authenticated request, and with no CORS allow-list it cannot read responses either. No cookies
  are used, so no CSRF token is needed.
- **CORS:** off by default (same-origin only). `ACTIONGUARD_CORS_ORIGINS` takes exact origins
  (`https://app.example.com`); a wildcard or anything that is not a bare origin stops the server from starting.
  Allowed headers are `Authorization` and `Content-Type`; credentials are never allowed.

## Secrets

| Secret | Purpose | If missing |
|---|---|---|
| `ACTIONGUARD_SECRET` (`actionguard-secret`) | HMAC key for tokens, intent anchors and the ledger head; at least 32 bytes | Production: the server refuses to start. Otherwise a random 32-byte key is generated at startup (`secrets.token_bytes`) with a warning that tokens and intent anchors will not survive a restart |
| `ACTIONGUARD_ADMIN_PASSWORD` (`actionguard-admin-password`) | Bootstrap admin sign-in | Password sign-in is disabled |
| `ACTIONGUARD_DEMO_PASSCODE` (`actionguard-demo-passcode`) | Optional gate on demo sign-in | Demo sign-in needs no passcode (when it is on) |

A secret shorter than 32 bytes is rejected at startup and at every use. There is no hardcoded default anywhere
(`tests/unit/services/test_settings_secrets_storage.py::test_no_hardcoded_default_secret`). Secrets come from Google Secret Manager when
`GOOGLE_CLOUD_PROJECT` is set, else from the environment; they are never logged and never returned by `/health`.

## Hardening in this repository

- **HTTP headers** on every response: `Content-Security-Policy` (`default-src 'self'`, no inline script or style,
  `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`,
  and `Strict-Transport-Security` behind HTTPS. API responses are `Cache-Control: no-store`.
- **Strict input validation** (`domain/models.py`): every request model has `extra="forbid"`; ids (task, agent, tool,
  input, user, path and query ids) match `^[A-Za-z0-9][A-Za-z0-9_.:@-]*$` and are at most 128 characters; text
  fields reject control characters; closed sets are enums (`Role`, `RiskLevel`, `Decision`, scenario, grant);
  lists have maximum sizes. A tool the guard does not know, or a parameter its function does not take, is
  BLOCKed by the pipeline's first step (`Unknown tool`, `Unknown parameter(s)`) before any other check runs, and
  the attempt is still logged (stage `unknown_param`).
- **One error shape:** every error is `{"detail": ..., "reason": "<one sentence>"}` (`core/errors.py`, `routes/errors.py`), from the
  middleware and from FastAPI's own 404 / 422 handlers.
- **Redaction** (`domain/redaction.py`): before an event is hashed and stored, and before Cloud Logging and checkpoints,
  values under secret-looking keys (`password`, `token`, `api_key`, `secret`, `authorization`, `credential`,
  `private_key`) and secret-looking values inside strings (provider keys such as `sk-live-...`, `AKIA...`,
  `ghp_...`, bearer tokens, PEM private keys, `NAME_KEY=value` lines, `?token=` parameters) become `[REDACTED]`.
  The guard still decides on the raw values.
- **Signed ledger head:** `GET /audit/verify` returns `head_signature`, an HMAC-SHA256 of `count:head_hash` with a
  key derived from `ACTIONGUARD_SECRET`. Keep a copy: anyone who rewrites the database and recomputes the chain
  cannot produce a matching signature without the key. A broken chain gets no signature.
- **Exceptions:** handlers catch specific exceptions. A broad `except Exception` exists only at five documented
  fail-closed or fail-safe boundaries around foreign code (teammate engines, the Gemini and Cloud Logging SDKs,
  the incident summarizer); each logs the exception type only, never its message or the call's parameters, and
  returns a reason. `tests/contracts/test_code_quality.py::test_broad_except_only_at_documented_boundaries` enforces the list.
- **Container:** `python:3.13-slim`, non-root user (uid 10001), only the backend and the prebuilt dashboard copied in.
- **Supply chain:** CI runs `bandit` (fails on medium or high), `pip-audit` on the runtime dependencies and
  `npm audit` on the dev tooling. The dashboard loads nothing from a CDN.

## Rate limits

| What | Limit | Over the limit | Setting |
|---|---|---|---|
| Write requests (any method but GET) to `/tool-call`, `/demo/*`, `/approvals/*`, `/recover/*`, `/auth/token` | 120 requests per 60 s sliding window, per client IP | `429 Too Many Requests` with `Retry-After` (seconds) and a JSON `reason` | `ACTIONGUARD_RATE_LIMIT=<n>/<seconds>` |
| Request body | 64 KB | `413` with a `reason` | `ACTIONGUARD_MAX_BODY` |
| Ids / tool parameters / prompt / scope lists | 128 chars / 32 keys, 8 KB per value, 16 KB total / 4000 chars / 50 items | `422` with the failing field | fixed |

- Reads (`GET`: dashboard polling, `/audit`, `/stats`, `/health`) are not counted, so the dashboard can never lock
  itself out.
- The rate limit runs before authentication, so failed sign-ins and forged tokens on write routes count too.
- The client is the socket peer address. `X-Forwarded-For` is used only with `ACTIONGUARD_TRUST_PROXY=1` (set on
  Cloud Run, whose front end writes that header); otherwise a caller could rotate fake IPs to dodge the limit.
- On Cloud Run the service runs one instance, so the in-memory window is the global limit.
- Tests: `api/test_http_security.py::test_limit_plus_one_requests_get_429`, `test_rate_limit_is_per_client_ip` and
  `api/test_auth.py::test_token_endpoint_is_rate_limited`.

## Known limitations

- A token is revoked early only by its holder (`POST /auth/logout`, stored in `revoked_tokens` until it expires);
  an admin cannot revoke someone else's token. Rotating `ACTIONGUARD_SECRET` revokes all.
- There is one bootstrap admin, not a user directory: put an identity provider in front for real users.
- Demo sign-in issues any role by design. Keep it off on a public deployment, or gate it with a passcode and
  Cloud Run IAM.

## Configuration checklist for a deployment

1. Store a random `actionguard-secret` (32+ bytes: `openssl rand -hex 32`) in Secret Manager.
2. Store `actionguard-admin-password` for admin sign-in.
3. Keep `--no-allow-unauthenticated` (Cloud Run IAM in front). If the dashboard's demo sign-in stays on
   (`ACTIONGUARD_DEMO_AUTH=1`, set by `cloudbuild.yaml`), also store `actionguard-demo-passcode`.
4. Keep `ENV=production` and `ACTIONGUARD_TRUST_PROXY=1` (both set by the image / `cloudbuild.yaml`).
5. Leave `ACTIONGUARD_CORS_ORIGINS` empty unless another origin must call the API.
