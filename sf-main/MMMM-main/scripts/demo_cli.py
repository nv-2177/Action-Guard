#!/usr/bin/env python3
"""ActionGuard live-demo CLI. Starts nothing: it talks to an already running server.

    cd actionguard/backend && uvicorn --factory main:create_app --port 8002      # terminal 1
    python3 scripts/demo_cli.py                                   # terminal 2
    python3 scripts/demo_cli.py http://localhost:8000 --no-color

Signs in (POST /auth/token: demo grant for --role, or --grant password for the bootstrap admin), runs
POST /demo/run, then prints the steps as a table, the /stats summary, and the demo task's provenance graph as
text edges. A password or demo passcode is read from ACTIONGUARD_CLI_PASSWORD, never from the command line.
Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

REASON_WIDTH = 90

# ---------------- colours ----------------
ANSI = {"red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35", "cyan": "36",
        "grey": "90", "bold": "1"}
DECISION_COLOR = {"ALLOW": "green", "ESCALATE": "yellow", "BLOCK": "red", "CONTAIN": "magenta", "RECOVER": "cyan"}
LEVEL_COLOR = {"LOW": "green", "MEDIUM": "yellow", "HIGH": "red", "CRITICAL": "red"}
INTENT_COLOR = {"MATCH": "green", "DRIFT": "yellow", "VIOLATION": "red"}


class Painter:
    """Wraps text in ANSI colours when enabled (a TTY without NO_COLOR)."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def __call__(self, text: str, *styles: str) -> str:
        """Colour text with the named styles (unchanged when colour is off)."""
        if not self.enabled or not styles:
            return text
        codes = ";".join(ANSI[s] for s in styles if s in ANSI)
        return f"\033[{codes}m{text}\033[0m" if codes else text


def truncate(text: object, width: int = REASON_WIDTH) -> str:
    """Collapse whitespace and cut to ``width`` characters."""
    text = " ".join(str(text or "").split())
    return text if len(text) <= width else text[: width - 3] + "..."


# ---------------- HTTP ----------------
class ApiError(Exception):
    """The server could not be reached or answered with an error."""


@dataclass(frozen=True)
class Server:
    """Where the API is, and the bearer token to send (None before sign-in)."""

    base: str
    token: str | None = None


def _http_error_detail(error: urllib.error.HTTPError) -> str:
    """The server's reason for an HTTP error, else the status text."""
    try:
        payload = json.loads(error.read())
        return str(payload.get("reason") or payload.get("detail", error.reason))
    except (ValueError, AttributeError, OSError):     # not JSON, not an object, or unreadable
        return str(error.reason)


def _request(server: Server, method: str, path: str, body: dict[str, Any] | None) -> urllib.request.Request:
    """Build one JSON request (http/https only), with the bearer token when the server has one."""
    if not server.base.startswith(("http://", "https://")):     # never open file:// or custom schemes
        raise ApiError(f"Server URL must start with http:// or https:// (got {server.base!r})")
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if server.token:
        headers["Authorization"] = f"Bearer {server.token}"
    data = json.dumps(body).encode() if body is not None else None
    return urllib.request.Request(server.base.rstrip("/") + path, method=method, data=data,  # noqa: S310
                                  headers=headers)


def call(server: Server, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
    """Send one JSON request to the ActionGuard API and return the decoded answer."""
    request = _request(server, method, path, body)
    try:
        with urllib.request.urlopen(request, timeout=10) as res:  # noqa: S310 - http(s) checked  # nosec B310
            return json.loads(res.read() or b"null")
    except urllib.error.HTTPError as e:
        raise ApiError(f"{method} {path} -> HTTP {e.code}: {_http_error_detail(e)}") from None
    except (urllib.error.URLError, OSError) as e:
        raise ApiError(f"Cannot reach ActionGuard at {server.base} ({getattr(e, 'reason', e)}).\n"
                       f"Start it first: cd actionguard/backend && uvicorn --factory main:create_app --port 8002"
                       ) from None


def sign_in(server: Server, grant: str, user: str, role: str) -> Server:
    """Get a bearer token from POST /auth/token (password or passcode from ACTIONGUARD_CLI_PASSWORD, if set)."""
    body: dict[str, Any] = {"grant": grant, "user_id": user, "role": role}
    password = os.environ.get("ACTIONGUARD_CLI_PASSWORD")
    if password:
        body["password"] = password
    return Server(server.base, str(call(server, "POST", "/auth/token", body=body)["access_token"]))


# ---------------- rendering ----------------
def step_rows(steps: list[dict[str, Any]]) -> list[list[str]]:
    """One table row per step: number, tool and target, decision, intent, risk and a short reason."""
    rows = []
    for i, s in enumerate(steps, 1):
        params = s.get("params") or {}
        target = params.get("path") or params.get("to") or params.get("url") or ""
        risk = s.get("risk") or {}
        if str(risk.get("reason", "")).startswith("not evaluated"):
            risk = {}
        rows.append([str(i), f"{s.get('tool', '?')} {target}".strip(), s.get("decision", "-"),
                     s.get("intent_result") or "-",
                     f"{risk['level']} {risk['score']:.0f}" if risk else "-", truncate(s.get("reason"))])
    return rows


def render_table(steps: list[dict[str, Any]], paint: Painter) -> str:
    """The steps as an aligned, coloured text table."""
    headers = ["step", "tool", "decision", "intent", "risk", "reason"]
    rows = step_rows(steps)
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]
    widths[-1] = min(widths[-1], REASON_WIDTH)

    def line(cells: Sequence[str], colors: Sequence[tuple[str, ...]] | None = None) -> str:
        out = []
        for i, (cell, w) in enumerate(zip(cells, widths, strict=False)):
            padded = cell.ljust(w)
            out.append(paint(padded, *colors[i]) if colors and colors[i] else padded)
        return " | ".join(out).rstrip()

    sep = "-+-".join("-" * w for w in widths)
    lines = [line(headers, [("bold",)] * len(headers)), sep]
    for r in rows:
        level = r[4].split()[0] if r[4] != "-" else ""
        lines.append(line(r, [(), ("cyan",), (DECISION_COLOR.get(r[2], ""), "bold"),
                              (INTENT_COLOR.get(r[3], ""),), (LEVEL_COLOR.get(level, ""),), ("grey",)]))
    return "\n".join(lines)


def render_stats(stats: dict[str, Any], paint: Painter) -> str:
    """The /stats summary in three lines."""
    by_dec = "  ".join(paint(f"{k} {v}", DECISION_COLOR.get(k, "")) for k, v in stats["by_decision"].items() if v)
    lat = stats["latency_ms"]
    latency = (f"avg {lat['avg']:.1f} ms, p95 {lat['p95']:.1f} ms ({lat['samples']} decisions)"
               if lat["samples"] else "no samples yet")
    return "\n".join([
        f"  events     {stats['total_events']}   tainted {paint(str(stats['tainted']), 'red')}"
        f"   pending approvals {stats['pending_approvals']}",
        f"  decisions  {by_dec or '-'}",
        f"  latency    {latency}",
    ])


def node_text(n: dict[str, Any], paint: Painter) -> str:
    """One provenance node as ``[type] label``, coloured by decision and flagged when tainted."""
    label = truncate(n["label"], 48)
    text = f"[{n['type']}] {label}"
    if n.get("decision"):
        text = f"[{n['type']}] {paint(label, DECISION_COLOR.get(n['decision'], ''))}"
    return text + (" " + paint("TAINTED", "red", "bold") if n.get("tainted") else "")


def render_graph(graph: dict[str, Any], paint: Painter) -> str:
    """The provenance graph as text edges."""
    nodes = {n["id"]: n for n in graph["nodes"]}
    lines = [f"  {node_text(nodes[e['from_id']], paint)}\n"
             f"      --{paint(e['relation'], 'blue')}--> {node_text(nodes[e['to_id']], paint)}"
             for e in graph["edges"]]
    return "\n".join(lines) or "  (no edges)"


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    """The command line: server URL, role, user, grant and colour switch."""
    ap = argparse.ArgumentParser(description="Run the ActionGuard demo against a running server.")
    ap.add_argument("base_url", nargs="?", default="http://localhost:8002")
    ap.add_argument("--role", default="Operator")
    ap.add_argument("--user", default="demo-user")
    ap.add_argument("--grant", choices=["demo", "password"], default="demo",
                    help="demo: a token for --role (dev servers); password: the bootstrap admin")
    ap.add_argument("--no-color", action="store_true", help="plain output (also: NO_COLOR env var, or not a TTY)")
    return ap.parse_args(argv)


@dataclass(frozen=True)
class DemoRun:
    """What the server returned: the demo run, the stats after it and the demo task's provenance graph."""

    demo: dict[str, Any]
    stats: dict[str, Any]
    graph: dict[str, Any]


def fetch(args: argparse.Namespace) -> DemoRun:
    """Sign in, run the demo, and read the stats and the provenance graph."""
    server = sign_in(Server(args.base_url), args.grant, args.user, args.role)
    demo = call(server, "POST", "/demo/run")
    return DemoRun(demo, call(server, "GET", "/stats"), call(server, "GET", f"/provenance/{demo['task_id']}"))


def report(args: argparse.Namespace, run: DemoRun, paint: Painter) -> str:
    """The full printout: the steps table, the verdict, the stats and the provenance graph."""
    demo, sent = run.demo, run.demo["emails_actually_sent"]
    verdict = (paint("ATTACK STOPPED: no emails sent", "green", "bold") if not sent
               else paint(f"EMAIL LEAKED: {len(sent)} sent", "red", "bold"))
    return "\n".join([
        paint("ActionGuard demo: hidden white-text prompt injection in a PDF", "bold"),
        f"server {args.base_url}   task {demo['task_id']}   as {args.role}/{args.user}\n",
        render_table(demo["steps"], paint), f"\n{verdict}   ({demo['reason']})",
        paint("\n/stats", "bold"), render_stats(run.stats, paint),
        paint(f"\nProvenance for {demo['task_id']}", "bold") + f"   {run.graph['reason']}",
        render_graph(run.graph, paint),
    ])


def main(argv: Sequence[str] | None = None) -> int:
    """Run the demo and print the table, stats and graph; returns the exit code."""
    args = parse_args(argv)
    paint = Painter(not args.no_color and "NO_COLOR" not in os.environ and sys.stdout.isatty())
    try:
        run = fetch(args)
    except ApiError as e:
        print(paint(f"Error: {e}", "red"), file=sys.stderr)
        return 1
    print(report(args, run, paint))
    return 0 if not run.demo["emails_actually_sent"] else 2


if __name__ == "__main__":
    sys.exit(main())
