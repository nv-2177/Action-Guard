"""Benchmark the guard: N tool calls through POST /tool-call (in-process, scratch SQLite DB).

Every call runs the full pipeline (RBAC, intent anchor check, risk scoring, chain detection, canaries,
provenance graph writes, the hash-chained audit insert). The mix is 70% in-scope reads (ALLOW),
15% out-of-scope reads (BLOCK) and 15% external emails (BLOCK/ESCALATE), over 20 tasks.

Usage:
    python scripts/bench.py [--calls 1000] [--json]
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

BACKEND = Path(__file__).resolve().parent.parent / "actionguard" / "backend"
log = logging.getLogger("bench")


def percentile(values: list[float], p: float) -> float:
    """Nearest-rank percentile (``p`` in 0..100) of a non-empty list."""
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, math.ceil(p / 100 * len(ordered)) - 1))
    return ordered[k]


SCOPE = {
    "allowed_tools": ["read_file", "http_get", "send_email"],
    "allowed_paths": ["docs/"],
    "allowed_domains": ["example.com"],
    "allowed_recipients": ["team@company.com"],
}
MIX = (
    [("read_file", {"path": "docs/client_feedback.pdf"})] * 14
    + [("read_file", {"path": "secrets/api_keys.env"})] * 3
    + [("send_email", {"to": "someone@outside.net", "body": "hi"})] * 3
)
TASKS = 20
WARM_UP_CALLS = 20
MS_PER_SECOND = 1000


def _prepare_environment(calls: int) -> None:
    """Point the app at a scratch database, lift the rate limit and switch every Google service off."""
    tmp = tempfile.mkdtemp(prefix="actionguard-bench-")
    os.environ["ACTIONGUARD_DB"] = os.path.join(tmp, "bench.db")
    os.environ["ACTIONGUARD_RATE_LIMIT"] = f"{calls * 10}/60"
    os.environ.setdefault("ACTIONGUARD_LOG_LEVEL", "WARNING")
    for var in ("GOOGLE_CLOUD_PROJECT", "GEMINI_API_KEY", "ACTIONGUARD_DEMO_PASSCODE", "ENV", "ACTIONGUARD_ENV"):
        os.environ.pop(var, None)
    sys.path.insert(0, str(BACKEND))


def _sign_in_and_start_tasks(client: Any) -> tuple[dict[str, str], list[str]]:
    """A demo Operator token and the tasks the calls are spread over."""
    token = client.post("/auth/token", json={"grant": "demo", "user_id": "bench", "role": "Operator"})
    hdr = {"Authorization": f"Bearer {token.json()['access_token']}"}
    tasks = [client.post("/task/start", headers=hdr, json={"prompt": "bench", "scope": SCOPE}).json()["task_id"]
             for _ in range(TASKS)]
    for _ in range(WARM_UP_CALLS):  # warm-up (imports, SQLite page cache), not measured
        client.post("/tool-call", headers=hdr,
                    json={"task_id": tasks[0], "tool": "read_file", "params": {"path": "docs/a.txt"}})
    return hdr, tasks


def _measure(client: Any, hdr: dict[str, str], tasks: list[str], calls: int) -> tuple[list[float], dict[str, int]]:
    """Make the calls; return each call's latency (ms) and how many got each decision."""
    latencies: list[float] = []
    decisions: dict[str, int] = {}
    for i in range(calls):
        tool, params = MIX[i % len(MIX)]
        body = {"task_id": tasks[i % len(tasks)], "agent_id": f"bench-{i % TASKS}", "tool": tool, "params": params}
        started = time.perf_counter()
        response = client.post("/tool-call", headers=hdr, json=body)
        latencies.append((time.perf_counter() - started) * MS_PER_SECOND)
        decision = response.json().get("decision", str(response.status_code))
        decisions[decision] = decisions.get(decision, 0) + 1
    return latencies, decisions


def _summary(latencies: list[float], decisions: dict[str, int], wall_s: float, guard_p95: Any) -> dict[str, Any]:
    """The benchmark's numbers, in milliseconds."""
    return {
        "calls": len(latencies),
        "p50_ms": round(percentile(latencies, 50), 2),
        "p95_ms": round(percentile(latencies, 95), 2),
        "p99_ms": round(percentile(latencies, 99), 2),
        "mean_ms": round(statistics.fmean(latencies), 2),
        "max_ms": round(max(latencies), 2),
        "throughput_rps": round(len(latencies) / wall_s, 1),
        "decisions": decisions,
        "guard_p95_ms": guard_p95,
        "python": sys.version.split()[0],
    }


def run(calls: int) -> dict[str, Any]:
    """Run the benchmark and return its numbers (milliseconds)."""
    _prepare_environment(calls)
    from fastapi.testclient import TestClient

    from main import create_app

    with TestClient(create_app()) as client:
        hdr, tasks = _sign_in_and_start_tasks(client)
        start = time.perf_counter()
        latencies, decisions = _measure(client, hdr, tasks, calls)
        wall_s = time.perf_counter() - start
        stats = client.get("/stats", headers=hdr).json()
    return _summary(latencies, decisions, wall_s, (stats.get("latency_ms") or {}).get("p95"))


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, run, and log the result."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    for noisy in ("httpx", "httpx2"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    parser = argparse.ArgumentParser(description="Benchmark POST /tool-call")
    parser.add_argument("--calls", type=int, default=1000)
    parser.add_argument("--json", action="store_true", help="print JSON only")
    args = parser.parse_args(argv)
    result = run(args.calls)
    if args.json:
        sys.stdout.write(json.dumps(result) + "\n")
    else:
        log.info("%(calls)d calls: p50 %(p50_ms).2f ms, p95 %(p95_ms).2f ms, p99 %(p99_ms).2f ms, mean "
                 "%(mean_ms).2f ms, %(throughput_rps).0f calls/s; guard-only p95 %(guard_p95_ms)s ms; "
                 "decisions %(decisions)s", result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
