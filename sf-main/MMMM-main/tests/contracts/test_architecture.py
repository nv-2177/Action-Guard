"""The backend's layering, checked with ``ast``: imports only point down, and importing has no side effects.

    routes -> guard -> services -> storage / integrations -> domain -> core

``main`` (the app factory) and the teammate-contract shims at the backend root may import anything.
"""

from __future__ import annotations

import ast
import pathlib
import subprocess
import sys

import pytest

pytestmark = pytest.mark.unit

BACKEND = pathlib.Path(__file__).resolve().parents[2] / "actionguard" / "backend"
LAYERS = ("core", "domain", "storage", "integrations", "services", "guard", "routes")
ALLOWED: dict[str, set[str]] = {
    "core": set(),
    "domain": {"core"},
    "storage": {"core", "domain"},
    "integrations": {"core", "domain"},
    "services": {"core", "domain", "storage", "integrations"},
    "guard": {"core", "domain", "services"},
    "routes": {"core", "domain", "services", "guard"},
}
CONTRACT_SHIMS = ("risk", "chains", "recovery", "canary", "containment")
SQL_KEYWORDS = ("SELECT ", "INSERT INTO", "UPDATE ", "DELETE FROM", "CREATE TABLE")


def layer_of(path: pathlib.Path) -> str | None:
    """The layer a file belongs to (None for root modules)."""
    parts = path.relative_to(BACKEND).parts
    return parts[0] if len(parts) > 1 and parts[0] in LAYERS else None


def imported_layers(path: pathlib.Path) -> set[str]:
    """The backend layers a file imports, at any depth (lazy imports count too)."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names = [node.module]
        found.update(name.split(".")[0] for name in names)
    return found & set(LAYERS)


def layer_files() -> list[pathlib.Path]:
    return sorted(p for p in BACKEND.rglob("*.py") if "__pycache__" not in p.parts and layer_of(p))


def test_layers_every_import_points_down() -> None:
    violations = [(str(p.relative_to(BACKEND)), sorted(imported_layers(p) - ALLOWED[layer] - {layer}))
                  for p in layer_files() if (layer := layer_of(p)) and imported_layers(p) - ALLOWED[layer] - {layer}]
    assert violations == [], f"imports against the layer order: {violations}"


def test_layers_root_holds_only_the_app_factory_and_contract_shims() -> None:
    root = sorted(p.stem for p in BACKEND.glob("*.py"))
    assert root == sorted(["main", *CONTRACT_SHIMS])


@pytest.mark.parametrize("shim", CONTRACT_SHIMS)
def test_contract_shims_reexport_the_real_engines(shim: str) -> None:
    import importlib
    module = importlib.import_module(shim)
    owners = [importlib.import_module(name) for name in (f"domain.{shim}", f"services.{shim}")
              if (BACKEND / name.replace(".", "/")).with_suffix(".py").exists()]
    for name in module.__all__:
        exported = getattr(module, name)
        owned = [getattr(owner, name) for owner in owners if hasattr(owner, name)]
        assert owned, f"{shim}.{name} has no owner"
        assert exported is owned[0] or exported.__module__ == shim, f"{shim}.{name} is not a thin re-export"


def test_sql_lives_only_in_storage() -> None:
    offenders = []
    for path in layer_files():
        if layer_of(path) == "storage":
            continue
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and \
                    any(node.value.lstrip().upper().startswith(keyword) for keyword in SQL_KEYWORDS):
                offenders.append(f"{path.relative_to(BACKEND)}:{node.lineno}")
    assert offenders == [], f"SQL outside storage/: {offenders}"


def test_no_http_exception_below_routes() -> None:
    offenders = [str(p.relative_to(BACKEND)) for p in layer_files()
                 if layer_of(p) != "routes" and "HTTPException" in p.read_text()]
    assert offenders == []


def test_import_has_no_side_effects_and_no_cycles() -> None:
    """Importing every module in a fresh interpreter reads no environment and opens no database."""
    script = (
        "import importlib, pathlib, sys\n"
        f"backend = pathlib.Path({str(BACKEND)!r})\n"
        "sys.path.insert(0, str(backend))\n"
        "import sqlite3\n"
        "opened = []\n"
        "real_connect = sqlite3.connect\n"
        "sqlite3.connect = lambda *a, **k: opened.append(a) or real_connect(*a, **k)\n"
        "names = sorted(str(p.relative_to(backend).with_suffix('')).replace('/', '.')\n"
        "               for p in backend.rglob('*.py') if '__pycache__' not in p.parts)\n"
        "names = [n[:-9] if n.endswith('.__init__') else n for n in names]\n"
        "import core.settings as settings_module\n"
        "for name in names:\n"
        "    importlib.import_module(name)\n"
        "assert settings_module._SettingsHolder.current is None, 'settings were read at import time'\n"
        "assert opened == [], f'database opened at import time: {opened}'\n"
        "print('ok', len(names))\n"
    )
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60, check=False)
    assert result.returncode == 0 and result.stdout.startswith("ok"), result.stderr[-2000:]
