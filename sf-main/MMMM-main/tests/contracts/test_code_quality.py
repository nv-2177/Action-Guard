"""Structural rules for the backend and scripts, checked with ``ast``.

Short functions with few parameters and shallow nesting, small modules, a docstring on every module, Google-style
docstrings on public code, and broad exception handlers only at documented fail-closed boundaries.
"""

from __future__ import annotations

import ast
import pathlib
from collections.abc import Iterator

import pytest

pytestmark = pytest.mark.unit

ROOT = pathlib.Path(__file__).resolve().parents[2]
BACKEND = ROOT / "actionguard" / "backend"
SOURCES = sorted(p for p in BACKEND.rglob("*.py") if "__pycache__" not in p.parts)
SCRIPTS = sorted((ROOT / "scripts").glob("*.py"))
MAX_FUNCTION_LINES = 30
MAX_PARAMS = 4
MAX_NESTING = 3
MAX_GUARD_MODULE_LINES = 250
MAX_ROUTE_MODULE_LINES = 300
# Layers whose public functions need Google-style ``Args:`` / ``Returns:`` sections (routes document the endpoint
# in one line instead: FastAPI shows it as the operation's description).
DOCUMENTED_LAYERS = ("core", "domain", "storage", "integrations", "services", "guard")
# The only places a broad `except Exception` is allowed: each is a boundary where foreign code (teammate engines,
# Google SDKs) may raise anything, and each failure fails closed or falls back, logging the exception type.
BROAD_EXCEPT_ALLOWED = {
    ("guard/teammates.py", "guarded"), ("guard/teammates.py", "call_teammate"),
    ("integrations/gemini.py", "injection_verdict"), ("integrations/gemini.py", "incident_summary"),
    ("integrations/cloud_logging.py", "send_entry"),
}
TRANSACTION_ROLLBACK = ("storage/connection.py", "get_conn", "BaseException")   # re-raises after rollback
FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


def functions(path: pathlib.Path) -> Iterator[FunctionNode]:
    """Every function and method defined in a file."""
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, FunctionNode):
            yield node


def length(fn: FunctionNode) -> int:
    """A function's length in lines, decorators excluded."""
    return (fn.end_lineno or fn.lineno) - fn.lineno + 1


def where(path: pathlib.Path, fn: FunctionNode) -> str:
    """``path:line name`` for messages."""
    return f"{path.relative_to(ROOT)}:{fn.lineno} {fn.name}"


def parameter_count(fn: FunctionNode) -> int:
    """Named parameters, not counting ``self``/``cls`` or ``*args``/``**kwargs``."""
    names = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)]
    return len([name for name in names if name not in ("self", "cls")])


BLOCKS = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try, ast.Match)


def nesting(node: ast.AST, depth: int = 0) -> int:
    """The deepest block nesting inside a node (nested functions start their own count)."""
    deepest = depth
    for child in ast.iter_child_nodes(node):
        if isinstance(child, FunctionNode | ast.ClassDef | ast.Lambda):
            continue
        is_block = isinstance(child, BLOCKS) and not (isinstance(child, ast.If) and _is_elif(node, child))
        deepest = max(deepest, nesting(child, depth + 1 if is_block else depth))
    return deepest


def _is_elif(parent: ast.AST, child: ast.If) -> bool:
    return isinstance(parent, ast.If) and parent.orelse == [child]


def test_code_quality_sources_found_include_every_layer() -> None:
    layers = {p.relative_to(BACKEND).parts[0] for p in SOURCES if len(p.relative_to(BACKEND).parts) > 1}
    assert {"core", "domain", "storage", "integrations", "services", "guard", "routes"} <= layers
    assert (BACKEND / "guard" / "pipeline.py") in SOURCES and SCRIPTS


def test_function_length_any_function_at_most_30_lines() -> None:
    long = [(where(p, fn), length(fn)) for p in [*SOURCES, *SCRIPTS] for fn in functions(p)
            if length(fn) > MAX_FUNCTION_LINES]
    assert long == [], f"functions over {MAX_FUNCTION_LINES} lines: {long}"


def test_function_params_any_function_at_most_4() -> None:
    wide = [(where(p, fn), parameter_count(fn)) for p in [*SOURCES, *SCRIPTS] for fn in functions(p)
            if parameter_count(fn) > MAX_PARAMS]
    assert wide == [], f"functions with more than {MAX_PARAMS} parameters: {wide}"


def test_function_nesting_any_function_at_most_3_deep() -> None:
    deep = [(where(p, fn), nesting(fn)) for p in [*SOURCES, *SCRIPTS] for fn in functions(p)
            if nesting(fn) > MAX_NESTING]
    assert deep == [], f"functions nested deeper than {MAX_NESTING}: {deep}"


@pytest.mark.parametrize(("module", "name"), [("guard/pipeline.py", "intercept"),
                                              ("guard/approval_flow.py", "decide_approval"),
                                              ("routes/middleware.py", "__call__")])
def test_orchestrators_named_function_stays_short(module: str, name: str) -> None:
    fn = next(f for f in functions(BACKEND / module) if f.name == name)
    assert length(fn) <= MAX_FUNCTION_LINES


def test_module_sizes_guard_and_routes_stay_small() -> None:
    for p in (BACKEND / "guard").glob("*.py"):
        assert len(p.read_text().splitlines()) < MAX_GUARD_MODULE_LINES, p.name
    for p in [*(BACKEND / "routes").glob("*.py"), BACKEND / "main.py"]:
        assert len(p.read_text().splitlines()) <= MAX_ROUTE_MODULE_LINES, p.name


def test_module_docstrings_every_module_has_one() -> None:
    missing = [str(p.relative_to(BACKEND)) for p in [*SOURCES, *SCRIPTS]
               if not ast.get_docstring(ast.parse(p.read_text()))]
    assert missing == []


def _missing_sections(fn: FunctionNode) -> list[str]:
    doc = ast.get_docstring(fn) or ""
    if not doc:
        return ["docstring"]
    has_params = parameter_count(fn) > 0 or fn.args.kwarg is not None
    returns_value = fn.returns is not None and not (isinstance(fn.returns, ast.Constant) and fn.returns.value is None)
    is_generator = any(isinstance(node, ast.Yield | ast.YieldFrom) for node in ast.walk(fn))
    needs = ["Args:"] * has_params + (["Yields:"] if is_generator else ["Returns:"]) * returns_value
    return [section for section in needs if section not in doc]


def _public_functions(path: pathlib.Path) -> Iterator[FunctionNode]:
    tree = ast.parse(path.read_text())
    for node in tree.body:
        if isinstance(node, FunctionNode) and not node.name.startswith("_"):
            yield node
        if isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            yield from (m for m in node.body if isinstance(m, FunctionNode)
                        and (not m.name.startswith("_") or m.name == "__init__"))


def test_public_docstrings_documented_layers_use_google_sections() -> None:
    layer_sources = [p for p in SOURCES if p.relative_to(BACKEND).parts[0] in DOCUMENTED_LAYERS]
    gaps = [(where(p, fn), missing) for p in layer_sources for fn in _public_functions(p)
            if (missing := _missing_sections(fn))]
    assert gaps == [], f"public functions without Google-style sections: {gaps}"


def test_public_docstrings_every_route_documents_its_endpoint() -> None:
    routes = [p for p in (BACKEND / "routes").glob("*.py")]
    undocumented = [where(p, fn) for p in routes for fn in _public_functions(p) if not ast.get_docstring(fn)]
    assert undocumented == []


def _broad_handlers(path: pathlib.Path) -> Iterator[tuple[str, str, str]]:
    rel = str(path.relative_to(BACKEND))
    for fn in functions(path):
        for node in ast.walk(fn):
            if not isinstance(node, ast.ExceptHandler):
                continue
            if node.type is None:
                yield rel, fn.name, "bare"
            elif isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"):
                yield rel, fn.name, node.type.id


def test_broad_except_only_at_documented_boundaries() -> None:
    found = {handler for p in SOURCES for handler in _broad_handlers(p)}
    allowed = {(module, name, "Exception") for module, name in BROAD_EXCEPT_ALLOWED} | {TRANSACTION_ROLLBACK}
    assert found <= allowed, f"broad except outside a boundary: {sorted(found - allowed)}"
    for module, name in BROAD_EXCEPT_ALLOWED:
        fn = next(f for f in functions(BACKEND / module) if f.name == name)
        src = ast.get_source_segment((BACKEND / module).read_text(), fn) or ""
        assert "boundary" in src and "__name__" in src, f"{module}:{name} must document the boundary and log the type"
