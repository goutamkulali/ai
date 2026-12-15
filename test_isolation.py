"""Architectural isolation tests ensuring production code never inspects ground truth."""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRODUCTION_DIRS = ("config", "models", "recovery", "intelligence", "ai", "storage", "pipeline")


def _iter_python_files(dirs: tuple[str, ...]) -> list[Path]:
    files: list[Path] = []
    for d in dirs:
        files.extend((ROOT / d).rglob("*.py"))
    files.append(ROOT / "app.py")
    return files


def test_production_never_imports_evaluation_or_dataset() -> None:
    """Verify no production module imports evaluation or dataset packages."""
    for py_file in _iter_python_files(PRODUCTION_DIRS):
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(("evaluation", "dataset")), (
                        f"Forbidden import '{alias.name}' in production file {py_file}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(("evaluation", "dataset")), (
                    f"Forbidden from-import '{node.module}' in production file {py_file}"
                )


def _docstring_node_ids(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant):
                ids.add(id(node.body[0].value))
    return ids


def test_production_never_references_ground_truth_filename() -> None:
    """Verify no production code string literal or identifier references ground_truth."""
    for py_file in _iter_python_files(PRODUCTION_DIRS):
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_file))
        doc_ids = _docstring_node_ids(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                assert "ground_truth" not in node.id.lower(), (
                    f"Production identifier '{node.id}' in {py_file} references ground_truth."
                )
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in doc_ids:
                assert "ground_truth" not in node.value.lower(), (
                    f"Production string constant in {py_file} references ground_truth."
                )
