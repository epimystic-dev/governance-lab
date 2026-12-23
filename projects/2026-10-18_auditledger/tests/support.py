"""Shared test helpers for auditledger."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
from typing import Sequence, Tuple

from auditledger import canonical_bytes
from auditledger.cli import main as cli_main


_PROJECT_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..")
)
_LOCAL_TMP = os.path.join(_PROJECT_ROOT, ".pytest_tmp")
os.makedirs(_LOCAL_TMP, exist_ok=True)
tempfile.tempdir = _LOCAL_TMP


def fresh_ledger_path(prefix: str = "ledger_") -> str:
    """A path to a fresh (nonexistent) ledger file in a temp dir."""
    d = tempfile.mkdtemp(prefix=prefix)
    return os.path.join(d, "ledger.jsonl")


def run_cli(argv: Sequence[str]) -> Tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    rc = cli_main(list(argv), stdout=out, stderr=err)
    return rc, out.getvalue(), err.getvalue()


def run_module(*args: str) -> subprocess.CompletedProcess:
    """Run the tool as a user does. A crash shows up here as a
    traceback on stderr and exit code 1."""
    env = os.environ.copy()
    env["PYTHONPATH"] = (_PROJECT_ROOT + os.pathsep
                         + env.get("PYTHONPATH", ""))
    return subprocess.run(
        [sys.executable, "-m", "auditledger", *args],
        capture_output=True, text=True, env=env, timeout=60)


def example_bytes(name: str = "healthy_ledger.jsonl") -> bytes:
    """A shipped example, with LF line endings in every checkout."""
    path = os.path.join(_PROJECT_ROOT, "examples", name)
    return read_bytes(path).replace(b"\r\n", b"\n")


def ledger_from(data: bytes) -> str:
    """Write ``data`` to a fresh ledger file and return its path."""
    path = fresh_ledger_path()
    with open(path, "wb") as f:
        f.write(data)
    return path


def read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def sealed_line(row: dict) -> bytes:
    """``row`` as a canonical line, its hash recomputed."""
    core = {k: v for k, v in row.items() if k != "hash"}
    h = hashlib.sha256(canonical_bytes(core)).hexdigest()
    return canonical_bytes(dict(core, hash=h)) + b"\n"


def rewrite_line(path: str, index: int, new_line: str) -> None:
    """Overwrite the 0-indexed line at ``index`` with ``new_line``.

    ``new_line`` must NOT include the trailing newline.
    """
    with open(path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    lines[index] = new_line + "\n"
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(lines)


def read_row(path: str, index: int) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.loads(f.readlines()[index])
