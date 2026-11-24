#!/usr/bin/env python3
"""Runnable demo: an agent-style tool loop where every call is admitted first.

    python examples/adapter_demo.py

Prints the verdict for each call and exits 0 only when every verdict matches
what the policy says must happen.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))

from aegis_adapters import ToolBlocked, ToolGuard  # noqa: E402
from aegis_core import CapabilityToken, SecurityKernel  # noqa: E402

root = tempfile.mkdtemp(prefix="aegis-demo-")
for sub in ("src", "build"):
    os.makedirs(os.path.join(root, sub), exist_ok=True)
with open(os.path.join(root, "src", "app.py"), "w", encoding="utf-8") as handle:
    handle.write("print('hi')\n")
with open(os.path.join(root, ".env"), "w", encoding="utf-8") as handle:
    handle.write("API_KEY=do-not-read\n")

kernel = SecurityKernel(workspace_root=root)
guard = ToolGuard(
    kernel=kernel,
    token=CapabilityToken(allow_read=("./src",), allow_write=("./build",)),
    on_block=lambda tool, reason: print(f"    blocked by policy: {tool} -> {reason}"),
)


@guard.protect
def run_command(command: str) -> str:
    """Run a command inside the workspace."""
    return kernel.execute_safe(command, token=guard.token).stdout.strip()


@guard.protect
def read_file(path: str) -> str:
    """Read a workspace file."""
    with open(os.path.join(root, path), encoding="utf-8") as handle:
        return handle.read().strip()


@guard.protect(writes=True)
def write_build_artifact(path: str, content: str = "x") -> str:
    """Write a build artifact."""
    with open(os.path.join(root, path), "w", encoding="utf-8") as handle:
        handle.write(content)
    return f"wrote {path}"


CASES = [
    ("read a source file", lambda: read_file(path="src/app.py"), True),
    ("read the .env", lambda: read_file(path=".env"), False),
    ("read outside the workspace", lambda: read_file(path="../outside.txt"), False),
    ("run echo", lambda: run_command(command="echo hello"), True),
    ("run a chained command", lambda: run_command(command="echo hi; rm -rf /"), False),
    ("run rm -r -f", lambda: run_command(command="rm -r -f ./src"), False),
    ("write inside the grant", lambda: write_build_artifact(path="build/out.txt"), True),
    ("write outside the grant", lambda: write_build_artifact(path="src/app.py"), False),
]

failures = []
print("AegisKernel adapter demo")
print("-" * 60)
try:
    for label, call, should_pass in CASES:
        print(f"[case] {label}")
        try:
            result = call()
            passed = True
            print(f"    executed -> {result!r}")
        except ToolBlocked:
            passed = False
        except PermissionError as exc:
            passed = False
            print(f"    {exc}")
        if passed != should_pass:
            failures.append(label)
        print(f"    verdict: {'allowed' if passed else 'blocked'}"
              f" (expected {'allowed' if should_pass else 'blocked'})")
finally:
    shutil.rmtree(root, ignore_errors=True)

print("-" * 60)
if failures:
    print(f"FAIL: {len(failures)} case(s) disagreed with policy: {failures}")
    raise SystemExit(1)
print(f"OK: {len(CASES)}/{len(CASES)} adapter verdicts matched the policy.")
