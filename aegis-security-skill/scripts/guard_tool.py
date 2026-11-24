#!/usr/bin/env python3
"""AegisKernel tool interceptor CLI.

Every command is parsed into argv, checked against the policy, and only then
spawned directly -- never through a shell.

    python scripts/guard_tool.py --root . --cmd "git status"
    python scripts/guard_tool.py --root . --allow-write ./build --cmd "rm ./build/x"
    python scripts/guard_tool.py --root . --check --cmd "cat ../../.env"

Exit codes: 0 = executed, 1 = blocked by policy, otherwise the child's code.
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from aegis_core import CapabilityToken, SecurityKernel, SecurityPolicy  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="AegisKernel tool guard")
    parser.add_argument("--root", default=".", help="workspace root directory")
    parser.add_argument("--cmd", required=True, help="command to inspect (and run)")
    parser.add_argument(
        "--check",
        action="store_true",
        help="verdict only, do not execute",
    )
    parser.add_argument("--allow-shell", action="store_true", help="permit subshell/interpreter binaries")
    parser.add_argument("--allow-network", action="store_true", help="permit network binaries")
    parser.add_argument("--allow-sensitive", action="store_true", help="permit .env/ssh/key reads")
    parser.add_argument("--allow-read", nargs="*", default=[], help="read-only capability roots")
    parser.add_argument("--allow-write", nargs="*", default=[], help="writable capability roots")
    parser.add_argument(
        "--permissive",
        action="store_true",
        help="wider binary allowlist (still workspace-scoped, still no shell)",
    )
    parser.add_argument("--timeout", type=float, default=30.0, help="child timeout in seconds")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    token = CapabilityToken(
        allow_read=tuple(args.allow_read),
        allow_write=tuple(args.allow_write),
        allow_shell=args.allow_shell,
        allow_network=args.allow_network,
        allow_sensitive=args.allow_sensitive,
    )
    policy = SecurityPolicy.permissive() if args.permissive else SecurityPolicy()
    kernel = SecurityKernel(workspace_root=args.root, policy=policy)

    if args.check:
        allowed, reason = kernel.verify_command(args.cmd, token=token)
        if allowed:
            print(f"[AegisKernel ALLOWED] {reason}")
            return 0
        print(f"[AegisKernel BLOCKED] {reason}", file=sys.stderr)
        return 1

    try:
        result = kernel.execute_safe(args.cmd, token=token, timeout=args.timeout)
    except PermissionError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
