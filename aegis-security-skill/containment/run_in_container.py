#!/usr/bin/env python3
"""Build (or run) the contained command for the AegisKernel second layer.

The admission filter decides *whether* a command may run; this decides *what it
can still do* when it does. Both argv builders keep the container posture fixed
(no network interface, read-only rootfs, capabilities dropped) and only vary the
workspace grant, so a permissive token can never widen the container.

    python containment/run_in_container.py --print-docker --cmd "git status"
    python containment/run_in_container.py --print-nsjail --allow-write ./build --cmd "rm ./build/out.txt"
    python containment/run_in_container.py --run --cmd "git status"

Honest scope: on the authoring host there was no Docker daemon and no nsjail, so
what is verified is the *argv this module produces* — flag set, ordering, and the
command staying one argument. Whether the runtime accepts it is untested here.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys

__all__ = ["docker_argv", "nsjail_argv", "guard_args"]

DEFAULT_IMAGE = "aegis-agent"


def guard_args(
    cmd: str,
    *,
    allow_read=(),
    allow_write=(),
    allow_shell: bool = False,
    allow_network: bool = False,
    allow_sensitive: bool = False,
) -> list:
    """Arguments for ``scripts/guard_tool.py`` — the filter inside the container."""
    args = ["--cmd", cmd]
    if allow_read:
        args += ["--allow-read", *allow_read]
    if allow_write:
        args += ["--allow-write", *allow_write]
    if allow_shell:
        args.append("--allow-shell")
    if allow_network:
        args.append("--allow-network")
    if allow_sensitive:
        args.append("--allow-sensitive")
    return args


def docker_argv(
    cmd: str,
    root: str = ".",
    *,
    image: str = DEFAULT_IMAGE,
    workdir: str = "/work",
    allow_read=(),
    allow_write=(),
    allow_shell: bool = False,
    allow_network: bool = False,
    allow_sensitive: bool = False,
) -> list:
    """``docker run`` argv: no network, read-only rootfs, caps dropped."""
    argv = [
        "docker", "run", "--rm",
        "--network", "none",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "128",
        "--memory", "512m",
        "--cpus", "1",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "-v", f"{os.path.abspath(root)}:{workdir}:ro",
    ]
    for granted in allow_write:
        host = os.path.abspath(os.path.join(root, granted))
        argv += ["-v", f"{host}:{workdir}/{os.path.basename(granted)}:rw"]
    argv += [image, *guard_args(
        cmd,
        allow_read=allow_read,
        allow_write=allow_write,
        allow_shell=allow_shell,
        allow_network=allow_network,
        allow_sensitive=allow_sensitive,
    )]
    return argv


def nsjail_argv(
    cmd: str,
    root: str = ".",
    *,
    config: str = None,
    allow_read=(),
    allow_write=(),
    allow_shell: bool = False,
    allow_network: bool = False,
    allow_sensitive: bool = False,
) -> list:
    """``nsjail`` argv using ``containment/nsjail.cfg``."""
    config = config or os.path.join(os.path.dirname(os.path.abspath(__file__)), "nsjail.cfg")
    return [
        "nsjail", "--config", config, "--",
        sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                                     "scripts", "guard_tool.py"),
        "--root", os.path.abspath(root),
        *guard_args(
            cmd,
            allow_read=allow_read,
            allow_write=allow_write,
            allow_shell=allow_shell,
            allow_network=allow_network,
            allow_sensitive=allow_sensitive,
        ),
    ]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AegisKernel container runner")
    parser.add_argument("--cmd", required=True, help="command to contain")
    parser.add_argument("--root", default=".", help="workspace root (mounted read-only)")
    parser.add_argument("--image", default=DEFAULT_IMAGE, help="docker image name")
    parser.add_argument("--allow-read", nargs="*", default=[], help="read capability roots")
    parser.add_argument("--allow-write", nargs="*", default=[], help="writable roots (also remounted rw)")
    parser.add_argument("--allow-shell", action="store_true")
    parser.add_argument("--allow-network", action="store_true", help="token grant; the container keeps --network none")
    parser.add_argument("--allow-sensitive", action="store_true")
    parser.add_argument("--print-docker", action="store_true", help="print the docker argv as JSON")
    parser.add_argument("--print-nsjail", action="store_true", help="print the nsjail argv as JSON")
    parser.add_argument("--run", action="store_true", help="exec the docker argv")
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args(argv)

    build = dict(
        allow_read=tuple(args.allow_read),
        allow_write=tuple(args.allow_write),
        allow_shell=args.allow_shell,
        allow_network=args.allow_network,
        allow_sensitive=args.allow_sensitive,
    )

    if args.print_docker or not (args.print_nsjail or args.run):
        argv = docker_argv(args.cmd, root=args.root, image=args.image, **build)
        print(json.dumps(argv, indent=2))
        return 0

    if args.print_nsjail:
        print(json.dumps(nsjail_argv(args.cmd, root=args.root, **build), indent=2))
        return 0

    if shutil.which("docker") is None:
        print("docker is not on PATH; refusing to run uncontained.", file=sys.stderr)
        return 2

    argv = docker_argv(args.cmd, root=args.root, image=args.image, **build)
    try:
        completed = subprocess.run(argv, timeout=args.timeout, shell=False)
    except subprocess.TimeoutExpired:
        print(f"container timed out after {args.timeout}s", file=sys.stderr)
        return 3
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
