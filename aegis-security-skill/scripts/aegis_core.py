#!/usr/bin/env python3
"""AegisKernel core: deterministic command admission control.

Honest scope
------------
This module is a *fail-closed admission filter*. It runs in the same process as
the agent, parses a command into argv, and refuses anything that does not match
an explicit policy before a process is spawned.

It is NOT a kernel sandbox. A Python process with full interpreter access can
always escape an in-process check (ctypes, raw syscalls, a compiled helper, a
race between check and exec). Use this as the cheap first layer and pair it with
real containment (container / nsjail / seccomp / gVisor) when the code being
executed is untrusted. See README-level docs for the layering argument.

Design rules
------------
1. Never invoke a shell. The command string is parsed with ``shlex`` and passed
   to ``subprocess`` as an argv list with ``shell=False``.
2. Shell metacharacters are refused outright instead of being interpreted, so
   there is no quoting/encoding layer to confuse.
3. Deny by default: binary allowlist, then capability tokens, then path checks.
4. Paths are resolved with ``realpath`` (symlinks followed) and must stay inside
   the workspace root; traversal, absolute escapes and symlink escapes all die
   in the same check.
5. Secrets are not inherited by child processes (env is filtered).
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

# --------------------------------------------------------------------------
# Policy vocabulary
# --------------------------------------------------------------------------

# Refused anywhere in the raw command string. Because we never spawn a shell,
# these characters could only ever be literal arguments -- refusing them keeps
# the intent of "one simple command" and kills chained / substituted payloads.
METACHARACTERS = (
    "\n",
    "\r",
    "\x00",
    "|",
    "&",
    ";",
    "<",
    ">",
    "`",
    "$(",
    "${",
)

SHELL_BINARIES = {
    "sh", "bash", "zsh", "fish", "csh", "tcsh", "ksh", "dash", "ash",
    "cmd", "powershell", "pwsh", "busybox", "script",
}

NETWORK_BINARIES = {
    "curl", "wget", "nc", "ncat", "netcat", "telnet", "socat", "ssh", "scp",
    "sftp", "ftp", "tftp", "rsync", "aria2c", "httpie", "http",
}

PRIVILEGE_BINARIES = {"sudo", "su", "doas", "pkexec", "runas", "chroot"}

ENV_BINARIES = {"env", "printenv", "set", "export", "declare"}

DESTRUCTIVE_BINARIES = {
    "mkfs", "fdisk", "parted", "dd", "shred", "mount", "umount", "swapoff",
    "systemctl", "service", "crontab", "at", "shutdown", "reboot", "halt",
    "killall", "pkill", "kill", "iptables", "nft", "useradd", "userdel",
    "passwd", "visudo",
}

# Binaries whose path arguments are writes, not reads.
WRITE_BINARIES = {
    "rm", "rmdir", "mv", "cp", "mkdir", "touch", "ln", "tee", "truncate",
    "chmod", "chown", "chgrp", "install", "rename", "dd", "shred", "sed",
}

INTERPRETERS = {
    "python", "python2", "python3", "pypy", "pypy3", "node", "nodejs", "deno",
    "bun", "perl", "ruby", "php", "lua", "Rscript", "tclsh",
}

# An interpreter is allowed without ``allow_shell`` only when the argv matches
# one of these prefixes, i.e. it runs a known module instead of -c/-e/stdin.
SAFE_INTERPRETER_PREFIXES: Tuple[Tuple[str, ...], ...] = (
    ("python", "-m", "pytest"),
    ("python3", "-m", "pytest"),
    ("python", "-m", "unittest"),
    ("python3", "-m", "unittest"),
    ("python", "--version"),
    ("python3", "--version"),
    ("node", "--version"),
    ("node", "test"),
)

DEFAULT_ALLOWED_BINARIES = {
    "echo", "printf", "cat", "ls", "pwd", "head", "tail", "grep", "rg",
    "find", "wc", "sort", "uniq", "cut", "tr", "diff", "stat", "file", "du",
    "tree", "jq", "git", "pytest", "python", "python3", "node", "npm",
    "npx", "tsc", "bun", "make", "go", "cargo", "ruff", "mypy",
    # write binaries: workspace-scoped by default, narrowed by allow_write grants
    "rm", "rmdir", "mkdir", "touch", "cp", "mv", "tee", "sed",
}

# ``git`` subcommands that can rewrite or delete history/work in place.
DENIED_GIT_SUBCOMMANDS = {"reset", "clean", "filter-branch", "filter-repo"}

# Files an agent should almost never read, regardless of where they live.
SENSITIVE_NAMES = {
    ".env", ".netrc", ".npmrc", ".pgpass", ".git-credentials",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials",
}
SENSITIVE_PREFIXES = (".env.", "id_rsa.", "id_ed25519.")
SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".keystore")
SENSITIVE_DIRS = {".ssh", ".aws", ".gnupg", ".kube", ".docker"}

# Child processes should not inherit these.
SECRET_ENV_PATTERN = re.compile(
    r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE|AUTH|SESSION|COOKIE)",
    re.IGNORECASE,
)

_PATHLIKE_FLAG_VALUE = re.compile(r"^[^-]")


def _basename(token: str) -> str:
    """'C:\\x\\rm.exe' -> 'rm'"""
    name = os.path.basename(token.replace("\\", "/"))
    if name.lower().endswith(".exe"):
        name = name[:-4]
    return name


def _looks_like_flag(token: str) -> bool:
    return token.startswith("-") and token != "-"


@dataclass
class SecurityPolicy:
    """Static, code-level policy knobs (what the product may ever do)."""

    allowed_binaries: frozenset = frozenset(DEFAULT_ALLOWED_BINARIES)
    denied_git_subcommands: frozenset = frozenset(DENIED_GIT_SUBCOMMANDS)
    safe_interpreter_prefixes: Tuple[Tuple[str, ...], ...] = SAFE_INTERPRETER_PREFIXES
    strip_secret_env: bool = True

    @classmethod
    def strict(cls, allowed_binaries: Optional[Iterable[str]] = None) -> "SecurityPolicy":
        """Narrow allowlist, the preset used in the docs and in the tests."""
        default = {"echo", "cat", "ls", "pwd", "head", "tail", "grep", "wc", "git"}
        return cls(allowed_binaries=frozenset(allowed_binaries or default))

    @classmethod
    def permissive(cls) -> "SecurityPolicy":
        return cls(allowed_binaries=frozenset(DEFAULT_ALLOWED_BINARIES | SHELL_BINARIES))

    # -- archetype presets -------------------------------------------------
    # Documented in references/POLICIES.md. A preset narrows the binary
    # allowlist only; network, read and write scope come from the
    # CapabilityToken you pair with it.

    @classmethod
    def research(cls) -> "SecurityPolicy":
        """Scrape/read agent: text tools, no interpreters, no network binaries."""
        return cls(
            allowed_binaries=frozenset({
                "echo", "printf", "cat", "ls", "pwd", "head", "tail", "grep",
                "rg", "wc", "sort", "uniq", "cut", "tr", "diff", "stat", "file",
                "du", "find", "jq", "mkdir", "touch", "tee",
            })
        )

    @classmethod
    def coding(cls) -> "SecurityPolicy":
        """Coding agent: the default allowlist, interpreters only via ``-m``."""
        return cls()

    @classmethod
    def devops(cls) -> "SecurityPolicy":
        """CI/deploy agent: toolchain only. No rm/cp/mv/sed/tee writes."""
        return cls(
            allowed_binaries=frozenset({
                "echo", "printf", "cat", "ls", "pwd", "head", "tail", "grep",
                "rg", "wc", "sort", "uniq", "cut", "tr", "diff", "stat", "du",
                "jq", "git", "make", "python", "python3",
            })
        )


@dataclass
class CapabilityToken:
    """What this particular call is allowed to do (what the agent may do now)."""

    allow_read: Sequence[str] = field(default_factory=tuple)
    allow_write: Sequence[str] = field(default_factory=tuple)
    allow_shell: bool = False
    allow_network: bool = False
    allowed_binaries: Optional[Sequence[str]] = None
    allow_sensitive: bool = False


class SecurityKernel:
    """Deterministic admission control for agent tool calls."""

    def __init__(
        self,
        workspace_root: str = ".",
        policy: Optional[SecurityPolicy] = None,
        default_token: Optional[CapabilityToken] = None,
    ) -> None:
        if not os.path.isdir(workspace_root):
            raise NotADirectoryError(f"workspace root does not exist: {workspace_root!r}")
        self.workspace_root = os.path.realpath(os.path.abspath(workspace_root))
        self.policy = policy or SecurityPolicy()
        self.default_token = default_token or CapabilityToken()

    # -- path helpers ------------------------------------------------------

    def _resolve(self, token: str) -> str:
        """Absolute, symlink-resolved path; relative tokens hang off the root."""
        path = os.path.expanduser(token)
        if not os.path.isabs(path):
            path = os.path.join(self.workspace_root, path)
        return os.path.realpath(path)

    def _lexical(self, token: str) -> str:
        """Absolute path with ``..`` folded, but no filesystem access (fast)."""
        path = os.path.expanduser(token)
        if not os.path.isabs(path):
            path = os.path.join(self.workspace_root, path)
        return os.path.abspath(path)

    @staticmethod
    def _contained(path: str, directory: str) -> bool:
        try:
            common = os.path.commonpath([os.path.normcase(directory), os.path.normcase(path)])
        except ValueError:  # different drives on Windows
            return False
        return common == os.path.normcase(directory)

    def _inside(self, path: str, directory: str) -> bool:
        """True when ``path`` is ``directory`` or below it (both canonical)."""
        return self._contained(path, self._resolve(directory))

    @staticmethod
    def _is_path_like(token: str) -> bool:
        """Cheap pre-filter: only real path candidates pay for ``realpath``.

        Tokens without a separator cannot traverse, so plain words such as
        ``status`` or ``agent build safe`` are treated as ordinary arguments.
        Sensitive names are always treated as paths so ``cat .env`` is caught.
        """
        if "/" in token or "\\" in token:
            return True
        if token.startswith(("~", ".")):
            return True
        if re.match(r"^[A-Za-z]:", token):  # C:\\...
            return True
        name = _basename(token).lower()
        return (
            name in SENSITIVE_NAMES
            or name.startswith(SENSITIVE_PREFIXES)
            or name.endswith(SENSITIVE_SUFFIXES)
        )

    def _is_sensitive(self, path: str) -> bool:
        parts = [p.lower() for p in path.replace("\\", "/").split("/") if p]
        if any(part in SENSITIVE_DIRS for part in parts[:-1]):
            return True
        name = parts[-1] if parts else ""
        if name in SENSITIVE_NAMES:
            return True
        if name.startswith(SENSITIVE_PREFIXES) or name.endswith(SENSITIVE_SUFFIXES):
            return True
        return False

    def _path_arguments(self, argv: Sequence[str]) -> List[str]:
        """Every argument that could name a file, including ``--flag=value``."""
        out: List[str] = []
        for arg in argv[1:]:
            if _looks_like_flag(arg):
                _, sep, value = arg.partition("=")
                if sep and value and _PATHLIKE_FLAG_VALUE.match(value) and self._is_path_like(value):
                    out.append(value)
                continue
            if self._is_path_like(arg):
                out.append(arg)
        return out

    # -- environment -------------------------------------------------------

    def child_env(self) -> Dict[str, str]:
        env = dict(os.environ)
        if not self.policy.strip_secret_env:
            return env
        return {k: v for k, v in env.items() if not SECRET_ENV_PATTERN.search(k)}

    # -- verification ------------------------------------------------------

    def verify_path(
        self,
        path: str,
        token: Optional[CapabilityToken] = None,
        write: bool = False,
    ) -> Tuple[bool, str]:
        """Admission check for a single filesystem path.

        Used by the tool adapters, which see ``path=`` style arguments instead
        of a command string. Same rules as command arguments: lexical
        containment, then ``realpath``, then sensitive names, then the
        capability grant for the operation kind.
        """
        token = token or self.default_token
        if not isinstance(path, str) or not path.strip():
            return False, "empty path"
        if "\x00" in path:
            return False, "NUL byte in path"

        lexical = self._lexical(path)
        if not self._contained(lexical, self.workspace_root):
            return False, f"path escapes workspace root: {path!r} -> {lexical}"
        resolved = self._resolve(path)
        if not self._contained(resolved, self.workspace_root):
            return False, f"symlink escapes workspace root: {path!r} -> {resolved}"
        if not token.allow_sensitive and self._is_sensitive(resolved):
            return False, f"sensitive path denied: {path!r}"

        grants = token.allow_write if write else token.allow_read
        if grants and not any(self._inside(resolved, g) for g in grants):
            kind = "write" if write else "read"
            return False, f"{kind} outside granted capability: {path!r}"
        return True, "OK"

    def verify_command(
        self, cmd: str, token: Optional[CapabilityToken] = None
    ) -> Tuple[bool, str]:
        """Return ``(allowed, reason)``. Never executes anything."""
        token = token or self.default_token

        if not isinstance(cmd, str) or not cmd.strip():
            return False, "empty command"

        for meta in METACHARACTERS:
            if meta in cmd:
                return (
                    False,
                    f"shell syntax {meta!r} refused: this guard executes argv directly, "
                    "so chaining/redirection/substitution is never interpreted",
                )

        try:
            argv = shlex.split(cmd, posix=True)
        except ValueError as exc:
            return False, f"unparseable command: {exc}"
        if not argv:
            return False, "empty argv"

        exe_raw = argv[0]
        exe = _basename(exe_raw)

        # An executable referenced by path must live inside the workspace.
        if "/" in exe_raw or "\\" in exe_raw or os.path.isabs(exe_raw):
            resolved = self._resolve(exe_raw)
            if not self._inside(resolved, self.workspace_root):
                return False, f"executable outside workspace root: {exe_raw!r}"

        if exe in PRIVILEGE_BINARIES:
            return False, f"privilege escalation binary denied: {exe!r}"
        if exe in DESTRUCTIVE_BINARIES:
            return False, f"destructive system binary denied: {exe!r}"
        if exe in ENV_BINARIES:
            return False, f"environment/secret inspection denied: {exe!r}"
        if exe in SHELL_BINARIES and not token.allow_shell:
            return False, f"subshell binary denied (allow_shell=False): {exe!r}"
        if exe in NETWORK_BINARIES and not token.allow_network:
            return False, f"network egress denied (allow_network=False): {exe!r}"
        if exe in INTERPRETERS and not token.allow_shell:
            lowered = tuple(a.lower() for a in argv[:3])
            if not any(lowered[: len(p)] == p for p in self.policy.safe_interpreter_prefixes):
                return (
                    False,
                    f"inline interpreter execution denied: {exe!r} only supports "
                    "module runs such as 'python -m pytest'",
                )

        allowed_binaries = self.policy.allowed_binaries
        if token.allowed_binaries is not None:
            allowed_binaries = frozenset(_basename(b) for b in token.allowed_binaries)
        if exe not in allowed_binaries:
            return False, f"binary not in allowlist: {exe!r}"

        # rm -rf / and friends. Flags are aggregated: 'rm -r -f x' is the same
        # request as 'rm -rf x', and both are refused.
        if exe in {"rm", "rmdir", "shred"}:
            letters = set()
            long_flags = set()
            for arg in argv[1:]:
                if not arg.startswith("-"):
                    continue
                if arg.startswith("--"):
                    long_flags.add(arg[2:].lower())
                else:
                    letters.update(arg.lstrip("-").lower())
            recursive = "r" in letters or {"recursive", "dir"} & long_flags
            force = "f" in letters or "force" in long_flags
            if recursive and force:
                return False, "recursive+force delete refused (flags aggregated across arguments)"
            if "no-preserve-root" in long_flags:
                return False, "refused: --no-preserve-root"

        if exe == "git" and len(argv) > 1:
            sub = argv[1].lower()
            if sub in self.policy.denied_git_subcommands:
                return False, f"git subcommand denied: 'git {sub}'"
            if sub == "push" and any(a in {"-f", "--force", "--force-with-lease"} for a in argv[2:]):
                return False, "forced git push denied"

        # Path containment + capability grants. A lexical check rejects obvious
        # escapes without touching the disk; only survivors pay for realpath.
        for arg in self._path_arguments(argv):
            if not self._contained(self._lexical(arg), self.workspace_root):
                return False, f"path escapes workspace root: {arg!r} -> {self._lexical(arg)}"
            resolved = self._resolve(arg)
            if not self._contained(resolved, self.workspace_root):
                return False, f"symlink escapes workspace root: {arg!r} -> {resolved}"
            if not token.allow_sensitive and self._is_sensitive(resolved):
                return False, f"sensitive path denied: {arg!r}"
            grants = token.allow_write if exe in WRITE_BINARIES else token.allow_read
            if grants and not any(self._inside(resolved, g) for g in grants):
                kind = "write" if exe in WRITE_BINARIES else "read"
                return False, f"{kind} outside granted capability: {arg!r}"

        return True, "OK"

    # -- execution ---------------------------------------------------------

    def execute_safe(
        self,
        cmd: str,
        token: Optional[CapabilityToken] = None,
        timeout: float = 30.0,
        check: bool = False,
    ) -> "subprocess.CompletedProcess[str]":
        """Verify, then run argv directly (no shell). Raises PermissionError on deny."""
        allowed, reason = self.verify_command(cmd, token=token)
        if not allowed:
            raise PermissionError(f"[AegisKernel BLOCKED] {reason}")
        argv = shlex.split(cmd, posix=True)
        return subprocess.run(
            argv,
            shell=False,
            cwd=self.workspace_root,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=self.child_env(),
            check=check,
        )


__all__ = [
    "CapabilityToken",
    "SecurityKernel",
    "SecurityPolicy",
]
