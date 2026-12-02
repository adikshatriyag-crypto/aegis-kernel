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
    "tsc", "bun", "make", "go", "cargo", "ruff", "mypy",
    # write binaries: workspace-scoped by default, narrowed by allow_write grants
    "rm", "rmdir", "mkdir", "touch", "cp", "mv", "tee", "sed",
}

# ``git`` subcommands that can rewrite or delete history/work in place.
DENIED_GIT_SUBCOMMANDS = {"reset", "clean", "filter-branch", "filter-repo"}

# --- Tool-specific rules --------------------------------------------------
# An allowed binary can still be a code-execution or network gadget through its own
# options. These tables close the well-known ones. They are not exhaustive: for an
# untrusted agent, narrow the binary list with SecurityPolicy(allowed_binaries=[...]).

# find: -exec/-execdir/-ok/-okdir run arbitrary programs, -delete and -f* write or remove files.
FIND_DENIED_FLAGS = frozenset({
    "-exec", "-execdir", "-ok", "-okdir", "-delete",
    "-fprint", "-fprint0", "-fprintf", "-fls",
})

# git: network subcommands, subcommands that run configured programs, and options that run programs.
GIT_NETWORK_SUBCOMMANDS = frozenset({
    "clone", "fetch", "pull", "push", "ls-remote", "remote", "submodule",
    "send-email", "request-pull", "svn", "fetch-pack", "send-pack",
})
GIT_CODE_EXEC_SUBCOMMANDS = frozenset({
    "config", "difftool", "mergetool", "instaweb", "daemon", "web--browse",
})
GIT_SAFE_LEADING_OPTIONS = frozenset({"--version", "--help", "-h", "--no-pager"})
GIT_DENIED_ARG_PREFIXES: Tuple[str, ...] = (
    "--upload-pack", "--receive-pack", "--exec", "--open-files-in-pager",
    "--remote", "--ext-diff",
)

# Toolchains: first non-option argument is the subcommand.
NPM_SAFE_SUBCOMMANDS = frozenset({
    "test", "t", "tst", "run", "run-script", "ls", "list", "help", "--version", "-v", "-h",
})
NPM_EXEC_SUBCOMMANDS = frozenset({"exec", "x", "init", "create", "explore"})
GO_SAFE_SUBCOMMANDS = frozenset({"build", "test", "vet", "fmt", "version", "list", "doc"})
GO_EXEC_SUBCOMMANDS = frozenset({"run", "generate"})
CARGO_SAFE_SUBCOMMANDS = frozenset({
    "build", "test", "check", "fmt", "clippy", "doc", "tree", "version", "--version", "-V",
})
CARGO_EXEC_SUBCOMMANDS = frozenset({"run"})

SED_ALLOWED_COMMANDS = frozenset("pPdDsy=lqQnNgGhHxzaic")
SED_ADDR_FLAGS = "IM"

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


def _is_bare_symlink(token: str, root: Optional[str]) -> bool:
    """A bare name (no slash) is still dangerous when it is a symlink inside the workspace."""
    if root is None or not token or token.startswith("-"):
        return False
    try:
        return os.path.islink(os.path.join(root, token))
    except (OSError, ValueError):
        return False


def _split_unescaped(text: str, delim: str, limit: int) -> Optional[List[str]]:
    """Split `text` on an unescaped delimiter at most `limit` times; None if too few parts."""
    parts: List[str] = []
    cur: List[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            cur.append(text[i : i + 2])
            i += 2
            continue
        if ch == delim and len(parts) < limit:
            parts.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return parts


def _skip_sed_address(text: str) -> str:
    text = text.lstrip()
    if not text:
        return text
    if text[0].isdigit():
        j = 0
        while j < len(text) and text[j].isdigit():
            j += 1
        text = text[j:]
        if text[:1] == "~":
            j = 1
            while j < len(text) and text[j].isdigit():
                j += 1
            text = text[j:]
        return text
    if text[0] == "$":
        return text[1:]
    if text[0] in "/\\":
        delim = text[0]
        k = 1
        if delim == "\\":
            if len(text) < 2:
                return text
            delim = text[1]
            k = 2
        while k < len(text):
            if text[k] == "\\":
                k += 2
                continue
            if text[k] == delim:
                return text[k + 1 :].lstrip(SED_ADDR_FLAGS)
            k += 1
        return text
    return text


def _sed_script_problem(script: str) -> Optional[str]:
    """Fail-closed check of one sed script. `;` and newlines are already refused upstream."""
    if "{" in script or "}" in script:
        return "sed blocks are refused"
    rest = _skip_sed_address(script)
    if rest.startswith(","):
        rest = _skip_sed_address(rest[1:])
    rest = rest.lstrip().lstrip("!").lstrip()
    if not rest:
        return "sed script could not be parsed"
    cmd = rest[0]
    if cmd not in SED_ALLOWED_COMMANDS:
        return f"sed command {cmd!r} refused (can run programs or touch files)"
    if cmd == "s":
        if len(rest) < 2:
            return "sed script could not be parsed"
        parts = _split_unescaped(rest[2:], rest[1], 2)
        if parts is None or len(parts) < 3:
            return "sed script could not be parsed"
        flags = parts[2]
        if any(f in flags for f in "ewWEr"):
            return "sed s///e and s///w flags are refused (run programs or write files)"
    return None


def _sed_scripts(argv: Sequence[str]) -> Tuple[List[str], Optional[str]]:
    """Return (script strings, parse problem) for a sed command line."""
    scripts: List[str] = []
    i = 1
    expect_script = False
    saw_expr = False
    positional: List[str] = []
    while i < len(argv):
        arg = argv[i]
        if expect_script:
            scripts.append(arg)
            expect_script = False
            saw_expr = True
        elif arg in {"-f", "--file"} or arg.startswith("--file="):
            return scripts, "sed -f/--file refused (script file can run programs)"
        elif arg == "--expression":
            expect_script = True
        elif arg.startswith("--expression="):
            scripts.append(arg.split("=", 1)[1])
            saw_expr = True
        elif arg.startswith("--") or arg == "-":
            pass
        elif arg.startswith("-") and len(arg) > 1:
            letters = arg[1:]
            if letters.startswith("i"):
                pass  # -i or -i<suffix>
            elif "f" in letters:
                return scripts, "sed -f refused (script file can run programs)"
            elif "e" in letters:
                expect_script = True
        else:
            positional.append(arg)
        i += 1
    if expect_script:
        return scripts, "sed script could not be parsed"
    if not saw_expr:
        if not positional:
            return scripts, "sed script could not be parsed"
        scripts.append(positional[0])
    return scripts, None


def _sed_problem(argv: Sequence[str]) -> Optional[str]:
    scripts, problem = _sed_scripts(argv)
    if problem:
        return problem
    for script in scripts:
        problem = _sed_script_problem(script)
        if problem:
            return problem
    return None


def _git_problem(argv: Sequence[str], allow_network: bool) -> Optional[str]:
    idx = 1
    while idx < len(argv) and argv[idx].startswith("-"):
        if argv[idx] not in GIT_SAFE_LEADING_OPTIONS:
            return f"git global option {argv[idx]!r} refused (-c/-C/--git-dir can run programs or escape the workspace)"
        idx += 1
    if idx >= len(argv):
        return None
    sub = argv[idx].lower()
    rest = [a.lower() for a in argv[idx + 1 :]]
    if sub in DENIED_GIT_SUBCOMMANDS:
        return f"git subcommand denied: 'git {sub}'"
    if sub in GIT_CODE_EXEC_SUBCOMMANDS:
        return f"git subcommand denied: 'git {sub}' (can change or run configured programs)"
    if sub in GIT_NETWORK_SUBCOMMANDS and not allow_network:
        return f"git network subcommand denied (allow_network=False): 'git {sub}'"
    if sub == "push" and any(a in {"-f", "--force", "--force-with-lease"} for a in rest):
        return "forced git push denied"
    if sub == "rebase" and any(a == "-x" or a.startswith("--exec") for a in rest):
        return "git rebase --exec refused (runs programs)"
    if sub == "bisect" and "run" in rest:
        return "git bisect run refused (runs programs)"
    if sub == "grep" and any(a.startswith("-O") for a in argv[idx + 1 :]):
        return "git grep -O refused (runs a pager program)"
    for a in rest:
        if a.startswith(GIT_DENIED_ARG_PREFIXES):
            return f"git option {a!r} refused (runs programs or reaches the network)"
    return None


def _toolchain_problem(
    exe: str, argv: Sequence[str], allow_shell: bool, allow_network: bool
) -> Optional[str]:
    table = {
        "npm": (NPM_SAFE_SUBCOMMANDS, NPM_EXEC_SUBCOMMANDS),
        "go": (GO_SAFE_SUBCOMMANDS, GO_EXEC_SUBCOMMANDS),
        "cargo": (CARGO_SAFE_SUBCOMMANDS, CARGO_EXEC_SUBCOMMANDS),
    }
    safe, execs = table[exe]
    sub = next((a.lower() for a in argv[1:] if not a.startswith("-")), None)
    if sub is None:
        sub = next((a for a in argv[1:] if a in safe), None)
        if sub is None:
            return None
    if exe == "npm" and any(a.startswith("--script-shell") for a in argv[1:]):
        return "npm --script-shell refused (picks the shell that runs scripts)"
    if exe == "go" and any(a.split("=", 1)[0] in {"-exec", "-toolexec"} for a in argv[1:]):
        return "go -exec/-toolexec refused (runs a program)"
    if exe == "cargo" and any(a == "--config" or a.startswith("--config=") for a in argv[1:]):
        return "cargo --config refused (can set a program to run)"
    if sub in execs and not allow_shell:
        return f"{exe} {sub} refused (runs arbitrary code, allow_shell=False)"
    if sub not in safe and sub not in execs and not allow_network:
        return f"{exe} {sub} refused (may reach the network, allow_network=False)"
    return None


def _tool_rule_problem(
    exe: str, argv: Sequence[str], allow_shell: bool, allow_network: bool
) -> Optional[str]:
    """Close the well-known code-execution and network gadgets of allowed binaries."""
    if exe == "git":
        return _git_problem(argv, allow_network)
    if exe == "find":
        bad = [a for a in argv[1:] if a in FIND_DENIED_FLAGS]
        if bad:
            return f"find {bad[0]} refused (runs programs or writes/deletes files)"
    elif exe == "sed":
        return _sed_problem(argv)
    elif exe in {"rg", "grep"}:
        for a in argv[1:]:
            if a == "--pre" or a.startswith(("--pre=", "--hostname-bin")):
                return f"{exe} {a.split('=')[0]} refused (runs a program)"
    elif exe == "sort":
        if any(a.startswith("--compress-program") for a in argv[1:]):
            return "sort --compress-program refused (runs a program)"
    elif exe == "jq":
        if any(re.search(r"(?i)\benv\b|\$ENV|input_filename", a) for a in argv[1:]):
            return "jq reading the environment is refused (secret access)"
    elif exe in {"npm", "go", "cargo"}:
        return _toolchain_problem(exe, argv, allow_shell, allow_network)
    return None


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
        """Every argument that could name a file, including ``--flag=value`` and ``-ovalue``."""
        out: List[str] = []
        root = self.workspace_root
        for arg in argv[1:]:
            if _looks_like_flag(arg):
                _, sep, value = arg.partition("=")
                if sep and value and _PATHLIKE_FLAG_VALUE.match(value):
                    if self._is_path_like(value) or _is_bare_symlink(value, root):
                        out.append(value)
                elif (
                    not sep
                    and not arg.startswith("--")
                    and len(arg) > 2
                    and arg[1].isalpha()
                ):
                    attached = arg[2:]
                    if _PATHLIKE_FLAG_VALUE.match(attached) and self._is_path_like(attached):
                        out.append(attached)
                continue
            if self._is_path_like(arg) or _is_bare_symlink(arg, root):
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

        problem = _tool_rule_problem(exe, argv, token.allow_shell, token.allow_network)
        if problem:
            return False, problem
        if exe == "git":
            idx = 1
            while idx < len(argv) and argv[idx] in GIT_SAFE_LEADING_OPTIONS:
                idx += 1
            if idx < len(argv) and argv[idx].lower() in self.policy.denied_git_subcommands:
                return False, f"git subcommand denied: 'git {argv[idx].lower()}'"

        # Path containment + capability grants. A lexical check rejects obvious
        # escapes without touching the disk; only survivors pay for realpath.
        path_args = self._path_arguments(argv)
        if exe == "sed":
            sed_script_texts = set(_sed_scripts(argv)[0])  # vetted above; not paths
            path_args = [p for p in path_args if p not in sed_script_texts]
        for arg in path_args:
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
