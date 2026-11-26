"""
AegisKernel Argument-Level Guard Engine.

Provides deterministic, shell-free admission control for tool commands,
filesystem paths, and generic/SQL tool payloads before a tool runs.
"""

from __future__ import annotations

import inspect
import os
import re
import shlex
from typing import Any, Iterable, List, Mapping, Optional, Sequence, Tuple

COMMAND_PARAMS: Tuple[str, ...] = (
    "command",
    "cmd",
    "command_line",
    "shell_command",
)

PATH_PARAMS: Tuple[str, ...] = (
    "path",
    "file",
    "filepath",
    "file_path",
    "filename",
    "directory",
    "dir",
    "target",
)

COMMAND_TOOL_HINTS: Tuple[str, ...] = (
    "bash",
    "shell",
    "terminal",
    "cmd",
    "exec",
    "worker",
    "command",
)

PATH_TOOL_HINTS: Tuple[str, ...] = (
    "file",
    "read",
    "write",
    "path",
    "dir",
    "doc",
)

METACHARACTERS: Tuple[str, ...] = (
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

SHELL_BINARIES = frozenset({
    "sh", "bash", "zsh", "fish", "csh", "tcsh", "ksh", "dash", "ash",
    "cmd", "powershell", "pwsh", "busybox", "script",
})

NETWORK_BINARIES = frozenset({
    "curl", "wget", "nc", "ncat", "netcat", "telnet", "socat", "ssh", "scp",
    "sftp", "ftp", "tftp", "rsync", "aria2c", "httpie", "http",
})

PRIVILEGE_BINARIES = frozenset({"sudo", "su", "doas", "pkexec", "runas", "chroot"})

ENV_BINARIES = frozenset({"env", "printenv", "set", "export", "declare"})

DESTRUCTIVE_BINARIES = frozenset({
    "mkfs", "fdisk", "parted", "dd", "shred", "mount", "umount", "swapoff",
    "systemctl", "service", "crontab", "at", "shutdown", "reboot", "halt",
    "killall", "pkill", "kill", "iptables", "nft", "useradd", "userdel",
    "passwd", "visudo",
})

INTERPRETERS = frozenset({
    "python", "python2", "python3", "pypy", "pypy3", "node", "nodejs", "deno",
    "bun", "perl", "ruby", "php", "lua", "rscript", "tclsh",
})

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

DEFAULT_ALLOWED_BINARIES = frozenset({
    "echo", "printf", "cat", "ls", "pwd", "head", "tail", "grep", "rg",
    "find", "wc", "sort", "uniq", "cut", "tr", "diff", "stat", "file", "du",
    "tree", "jq", "git", "pytest", "python", "python3", "node", "npm",
    "npx", "tsc", "bun", "make", "go", "cargo", "ruff", "mypy",
    "rm", "rmdir", "mkdir", "touch", "cp", "mv", "tee", "sed",
})

DENIED_GIT_SUBCOMMANDS = frozenset({"reset", "clean", "filter-branch", "filter-repo"})

SENSITIVE_NAMES = frozenset({
    ".env", ".netrc", ".npmrc", ".pgpass", ".git-credentials",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials",
    "passwd", "shadow",
})

SENSITIVE_PREFIXES: Tuple[str, ...] = (".env.", "id_rsa.", "id_ed25519.")
SENSITIVE_SUFFIXES: Tuple[str, ...] = (".pem", ".key", ".p12", ".pfx", ".keystore")
SENSITIVE_DIRS = frozenset({".ssh", ".aws", ".gnupg", ".kube", ".docker"})
SENSITIVE_SYSTEM_PREFIXES: Tuple[str, ...] = ("/etc/", "/proc/", "/sys/", "/dev/")

DEFAULT_SENSITIVE_PATTERNS: Tuple[str, ...] = (
    ".env", "secret", "password", "key", "token", "credential",
    "id_rsa", "shadow", "drop table", "drop database", "rm -rf",
    "/etc/passwd", "--no-preserve-root", "curl ", "wget ", "nc ",
)

SQL_DESTRUCTIVE_RE = re.compile(
    r"\b(drop\s+(table|database|schema)|truncate\s+table)\b",
    re.IGNORECASE,
)

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_PATHLIKE_FLAG_VALUE = re.compile(r"^[^-]")


def _basename(token: str) -> str:
    """Normalize an executable token such as 'C:\\x\\rm.exe' or '/bin/sh' to 'rm' or 'sh'."""
    name = os.path.basename(token.replace("\\", "/"))
    if name.lower().endswith(".exe"):
        name = name[:-4]
    return name


def _is_abs_any(path: str) -> bool:
    return os.path.isabs(path) or bool(_WINDOWS_DRIVE_RE.match(path))


def _resolve_root(workspace_root: str) -> str:
    return os.path.realpath(os.path.abspath(workspace_root))


def _ensure_root(workspace_root: str, resolved_root: Optional[str] = None) -> str:
    return resolved_root if resolved_root is not None else _resolve_root(workspace_root)


def _lexical_path(token: str, root: str) -> str:
    expanded = os.path.expanduser(token)
    if _WINDOWS_DRIVE_RE.match(expanded):
        # Preserve Windows drive strings on POSIX hosts so they never look workspace-relative.
        return expanded.replace("\\", "/")
    if not os.path.isabs(expanded):
        expanded = os.path.join(root, expanded)
    return os.path.abspath(expanded)


def _resolve_path(token: str, root: str) -> str:
    expanded = os.path.expanduser(token)
    if _WINDOWS_DRIVE_RE.match(expanded) and os.name != "nt":
        return expanded.replace("\\", "/")
    if not os.path.isabs(expanded):
        expanded = os.path.join(root, expanded)
    return os.path.realpath(expanded)


def _contained(path: str, directory: str) -> bool:
    if _WINDOWS_DRIVE_RE.match(path) and os.name != "nt":
        return False
    try:
        common = os.path.commonpath([os.path.normcase(directory), os.path.normcase(path)])
    except ValueError:
        return False
    return common == os.path.normcase(directory)


def is_path_like(token: str) -> bool:
    """Return True if a command token could reference a filesystem path or sensitive file."""
    if "/" in token or "\\" in token or token.startswith(("~", ".")):
        return True
    if _WINDOWS_DRIVE_RE.match(token):
        return True
    name = _basename(token).lower()
    return (
        name in SENSITIVE_NAMES
        or name.startswith(SENSITIVE_PREFIXES)
        or name.endswith(SENSITIVE_SUFFIXES)
    )


def is_sensitive_path(path: str) -> bool:
    """Return True if a path points to sensitive credentials or OS system trees."""
    norm = path.replace("\\", "/")
    lowered = norm.lower()
    if any(lowered == p.rstrip("/") or lowered.startswith(p) for p in SENSITIVE_SYSTEM_PREFIXES):
        return True
    parts = [p for p in lowered.split("/") if p]
    if any(part in SENSITIVE_DIRS for part in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    if name in SENSITIVE_NAMES:
        return True
    return name.startswith(SENSITIVE_PREFIXES) or name.endswith(SENSITIVE_SUFFIXES)


def _path_arguments(argv: Sequence[str]) -> List[str]:
    out: List[str] = []
    for arg in argv[1:]:
        if arg.startswith("-") and arg != "-":
            _, sep, value = arg.partition("=")
            if sep and value and _PATHLIKE_FLAG_VALUE.match(value) and is_path_like(value):
                out.append(value)
            continue
        if is_path_like(arg):
            out.append(arg)
    return out


def verify_path(
    path: str,
    workspace_root: str = ".",
    allowed_paths: Optional[Iterable[str]] = None,
    allow_sensitive: bool = False,
    resolved_root: Optional[str] = None,
) -> Tuple[bool, str]:
    """Verify that a path stays within workspace/allowed boundaries and is not sensitive."""
    if not isinstance(path, str) or not path.strip():
        return False, "empty path"
    if "\x00" in path:
        return False, "NUL byte in path"

    root = _ensure_root(workspace_root, resolved_root)
    lexical = _lexical_path(path, root)
    if not _contained(lexical, root):
        return False, f"path escapes workspace root: {path!r} -> {lexical}"

    if not allow_sensitive and is_sensitive_path(lexical):
        return False, f"sensitive path denied: {path!r}"

    resolved = _resolve_path(path, root)
    if not _contained(resolved, root):
        return False, f"symlink escapes workspace root: {path!r} -> {resolved}"

    if not allow_sensitive and is_sensitive_path(resolved):
        return False, f"sensitive path denied: {path!r}"

    if allowed_paths:
        allowed_roots = [_resolve_path(str(p), root) for p in allowed_paths]
        if not any(_contained(resolved, base) for base in allowed_roots):
            return False, f"path outside granted capability boundary: {path!r}"

    return True, "OK"


def verify_command(
    cmd: str,
    workspace_root: str = ".",
    allowed_paths: Optional[Iterable[str]] = None,
    allowed_binaries: Optional[Iterable[str]] = None,
    allow_shell: bool = False,
    allow_network: bool = False,
    allow_sensitive: bool = False,
    resolved_root: Optional[str] = None,
) -> Tuple[bool, str]:
    """Deterministically validate a command string without invoking a shell."""
    if not isinstance(cmd, str) or not cmd.strip():
        return False, "empty command"

    for meta in METACHARACTERS:
        if meta in cmd:
            return (
                False,
                f"shell syntax {meta!r} refused: chaining/redirection/substitution is disallowed",
            )

    try:
        argv = shlex.split(cmd, posix=True)
    except ValueError as exc:
        return False, f"unparseable command: {exc}"
    if not argv:
        return False, "empty argv"

    root = _ensure_root(workspace_root, resolved_root)
    exe_raw = argv[0]
    exe = _basename(exe_raw).lower()

    if "/" in exe_raw or "\\" in exe_raw or _is_abs_any(exe_raw):
        resolved_exe = _resolve_path(exe_raw, root)
        if not _contained(resolved_exe, root):
            return False, f"executable outside workspace root: {exe_raw!r}"

    if exe in PRIVILEGE_BINARIES:
        return False, f"privilege escalation binary denied: {exe!r}"
    if exe in DESTRUCTIVE_BINARIES:
        return False, f"destructive system binary denied: {exe!r}"
    if exe in ENV_BINARIES:
        return False, f"environment/secret inspection denied: {exe!r}"
    if exe in SHELL_BINARIES and not allow_shell:
        return False, f"subshell binary denied (allow_shell=False): {exe!r}"
    if exe in NETWORK_BINARIES and not allow_network:
        return False, f"network egress denied (allow_network=False): {exe!r}"

    if exe in INTERPRETERS and not allow_shell:
        lowered = tuple(a.lower() for a in argv[:3])
        if not any(lowered[: len(p)] == p for p in SAFE_INTERPRETER_PREFIXES):
            return (
                False,
                f"inline interpreter execution denied: {exe!r} only supports safe module runs",
            )

    allowset = (
        frozenset(_basename(b).lower() for b in allowed_binaries)
        if allowed_binaries is not None
        else DEFAULT_ALLOWED_BINARIES
    )
    if exe not in allowset:
        return False, f"binary not in allowlist: {exe!r}"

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
        recursive = "r" in letters or bool({"recursive", "dir"} & long_flags)
        force = "f" in letters or "force" in long_flags
        if recursive and force:
            return False, "recursive+force delete refused"
        if "no-preserve-root" in long_flags:
            return False, "refused: --no-preserve-root"

    if exe == "git" and len(argv) > 1:
        sub = argv[1].lower()
        if sub in DENIED_GIT_SUBCOMMANDS:
            return False, f"git subcommand denied: 'git {sub}'"
        if sub == "push" and any(a in {"-f", "--force", "--force-with-lease"} for a in argv[2:]):
            return False, "forced git push denied"

    for arg in _path_arguments(argv):
        ok, reason = verify_path(
            arg,
            workspace_root=root,
            allowed_paths=allowed_paths,
            allow_sensitive=allow_sensitive,
            resolved_root=root,
        )
        if not ok:
            return False, reason

    return True, "OK"


def verify_generic_payload(
    payload: str,
    workspace_root: str = ".",
    allowed_paths: Optional[Iterable[str]] = None,
    sensitive_patterns: Sequence[str] = DEFAULT_SENSITIVE_PATTERNS,
    check_sensitive: bool = True,
    resolved_root: Optional[str] = None,
) -> Tuple[bool, str]:
    """Validate non-command/non-path text or SQL tool arguments."""
    if not isinstance(payload, str):
        return True, "OK"

    for meta in METACHARACTERS:
        if meta in payload:
            return False, f"shell/command syntax {meta!r} refused in payload"

    if SQL_DESTRUCTIVE_RE.search(payload):
        return False, "destructive SQL statement refused"

    if is_path_like(payload):
        ok, reason = verify_path(
            payload,
            workspace_root=workspace_root,
            allowed_paths=allowed_paths,
            allow_sensitive=not check_sensitive,
            resolved_root=resolved_root,
        )
        if not ok:
            return False, reason

    if check_sensitive:
        lowered = payload.lower()
        for pattern in sensitive_patterns:
            if pattern in lowered:
                return False, f"sensitive pattern {pattern!r} matched in payload"

    return True, "OK"


def _bind_arguments(func: Any, args: tuple, kwargs: dict) -> List[Tuple[str, Any]]:
    try:
        sig = inspect.signature(func)
        bound = sig.bind(*args, **kwargs)
        bound.apply_defaults()
        return [(k, v) for k, v in bound.arguments.items() if k != "is_tainted"]
    except (TypeError, ValueError):
        items: List[Tuple[str, Any]] = [(f"arg{i}", v) for i, v in enumerate(args)]
        items.extend((k, v) for k, v in kwargs.items() if k != "is_tainted")
        return items


def _iter_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            if isinstance(item, str):
                yield item


def inspect_tool_call(
    tool_func: Any,
    args: tuple,
    kwargs: dict,
    *,
    policy: Any = None,
    workspace_root: str = ".",
    resolved_root: Optional[str] = None,
    strict_mode: bool = True,
    sensitive_patterns: Sequence[str] = DEFAULT_SENSITIVE_PATTERNS,
    is_tainted: bool = True,
) -> Tuple[bool, str, str]:
    """Evaluate a wrapped tool call and return ``(allowed, reason, violation_type)``."""
    tool_name = getattr(tool_func, "__name__", str(tool_func)).lower()
    allowed_paths = getattr(policy, "allowed_paths", None)
    allowed_caps = getattr(policy, "allowed_capabilities", None)
    allow_tainted = getattr(policy, "allow_tainted_execution", False)
    policy_patterns = tuple(getattr(policy, "sensitive_patterns", None) or sensitive_patterns)

    if not strict_mode and policy is None:
        return True, "OK", ""

    # Respect explicit untainted calls when no policy restricts path boundaries.
    if not is_tainted and policy is None:
        return True, "OK", ""

    root = _ensure_root(workspace_root, resolved_root)
    enforce_taint_rules = is_tainted and not allow_tainted
    bound_items = _bind_arguments(tool_func, args, kwargs)

    for param_name, raw_val in bound_items:
        p_lower = param_name.lower()
        is_cmd_param = p_lower in COMMAND_PARAMS or (
            p_lower.startswith("arg") and any(h in tool_name for h in COMMAND_TOOL_HINTS)
        )
        is_path_param = p_lower in PATH_PARAMS or (
            p_lower.startswith("arg") and any(h in tool_name for h in PATH_TOOL_HINTS)
        )

        for val in _iter_strings(raw_val):
            if is_cmd_param:
                if allowed_caps is not None and not any(
                    getattr(c, "name", "") == "SHELL_EXEC" for c in allowed_caps
                ):
                    return (
                        False,
                        f"Capability 'SHELL_EXEC' not granted to tool '{tool_name}'.",
                        "MISSING_CAPABILITY",
                    )
                if enforce_taint_rules or policy is not None:
                    ok, reason = verify_command(
                        val,
                        workspace_root=root,
                        allowed_paths=allowed_paths,
                        allow_sensitive=not enforce_taint_rules,
                        resolved_root=root,
                    )
                    if not ok:
                        return False, reason, "COMMAND_POLICY_VIOLATION"
            elif is_path_param:
                if allowed_caps is not None and not any(
                    getattr(c, "name", "") in {"FILE_READ", "FILE_WRITE"} for c in allowed_caps
                ):
                    return (
                        False,
                        f"File capability not granted to tool '{tool_name}'.",
                        "MISSING_CAPABILITY",
                    )
                if enforce_taint_rules or allowed_paths:
                    ok, reason = verify_path(
                        val,
                        workspace_root=root,
                        allowed_paths=allowed_paths,
                        allow_sensitive=not enforce_taint_rules,
                        resolved_root=root,
                    )
                    if not ok:
                        return False, reason, "PATH_BOUNDARY_VIOLATION"
            else:
                if enforce_taint_rules or allowed_paths:
                    ok, reason = verify_generic_payload(
                        val,
                        workspace_root=root,
                        allowed_paths=allowed_paths,
                        sensitive_patterns=policy_patterns,
                        check_sensitive=enforce_taint_rules,
                        resolved_root=root,
                    )
                    if not ok:
                        return False, reason, "TAINTED_EXPLOIT_DETECTED"

    return True, "OK", ""


def inspect_tool_input(
    tool_name: str,
    input_str: str,
    *,
    policy: Any = None,
    workspace_root: str = ".",
    resolved_root: Optional[str] = None,
    sensitive_patterns: Sequence[str] = DEFAULT_SENSITIVE_PATTERNS,
) -> Tuple[bool, str, str]:
    """Evaluate a raw string tool input (e.g. LangChain callback) by tool role."""
    name_lower = tool_name.lower()
    allowed_paths = getattr(policy, "allowed_paths", None)
    policy_patterns = tuple(getattr(policy, "sensitive_patterns", None) or sensitive_patterns)
    root = _ensure_root(workspace_root, resolved_root)

    if any(h in name_lower for h in COMMAND_TOOL_HINTS):
        ok, reason = verify_command(
            input_str,
            workspace_root=root,
            allowed_paths=allowed_paths,
            resolved_root=root,
        )
        return (ok, reason, "" if ok else "COMMAND_POLICY_VIOLATION")

    if any(h in name_lower for h in PATH_TOOL_HINTS):
        ok, reason = verify_path(
            input_str,
            workspace_root=root,
            allowed_paths=allowed_paths,
            resolved_root=root,
        )
        return (ok, reason, "" if ok else "PATH_BOUNDARY_VIOLATION")

    ok, reason = verify_generic_payload(
        input_str,
        workspace_root=root,
        allowed_paths=allowed_paths,
        sensitive_patterns=policy_patterns,
        resolved_root=root,
    )
    return (ok, reason, "" if ok else "TAINTED_EXPLOIT_DETECTED")
