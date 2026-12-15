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
from collections.abc import Mapping
from typing import Any, Iterable, List, Optional, Sequence, Tuple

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
    "tsc", "bun", "make", "go", "cargo", "ruff", "mypy",
    "rm", "rmdir", "mkdir", "touch", "cp", "mv", "tee", "sed",
})

DENIED_GIT_SUBCOMMANDS = frozenset({"reset", "clean", "filter-branch", "filter-repo"})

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


def _is_bare_symlink(token: str, root: Optional[str]) -> bool:
    """A bare name (no slash) is still dangerous when it is a symlink inside the workspace."""
    if root is None or not token or token.startswith("-"):
        return False
    try:
        return os.path.islink(os.path.join(root, token))
    except (OSError, ValueError):
        return False


def _path_arguments(argv: Sequence[str], root: Optional[str] = None) -> List[str]:
    out: List[str] = []
    for arg in argv[1:]:
        if arg.startswith("-") and arg != "-":
            _, sep, value = arg.partition("=")
            if sep and value and _PATHLIKE_FLAG_VALUE.match(value):
                if is_path_like(value) or _is_bare_symlink(value, root):
                    out.append(value)
            elif (
                not sep
                and not arg.startswith("--")
                and len(arg) > 2
                and arg[1].isalpha()
            ):
                # Attached short-option value, e.g. `sort -o../out` or `grep -f../.env`.
                attached = arg[2:]
                if _PATHLIKE_FLAG_VALUE.match(attached) and is_path_like(attached):
                    out.append(attached)
            continue
        if is_path_like(arg) or _is_bare_symlink(arg, root):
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

    problem = _tool_rule_problem(exe, argv, allow_shell, allow_network)
    if problem:
        return False, problem

    path_args = _path_arguments(argv, root)
    if exe == "sed":
        # A sed script such as /x/d or /a/,/b/p is not a path. It was vetted above.
        sed_script_texts = set(_sed_scripts(argv)[0])
        path_args = [a for a in path_args if a not in sed_script_texts]

    for arg in path_args:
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


# Parameters that frameworks inject into tool calls themselves (LangChain's RunnableConfig and
# callback manager). Their dict values are not chosen by the model and are not inspected.
FRAMEWORK_PARAMS = frozenset({"config", "run_manager", "callbacks"})
MAX_ARG_DEPTH = 4


def _expand_value(name: str, value: Any, depth: int = 0):
    """Yield ``(name, value)`` pairs, descending into dicts and lists that contain dicts/lists.

    Keys of a nested dict become parameter names, so ``{"command": "..."}`` is recognised as a
    command and ``{"path": "..."}`` as a path, exactly like top-level arguments.
    """
    if isinstance(value, Mapping):
        if depth >= MAX_ARG_DEPTH:
            return
        for key, inner in value.items():
            yield from _expand_value(str(key), inner, depth + 1)
    elif isinstance(value, (list, tuple, set, frozenset)) and any(
        isinstance(item, (Mapping, list, tuple, set, frozenset)) for item in value
    ):
        if depth >= MAX_ARG_DEPTH:
            return
        for item in value:
            yield from _expand_value(name, item, depth + 1)
    else:
        yield name, value


def _bind_arguments(func: Any, args: tuple, kwargs: dict) -> List[Tuple[str, Any]]:
    """Return ``(parameter_name, value)`` pairs for a call.

    ``**kwargs`` and ``*args`` are flattened: the keys of ``**kwargs`` become parameter names
    (so ``command=...`` is recognised as a command even when the function signature is
    ``def _run(self, *args, **kwargs)``, which is how LangChain tools are shaped), and the
    items of ``*args`` become ``arg0``, ``arg1``, ... Nested dicts and lists of dicts are
    expanded too (see ``_expand_value``).
    """
    raw: List[Tuple[str, Any]] = []
    try:
        sig = inspect.signature(func)
        bound = sig.bind(*args, **kwargs)
        bound.apply_defaults()
    except (TypeError, ValueError):
        raw = [(f"arg{i}", v) for i, v in enumerate(args)]
        raw.extend((k, v) for k, v in kwargs.items() if k != "is_tainted")
    else:
        for name, value in bound.arguments.items():
            if name == "is_tainted":
                continue
            kind = sig.parameters[name].kind
            if kind is inspect.Parameter.VAR_KEYWORD:
                raw.extend((k, v) for k, v in value.items() if k != "is_tainted")
            elif kind is inspect.Parameter.VAR_POSITIONAL:
                raw.extend((f"arg{i}", v) for i, v in enumerate(value))
            else:
                raw.append((name, value))

    items: List[Tuple[str, Any]] = []
    for name, value in raw:
        if name.lower() in FRAMEWORK_PARAMS and isinstance(value, Mapping):
            continue
        items.extend(_expand_value(name, value))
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
    tool_name: Optional[str] = None,
) -> Tuple[bool, str, str]:
    """Evaluate a wrapped tool call and return ``(allowed, reason, violation_type)``.

    ``tool_name`` overrides the function name used for the "is this a shell / file tool" hints,
    for example the LangChain tool's own ``name`` instead of the generic ``_run``.
    """
    tool_name = (tool_name or getattr(tool_func, "__name__", str(tool_func))).lower()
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
                        allowed_binaries=getattr(policy, "allowed_binaries", None),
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
            allowed_binaries=getattr(policy, "allowed_binaries", None),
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
