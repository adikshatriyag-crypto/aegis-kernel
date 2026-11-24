---
name: aegis-kernel-guard
description: Deterministic, fail-closed command admission control for AI agents. Parses every tool command into argv, refuses shell syntax, blocks path traversal and symlink escapes outside the workspace, and enforces capability grants before a process is spawned. Zero model calls, tens of microseconds per check.
version: 1.2.1
author: Aditya Verma (AegisKernel)
tags: [security, guardrails, prompt-injection, sandboxing, claude-code, cursor, mcp]
---

# AegisKernel Agent Security Harness

AegisKernel is a deterministic admission filter for agent tool calls. Instead of asking a second LLM "is this command safe?" (800ms+, probabilistic, token cost), it parses the command into an argv list, checks it against an explicit policy, and only then spawns the process — never through a shell.

## When to Use This Skill

Activate it whenever the agent:

1. Executes shell commands, CLI scripts, or build/test tooling.
2. Reads or writes files based on untrusted data (scraped pages, uploads, emails, PDFs).
3. Runs tools in multi-agent swarms or spawns background workers.
4. Touches credentials, `.env` files, or production connections.

## What It Actually Enforces

- **No shell, ever.** Commands are split with `shlex` and executed as argv with `shell=False`. Shell metacharacters (`|`, `;`, `&&`, `>`, `<`, backticks, `$(`, `${`) are refused instead of interpreted, so there is no quoting or encoding layer to smuggle a payload through.
- **Workspace containment with symlinks resolved.** Obvious escapes (`../../`, absolute paths) are rejected lexically; survivors are re-checked after `realpath`, so a symlink pointing outside the root does not work either.
- **Deny-by-default binary allowlist.** Interpreters (`bash`, `sh`, `python -c`, `node -e`), network tools (`curl`, `wget`, `nc`, `ssh`), privilege tools (`sudo`, `pkexec`) and system-destructive tools (`mkfs`, `dd`, `crontab`, `pkill`) are denied unless the token opts in.
- **Capability tokens that are actually read.** `allow_read` / `allow_write` restrict which directories this call may touch; a write binary outside the granted root is denied.
- **Secret hygiene.** Sensitive names (`.env*`, `id_rsa`, `*.pem`, `.ssh`, `.aws`) are refused, and child processes do not inherit env vars matching `*KEY*`, `*TOKEN*`, `*SECRET*`, `*PASSWORD*`.

## What It Does NOT Do

Read this before quoting it to a customer:

- It is **not a kernel sandbox**. It runs in-process, above `execve`. A process that already has full interpreter access can escape an in-process check (`ctypes`, raw syscalls, a compiled helper, a race between check and exec).
- It does **not** stop data exfiltration through file writes inside the workspace, or through a binary the policy allows.
- It is a **pre-filter**: cheap, deterministic, and honest about its layer. For untrusted code, run the child inside a container, `nsjail`, or gVisor and keep this as the first gate.

## Install

Zero runtime dependencies (Python 3.10+ standard library only). Copy the two files into your project:

```
scripts/aegis_core.py     # the kernel + strict/coding/research/devops presets
scripts/aegis_adapters.py # @guard.protect + LangChain / CrewAI / smolagents / MCP
scripts/guard_tool.py     # optional CLI wrapper
examples/adapter_demo.py  # runnable, self-checking example
containment/              # second layer: Dockerfile, nsjail.cfg, argv builder
```

The second layer is optional and separate: `containment/run_in_container.py`
builds the `docker run` / `nsjail` argv (no network, read-only rootfs, caps
dropped) so the guarded command also runs inside a real boundary. It has not
been executed end-to-end here — see `containment/README.md`.

Do **not** `pip install aegis-kernel`: that name on PyPI belongs to an unrelated project. Import the local module instead:

```python
from aegis_core import SecurityKernel, CapabilityToken, SecurityPolicy
```

## Pattern 1: Protecting a Python tool function

```python
from aegis_core import SecurityKernel, CapabilityToken

kernel = SecurityKernel(workspace_root=".")

token = CapabilityToken(
    allow_read=("./src", "./docs"),
    allow_write=("./build",),
    allow_shell=False,      # no subshells or inline interpreters
    allow_network=False,    # no curl/wget/nc
)

def run_agent_tool(tool_command: str):
    is_safe, reason = kernel.verify_command(tool_command, token=token)
    if not is_safe:
        raise PermissionError(f"[AegisKernel BLOCKED] {reason}")
    return kernel.execute_safe(tool_command, token=token, timeout=30)
```

## Pattern 2: Framework tools (`@guard.protect`)

```python
import asyncio

from aegis_core import SecurityKernel, CapabilityToken
from aegis_adapters import ToolGuard, ToolBlocked

kernel = SecurityKernel(workspace_root=".")
guard = ToolGuard(
    kernel=kernel,
    token=CapabilityToken(allow_read=("./src",), allow_write=("./build",)),
    on_block=lambda tool, reason: print(f"blocked: {tool} -> {reason}"),
)

@guard.protect                      # command= / cmd= params are admitted first
async def run_command(command: str) -> str:
    """Run a workspace command."""
    return (await asyncio.to_thread(kernel.execute_safe, command, guard.token)).stdout

@guard.protect(writes=True)         # path= params checked as writes, not reads
async def write_artifact(path: str, content: str = "") -> str:
    """Write a build artifact."""
    ...
```

A call that violates policy raises `ToolBlocked` (a `PermissionError`) and your
function body never runs. Adapters for other frameworks preserve the signature
and docstring so their schema generation still works:

```python
from aegis_adapters import (to_crewai_tool, to_fastmcp_tool,
                            to_langchain_tool, to_smolagents_tool)

to_langchain_tool(run_command, guard)      # langchain_core StructuredTool
to_crewai_tool(run_command, guard)         # crewai Tool
to_smolagents_tool(run_command, guard)     # smolagents tool
to_fastmcp_tool(run_command, guard, mcp)   # mcp.server.fastmcp server
```

Scope, stated plainly: these adapters check the **arguments** the framework
passes to your function. A tool that builds its command internally from opaque
state is not covered — guard the command string it would run.

Two things the wrappers preserve on purpose: the signature, so the framework can
build a schema, and the docstring, because some frameworks read it. **smolagents
requires a documented argument** — a tool whose docstring has no `Args:` section
fails at registration (`DocstringParsingException`), guard or no guard. Write:

```python
async def run_command(command: str) -> str:
    """Run a workspace command.

    Args:
        command: The command line to run.
    """
```

Coverage today: `@guard.protect` and the MCP path are exercised by the suite, and
the LangChain / smolagents wrappers are exercised against the real installed
packages when they import (`real packages: ...` on the `Framework wrappers
(installed)` line). CrewAI needs `pywin32` on Windows and is not installed here,
so its wrapper runs against a stand-in module only — treat it as an untested
integration point, not proof of compatibility.

Run the example:

```bash
python examples/adapter_demo.py    # 8/8 verdicts, exit 0
```

## Pattern 3: Guarding shell tool calls

```bash
python scripts/guard_tool.py --root . --cmd "git status"
python scripts/guard_tool.py --root . --check --cmd "cat ../../.env"     # verdict only
python scripts/guard_tool.py --root . --allow-write ./build --cmd "rm ./build/out.txt"
```

Exit codes: `0` executed, `1` blocked, otherwise the child's own exit code.

## Verification

The suite attacks the guard instead of agreeing with it — traversal, split flags (`rm -r -f`), command substitution, inline interpreter payloads, base64 pipes, reverse shells, forced git operations, capability-token escapes — and it prints the measured per-call latency:

```bash
python scripts/verify_sandbox.py
```

It exits `0` only when every case matches its expected verdict, and the summary
keeps three counts apart — passed, skipped, failed — so a check that never ran is
not reported as a pass. Current result on the author's machine (Windows 11,
CPython 3.12): **53 passed, 1 skipped, 0 failed (of 54)**. The skip is the symlink
escape case, which needs Developer Mode or admin to create the link.

## Latency

Measured on this machine by `verify_sandbox.py`, not estimated and quoted as a
range across runs: **0.7–0.9 µs** for commands rejected at the syntax stage,
**17–45 µs** for commands that resolve paths (`realpath` dominates, and it is
slower on Windows than on Linux). See `references/BENCHMARKS.md` for the method
and the caveats — single-run microsecond figures vary about 2x, so quote ranges.

## Enterprise & Agency Hardening

- **Single Agent Hardening & Certified Penetration Audit Pass ($499):** attack simulation report plus custom capability rules.
- **Agency Fleet Pass ($1,499):** multi-agent fleet containment and deployment license.

Contact & Source:
- GitHub: https://github.com/adikshatriyag-crypto/aegis-kernel
- Sandbox demo: https://adikshatriyag-crypto.github.io/aegis-kernel/
- Founder: Aditya Verma (`adikshatriyag@gmail.com`)
