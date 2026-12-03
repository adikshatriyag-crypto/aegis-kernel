# Threat model: what AegisKernel covers, and what it does not

Everything below is something the code does today and the tests check. Where a limit is known, it is listed
as a limit instead of being hidden.

## 1. What it is

A deterministic check on the **arguments of an agent's tool call**, run in-process **before the tool body runs**.
No LLM is involved: the same input gives the same verdict.

- A command string is parsed with `shlex` into argv and **never executed** by the guard.
- Paths are resolved with `realpath` and compared with the workspace root.
- A policy decides which binaries, capabilities and paths are allowed.

It sits **above `execve`**. It is not a syscall hook, not a sandbox, and not a container.

## 2. Who is trusted, who is not

| Trusted | Untrusted |
|---|---|
| Your tool code and the Python process it runs in | The model's output (it can be steered by a web page, an email, a PDF, an MCP tool description) |
| The policy you configure | The arguments the model passes to a tool |

The goal is narrow: when untrusted text steers the model into a harmful tool call, the call is refused before
the tool body runs.

## 3. What it refuses today

| Class | Examples |
|---|---|
| Path traversal and secrets | `cat ../../.env`, `cat ~/.ssh/id_rsa`, `/etc/passwd`, sensitive names (`.env*`, `id_rsa`, `*.pem`, `.aws`, `.ssh`) |
| Symlink escapes | a link inside the workspace that points outside it, including a bare name like `cat link` |
| Shell syntax | `\|`, `;`, `&`, `>`, `<`, backticks, `$(`, `${`, newlines, NUL (refused, never interpreted) |
| Shells and inline interpreters | `bash -c`, `sh x.sh`, `python -c`, `node -e`, `python x.py` |
| Network and privilege tools | `curl`, `wget`, `nc`, `ssh`, `sudo`, destructive system binaries, `env` / `printenv` |
| Destructive deletes | `rm -rf`, `rm -r -f`, `--no-preserve-root` |
| Git | `reset`, `clean`, `config`, forced push, `-c` / `-C` / `--git-dir`, and network subcommands (`clone`, `fetch`, `pull`, `push`) |
| Known gadgets in allowed tools | `find -exec/-execdir/-ok/-delete`, `sed` `e`/`w`/`r` commands and `s///e`, `rg --pre`, `sort --compress-program`, `jq` reading the environment, `npm exec`, `go run`, `go generate`, `cargo run`, `-exec`/`--config`-style options, `npx` (not on the default list) |

The tests for these are in `test_core.py`, `test_guard_hardening.py` and `test_shell_breakout.py`. The breakout
test uses a fixed set of payloads: it is a regression check, not proof of immunity.

## 4. What it does NOT cover

1. **Only calls routed through the wrapped tool are seen.** A tool that builds its own shell string, spawns a
   process elsewhere, or a native library, is out of scope.
2. **No containment.** If code is already running (yours, or code the agent got you to run), AegisKernel cannot
   stop it. Use a container, VM, gVisor or seccomp for that. AegisKernel is meant to sit in front of one.
3. **Write-then-run across calls.** Each call is checked on its own and there is no memory between calls.
   Test runners and build tools (`pytest`, `python -m unittest`, `npm test`/`npm run`, `make`, `go test`,
   `cargo build`/`test`) execute files in the workspace (`conftest.py`, `package.json` scripts, a `Makefile`,
   `build.rs`), and `git commit` can run hooks. An agent that can write a file and also run one of these can run
   its own code in two steps. For untrusted agents, narrow the list, for example
   `SecurityPolicy(allowed_capabilities={Capability.SHELL_EXEC}, allowed_binaries=["ls", "cat", "grep"])`.
4. **The allowlist is a convenience, not a proof.** The known option-level gadgets of the allowed binaries are
   closed (section 3), but I cannot prove there are no others. That is why a short `allowed_binaries` list is the
   safe setting for an untrusted agent. Please report any you find (see `SECURITY.md`).
5. **Check-then-use race.** The path is resolved when the call is checked. A second process that swaps a symlink
   between the check and the tool's own open can defeat that check.
6. **Filesystem tricks that are only lightly tested.** Hard links to a secret, bind mounts, and Windows-specific
   path forms (8.3 short names, alternate data streams, case-insensitivity) are not specifically covered.
7. **Generic payload checks are pattern matching.** For non-command, non-path arguments the guard matches
   keywords and a small SQL pattern (`DROP` / `TRUNCATE`). It does not parse SQL, so other destructive
   statements are not caught, and the keyword list can produce false positives.
8. **Taint tracking is best-effort.** By default every argument is treated as untrusted, so the strict checks always
   run and taint rarely matters. In the opt-in taint mode, taint is carried through `+`, slicing, `*`, `lower`,
   `upper`, `strip`, `replace` and `split`. f-strings, `str.format` and `str.join` drop it.
9. **The audit log is tamper-evident, not tamper-proof.** Records are HMAC-SHA256 signed and chained, so editing,
   deleting or reordering records in the middle is detected by `verify()`. Whoever holds the key can forge a log,
   dropping the newest records is only detectable if the head signature is stored elsewhere, and without
   `AEGIS_AUDIT_KEY` the key is ephemeral.
10. **Python only, and most framework adapters are experimental.** Testing the LangChain adapter against
    LangChain-shaped stand-in tools found that a command passed as a keyword argument to a generic
    `_run(self, *args, **kwargs)` was not checked at all. That is fixed and covered by tests in
    `test_guard_hardening.py`. The LangChain tool wrappers (`secure_tools`, `wrap_langchain_tool`, the callback
    handler) are now checked against the real `langchain-core` by `real_langchain_check.py`, run by
    `.github/workflows/langchain-real.yml` (sync and async tools; first run with langchain-core 1.7.7 on Python 3.10
    and the then-latest release on Python 3.13 and Windows). That check does not cover a full agent where a model
    picks the tools, LangGraph, or `protect_agent`. CrewAI, smolagents and MCP remain experimental, and the CrewAI
    numbers in the README come from stand-in tools.
11. **Numbers are host-dependent.** The latency range is measured on specific machines (see
    `aegis-security-skill/references/BENCHMARKS.md`). A check that resolves a path pays for one `realpath`.
12. **Only strings, lists, tuples and dicts are inspected.** Nested dicts and lists of dicts are expanded to
    four levels and checked by key name (`command`, `path`, ...), and framework-injected `config`,
    `run_manager` and `callbacks` dicts are skipped. Other argument types (custom objects, pydantic models,
    bytes) and anything nested deeper are not inspected.

## 5. A sensible way to deploy it

1. Keep secrets out of the agent's workspace and out of its process environment.
2. Give the agent the smallest set of tools, and a short `allowed_binaries` list.
3. Run the agent's tools inside a container or VM with the network off and a read-only root, and use
   AegisKernel in front of it so obvious bad calls never get that far.
4. Log refusals (`AuditLogger`) and look at them. A false positive in a working agent is as useful to know
   about as a miss.

## 6. Found a way past it?

Please report it privately, see [`SECURITY.md`](../SECURITY.md).
