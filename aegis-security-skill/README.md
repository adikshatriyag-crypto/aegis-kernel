# AegisKernel Agent Security Harness

A deterministic admission filter for AI agent tool calls: parse the command into
an argv list, check it against an explicit policy, and only then spawn the
process — never through a shell. Zero model calls, microseconds per check.

This folder is the distributable skill. Everything is standard-library Python
(3.10+); nothing to install.

```bash
python scripts/verify_sandbox.py        # adversarial suite, exit 0 only when it all holds
python examples/adapter_demo.py         # 8-case tool-argument demo
python scripts/guard_tool.py --root . --check --cmd "cat ../../.env"
python containment/run_in_container.py --print-docker --cmd "git status"
```

- `SKILL.md` — what it enforces, what it does **not**, and the three usage patterns.
- `references/POLICIES.md` — research / coding / devops presets, with the tokens that pair with them.
- `references/BENCHMARKS.md` — measured latency, as ranges, plus the method.
- `containment/` — the second layer (container / nsjail) for untrusted code.

Honest scope in one line: this sits **above** `execve`. It is not a sandbox, and
it does not stop a process that already has interpreter access from escaping the
check. Pair it with real containment when the code is untrusted.

Not on PyPI. `pip install aegis-kernel` is an unrelated project — import the local
module instead.
