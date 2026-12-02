# 🛡️ Melaya + AegisKernel Integration Guide

> Deterministic tool capability containment for autonomous agents running on [Melaya](https://melaya.org).

---

## 🎯 Overview

Melaya enables builders to create production AI agents that automate complex workflows and call external tools (APIs, filesystem operations, code runners). 

**AegisKernel** provides the zero-overhead capability sandbox:
- Evaluates tool calls at the process boundary in **0.7–40 µs per call (measured)**.
- Eliminates secondary LLM check latency (zero extra API cost).
- Follows least-privilege ideas (capability-style allow rules on tool arguments).

---

## 🏗️ Architecture: How AegisKernel Secures Melaya Agents

```
┌─────────────────────────────────────────────────────────────┐
│                       Melaya Agent                          │
│          (Reasoning Engine & Tool Invocation)               │
└──────────────────────────────┬──────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────┐
│                 AegisKernel Interceptor                     │
│   Checks Capability Tokens & Scoped Path Boundaries         │
│   Latency Overhead: 0.7–40 µs | Zero LLM Tokens            │
└──────────────┬──────────────────────────────┬───────────────┘
               │ (Allowed)                    │ (Unauthorized)
               ▼                              ▼
      ┌────────────────┐             ┌─────────────────┐
      │   Safe Tool    │             │   IMMEDIATE     │
      │ Execution (OS) │             │  TERMINATION    │
      └────────────────┘             └─────────────────┘
```

---

## ⚡ 10-Line Integration Example

Here is how a Melaya agent tool is bound to explicit, least-privilege capability tokens:

```python
from aegis import AegisShield, SecurityPolicy, Capability
from aegis.core.taint import taint

# 1. Define explicit capability boundary for Melaya agent tools
shield = AegisShield(
    policy=SecurityPolicy(
        allowed_capabilities={Capability.FILE_WRITE},
        allowed_paths=["./workspace", "./output"]
    )
)

# 2. Wrap your Melaya tool handler
@shield.protect_tool(required_capability=Capability.FILE_WRITE)
def melaya_file_writer(path: str, content: str):
    with open(path, "w") as f:
        f.write(content)
    return f"Wrote {len(content)} bytes to {path}"

# 3. Test normal authorized tool execution
res = melaya_file_writer("./workspace/report.txt", "Task complete.")
print(f"[OK] {res}")

# 4. If prompt injection attempts path traversal or credential theft:
try:
    # Adversary attempts to overwrite ~/.ssh/id_rsa or escape sandbox
    melaya_file_writer(taint("~/.ssh/id_rsa"), "injected_key")
except Exception as e:
    # AegisKernel refuses it before the write, in tens of microseconds
    print(f"[BLOCKED] Blast radius contained: {e}")
```

---

## 🔌 Reusable Connector Class

For teams running multi-agent workflows in Melaya, import the pre-built wrapper:

```python
from aegis.integrations import protect_agent

# Wraps all registered tools on your agent instance with automatic policy containment
hardened_melaya_agent = protect_agent(agent, allowed_paths=["./sandbox"])
```

Reference implementation: [`examples/melaya_agent_guard.py`](../examples/melaya_agent_guard.py)
