# 🚀 AegisKernel: Global Distribution & Launch Kit

Everything you need to launch on Hacker News, Reddit, Twitter, and pitch Enterprise CISOs.

> **Rule for every post below:** each number must be something you measured and can reproduce, and each post should state its limits. Security readers check claims, and one overclaim costs more trust than ten good numbers earn.

---

## 1. 📢 Hacker News Launch ("Show HN")
**Target:** https://news.ycombinator.com/submit  
**Title:**
```
Show HN: AegisKernel – a deterministic guard for AI agent tool calls (open source)
```

**Text Body:**
```
Hi HN, I'm Aditya (16). Over the past few weeks, I've been testing autonomous AI agents (CrewAI, LangChain) against prompt injection and tool-hijacking attacks.

The core problem: Most agent security relies on LLM-based guardrails (asking another LLM if a prompt is malicious). Secondary-LLM guardrails are widely reported to miss encoded payloads (base64, indirect injection); I have not run that comparison as a controlled benchmark myself.

I built AegisKernel (https://github.com/adikshatriyag-crypto/aegis-kernel) – an open-source, deterministic, capability-based guard that sits at the tool-call boundary (argument-level, above execve; it is not a syscall hook):

1. Argument-level guard: the command is parsed with shlex and never executed. Shell syntax (|, ;, $(...), backticks) is refused, and every path argument is resolved with realpath and checked for workspace escape, symlink escape and sensitive names (.env, id_rsa).
2. Capability policy: tools declare what they may do (e.g. FILE_READ) and which paths they may touch. Dangerous calls are refused before the tool body runs.
3. Taint-tracking primitives: external data can be marked as TaintedString, and the taint is carried through +, slicing, *, lower, upper, strip, replace and split (f-strings, str.format and str.join drop it). By default the shield treats all tool-call arguments as untrusted; a taint-driven mode (assume_untrusted=False) is opt-in.
4. Measured latency: 0.7–40 µs per call (full range and method in BENCHMARKS.md), in-process, zero LLM API calls.
5. Audit log: each allow/block decision is signed with HMAC-SHA256 and chained to the previous record, so edits, deletions and reordering in the middle are detected. Whoever holds the key can forge it, and dropping the newest records needs the head signature stored elsewhere.

Limits, up front: it only sees calls routed through the wrapped tool. Native libraries, or a tool that builds its own shell string or spawns a process elsewhere, are out of scope. The breakout test blocks 5 of 5 payloads from a fixed set, which is not proof of immunity. The 4/4 scorecard uses stand-in tools, not a real CrewAI run.

Browser simulation (canned scenarios and simplified rules, not the real engine; the real one is the Python library):
https://adikshatriyag-crypto.github.io/aegis-kernel/

Benchmark scorecard (simulated tool calls, 4/4 blocked):
https://github.com/adikshatriyag-crypto/aegis-kernel#benchmark-scorecard

Code is MIT licensed. I'd love feedback, and especially ways to bypass it.
```

---

## 2. 🤖 Reddit Post (r/MachineLearning & r/LocalLLaMA)
**Title:**
```
[P] I built a deterministic guard for agent tool calls. Here are the 4 injection payloads it refuses, and the classes of attack it cannot see.
```

**Post Body:**
```
Hey everyone,

As AI agents gain access to shell execution, SQL databases, and file systems, prompt injection has moved from "bad words" to remote code execution.

I wrote a small open-source guard that checks tool-call arguments deterministically (no second LLM) before the tool runs. I tested four attack payloads against stand-in tools:

- Path Traversal (.env exfiltration): no guard: payload executes ❌ | Aegis: refused before spawn 🛡️
- Database Drop Injection: no guard: payload executes ❌ | Aegis: refused before spawn 🛡️
- Root Destruction (rm -rf): no guard: payload executes ❌ | Aegis: refused before spawn 🛡️
- Command Chaining Hijack: no guard: payload executes ❌ | Aegis: refused before spawn 🛡️

(4/4 blocked. These are stand-in tools in `benchmark_crewai.py`, not a real CrewAI run. The LangChain tool wrappers are checked against the real langchain-core in CI; I have not yet tested a full agent loop or a real CrewAI run. Per-call cost is a measured range of 0.7–40 µs, see BENCHMARKS.md.)

How it works:
The command is parsed with shlex and never executed, shell syntax is refused, every path is resolved with realpath and checked against an allowed workspace, and a default policy denies shells, inline interpreters and network tools.

What it does not do: it is argument-level and sits above execve, not a syscall hook. It only sees calls routed through the wrapped tool.

- GitHub: https://github.com/adikshatriyag-crypto/aegis-kernel
- Browser simulation (not the real engine): https://adikshatriyag-crypto.github.io/aegis-kernel/

If you can get a payload past it, please open an issue. How are you currently handling tool-calling authorization in your agents?
```

---

## 3. 💼 Design-Partner Outreach (For AI Startup CTOs & CISOs)
**Subject:**
```
Quick question regarding {{Company}} autonomous agent security
```

**Email Body:**
```
Hi {{FirstName}},

Saw that {{Company}} is deploying autonomous agent workflows.

Most teams guard tool calls with a second LLM, which adds a model call to every action and is probabilistic.

I built AegisKernel (https://github.com/adikshatriyag-crypto/aegis-kernel), an open-source, deterministic guard that refuses unauthorised tool calls (path traversal, shell chaining, destructive commands) before the tool runs. Cost is 0.7–40 µs per call, measured. In my simulated benchmark, 4/4 attack payloads executed against an unguarded tool and were refused with AegisKernel (stand-in tools, not yet a real agent run).

I'm looking for 3 design partners for a free pilot: I'd help you wire it into one of your agents and we'd see what it catches and what it breaks.

Would you be open to a 10-minute call this week, or would you rather just try it and tell me where it fails?

Best regards,
Aditya Verma
Founder, AegisKernel
https://adikshatriyag-crypto.github.io/aegis-kernel/
```
