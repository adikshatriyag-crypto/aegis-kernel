# Design Partner Program — One-Pager

> Internal working doc. The goal is not signups, it is **three people running the
> guard inside their own agent for a week** and telling us what broke.

---

## 1. What this is

AegisKernel is a deterministic admission filter for agent tool calls. The command
is parsed into an argv list and checked against an explicit policy before anything
is spawned — never through a shell. Zero model calls.

Honest scope, stated the same way everywhere: it sits **above** `execve`. It is not
a sandbox and it does not contain code that is already running. It stops the class
of failure where untrusted text (a scraped page, an email, an MCP tool description)
steers the agent into `cat ../../.env`, `curl ... | sh`, or `rm -rf`.

## 2. Who it is for (narrow on purpose)

Pick people who already have the problem today, not people who might have it:

- Teams shipping an **MCP server or server set** whose tools touch files or shells.
- Anyone running a **coding agent** (Claude Code, Cursor, Codex CLI, custom) with
  shell access on a machine that holds credentials.
- Agent-platform startups whose customers' agents run spawned processes.

Not a fit: chat-only bots with no tool execution, and anyone who already has a
kernel-level or VM-level sandbox and is happy with it.

## 3. What the partner gets

- Direct line to the author; their bug is fixed in days, not quarters.
- A policy written for *their* tool set (reads/writes/execs) — not a generic preset.
- Every blocked call in their loop logged and reviewed with them.
- Free while it is a design partnership. Afterwards: grandfathered pricing.

## 4. What we ask

- One real agent, in a repo they actually run.
- One week of it switched on in their loop.
- 20 minutes at the end: what it blocked, what it wrongly blocked, what it missed.

That last part is the whole point. A false positive in a working agent is worth
more than ten "looks cool" replies.

## 5. Definition of done

A partnership counts as done only when all three exist:

1. A commit or config in *their* repo that imports `aegis` and wraps a tool.
2. A log line or screenshot from their run showing a call refused.
3. One written sentence from them we may quote, with or without their name.

No quote, no logo, no "trusted by" on the README.

## 6. Outreach texts

Keep each one short, specific, and free of claims. Never send the same text twice.

### A. DM to someone building an MCP server

```
Hey — saw {{repo_or_post}}. Your {{tool_name}} tool can reach the filesystem,
which means a poisoned tool description or a scraped page can steer it into
../../.env.

I maintain AegisKernel (MIT, deterministic, ~µs per call): it parses the command
into argv and refuses shell syntax, workspace escapes and sensitive paths before
anything spawns. It is not a sandbox — it sits above execve.

Want me to write a policy for your three worst tools and hand it back? Free, I
just want to see it run in someone else's loop before I claim it works.
```

### B. Email to a CTO of a small agent startup

```
Subject: your agent's shell tool — 15 minutes, no pitch

{{Name}},

Your {{product}} runs {{tool}} with shell access. The failure I keep finding in
agent codebases is not "the model is jailbroken", it is "an injected string
reached subprocess". A prompt-level guardrail does not fix that; the argv does.

I wrote a small MIT filter that does the argv check (deterministic, no LLM call,
sub-millisecond). I am not selling anything yet. I am looking for three teams to
run it for a week so I can find out where it wrongly blocks real work.

If that is not you, ignore this and I will not follow up. If it is, reply "ok"
and I will send a one-file patch against your repo layout.
```

### C. Reply to someone already complaining about agent security

```
This is the exact hole I have been working on. Two things I learned testing it:

- Blocking "bad strings" fails; you have to refuse the *shape* of the command
  (shell metacharacters, argv[0] allowlist) before it spawns.
- Path checks are the expensive part (realpath), which is why most guards skip
  them and get walked with ../../.env.

Repo is MIT: {{link}}. Happy to wrap one of your tools and show the diff, free,
in exchange for telling me what breaks.
```

## 7. Tracker

| # | Who | Repo / stack | Tool wrapped | Week | Blocked | False positive | Quote |
|---|---|---|---|---|---|---|---|
| 1 | | | | | | | |
| 2 | | | | | | | |
| 3 | | | | | | | |

A blank row stays blank. Do not fill it in to look further along than we are.

## 8. Money, in one line

The library stays MIT and free. The paid thing is what a team cannot do alone:
a **hosted policy + audit trail** (every refused call, signed, exportable for
compliance review) and a **support contract** for teams whose agents are in
production. Write the first real number here once a partner asks for it:

> `______ pays $____/month for ____________________________________.`
