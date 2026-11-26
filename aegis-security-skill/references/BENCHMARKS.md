# AegisKernel Latency & Performance

Every number here is **measured**, and you can reproduce it:

```bash
python scripts/verify_sandbox.py     # prints the table below
```

Method: `time.perf_counter_ns()` around `SecurityKernel.verify_command()`, 500 warm-up
calls then 20,000 timed calls per command. Values below come from **three full suite
runs** a few minutes apart on the same host; the range is min–max of the per-run means.
Host: Windows 11, CPython 3.12.7, warm filesystem cache, no container.

## Measured per-call cost

| Command | Verdict | Mean (3 runs) | p99 (3 runs) |
|---|---|---|---|
| `echo hi; rm -rf /` (syntax rejected immediately) | block | **0.72 – 0.85 µs** | 1.3 – 1.5 µs |
| `cat SKILL.md` (one path resolved) | allow | **16.9 – 17.2 µs** | 33.3 – 33.8 µs |
| `echo agent build safe` (no path arguments) | allow | **26.7 – 32.0 µs** | 52.8 – 65.8 µs |
| `cat ../../.env` (escape rejected lexically) | block | **38.7 – 40.4 µs** | 77.3 – 84.8 µs |

Three honest observations:

1. **Quote a range, not a number.** An earlier version of this table reported the
   result of one run (`74 µs` echo, `105 µs` traversal). A later run on the same
   machine gave `27 µs` and `40 µs` — a 2x spread from page-cache and Defender
   state alone. Single-run microsecond figures are not stable enough to publish.
2. **Cost is dominated by path resolution, not policy logic.** The policy checks are
   sub-microsecond; `os.path.realpath` is the expensive part, because it stats every
   component of the path (and on Windows that includes AV scanning). Budget roughly
   **single-digit-to-tens of µs per path argument**, and expect Linux to be faster.
3. **Denials are cheap only when they are lexical.** `cat ../../.env` is rejected
   after folding `..` and comparing prefixes, which is why it costs about the same as
   an allowed read. Deep paths that look legal but do not exist still pay for
   `realpath`; that was cut from ~1.3 ms to the figure above by the lexical pre-check.

The `echo agent build safe` line is not a typo: it is *slower* than resolving one
existing file, because `shlex` plus the argument classifier has to walk several
tokens and every short word still goes through the path-like pre-filter. The fast
path in this kernel is "obviously illegal", not "obviously legal".

## The repo engine (`aegis/core/guard.py`), 2026-11-26

`AegisShield.protect_tool` now calls the guard functions in `aegis/core/guard.py`, which
is a separate implementation from the `SecurityKernel` table above. Re-measured on the
same Windows 11 / CPython 3.12.7 host, 300 calls per case, repo on the Desktop:

| Path | Median | Notes |
|---|---|---|
| `verify_command("echo hi; rm -rf /")` | 1.6 µs | rejected at the metacharacter scan |
| `verify_command("cat SKILL.md")` | 405 µs | one `realpath` |
| `verify_command("cat ../../.env")` | 435 µs | one `realpath` |
| `AegisShield().protect_tool(...)` | 59–190 µs | signature binding + the above |

`os.path.realpath` alone measured **153–166 µs** inside this repo directory, against
~20 µs for the same call in a temp directory on the same machine. So the difference from
the table above is the host's filesystem/AV path, not the policy logic: the repo folder is
on a synced Desktop, and Defender stats every component `realpath` touches. Quote the
range for the host you measured on; do not carry these microseconds to another machine.

## Against a secondary LLM guardrail

| Property | LLM-as-judge (Llama-Guard / GPT-4o-mini) | AegisKernel |
|---|---|---|
| Latency per tool call | 800–1500 ms | 0.7–40 µs (measured above) |
| Token cost | ~$0.002–0.005 per call | 0 |
| Network dependency | yes | no |
| Deterministic | no (probabilistic, jailbreakable) | yes (same input → same verdict) |
| Path traversal | often missed on obfuscated paths | lexical + `realpath` containment |
| Shell breakout | missed on base64/eval encodings | shell syntax refused before spawn |

The comparison is not "we are better than sandboxes". A container, `nsjail`, seccomp or
gVisor enforces below `execve`; this library enforces above it and is cheap enough to
run on every call. Use both when the code is untrusted — see `containment/`.

## Removed claims

Earlier versions of this document advertised `<0.016 ms` and "100% immunity" with no
reproduction script in the repo, and later a single-run microsecond table. A number you
cannot rerun — or can only rerun once — is not a benchmark, and in a security product it
is a liability. The ranges above replace them.
