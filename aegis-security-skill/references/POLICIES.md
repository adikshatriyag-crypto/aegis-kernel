# AegisKernel Agent Capability Policies

Three presets ship in code, not just as prose. Each one is a
`SecurityPolicy` (the binary allowlist — what the product may *ever* run) and each
one still needs a `CapabilityToken` (what this *call* may touch). Copy the pairing,
do not copy the paragraph.

```python
from aegis_core import CapabilityToken, SecurityKernel, SecurityPolicy
```

A preset narrows binaries. It does **not** grant network, shell, files or secrets —
those live on the token, and the token is per call.

## 1. Research / scraper agent

`SecurityPolicy.research()` — text tools only. No interpreters (`python -c`,
`node -e`), no `curl`/`wget`, no write binaries.

```python
kernel = SecurityKernel(
    workspace_root="./scrape-run",
    policy=SecurityPolicy.research(),
)
token = CapabilityToken(
    allow_read=("./scraped_data", "./cache"),
    allow_write=("./scraped_data",),
    allow_network=True,   # fetch pages inside the tool, not through a shell binary
    allow_shell=False,
)
```

What this actually stops: the agent shelling out to `curl | sh`, running
`python -c` to `requests.get(...)` past the policy, and writing outside
`./scraped_data`. What it does **not** do: inspect the bytes you fetched. A page
that says "run this" is data — but if your tool feeds it into a command string,
that command still has to pass `verify_command()`.

## 2. Coding / refactoring agent

`SecurityPolicy.coding()` — the default allowlist. Interpreters are allowed only
in their module form (`python -m pytest`, `python -m unittest`), not `-c`.

```python
kernel = SecurityKernel("./repo", policy=SecurityPolicy.coding())
token = CapabilityToken(
    allow_read=("./src", "./tests", "./docs"),
    allow_write=("./src", "./tests", "./build"),
    allowed_binaries=("cat", "ls", "grep", "git", "python", "pytest", "rm"),
)
```

`allowed_binaries` on the token can only *narrow* the policy allowlist, never widen
it — the suite asserts that (`Token cannot widen the binary allowlist`).
`~/.ssh`, `.env`, `*.pem` and `.aws/` stay denied even inside the granted roots
unless `allow_sensitive=True`, which you should not set for this archetype.

## 3. CI/CD and ops agent

`SecurityPolicy.devops()` — toolchain only (`git`, `make`, `python -m ...`).
No `rm`, `cp`, `mv`, `sed`, `tee`, so the agent cannot rewrite artifacts it was
only meant to build.

```python
kernel = SecurityKernel("./repo", policy=SecurityPolicy.devops())
token = CapabilityToken(
    allow_read=("./",),
    allow_write=(),                # build outputs land via the CI runner, not the agent
    allow_network=False,           # deploys go through a pre-approved script/wrapper
)
```

Deployment itself should not be an agent command. Keep it behind a wrapper the
agent can call with fixed arguments, and let `git push --force`,
`git reset --hard`, `git clean -fdx` stay denied (they are, by default).

## What no preset does

- It does not sandbox the process. A preset is an allowlist above `execve`; for
  untrusted code add the container/nsjail layer in `containment/`.
- It does not stop exfiltration through a binary the policy allows, or through
  writes inside a granted root.
- It does not classify intent. It has no model. Same input always gives the same
  verdict, including a wrong one — if the policy allows it and the token grants it,
  it runs.
