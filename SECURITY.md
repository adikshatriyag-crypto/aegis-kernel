# Security policy

AegisKernel is a security tool, so bypass reports are the most useful thing you can send me.

## How to report

Please report a suspected bypass **privately**:

1. Preferred: GitHub's private reporting. Open the repo's **Security** tab, then **Report a vulnerability**
   (or go to `https://github.com/adikshatriyag-crypto/aegis-kernel/security/advisories/new`).
2. Or email `adikshatriyag@gmail.com` with the subject `aegis-kernel security`.

Please include the exact command or arguments, the policy you used, your OS and Python version, and what you
expected versus what happened. A minimal reproduction in a temp folder is perfect.

Please do not test against systems you do not own, and do not paste real secrets.

## What counts as a vulnerability

- A call that this project's docs say is refused, but is allowed. For example a path traversal, a symlink escape,
  a `.env` or key read, shell chaining, or a way to run a program or reach the network through a binary on the
  default allowlist.
- A crash, hang or very slow path in the guard that an attacker can trigger with crafted arguments.
- A change to the audit log that `AuditLogger.verify()` should detect and does not.

## What is not a vulnerability (known limits)

These are written down in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). They are real limits, and I still
welcome them as normal issues, but they are not secret bugs:

- It is not a sandbox and not a syscall hook. It only sees calls routed through the wrapped tool.
- Each call is checked on its own, so "write a file in one call, run it in the next" through a test runner or
  build tool is a documented gap.
- Code that already runs inside the same process is not contained.

## What to expect

I am one person (a student), so I cannot promise a formal SLA. I aim to reply within 7 days and to fix confirmed
bypasses as quickly as I can. I will credit you in the fix notes unless you prefer not to be named. There is no
bug bounty.

## Supported versions

Only the latest commit on `main` and the latest tagged release get fixes. The project is MIT licensed and comes
with no warranty.
