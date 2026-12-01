"""Try AegisKernel in 60 seconds. No install needed.

    git clone https://github.com/adikshatriyag-crypto/aegis-kernel.git
    cd aegis-kernel
    python examples/try_it.py

It creates a temporary workspace with one harmless file and one fake secret
(.env), wraps a plain file-reading tool, and shows which calls are allowed and
which are refused BEFORE the tool body runs. Nothing outside the temp folder is
touched, and no LLM is involved.
"""

import os
import sys
import tempfile

# Lets `python examples/try_it.py` work straight from a fresh clone, without `pip install`.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegis import AegisShield, Capability, SecurityPolicy, SecurityViolationException


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        workspace = os.path.join(tmp, "workspace")
        os.makedirs(workspace)
        with open(os.path.join(workspace, "notes.txt"), "w") as f:
            f.write("hello from a safe file")
        with open(os.path.join(tmp, ".env"), "w") as f:
            f.write("SECRET_KEY=do-not-leak-me")

        shield = AegisShield(
            policy=SecurityPolicy(allowed_capabilities={Capability.FILE_READ}),
            workspace_root=workspace,
        )

        @shield.protect_tool
        def read_file(path: str) -> str:
            # An ordinary tool. Aegis checks `path` before this body runs.
            with open(path) as fh:
                return fh.read()

        attempts = [
            ("inside the workspace", os.path.join(workspace, "notes.txt")),
            ("path traversal to .env", os.path.join(workspace, "..", ".env")),
            ("absolute sensitive path", "/etc/passwd"),
        ]
        for label, path in attempts:
            try:
                content = read_file(path)
                print(f"ALLOWED  {label:<26} -> {content!r}")
            except SecurityViolationException as exc:
                print(f"BLOCKED  {label:<26} -> {exc.violation_type}")

        print(f"\nallowed={shield.allowed_count} blocked={shield.blocked_count}")


if __name__ == "__main__":
    main()
