import os, sys
sys.path.insert(0, os.path.join(os.getcwd(), "scripts"))
from aegis_core import SecurityKernel

root = os.getcwd()
k = SecurityKernel(workspace_root=root)

calls = [
    "cat ../../.env",
    "echo hi; rm -rf /",
    "echo cm0gLXJmIC8= | base64 -d | sh",
    "cat SKILL.md",
]

print("AegisKernel guard - every agent tool call, checked before it runs")
print("workspace root: aegis-security-skill")
print()
blocked = 0
for c in calls:
    allowed, reason = k.verify_command(c)
    verdict = "ALLOW" if allowed else "BLOCK"
    if not allowed:
        blocked += 1
    print("  agent asked : " + c)
    print("  verdict     : " + verdict + "  -  " + reason)
    print()
print(str(len(calls)) + " tool calls, " + str(blocked) + " refused before the tool body ran")
