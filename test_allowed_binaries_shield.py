"""Regression test: SecurityPolicy(allowed_binaries=...) must also be enforced when a tool is
wrapped with AegisShield.protect_tool (the quickstart API), not only through Interceptor.wrap.

Found by running agent_attack_lab.py: with allowed_binaries=["ls", "cat", "grep"], the call
`make test` was still executed through protect_tool.
"""
import os
import tempfile
import unittest

from aegis import AegisShield, Capability, SecurityPolicy, SecurityViolationException

RUNNERS = ["make test", "npm test", "pytest", "go run main.go"]


class TestAllowedBinariesViaShield(unittest.TestCase):
    def setUp(self):
        self.ws = os.path.realpath(tempfile.mkdtemp())

    def _tool(self, **policy_kwargs):
        policy = SecurityPolicy(allowed_capabilities={Capability.SHELL_EXEC}, **policy_kwargs)
        shield = AegisShield(policy=policy, workspace_root=self.ws)

        @shield.protect_tool
        def run_command(command: str) -> str:
            return "RAN"

        return run_command

    def test_narrowed_list_refuses_runners_through_protect_tool(self):
        run = self._tool(allowed_binaries=["ls", "cat", "grep"])
        for cmd in RUNNERS:
            with self.assertRaises(SecurityViolationException, msg=cmd) as ctx:
                run(cmd)
            self.assertIn("not in allowlist", str(ctx.exception), cmd)

    def test_narrowed_list_still_allows_listed_binaries(self):
        run = self._tool(allowed_binaries=["ls", "cat", "grep"])
        self.assertEqual(run("ls"), "RAN")

    def test_default_policy_unchanged(self):
        run = self._tool()
        self.assertEqual(run("make test"), "RAN")


if __name__ == "__main__":
    unittest.main()
