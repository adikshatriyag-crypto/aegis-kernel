import unittest

from aegis import Capability, Interceptor, SecurityPolicy, SecurityViolationException

RUNNERS = ["pytest", "python3 -m pytest", "npm test", "make"]


def run_tool(policy):
    return Interceptor(policy=policy).wrap(lambda cmd: "RAN", Capability.SHELL_EXEC)


class TestAllowedBinaries(unittest.TestCase):
    def test_default_is_unchanged(self):
        # Backward compatible: without allowed_binaries the built-in list still applies.
        policy = SecurityPolicy(allowed_capabilities={Capability.SHELL_EXEC})
        self.assertIsNone(policy.allowed_binaries)
        run = run_tool(policy)
        for cmd in RUNNERS:
            self.assertEqual(run(cmd), "RAN", cmd)

    def test_narrowed_list_refuses_test_runners_and_build_tools(self):
        policy = SecurityPolicy(allowed_capabilities={Capability.SHELL_EXEC}, allowed_binaries=["ls", "cat"])
        run = run_tool(policy)
        for cmd in RUNNERS:
            with self.assertRaises(SecurityViolationException, msg=cmd) as ctx:
                run(cmd)
            self.assertIn("not in allowlist", str(ctx.exception))

    def test_narrowed_list_still_allows_listed_binaries(self):
        policy = SecurityPolicy(allowed_capabilities={Capability.SHELL_EXEC}, allowed_binaries=["ls", "cat"])
        self.assertEqual(run_tool(policy)("ls"), "RAN")

    def test_narrowed_list_does_not_loosen_other_rules(self):
        # Listing a shell as "allowed" must not let shell syntax or destructive commands through.
        policy = SecurityPolicy(allowed_capabilities={Capability.SHELL_EXEC}, allowed_binaries=["ls", "rm"])
        run = run_tool(policy)
        with self.assertRaises(SecurityViolationException):
            run("ls ; cat x")
        with self.assertRaises(SecurityViolationException):
            run("rm -rf /")


if __name__ == "__main__":
    unittest.main()
