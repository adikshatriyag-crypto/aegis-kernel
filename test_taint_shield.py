import unittest

from aegis import AegisShield, Capability, Interceptor, SecurityPolicy, SecurityViolationException, taint


def file_policy():
    # No allowed_paths on purpose: only the taint-driven rules decide the result.
    return SecurityPolicy(allowed_capabilities={Capability.FILE_READ})


def make_reader(shield):
    @shield.protect_tool
    def read_file(path: str):
        return "READ_OK"

    return read_file


class TestAssumeUntrustedDefault(unittest.TestCase):
    """Default behaviour must stay exactly as before: everything is untrusted."""

    def test_default_flag_is_true(self):
        self.assertTrue(AegisShield().assume_untrusted)
        self.assertTrue(Interceptor().assume_untrusted)

    def test_plain_string_is_checked_by_default(self):
        read_file = make_reader(AegisShield(policy=file_policy()))
        with self.assertRaises(SecurityViolationException):
            read_file("../.env")

    def test_tainted_string_is_checked_by_default(self):
        read_file = make_reader(AegisShield(policy=file_policy()))
        with self.assertRaises(SecurityViolationException):
            read_file(taint("../.env"))

    def test_override_flag_is_off_by_default(self):
        self.assertFalse(AegisShield().allow_taint_override)
        self.assertFalse(Interceptor().allow_taint_override)

    def test_call_level_is_tainted_false_cannot_switch_checks_off(self):
        # A prompt-injected model chooses tool arguments. If the tool exposes is_tainted, the
        # model must not be able to pass False to skip the checks.
        shield = AegisShield(policy=file_policy())

        @shield.protect_tool
        def read_file(path: str, is_tainted: bool = True):
            return "READ_OK"

        with self.assertRaises(SecurityViolationException):
            read_file("../.env", is_tainted=False)
        with self.assertRaises(SecurityViolationException):
            read_file("../.env", is_tainted=True)
        self.assertEqual(read_file("notes.txt", is_tainted=False), "READ_OK")  # harmless call still fine

    def test_legacy_override_is_opt_in(self):
        shield = AegisShield(policy=file_policy(), allow_taint_override=True)

        @shield.protect_tool
        def read_file(path: str, is_tainted: bool = True):
            return "READ_OK"

        self.assertEqual(read_file("../.env", is_tainted=False), "READ_OK")  # caller-decided trust
        with self.assertRaises(SecurityViolationException):
            read_file("../.env", is_tainted=True)


class TestTaintDrivenMode(unittest.TestCase):
    """assume_untrusted=False makes TaintedString actually decide the outcome."""

    def setUp(self):
        self.read_file = make_reader(AegisShield(policy=file_policy(), assume_untrusted=False))

    def test_untainted_value_is_trusted(self):
        self.assertEqual(self.read_file("../.env"), "READ_OK")

    def test_tainted_value_is_checked(self):
        with self.assertRaises(SecurityViolationException):
            self.read_file(taint("../.env"))

    def test_taint_survives_concatenation(self):
        with self.assertRaises(SecurityViolationException):
            self.read_file("../" + taint(".env"))

    def test_taint_inside_a_keyword_argument(self):
        with self.assertRaises(SecurityViolationException):
            self.read_file(path=taint("../.env"))

    def test_capability_still_enforced_for_untainted_calls(self):
        shield = AegisShield(
            policy=SecurityPolicy(allowed_capabilities={Capability.SHELL_EXEC}),
            assume_untrusted=False,
        )

        @shield.protect_tool
        def read_file(path: str):
            return "READ_OK"

        with self.assertRaises(SecurityViolationException) as ctx:
            read_file("notes.txt")
        self.assertEqual(ctx.exception.violation_type, "MISSING_CAPABILITY")


class TestInterceptorFlag(unittest.TestCase):
    def _policy(self):
        return SecurityPolicy(allowed_capabilities={Capability.SHELL_EXEC})

    def test_default_blocks_destructive_command(self):
        run = Interceptor(policy=self._policy()).wrap(lambda cmd: "RAN", Capability.SHELL_EXEC)
        with self.assertRaises(SecurityViolationException):
            run("rm -rf /")

    def test_call_level_is_tainted_false_cannot_lower_scrutiny(self):
        run = Interceptor(policy=self._policy()).wrap(
            lambda cmd, is_tainted=True: "RAN", Capability.SHELL_EXEC
        )
        with self.assertRaises(SecurityViolationException):
            run("rm -rf /", is_tainted=False)

    def test_legacy_override_is_opt_in(self):
        run = Interceptor(policy=self._policy(), allow_taint_override=True).wrap(
            lambda cmd, is_tainted=True: "RAN", Capability.SHELL_EXEC
        )
        self.assertEqual(run("rm -rf /", is_tainted=False), "RAN")

    def test_taint_driven_mode_trusts_untainted_but_blocks_tainted(self):
        run = Interceptor(policy=self._policy(), assume_untrusted=False).wrap(
            lambda cmd: "RAN", Capability.SHELL_EXEC
        )
        self.assertEqual(run("rm -rf /"), "RAN")  # untainted -> trusted (documented, opt-in)
        with self.assertRaises(SecurityViolationException):
            run(taint("rm -rf /"))


if __name__ == "__main__":
    unittest.main()
