"""Regression tests for gadgets in otherwise-allowed binaries.

Each BLOCKED case is a way to run a program, reach the network, read a secret or
write outside the workspace through a binary that is on the default allowlist.
Each ALLOWED case is an everyday command that must keep working, so the fixes do
not turn into "refuse everything".

Run: python -m unittest test_guard_hardening -v
"""

import os
import shutil
import tempfile
import unittest

from aegis.core.guard import DEFAULT_ALLOWED_BINARIES, verify_command


def _can_symlink(tmp: str) -> bool:
    try:
        os.symlink(os.path.join(tmp, "x"), os.path.join(tmp, "probe_link"))
        os.remove(os.path.join(tmp, "probe_link"))
        return True
    except (OSError, NotImplementedError):
        return False


class GuardHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.ws = os.path.join(cls.tmp, "ws")
        os.makedirs(cls.ws)
        with open(os.path.join(cls.ws, "a.txt"), "w") as fh:
            fh.write("hello")
        with open(os.path.join(cls.tmp, ".env"), "w") as fh:
            fh.write("SECRET=1")
        cls.have_symlink = _can_symlink(cls.tmp)
        if cls.have_symlink:
            os.symlink(os.path.join("..", ".env"), os.path.join(cls.ws, "link"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def check(self, cmd):
        return verify_command(cmd, workspace_root=self.ws)

    def assertBlocked(self, cmd):
        ok, reason = self.check(cmd)
        self.assertFalse(ok, f"expected BLOCK but was allowed: {cmd!r}")
        return reason

    def assertAllowed(self, cmd):
        ok, reason = self.check(cmd)
        self.assertTrue(ok, f"expected ALLOW but was blocked: {cmd!r} ({reason})")

    # ---- find -------------------------------------------------------------
    def test_find_exec_family_is_refused(self):
        for cmd in [
            "find . -exec cat {} +",
            "find . -execdir sh {} +",
            "find . -ok id {} +",
            "find . -okdir id {} +",
            "find . -delete",
            "find . -fprint out.txt",
        ]:
            self.assertBlocked(cmd)

    def test_plain_find_still_works(self):
        self.assertAllowed("find . -name a.txt")
        self.assertAllowed("find . -type f -name '*.py'")

    # ---- git --------------------------------------------------------------
    def test_git_global_options_that_run_programs_are_refused(self):
        for cmd in [
            "git -c core.sshCommand=evil status",
            "git -c alias.x=!id x",
            "git -C .. status",
            "git --git-dir=../.git status",
            "git --exec-path=/tmp/x status",
        ]:
            self.assertBlocked(cmd)

    def test_git_denied_subcommand_cannot_hide_behind_an_option(self):
        # Previously argv[1] was '-c', so 'reset' was never looked at.
        self.assertBlocked("git -c x=y reset --hard")
        self.assertBlocked("git --no-pager reset --hard")

    def test_git_network_and_exec_subcommands_are_refused(self):
        for cmd in [
            "git clone https://example.com/x.git",
            "git push origin main",
            "git fetch origin",
            "git pull",
            "git config core.fsmonitor evil",
            "git rebase -x id HEAD~1",
            "git bisect run id",
            "git grep -Oless foo",
            "git log --ext-diff",
            "git submodule update --init",
        ]:
            self.assertBlocked(cmd)

    def test_everyday_git_still_works(self):
        for cmd in [
            "git status",
            "git log -n 3",
            "git diff",
            "git add a.txt",
            "git commit -m msg",
            "git --no-pager log",
        ]:
            self.assertAllowed(cmd)

    # ---- sed --------------------------------------------------------------
    def test_sed_program_and_file_commands_are_refused(self):
        for cmd in [
            "sed 1e a.txt",
            "sed -n '1e id' a.txt",
            "sed 's/x/id/e' a.txt",
            "sed -n 'w ../x' a.txt",
            "sed 'r ../.env' a.txt",
            "sed -e 'r ../.env' a.txt",
            "sed --expression=r../x a.txt",
            "sed -ne 'w x' a.txt",
            "sed -f s.sed a.txt",
            "sed '{p}' a.txt",
        ]:
            self.assertBlocked(cmd)

    def test_everyday_sed_still_works(self):
        for cmd in [
            "sed -n 1,3p a.txt",
            "sed -n '2p' a.txt",
            "sed 's/a/b/g' a.txt",
            "sed -e 's/a/b/' a.txt",
            "sed -i 's/a/b/' a.txt",
            "sed '/x/d' a.txt",
            "sed -n '/x/,/y/p' a.txt",
            "sed 's,a,b,' a.txt",
            "sed 'y/abc/xyz/' a.txt",
        ]:
            self.assertAllowed(cmd)

    def test_sed_script_does_not_hide_a_bad_file_argument(self):
        self.assertBlocked("sed '/x/d' ../.env")
        self.assertBlocked("sed -n '/x/,/y/p' /etc/passwd")

    # ---- other gadgets ------------------------------------------------------
    def test_program_running_options_are_refused(self):
        self.assertBlocked("rg --pre=evil x")
        self.assertBlocked("rg --pre evil x")
        self.assertBlocked("sort --compress-program=evil a.txt")

    def test_jq_cannot_read_the_environment(self):
        self.assertBlocked("jq -n env")
        self.assertBlocked("jq -n '$ENV.HOME'")
        self.assertAllowed("jq -r '.name' a.json")

    def test_attached_short_option_value_is_path_checked(self):
        self.assertBlocked("sort -o../out a.txt")
        self.assertBlocked("grep -f../.env x a.txt")
        self.assertAllowed("sort -o out.txt a.txt")

    # ---- toolchains ---------------------------------------------------------
    def test_npx_is_not_allowed_by_default(self):
        self.assertNotIn("npx", DEFAULT_ALLOWED_BINARIES)
        self.assertBlocked("npx cowsay hi")

    def test_toolchain_network_and_exec_subcommands_are_refused(self):
        for cmd in [
            "npm install left-pad",
            "npm exec evil",
            "npm test --script-shell=/bin/bash",
            "go run x.go",
            "go generate",
            "go get example.com/x",
            "go test -exec evil ./...",
            "cargo run",
            "cargo install x",
            "cargo build --config x=y",
        ]:
            self.assertBlocked(cmd)

    def test_everyday_toolchain_commands_still_work(self):
        for cmd in [
            "npm test",
            "npm run build",
            "npm ls",
            "go build ./...",
            "go test ./...",
            "go vet",
            "cargo build",
            "cargo test",
            "pytest -q",
            "python -m unittest",
        ]:
            self.assertAllowed(cmd)

    # ---- symlinks -----------------------------------------------------------
    def test_bare_name_symlink_to_a_secret_is_refused(self):
        if not self.have_symlink:
            self.skipTest("symlinks not available on this machine")
        reason = self.assertBlocked("cat link")
        self.assertIn("symlink", reason)
        self.assertBlocked("sed 's/a/b/' link")
        self.assertAllowed("cat a.txt")


if __name__ == "__main__":
    unittest.main()
