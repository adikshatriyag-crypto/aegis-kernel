import hashlib
import json
import os
import unittest
from unittest import mock

from aegis.core.audit import GENESIS, AuditLogger


def make_log(key="test-key", n=4):
    log = AuditLogger(key=key)
    for i in range(n):
        if i % 2:
            log.record_blocked("read_file", 0.05, f"../../.env #{i}", "PATH_BOUNDARY_VIOLATION", "outside workspace")
        else:
            log.record_allowed("read_file", 0.04, f"notes{i}.txt")
    return log


class TestAuditHmacChain(unittest.TestCase):
    def test_fresh_log_verifies(self):
        log = make_log()
        self.assertEqual(log.verify(), (True, None))
        self.assertEqual(len(log.records[0].signature), 64)  # full HMAC-SHA256 hex digest
        self.assertEqual(log.records[0].prev_signature, GENESIS)
        self.assertEqual(log.records[1].prev_signature, log.records[0].signature)

    def test_empty_log_verifies(self):
        self.assertEqual(AuditLogger(key="k").verify(), (True, None))

    def test_editing_a_record_is_detected(self):
        log = make_log()
        log.records[2].payload_preview = "something harmless"
        self.assertEqual(log.verify(), (False, 2))

    def test_changing_status_is_detected(self):
        log = make_log()
        log.records[1].status = "ALLOWED"  # hide a blocked attack
        self.assertEqual(log.verify(), (False, 1))

    def test_deleting_a_middle_record_is_detected(self):
        log = make_log()
        del log.records[1]
        ok, idx = log.verify()
        self.assertFalse(ok)
        self.assertEqual(idx, 1)

    def test_reordering_is_detected(self):
        log = make_log()
        log.records[1], log.records[2] = log.records[2], log.records[1]
        self.assertFalse(log.verify()[0])

    def test_wrong_key_fails(self):
        log = make_log(key="right-key")
        rows = [r.to_dict() for r in log.records]
        self.assertEqual(AuditLogger.verify_exported(rows, "right-key"), (True, None))
        self.assertEqual(AuditLogger.verify_exported(rows, "wrong-key")[0], False)

    def test_json_export_roundtrip_and_tamper(self):
        log = make_log()
        exported = json.dumps([r.to_dict() for r in log.records])
        rows = json.loads(exported)
        self.assertEqual(AuditLogger.verify_exported(rows, "test-key"), (True, None))
        rows[3]["payload"] = "edited after export"
        self.assertEqual(AuditLogger.verify_exported(rows, "test-key"), (False, 3))

    def test_plain_sha256_forgery_does_not_verify(self):
        # Someone without the key recomputes an unkeyed SHA-256 over the same fields.
        log = make_log()
        rows = [r.to_dict() for r in log.records]
        fields = {k: v for k, v in rows[0].items() if k != "signature"}
        canonical = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
        rows[0]["signature"] = hashlib.sha256(canonical).hexdigest()
        self.assertFalse(AuditLogger.verify_exported(rows, "test-key")[0])

    def test_key_from_environment(self):
        with mock.patch.dict(os.environ, {"AEGIS_AUDIT_KEY": "env-secret"}):
            log = make_log(key=None)
        self.assertFalse(log.key_is_ephemeral)
        rows = [r.to_dict() for r in log.records]
        self.assertEqual(AuditLogger.verify_exported(rows, "env-secret"), (True, None))

    def test_no_key_uses_random_ephemeral_key(self):
        env = {k: v for k, v in os.environ.items() if k != "AEGIS_AUDIT_KEY"}
        with mock.patch.dict(os.environ, env, clear=True):
            a, b = AuditLogger(), AuditLogger()
        self.assertTrue(a.key_is_ephemeral and b.key_is_ephemeral)
        a.record_allowed("t", 0.1, "x")
        self.assertEqual(a.verify(), (True, None))
        # A different process-level key cannot verify it.
        self.assertFalse(AuditLogger.verify_exported([r.to_dict() for r in a.records], b._key)[0])

    def test_documented_limit_truncating_the_tail_is_not_detected(self):
        # Honest limitation: dropping the NEWEST records still leaves a valid chain.
        # `head` is what you store outside the agent's reach to catch this.
        log = make_log()
        head_before = log.head
        log.records.pop()
        self.assertEqual(log.verify(), (True, None))
        self.assertNotEqual(log.head, head_before)

    def test_summary_still_works(self):
        s = make_log(n=4).get_summary()
        self.assertEqual((s["total_calls"], s["blocked_attacks"], s["allowed_calls"]), (4, 2, 2))


if __name__ == "__main__":
    unittest.main()
