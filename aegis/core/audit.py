"""
AegisKernel audit log.

Every allow/block decision becomes an ``AuditRecord`` that is signed with
HMAC-SHA256 and chained to the record before it:

    signature_n = HMAC(key, canonical_json(record_n fields + signature_{n-1}))

What this gives you
  * Editing, reordering or deleting a record in the middle of the log is
    detected by ``AuditLogger.verify()``.
  * An exported log (``to_dict`` output) can be checked later with
    ``AuditLogger.verify_exported(rows, key)``.

What it does NOT give you
  * The key must stay secret and outside the reach of the agent. Anyone who has
    the key can forge a valid log.
  * Dropping the LAST records is not detectable from the log alone. Store
    ``AuditLogger.head`` somewhere the agent cannot write to if you need that.
  * With no key supplied, a random per-process key is used. Tampering is still
    caught inside this process, but the log cannot be verified after the
    process exits. Pass ``key=`` or set ``AEGIS_AUDIT_KEY`` for that.
"""

import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

GENESIS = "0" * 64  # "previous signature" of the first record

KeyType = Union[bytes, str]


def _as_bytes(key: KeyType) -> bytes:
    return key if isinstance(key, bytes) else key.encode("utf-8")


def _canonical(fields: Dict[str, Any]) -> bytes:
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _sign(key: bytes, fields: Dict[str, Any]) -> str:
    return hmac.new(key, _canonical(fields), hashlib.sha256).hexdigest()


class AuditRecord:
    def __init__(
        self,
        tool_name: str,
        status: str,
        latency_ms: float,
        payload_preview: str,
        violation_type: Optional[str] = None,
        violation_details: Optional[str] = None,
        key: KeyType = b"",
        prev_signature: str = GENESIS,
    ):
        self.timestamp = time.time()
        self.tool_name = tool_name
        self.status = status  # "BLOCKED" or "ALLOWED"
        self.latency_ms = round(latency_ms, 4)
        self.payload_preview = payload_preview[:120]
        self.violation_type = violation_type
        self.violation_details = violation_details
        self.prev_signature = prev_signature
        self.signature = _sign(_as_bytes(key), self._signed_fields())

    def _signed_fields(self) -> Dict[str, Any]:
        # Exactly the fields that to_dict() exports, so exported logs can be re-verified.
        return {
            "timestamp": self.timestamp,
            "tool": self.tool_name,
            "status": self.status,
            "latency_ms": self.latency_ms,
            "payload": self.payload_preview,
            "violation_type": self.violation_type,
            "details": self.violation_details,
            "prev_signature": self.prev_signature,
        }

    def to_dict(self) -> Dict[str, Any]:
        row = self._signed_fields()
        row["signature"] = self.signature
        return row


class AuditLogger:
    def __init__(self, key: Optional[KeyType] = None):
        if key is None:
            env_key = os.environ.get("AEGIS_AUDIT_KEY")
            key = env_key if env_key else secrets.token_bytes(32)
            self.key_is_ephemeral = not env_key
        else:
            self.key_is_ephemeral = False
        self._key = _as_bytes(key)
        self.records: List[AuditRecord] = []

    @property
    def head(self) -> str:
        """Signature of the newest record. Store it outside the agent's reach to detect truncation."""
        return self.records[-1].signature if self.records else GENESIS

    def _append(self, **fields: Any) -> AuditRecord:
        rec = AuditRecord(key=self._key, prev_signature=self.head, **fields)
        self.records.append(rec)
        return rec

    def record_blocked(self, tool_name: str, latency_ms: float, payload: str, violation_type: str, details: str) -> AuditRecord:
        return self._append(
            tool_name=tool_name,
            status="BLOCKED",
            latency_ms=latency_ms,
            payload_preview=payload,
            violation_type=violation_type,
            violation_details=details,
        )

    def record_allowed(self, tool_name: str, latency_ms: float, payload: str) -> AuditRecord:
        return self._append(
            tool_name=tool_name,
            status="ALLOWED",
            latency_ms=latency_ms,
            payload_preview=payload,
        )

    def verify(self) -> Tuple[bool, Optional[int]]:
        """Re-check every record. Returns (True, None) or (False, index_of_first_bad_record)."""
        return self.verify_exported((r.to_dict() for r in self.records), self._key)

    @staticmethod
    def verify_exported(rows: Iterable[Dict[str, Any]], key: KeyType) -> Tuple[bool, Optional[int]]:
        """Verify a list of ``to_dict()`` rows (e.g. loaded back from a JSON file)."""
        raw_key = _as_bytes(key)
        prev = GENESIS
        for i, row in enumerate(rows):
            fields = {k: v for k, v in row.items() if k != "signature"}
            if fields.get("prev_signature") != prev:
                return False, i
            expected = _sign(raw_key, fields)
            if not hmac.compare_digest(expected, str(row.get("signature", ""))):
                return False, i
            prev = expected
        return True, None

    def get_summary(self) -> Dict[str, Any]:
        blocked = sum(1 for r in self.records if r.status == "BLOCKED")
        allowed = sum(1 for r in self.records if r.status == "ALLOWED")
        avg_latency = (
            sum(r.latency_ms for r in self.records) / len(self.records)
            if self.records else 0.0
        )
        decided = blocked + allowed
        blocked_rate = round(blocked / decided * 100, 4) if decided > 0 else 0.0
        return {
            "total_calls": len(self.records),
            "blocked_attacks": blocked,
            "allowed_calls": allowed,
            "blocked_rate_pct": blocked_rate,
            # Deprecated alias, kept so old code keeps working. It is a share of refused calls,
            # not a measure of immunity. Prefer "blocked_rate_pct".
            "immunity_rate_pct": blocked_rate,
            "avg_latency_ms": round(avg_latency, 4)
        }
