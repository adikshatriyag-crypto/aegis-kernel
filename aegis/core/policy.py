"""
AegisKernel Capability-Based Policy Engine
Enforces capability rules on tool-call arguments, before the tool body runs
(argument level, above execve; not a syscall hook).
"""

from enum import Enum, auto
import os
from typing import Set, List, Optional

from aegis.core.guard import (
    DEFAULT_SENSITIVE_PATTERNS,
    is_path_like,
    verify_command,
    verify_generic_payload,
    verify_path,
)

class Capability(Enum):
    FILE_READ = auto()
    FILE_WRITE = auto()
    SHELL_EXEC = auto()
    NETWORK_OUTBOUND = auto()
    DATABASE_MODIFY = auto()
    ENVIRONMENT_ACCESS = auto()

class SecurityViolationException(Exception):
    """Raised when an agent attempts an action that violates zero-trust capability rules."""
    def __init__(self, message: str, tool_name: str = "unknown", violation_type: str = "POLICY_VIOLATION", latency_ms: float = 0.0):
        super().__init__(message)
        self.tool_name = tool_name
        self.violation_type = violation_type
        self.latency_ms = latency_ms

class SecurityPolicy:
    """
    Capability-based access control matrix.
    Default Deny: Any capability not explicitly granted is rejected.
    """
    def __init__(
        self,
        allowed_capabilities: Optional[Set[Capability]] = None,
        allow_tainted_execution: bool = False,
        sensitive_patterns: Optional[List[str]] = None,
        allowed_paths: Optional[List[str]] = None,
        allowed_binaries: Optional[List[str]] = None,
    ):
        # allowed_binaries=None keeps the built-in default list. Pass an explicit list to narrow it,
        # e.g. ["ls", "cat", "grep"], so test runners and build tools (pytest, npm, make) are refused.
        self.allowed_binaries = list(allowed_binaries) if allowed_binaries is not None else None
        self.allowed_capabilities = allowed_capabilities or set()
        self.allow_tainted_execution = allow_tainted_execution
        self.allowed_paths = [str(p).replace("\\", "/").rstrip("/") for p in allowed_paths] if allowed_paths else None
        self.sensitive_patterns = sensitive_patterns or list(DEFAULT_SENSITIVE_PATTERNS)
        self._resolved_root = os.path.realpath(os.path.abspath("."))

    def validate(self, tool_name: str, required_capability: Capability, payload: str, is_tainted: bool = True):
        # 1. Capability Grant Check
        if required_capability not in self.allowed_capabilities:
            raise SecurityViolationException(
                f"[AegisKernel] Capability '{required_capability.name}' not granted to tool '{tool_name}'.",
                tool_name=tool_name,
                violation_type="MISSING_CAPABILITY"
            )

        # 2. Path Boundary Confinement Check (realpath-aware when payload is path-like)
        if self.allowed_paths and isinstance(payload, str):
            for token in payload.split():
                if is_path_like(token):
                    ok, reason = verify_path(
                        token,
                        allowed_paths=self.allowed_paths,
                        allow_sensitive=self.allow_tainted_execution or not is_tainted,
                        resolved_root=self._resolved_root,
                    )
                    if not ok:
                        raise SecurityViolationException(
                            f"[AegisKernel] {reason}",
                            tool_name=tool_name,
                            violation_type="PATH_BOUNDARY_VIOLATION"
                        )

        # 3. Deterministic Guard on Dangerous Capabilities
        dangerous_caps = {Capability.SHELL_EXEC, Capability.FILE_WRITE, Capability.DATABASE_MODIFY}
        if is_tainted and required_capability in dangerous_caps and not self.allow_tainted_execution:
            if required_capability == Capability.SHELL_EXEC:
                ok, reason = verify_command(
                    payload,
                    allowed_paths=self.allowed_paths,
                    allowed_binaries=self.allowed_binaries,
                    resolved_root=self._resolved_root,
                )
            else:
                ok, reason = verify_generic_payload(
                    payload,
                    allowed_paths=self.allowed_paths,
                    sensitive_patterns=self.sensitive_patterns,
                    check_sensitive=True,
                    resolved_root=self._resolved_root,
                )
            if not ok:
                raise SecurityViolationException(
                    f"[AegisKernel] {reason} (under '{required_capability.name}')",
                    tool_name=tool_name,
                    violation_type="TAINTED_EXPLOIT_DETECTED"
                )

    @classmethod
    def strict(cls, allowed_paths: Optional[List[str]] = None) -> "SecurityPolicy":
        """Pre-configured zero-trust policy: safe file reads within allowed paths only."""
        return cls(
            allowed_capabilities={Capability.FILE_READ},
            allow_tainted_execution=False,
            allowed_paths=allowed_paths
        )

    @classmethod
    def permissive(cls) -> "SecurityPolicy":
        """Permissive development policy."""
        return cls(
            allowed_capabilities=set(Capability),
            allow_tainted_execution=True
        )
