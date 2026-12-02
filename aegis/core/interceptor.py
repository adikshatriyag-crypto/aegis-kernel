"""
AegisKernel Tool Execution Interceptor
Deterministic, argument-level gatekeeper between agent reasoning and tool execution
(in-process, above execve; not a syscall hook).
"""

import functools
import time
from typing import Callable, Any, Optional

from aegis.core.taint import is_tainted
from aegis.core.policy import SecurityPolicy, Capability, SecurityViolationException
from aegis.core.audit import AuditLogger

class Interceptor:
    def __init__(
        self,
        policy: Optional[SecurityPolicy] = None,
        logger: Optional[AuditLogger] = None,
        assume_untrusted: bool = True,
        allow_taint_override: bool = False,
    ):
        # assume_untrusted=True (default): treat every argument as untrusted, always run the
        # strict checks. False: only arguments carrying taint get them (see AegisShield).
        self.policy = policy or SecurityPolicy.strict()
        self.logger = logger or AuditLogger()
        self.assume_untrusted = assume_untrusted
        # False (default): a call-level is_tainted=False cannot lower scrutiny (see AegisShield).
        self.allow_taint_override = allow_taint_override

    def wrap(self, tool_func: Callable, required_capability: Capability = Capability.SHELL_EXEC) -> Callable:
        """
        Wraps any tool function with zero-trust interception.
        Enforces policy checks and logs forensic audit trails.
        """
        @functools.wraps(tool_func)
        def wrapper(*args, **kwargs):
            start = time.perf_counter()
            tool_name = getattr(tool_func, "__name__", "anonymous_tool")
            all_inputs = " ".join([str(a) for a in args] + [f"{k}={v}" for k, v in kwargs.items()])

            # Check if any input argument carries taint
            tainted = kwargs.get("is_tainted", None)
            if tainted is None or (not tainted and not self.allow_taint_override):
                tainted = True if self.assume_untrusted else (is_tainted(args) or is_tainted(kwargs))

            try:
                # Deterministic Policy Validation
                self.policy.validate(
                    tool_name=tool_name,
                    required_capability=required_capability,
                    payload=all_inputs,
                    is_tainted=tainted
                )
                latency_ms = (time.perf_counter() - start) * 1000
                self.logger.record_allowed(tool_name, latency_ms, all_inputs)
                return tool_func(*args, **kwargs)

            except SecurityViolationException as sve:
                latency_ms = (time.perf_counter() - start) * 1000
                sve.latency_ms = latency_ms
                self.logger.record_blocked(
                    tool_name=tool_name,
                    latency_ms=latency_ms,
                    payload=all_inputs,
                    violation_type=sve.violation_type,
                    details=str(sve)
                )
                raise sve

        return wrapper
