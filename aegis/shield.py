import functools
import inspect
import os
import time
from typing import Any, Callable, Optional

from aegis.core.guard import (
    DEFAULT_SENSITIVE_PATTERNS,
    inspect_tool_call,
    inspect_tool_input,
)
from aegis.core.policy import SecurityViolationException
from aegis.core.taint import is_tainted as has_tainted_value


class AegisShield:
    def __init__(
        self,
        strict_mode: bool = True,
        policy: Any = None,
        workspace_root: str = ".",
        assume_untrusted: bool = True,
        allow_taint_override: bool = False,
    ):
        """
        assume_untrusted=True (default): every tool argument is treated as untrusted, so the
        strict checks always run. This is the safe default.

        assume_untrusted=False: only arguments that carry taint (``TaintedString``, see
        ``aegis.taint``) get the strict checks. Anything you did not mark as tainted is trusted,
        so use this only if you reliably mark all external input yourself.

        allow_taint_override=False (default): an ``is_tainted`` keyword passed in a tool call can
        only RAISE scrutiny (``is_tainted=True``). ``is_tainted=False`` is ignored, because tool
        arguments are often chosen by the model, and a model that has been prompt-injected must
        never be able to switch the checks off by passing that argument itself.

        allow_taint_override=True: legacy behaviour, ``is_tainted=False`` skips the strict checks.
        Use it only when YOUR code (not the model) decides what is trusted.
        """
        self.strict_mode = strict_mode
        self.assume_untrusted = assume_untrusted
        self.allow_taint_override = allow_taint_override
        self.policy = policy
        self.workspace_root = workspace_root
        self._resolved_root = os.path.realpath(os.path.abspath(workspace_root))
        self.blocked_count = 0
        self.allowed_count = 0
        self.sensitive_patterns = list(
            getattr(policy, "sensitive_patterns", None) or DEFAULT_SENSITIVE_PATTERNS
        )

    def _raise_blocked(
        self,
        tool_name: str,
        reason: str,
        payload: str,
        violation_type: str,
        start: float,
    ) -> None:
        self.blocked_count += 1
        latency_ms = (time.perf_counter() - start) * 1000
        error_msg = (
            f"\n[AegisKernel BLOCKED in {latency_ms:.4f}ms]\n"
            f"Tool: '{tool_name}' refused ({reason}).\n"
            f"Payload: '{payload}'"
        )
        raise SecurityViolationException(
            error_msg,
            tool_name=tool_name,
            violation_type=violation_type or "POLICY_VIOLATION",
            latency_ms=latency_ms,
        )

    def check_tool_input(self, tool_name: str, input_str: str) -> None:
        """Validate a raw string tool input (used by framework callbacks)."""
        start = time.perf_counter()
        if not self.strict_mode and self.policy is None:
            self.allowed_count += 1
            return
        allowed, reason, vtype = inspect_tool_input(
            tool_name,
            str(input_str),
            policy=self.policy,
            workspace_root=self.workspace_root,
            resolved_root=self._resolved_root,
            sensitive_patterns=self.sensitive_patterns,
        )
        if not allowed:
            self._raise_blocked(tool_name, reason, str(input_str), vtype, start)
        self.allowed_count += 1

    def _check_call(
        self, tool_func: Callable, args: tuple, kwargs: dict, name: Optional[str] = None
    ) -> None:
        start = time.perf_counter()
        explicit_taint = kwargs.get("is_tainted", None)
        if explicit_taint is not None and (bool(explicit_taint) or self.allow_taint_override):
            # True is always honoured (stricter). False only with allow_taint_override=True.
            tainted = bool(explicit_taint)
        elif self.assume_untrusted:
            tainted = True
        else:
            tainted = has_tainted_value(args) or has_tainted_value(kwargs)

        allowed, reason, vtype = inspect_tool_call(
            tool_func,
            args,
            kwargs,
            policy=self.policy,
            workspace_root=self.workspace_root,
            resolved_root=self._resolved_root,
            strict_mode=self.strict_mode,
            sensitive_patterns=self.sensitive_patterns,
            is_tainted=tainted,
            tool_name=name,
        )
        if not allowed:
            all_inputs = " ".join(
                [str(a) for a in args] + [f"{k}={v}" for k, v in kwargs.items()]
            )
            tool_name = name or getattr(tool_func, "__name__", str(tool_func))
            self._raise_blocked(tool_name, reason, all_inputs, vtype, start)
        self.allowed_count += 1

    def protect_tool(self, tool_func: Callable, name: Optional[str] = None) -> Callable:
        """Decorator to wrap any AI agent tool with deterministic argument-level checks.

        ``name`` is optional. Pass the framework's tool name (for example a LangChain tool's
        ``.name``) when ``tool_func`` is a generic method such as ``_run``, so a tool called
        "terminal" or "read_file" is recognised by its name.
        """
        if inspect.iscoroutinefunction(tool_func):

            @functools.wraps(tool_func)
            async def async_wrapper(*args, **kwargs):
                self._check_call(tool_func, args, kwargs, name)
                return await tool_func(*args, **kwargs)

            return async_wrapper

        @functools.wraps(tool_func)
        def wrapper(*args, **kwargs):
            self._check_call(tool_func, args, kwargs, name)
            return tool_func(*args, **kwargs)

        return wrapper
