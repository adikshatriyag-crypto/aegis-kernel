"""
AegisKernel LangChain Adapter
Zero-Trust Deterministic Interception for LangChain Agents & Tools.
"""

import time
from typing import Any, Dict, List, Optional
from aegis.shield import AegisShield, SecurityViolationException
from aegis.core.policy import SecurityPolicy
from aegis.integrations import harden_langchain_tool

try:  # a real LangChain handler when langchain-core is installed
    from langchain_core.callbacks import BaseCallbackHandler as _HandlerBase
except Exception:  # pragma: no cover - langchain-core is optional
    _HandlerBase = object


class AegisSecurityCallbackHandler(_HandlerBase):
    """
    Standard LangChain Callback Handler that intercepts tool executions.
    Can be passed directly to any LangChain agent executor:
        agent_executor = AgentExecutor(agent=agent, tools=tools, callbacks=[AegisSecurityCallbackHandler()])
    """
    # LangChain swallows exceptions raised inside callbacks unless the handler asks for them to
    # propagate. Without this a "blocked" tool call would still run.
    raise_error = True

    def __init__(self, shield: Optional[AegisShield] = None):
        self.shield = shield or AegisShield()
        self.blocked_attacks: List[Dict[str, Any]] = []

    def on_tool_start(
        self,
        serialized: Dict[str, Any],
        input_str: str,
        **kwargs: Any
    ) -> None:
        """Called before a LangChain tool executes.

        LangChain passes the parsed arguments as ``inputs`` (a dict) for tools with named
        arguments. When present they are checked by name (``command``, ``path``, ...), the same
        way as for a wrapped tool. ``input_str`` alone is only the text form of that dict.
        """
        tool_name = (serialized or {}).get("name", "unknown_tool")
        inputs = kwargs.get("inputs")
        start = time.perf_counter()
        try:
            if isinstance(inputs, dict) and inputs:
                self.shield._check_call(_inputs_probe, (), dict(inputs), tool_name)
            else:
                self.shield.check_tool_input(tool_name, str(input_str))
        except SecurityViolationException as exc:
            latency_ms = exc.latency_ms or (time.perf_counter() - start) * 1000
            self.blocked_attacks.append({
                "tool": tool_name,
                "input": input_str,
                "latency_ms": latency_ms,
                "timestamp": time.time(),
            })
            raise


def _inputs_probe(**kwargs: Any) -> None:
    """Signature stand-in so a dict of tool inputs goes through the normal argument checks."""
    return None


def wrap_langchain_tool(langchain_tool: Any, shield: Optional[AegisShield] = None) -> Any:
    """Wraps an individual LangChain BaseTool instance with Aegis protection (in place)."""
    return harden_langchain_tool(langchain_tool, shield or AegisShield())
