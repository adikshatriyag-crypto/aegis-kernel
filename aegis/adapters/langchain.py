"""
AegisKernel LangChain Adapter
Zero-Trust Deterministic Interception for LangChain Agents & Tools.
"""

import time
from typing import Any, Dict, List, Optional
from aegis.shield import AegisShield, SecurityViolationException
from aegis.core.policy import SecurityPolicy

class AegisSecurityCallbackHandler:
    """
    Standard LangChain Callback Handler that intercepts tool executions.
    Can be passed directly to any LangChain agent executor:
        agent_executor = AgentExecutor(agent=agent, tools=tools, callbacks=[AegisSecurityCallbackHandler()])
    """
    def __init__(self, shield: Optional[AegisShield] = None):
        self.shield = shield or AegisShield(policy=SecurityPolicy.strict())
        self.blocked_attacks: List[Dict[str, Any]] = []

    def on_tool_start(
        self,
        serialized: Dict[str, Any],
        input_str: str,
        **kwargs: Any
    ) -> None:
        """Called before a LangChain tool executes."""
        tool_name = serialized.get("name", "unknown_tool")
        start = time.perf_counter()
        try:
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

def wrap_langchain_tool(langchain_tool: Any, shield: Optional[AegisShield] = None) -> Any:
    """Wraps an individual LangChain BaseTool instance with Aegis protection."""
    active_shield = shield or AegisShield()
    if hasattr(langchain_tool, "_run"):
        original_run = langchain_tool._run
        langchain_tool._run = active_shield.protect_tool(original_run)
    return langchain_tool
