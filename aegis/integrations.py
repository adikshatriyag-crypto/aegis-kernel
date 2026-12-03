"""
AegisKernel framework helpers.
Wrap the tools of an agent (plain functions, LangChain-style tool objects, CrewAI-style tool
wrappers) so their arguments are checked before the tool body runs.

Status: tested against LangChain only through ``real_langchain_check.py``; CrewAI and others are
still experimental. See ``docs/THREAT_MODEL.md`` for what the guard does and does not cover.
"""

import functools
import inspect
from typing import Any, List

from aegis.shield import AegisShield, SecurityViolationException

# Global runtime shield instance (default policy). Pass your own ``shield`` for a custom policy.
_global_shield = AegisShield()


def _is_plain_callable(tool: Any) -> bool:
    return inspect.isroutine(tool) or isinstance(tool, functools.partial)


def harden_langchain_tool(tool: Any, shield: AegisShield = None) -> Any:
    """Wrap ``_run`` (and ``_arun`` when present) of a LangChain-style tool object, in place.

    The tool's own ``name`` is passed along, so a tool called "terminal" or "read_file" is
    recognised by its name even though the wrapped method is the generic ``_run``.
    Fails closed: if the tool object does not allow the wrapping, an error is raised instead of
    returning an unprotected tool.
    """
    active_shield = shield or _global_shield
    name = getattr(tool, "name", None)
    try:
        tool._run = active_shield.protect_tool(tool._run, name=name)
        if hasattr(tool, "_arun"):
            tool._arun = active_shield.protect_tool(tool._arun, name=name)
    except Exception as exc:  # e.g. a frozen / slotted tool object
        raise RuntimeError(
            f"AegisKernel could not wrap tool {name or tool!r}; refusing to return it unprotected: {exc}"
        ) from exc
    return tool


def secure_tools(tools: List[Any], shield: AegisShield = None) -> List[Any]:
    """
    Hardens a list of agent tools (callables, LangChain tools, CrewAI-style tools) so their
    arguments are checked before they run.

    Usage:
        from aegis.integrations import secure_tools
        hardened_tools = secure_tools([terminal_exec, sql_query, file_read])
    """
    active_shield = shield or _global_shield
    hardened = []

    for tool in tools:
        if _is_plain_callable(tool):
            # Plain Python function, method or functools.partial
            hardened.append(active_shield.protect_tool(tool))
        elif hasattr(tool, "_run"):
            # LangChain BaseTool style object (checked before ``callable`` on purpose: many
            # tool objects are also callable and must stay tool objects)
            hardened.append(harden_langchain_tool(tool, active_shield))
        elif hasattr(tool, "func") and callable(tool.func):
            # CrewAI style tool wrapper
            tool.func = active_shield.protect_tool(tool.func, name=getattr(tool, "name", None))
            hardened.append(tool)
        else:
            # Any other callable object
            hardened.append(active_shield.protect_tool(tool))

    return hardened


def protect_agent(agent: Any) -> Any:
    """
    One-line hardening for agent instances that keep their tools in a ``tools`` list.
    Extracts the attached tools and wraps them. Agents that keep tools elsewhere are not touched.
    """
    if hasattr(agent, "tools") and isinstance(agent.tools, list):
        agent.tools = secure_tools(agent.tools)
    return agent
