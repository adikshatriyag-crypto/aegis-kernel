#!/usr/bin/env python3
"""AegisKernel adapters: put the admission filter in front of agent tools.

Honest scope
------------
These adapters enforce policy on the **arguments the framework hands to your
tool function**. They do not sandbox the framework itself, and they cannot stop
a tool from doing something dangerous *inside* its own body once it is called.
What they guarantee is narrower and real: a tool call whose command string or
file path violates the policy never reaches your function body.

Argument-level enforcement only works when the tool actually takes the payload
as a named parameter (``command=``, ``path=``, ...). A tool that builds a
command internally from opaque state is not covered -- wrap the command string
it would run, or run that tool under real containment.

Which adapters are tested
-------------------------
* ``ToolGuard.protect``  -- covered by ``scripts/verify_sandbox.py``
* ``to_fastmcp_tool``    -- covered by the same suite against a stand-in server
* ``to_langchain_tool`` / ``to_crewai_tool`` / ``to_smolagents_tool``
  -- thin signature-preserving wrappers. They need the real package installed,
  and they are **not** exercised by the suite here. Treat them as untested
  integration points, not as proof of compatibility.
"""

from __future__ import annotations

import functools
import inspect
import os
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional, Sequence

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from aegis_core import CapabilityToken, SecurityKernel  # noqa: E402

__all__ = [
    "DEFAULT_COMMAND_PARAMS",
    "DEFAULT_PATH_PARAMS",
    "ToolBlocked",
    "ToolGuard",
    "to_crewai_tool",
    "to_fastmcp_tool",
    "to_langchain_tool",
    "to_smolagents_tool",
]

# Parameter names that carry an executable command line in common tool schemas.
DEFAULT_COMMAND_PARAMS: Sequence[str] = (
    "command",
    "cmd",
    "command_line",
    "shell_command",
)

# Parameter names that carry a filesystem path.
DEFAULT_PATH_PARAMS: Sequence[str] = (
    "path",
    "file",
    "filepath",
    "file_path",
    "filename",
    "directory",
    "dir",
    "target",
)


class ToolBlocked(PermissionError):
    """Raised instead of invoking a tool whose arguments failed admission."""

    def __init__(self, tool: str, reason: str) -> None:
        super().__init__(f"[AegisKernel BLOCKED] {tool}: {reason}")
        self.tool = tool
        self.reason = reason


def _iter_values(value: Any):
    """Yield strings from a scalar or a list/tuple/set of strings."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            if isinstance(item, str):
                yield item


@dataclass
class ToolGuard:
    """Verify tool arguments against a :class:`SecurityKernel` before the call."""

    kernel: SecurityKernel
    token: Optional[CapabilityToken] = None
    command_params: Sequence[str] = field(default_factory=lambda: DEFAULT_COMMAND_PARAMS)
    path_params: Sequence[str] = field(default_factory=lambda: DEFAULT_PATH_PARAMS)
    on_block: Optional[Callable[[str, str], None]] = None

    # -- individual checks -------------------------------------------------

    def check_command(self, command: str, tool: str = "<command>") -> None:
        allowed, reason = self.kernel.verify_command(command, token=self.token)
        if not allowed:
            self._reject(tool, reason)

    def check_path(self, path: str, tool: str = "<path>", write: bool = False) -> None:
        allowed, reason = self.kernel.verify_path(path, token=self.token, write=write)
        if not allowed:
            self._reject(tool, reason)

    def _reject(self, tool: str, reason: str) -> None:
        if self.on_block is not None:
            self.on_block(tool, reason)
        raise ToolBlocked(tool, reason)

    # -- argument mapping --------------------------------------------------

    def check_arguments(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        writes: bool = False,
    ) -> None:
        """Check every recognised parameter; raises :class:`ToolBlocked`."""
        for name in self.command_params:
            if name in arguments:
                for command in _iter_values(arguments[name]):
                    self.check_command(command, tool=f"{tool}.{name}")
        for name in self.path_params:
            if name in arguments:
                for path in _iter_values(arguments[name]):
                    self.check_path(path, tool=f"{tool}.{name}", write=writes)

    # -- decorator ---------------------------------------------------------

    def protect(self, fn: Optional[Callable[..., Any]] = None, *, writes: bool = False):
        """Wrap a tool function so its arguments are admitted before it runs.

        ``writes=True`` marks every ``path``-like parameter of this tool as a
        write, so ``allow_write`` grants apply instead of ``allow_read``.

        Works as ``@guard.protect`` and as ``@guard.protect(writes=True)``, and
        preserves the signature/docstring so framework schema generation still
        sees the original tool definition.
        """

        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            if inspect.iscoroutinefunction(func):

                @functools.wraps(func)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    self._check_call(func, args, kwargs, writes)
                    return await func(*args, **kwargs)

                return async_wrapper

            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                self._check_call(func, args, kwargs, writes)
                return func(*args, **kwargs)

            return wrapper

        return decorator(fn) if fn is not None else decorator

    def _check_call(
        self,
        func: Callable[..., Any],
        args: tuple,
        kwargs: dict,
        writes: bool,
    ) -> None:
        try:
            bound = inspect.signature(func).bind(*args, **kwargs)
        except TypeError:
            # Signature mismatch is the framework's problem, not the guard's:
            # let the underlying call raise the familiar error.
            return
        self.check_arguments(func.__name__, dict(bound.arguments), writes=writes)


# --------------------------------------------------------------------------
# Framework adapters
# --------------------------------------------------------------------------


def _describe(fn: Callable[..., Any], name: Optional[str], description: Optional[str]) -> tuple:
    return (
        name or getattr(fn, "__name__", "tool"),
        description or (inspect.getdoc(fn) or "").strip() or getattr(fn, "__name__", "tool"),
    )


def to_langchain_tool(
    fn: Callable[..., Any],
    guard: ToolGuard,
    *,
    name: Optional[str] = None,
    description: Optional[str] = None,
    writes: bool = False,
):
    """LangChain ``StructuredTool`` that runs its arguments through the guard."""
    from langchain_core.tools import StructuredTool  # noqa: WPS433 (optional dep)

    tool_name, tool_doc = _describe(fn, name, description)
    guarded = guard.protect(fn, writes=writes)
    return StructuredTool.from_function(func=guarded, name=tool_name, description=tool_doc)


def to_crewai_tool(
    fn: Callable[..., Any],
    guard: ToolGuard,
    *,
    name: Optional[str] = None,
    description: Optional[str] = None,
    writes: bool = False,
):
    """CrewAI ``Tool`` that runs its arguments through the guard."""
    from crewai.tools import Tool  # noqa: WPS433 (optional dep)

    tool_name, tool_doc = _describe(fn, name, description)
    return Tool(name=tool_name, description=tool_doc, func=guard.protect(fn, writes=writes))


def to_smolagents_tool(
    fn: Callable[..., Any],
    guard: ToolGuard,
    *,
    writes: bool = False,
):
    """smolagents tool built from the guarded function."""
    from smolagents import tool as smolagents_tool  # noqa: WPS433 (optional dep)

    return smolagents_tool(guard.protect(fn, writes=writes))


def to_fastmcp_tool(
    fn: Callable[..., Any],
    guard: ToolGuard,
    mcp: Any,
    *,
    name: Optional[str] = None,
    description: Optional[str] = None,
    writes: bool = False,
):
    """Register a guarded function on an MCP server (``mcp.server.fastmcp``)."""
    tool_name, tool_doc = _describe(fn, name, description)
    guarded = guard.protect(fn, writes=writes)
    register = mcp.tool(name=tool_name, description=tool_doc) if name else mcp.tool()
    return register(guarded)
