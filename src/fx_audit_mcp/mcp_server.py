"""FastMCP server exposing all fx-audit-mcp execution tools.

Serves browser_evaluator, package_testcase, js_shell_evaluator,
js_shell_differential_evaluator, build_firefox, build_nss, and
nss_gtest_evaluator over stdio.

Configuration is via environment variables:
  FIREFOX_SOURCE_ROOT    — default Firefox source directory for build tools
  FIREFOX_BINARY         — path to Firefox binary; used to derive build_dir
  FIREFOX_PREF_BLOCKLIST — path to a file listing pref names (one per line) that
                           must not reach the browser; browser_evaluator raises
                           if any appears in the generated prefs.js
  FX_AUDIT_ENABLE_DIFFERENTIAL — when set to a non-empty value, register
                           js_shell_differential_evaluator; off by default,
                           so differential testing is opt-in per server
  FX_AUDIT_ENABLE_FELT   — when set to a non-empty value, register
                           felt_browser_evaluator; off by default, since it
                           needs a Firefox Enterprise build and the fork's
                           checkout and is useless without both
"""

from __future__ import annotations

import os
import sys
from logging import ERROR, getLogger
from typing import TYPE_CHECKING

from fastmcp import FastMCP

from .browser_evaluator import browser_evaluator, package_testcase
from .build_firefox import build_firefox
from .build_nss import build_nss
from .felt.evaluator import felt_browser_evaluator
from .js_shell_differential_evaluator import js_shell_differential_evaluator
from .js_shell_evaluator import js_shell_evaluator
from .nss_gtest_evaluator import nss_gtest_evaluator

if TYPE_CHECKING:
    from collections.abc import Callable

# Environment variable gating js_shell_differential_evaluator registration.
DIFFERENTIAL_ENV = "FX_AUDIT_ENABLE_DIFFERENTIAL"
FELT_ENV = "FX_AUDIT_ENABLE_FELT"

# Suppress grizzly's verbose logging (but allow CRITICAL and ERROR)
getLogger("grizzly").setLevel(ERROR)
getLogger("ffpuppet").setLevel(ERROR)
getLogger("sapphire").setLevel(ERROR)


def create_server() -> FastMCP:
    """Build the fx-audit server, registering tools per the environment.

    Two tools are opt-in, each behind a non-empty environment variable, so a
    caller that has not asked for them never shows them to its agent:
    `js_shell_differential_evaluator` behind DIFFERENTIAL_ENV, and
    `felt_browser_evaluator` behind FELT_ENV. The Felt evaluator needs a
    Firefox Enterprise build *and* the fork's checkout to do anything at all,
    so on a mozilla-central setup it is only ever a tool that refuses.
    """
    server = FastMCP("fx-audit")
    tools: list[Callable[..., object]] = [
        browser_evaluator,
        package_testcase,
        js_shell_evaluator,
        build_firefox,
        build_nss,
        nss_gtest_evaluator,
    ]
    if os.environ.get(DIFFERENTIAL_ENV):
        tools.insert(1, js_shell_differential_evaluator)
    if os.environ.get(FELT_ENV):
        tools.insert(1, felt_browser_evaluator)
    for fn in tools:
        server.tool(fn)
    return server


mcp = create_server()


def main() -> None:
    """Run the fx-audit MCP server over stdio."""
    try:
        mcp.run(transport="stdio", show_banner=False)
    except KeyboardInterrupt:
        sys.exit(0)
    except Exception as e:
        print(f"Error running MCP server: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":  # pragma: no cover
    main()
