"""FastMCP server exposing all fx-audit-mcp execution tools.

Serves browser_evaluator, package_testcase, js_shell_evaluator,
js_shell_differential_evaluator, build_firefox, build_nss, and
nss_gtest_evaluator over stdio, plus android_browser_evaluator when enabled.

Configuration is via environment variables:
  FIREFOX_SOURCE_ROOT    — default Firefox source directory for build tools
  FIREFOX_BINARY         — path to Firefox binary; used to derive build_dir
  FIREFOX_PREF_BLOCKLIST — path to a file listing pref names (one per line) that
                           must not reach the browser; browser_evaluator raises
                           if any appears in the generated prefs.js
  FX_AUDIT_ENABLE_DIFFERENTIAL — when set to a non-empty value, register
                           js_shell_differential_evaluator; off by default,
                           so differential testing is opt-in per server
  FX_AUDIT_ENABLE_ANDROID — when set to a non-empty value, register
                           android_browser_evaluator; off by default, so
                           Android testing is opt-in per server
  ANDROID_SERIAL         — device android_browser_evaluator runs on; required
                           when more than one device is connected. A host:port
                           serial is adb-connected before each run
  LLVM_SYMBOLIZER_PATH   — llvm-symbolizer used by fxpoppet to symbolize ASAN
                           reports from Android runs (PATH is searched if unset)
"""

from __future__ import annotations

import os
import sys
from logging import ERROR, getLogger
from typing import TYPE_CHECKING

from fastmcp import FastMCP

from .android_browser_evaluator import android_browser_evaluator
from .browser_evaluator import browser_evaluator, package_testcase
from .build_firefox import build_firefox
from .build_nss import build_nss
from .js_shell_differential_evaluator import js_shell_differential_evaluator
from .js_shell_evaluator import js_shell_evaluator
from .nss_gtest_evaluator import nss_gtest_evaluator

if TYPE_CHECKING:
    from collections.abc import Callable

# Environment variable gating js_shell_differential_evaluator registration.
DIFFERENTIAL_ENV = "FX_AUDIT_ENABLE_DIFFERENTIAL"
# Environment variable gating android_browser_evaluator registration.
ANDROID_ENV = "FX_AUDIT_ENABLE_ANDROID"

# Suppress grizzly's verbose logging (but allow CRITICAL and ERROR)
getLogger("grizzly").setLevel(ERROR)
getLogger("ffpuppet").setLevel(ERROR)
getLogger("sapphire").setLevel(ERROR)


def create_server() -> FastMCP:
    """Build the fx-audit server, registering tools per the environment.

    The differential and Android evaluators are only registered when their
    environment variable (DIFFERENTIAL_ENV, ANDROID_ENV) is set to a non-empty
    value, so a caller that has not opted in never shows the tool to its agent.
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
        tools.insert(2, js_shell_differential_evaluator)
    if os.environ.get(ANDROID_ENV):
        tools.insert(1, android_browser_evaluator)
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
