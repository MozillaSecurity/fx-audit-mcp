#!/usr/bin/env python3
"""Run the fork's own mock enterprise console + SSO servers.

This does **not** implement a console. It starts the servers in
`testing/enterprise/felt_tests.py` -- `ConsoleHttpHandler` and `SsoHttpHandler`,
driven by that module's `serve()` -- so an audit exercises the same endpoints
the fork's own browser tests do.

An earlier version of this file reimplemented those endpoints from reading the
harness. It worked, eventually, but every blocker took a browser run to
rediscover something the harness already encoded: that the SSO callback redirect
must carry a query string, that `/auth` has to set a cookie or Felt refuses to
spawn the browser, and that the cookie's Domain has to match the host actually
used. Reproducing a protocol whose sequencing is undocumented is how those get
lost; running the real thing is how they stay fixed.

The servers need `requests`, `marionette_driver` and `mozprofile`, which
fx-audit-mcp does not depend on, so they run under the checkout's
`mach python` in a subprocess. Only the ports come back.

What this relies on is written down next to the servers themselves, in
`testing/enterprise/CONSOLE_CONTRACT.md`, so a change there is visible to
whoever makes it.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING

from .console_patch import ACCOUNT_ENV, DLP_WASM_ENV, POLICIES_ENV, PREFS_ENV

if TYPE_CHECKING:
    from collections.abc import Mapping

LAUNCHER = Path(__file__).with_name("console_launcher.py")
# Generous on purpose, but not for the reason first assumed. `mach python` does
# create its `common` virtualenv on first use, which looked like it could
# dominate this; measured 2026-10-28 it is ~1.6s and needs no network, because
# the venv is empty and a generated mach.pth points at in-tree code -- requests
# is vendored at third_party/python/requests, marionette_driver and mozprofile
# live under testing/. What this timeout actually covers is a cold `mach`
# itself on a checkout whose build state has to be re-read.
BIND_TIMEOUT_S = 180.0


@dataclass(frozen=True)
class ConsoleEndpoints:
    """Hold the mock service addresses and sign-in cookie for one Felt run.

    Args:
        console_url: URL of the mock enterprise console.
        sso_url: URL of the mock single sign-on server.
        cookie_name: Name of the sign-in cookie the single sign-on server sets.
        cookie_value: Value of that sign-in cookie.
    """

    console_url: str
    sso_url: str
    cookie_name: str
    cookie_value: str


class FeltConsole:
    """Manage the mock service launcher used during Firefox Enterprise sign-in.

    The launcher runs under the Firefox checkout's Mach command so it can
    use the checkout's existing test servers. The mock console supplies
    browser settings and the single sign-on server issues the login cookie.
    Entering the context starts both services and returns their addresses
    and cookie.
    """

    def __init__(
        self,
        firefox_root: Path,
        log_path: Path | None = None,
        extra_prefs: Mapping[str, object] | None = None,
        extra_policies: Mapping[str, object] | None = None,
        dlp_wasm: Path | None = None,
        account: Mapping[str, object] | None = None,
    ):
        """Set up the mock service configuration without starting the launcher.

        Args:
            firefox_root: Firefox Enterprise checkout containing Mach and the
                enterprise test harness.
            log_path: Optional file for launcher and server diagnostics.
            extra_prefs: Additional preferences for the browser Felt launches.
            extra_policies: Enterprise policies to add or override.
            dlp_wasm: Optional WebAssembly module for data loss prevention tests.
            account: Overrides for the mock Firefox Account data.
        """
        self._root = Path(firefox_root)
        self._log_path = log_path
        self._extra_prefs = dict(extra_prefs or {})
        self._extra_policies = dict(extra_policies or {})
        self._dlp_wasm = dlp_wasm
        self._account = dict(account or {})
        self._proc: subprocess.Popen[bytes] | None = None
        self._tmp: TemporaryDirectory[str] | None = None
        self.endpoints: ConsoleEndpoints | None = None

    def __enter__(self) -> ConsoleEndpoints:
        """Start the mock services and return their connection details.

        Returns:
            The mock console and single sign-on URLs and the sign-in cookie.
        """
        return self.start()

    def __exit__(self, *exc: object) -> None:
        """Stop the launcher when the console context ends.

        Args:
            *exc: Exception details supplied by the context manager protocol.
        """
        self.stop()

    def start(self) -> ConsoleEndpoints:
        """Start the mock services and wait for both to accept connections.

        This waits for the launcher to write the assigned ports and cookie so
        the browser has endpoints it can reach. The returned URLs use localhost
        so the sign-in redirects and cookie share a hostname.

        Returns:
            URLs for both services and the cookie used for sign-in.

        Raises:
            FileNotFoundError: Mach or the enterprise test harness is missing.
            RuntimeError: The launcher exits or does not publish its ports in time.
        """
        mach = self._root / "mach"
        harness = self._root / "testing" / "enterprise" / "felt_tests.py"
        for path, what in ((mach, "mach"), (harness, "the enterprise test harness")):
            if not path.exists():
                raise FileNotFoundError(f"{self._root} has no {what} at {path}")

        # Not a context manager: it holds the port file for the server's
        # lifetime and is cleaned up in stop().
        self._tmp = TemporaryDirectory(  # pylint: disable=consider-using-with
            prefix="fxe-console-"
        )
        port_file = Path(self._tmp.name) / "ports.json"

        # PYTHONPATH carries testing/enterprise so felt_tests can find its
        # siblings (base_test, felt_consts); mach python supplies the rest.
        # Not a context manager: the servers outlive this call and are torn
        # down in stop().
        self._proc = subprocess.Popen(  # pylint: disable=consider-using-with
            [str(mach), "python", str(LAUNCHER), "--port-file", str(port_file)],
            cwd=self._root,
            env={
                **_inherited_env(),
                "PYTHONPATH": "testing/enterprise",
                # Read by audit_handler inside the server processes. Env rather
                # than arguments because the handler class crosses a
                # multiprocessing.Process boundary and a forkserver or spawn
                # start method would re-import it, losing anything held on the
                # class. A pref that silently fails to apply is the exact
                # failure this delivery path exists to fix.
                PREFS_ENV: json.dumps(self._extra_prefs),
                POLICIES_ENV: json.dumps(self._extra_policies),
                ACCOUNT_ENV: json.dumps(self._account),
                **({DLP_WASM_ENV: str(self._dlp_wasm)} if self._dlp_wasm else {}),
            },
            stdout=subprocess.DEVNULL,
            # BaseHTTPRequestHandler logs every request here and the harness does
            # not silence it, so this is the server-side request log. Keeping it
            # is what makes a failed handshake diagnosable from the other end --
            # a 401 on token redemption looks identical in the browser whether
            # the callback was never served or the token was already spent.
            stderr=(self._log_path.open("wb") if self._log_path else subprocess.PIPE),
        )

        deadline = time.time() + BIND_TIMEOUT_S
        while time.time() < deadline:
            if port_file.exists():
                data = json.loads(port_file.read_text(encoding="utf-8"))
                # `localhost`, not `127.0.0.1`. The handlers build every
                # internal link as `http://localhost:<port>/...` and set the
                # sign-in cookie with `Domain=localhost`. Point the browser at
                # 127.0.0.1 and two things break at once: the cookie does not
                # apply, and the FeltWindow actor's match pattern -- derived
                # from the console address -- cannot match a callback served
                # from a different hostname, so the one-time token is never
                # scraped. See CONSOLE_CONTRACT.md in the fork.
                self.endpoints = ConsoleEndpoints(
                    console_url=f"http://localhost:{data['console_port']}",
                    sso_url=f"http://localhost:{data['sso_port']}",
                    cookie_name=data["cookie_name"],
                    cookie_value=data["cookie_value"],
                )
                return self.endpoints
            if self._proc.poll() is not None:
                err = (self._proc.stderr.read() if self._proc.stderr else b"").decode(
                    "utf-8", errors="replace"
                )
                raise RuntimeError(
                    f"the console servers exited before binding (rc="
                    f"{self._proc.returncode}):\n{err}"
                )
            time.sleep(0.2)

        self.stop()
        raise RuntimeError(
            f"the console servers did not bind within {BIND_TIMEOUT_S:.0f}s."
            " The servers bind port 0 and write the result back, so this means"
            " `mach python` itself never got far enough to import felt_tests --"
            " check that the checkout builds and that testing/enterprise is on"
            " PYTHONPATH."
        )

    def stop(self) -> None:
        """Terminate the launcher and remove its temporary port file.

        The launcher is killed if it does not respond to termination within
        15 seconds. Clearing the launcher handle and temporary directory
        makes later calls harmless.
        """
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None
        if self._tmp is not None:
            self._tmp.cleanup()
            self._tmp = None


def _inherited_env() -> dict[str, str]:
    """Copy the current environment for the mock console launcher.

    The copy drops MOZ_BYPASS_FELT because the mock services support a test
    that goes through the enterprise sign-in flow.

    Returns:
        A copy of the current environment with the Felt sign-in bypass removed.
    """
    env = dict(os.environ)
    # The console is being started so a *real* Felt session can run; a bypass
    # inherited from the caller would defeat that, and the fork's own harness
    # deletes it for the same reason.
    env.pop("MOZ_BYPASS_FELT", None)
    return env


def main() -> int:
    """Run the mock console and single sign-on server for a manual Felt session.

    The command prints both service addresses and the sign-in cookie so a
    caller can connect a browser to the services. An interrupt calls
    `FeltConsole.stop`.

    Returns:
        Exit status 0 when the command is interrupted while waiting.
    """
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("firefox_root", type=Path)
    args = ap.parse_args()

    console = FeltConsole(args.firefox_root)
    endpoints = console.start()
    print(f"MOZ_ENTERPRISE_CONSOLE_URL={endpoints.console_url}")
    print(f"sso={endpoints.sso_url}")
    print(f"cookie={endpoints.cookie_name}={endpoints.cookie_value}")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        return 0
    finally:
        console.stop()


if __name__ == "__main__":
    sys.exit(main())
