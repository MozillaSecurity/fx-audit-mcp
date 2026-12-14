#!/usr/bin/env python3
"""Start the fork's own mock console + SSO servers and report their ports.

Runs *inside* the Firefox checkout's `mach python` environment, because
`testing/enterprise/felt_tests.py` imports `requests`, `marionette_driver` and
`mozprofile`. fx-audit-mcp must not carry that stack, so the servers live in a
subprocess and only their ports cross back, through --port-file.

Everything served here is the fork's code. This file starts it and nothing
else: the moment it reimplements an endpoint, the endpoint stops being the one
the fork's own tests exercise, which is the entire reason for running it this
way. The contract this depends on is recorded in
`testing/enterprise/CONSOLE_CONTRACT.md` in the fork.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import time
import uuid
from contextlib import suppress
from multiprocessing import Process, Value
from pathlib import Path
from typing import Any


def _raise_on_sigterm(_signum: int, _frame: object) -> None:
    """Turn SIGTERM into an exception so `main`'s teardown runs.

    `FeltConsole.stop()` terminates this process. Without a handler that is
    an immediate kill, the `finally` below never executes, and the two
    server processes are orphaned still holding their ports -- which a
    later run on the same machine then collides with.
    """
    raise KeyboardInterrupt


def main() -> int:
    signal.signal(signal.SIGTERM, _raise_on_sigterm)
    ap = argparse.ArgumentParser()
    ap.add_argument("--port-file", required=True, type=Path)
    args = ap.parse_args()

    # This file runs as a script under `mach python`, so its own directory is
    # not importable by default. audit_handler and console_patch live beside
    # it, and audit_handler must be importable *by name* rather than only
    # present, because the class it defines is handed to Process.
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)

    # Imported here, not at module scope: this only resolves under mach python.
    # Subclasses ConsoleHttpHandler to add the DLP WebAssembly route the stock
    # console answers with 404, and to inject the run's prefs into
    # /api/browser/config -- the only path by which a pref reaches the browser
    # Felt spawns. Imported from this directory, which main() puts on sys.path,
    # so the class has a qualified name and survives being handed to Process
    # under any start method.
    # pylint: disable=import-error,import-outside-toplevel
    # Both live in the checkout, not this package: main() puts them on
    # sys.path first, so neither is importable at module scope.
    from audit_handler import AuditConsoleHandler  # type: ignore[import-not-found]
    from felt_tests import (  # type: ignore[import-not-found]
        SharedString,
        SsoHttpHandler,
        serve,
    )

    console_port = Value("i", 0)
    sso_port = Value("i", 0)

    # The SSO server is what sets the sign-in cookie, at /auth. Felt collects
    # cookies after the callback and refuses to spawn the browser when it finds
    # none (FeltProcessParent: "Not enough cookies!!"), so both servers are
    # required -- the console alone is not enough.
    cookie_name = SharedString(str(uuid.uuid1()).split("-", maxsplit=1)[0])
    cookie_value = SharedString(str(uuid.uuid4()).split("-")[4])

    # `serve()` gives defaults only to the four `*_fail_request`/`signout_count`
    # knobs; everything else is set on the server *only if passed*. A handler
    # that writes one then raises AttributeError mid-response -- token
    # redemption assigns policy_access_token and policy_refresh_token, so
    # omitting them crashes the request after the one-time token has already
    # matched, and the browser reports "One-time-token redemption failed (401)"
    # for what is really a server-side crash. Mirror the harness's own
    # initial values rather than inventing any.
    shared = {
        "login_location": SharedString(""),
        "policy_signout_crash_action": SharedString(""),
        "policy_access_token": SharedString(""),
        "policy_refresh_token": SharedString(""),
        "posture_edr_agents": SharedString(""),
        "relaunch": SharedString(""),
        "policy_block_about_config": Value("b", 1),
        "policy_access_connector": Value("b", 0),
        "policy_extensions": Value("B", 0),
        "policy_watermark": Value("b", 0),
        "policy_disable_safe_mode": Value("b", -1),
        "policy_disable_third_party_module_blocking": Value("b", -1),
    }

    console = Process(
        target=serve,
        args=(AuditConsoleHandler,),
        kwargs={
            "sso_port": sso_port,
            "console_port": console_port,
            "is_console": True,
            **shared,
        },
    )
    console.start()

    sso = Process(
        target=serve,
        args=(SsoHttpHandler,),
        kwargs={
            "sso_port": sso_port,
            "console_port": console_port,
            "is_console": False,
            "cookie_name": cookie_name,
            "cookie_value": cookie_value,
        },
    )
    sso.start()

    # From here on every exit tears the servers down -- the early returns
    # below used to leave the surviving one running.
    try:
        return _serve_until_stopped(
            args, console, sso, console_port, sso_port, cookie_name, cookie_value
        )
    finally:
        for proc in (console, sso):
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=10)


def _serve_until_stopped(
    args: argparse.Namespace,
    console: Process,
    sso: Process,
    console_port: Any,
    sso_port: Any,
    cookie_name: Any,
    cookie_value: Any,
) -> int:
    """Publish the bound ports, then block until the servers stop."""
    # serve() binds port 0 and writes the result back into the shared Value, so
    # both are zero until each server is actually listening.
    deadline = time.time() + 60
    while (console_port.value == 0 or sso_port.value == 0) and time.time() < deadline:
        if not console.is_alive() or not sso.is_alive():
            print("a server process exited before binding", file=sys.stderr)
            return 1
        time.sleep(0.1)
    if console_port.value == 0 or sso_port.value == 0:
        print("timed out waiting for the servers to bind", file=sys.stderr)
        return 1

    args.port_file.write_text(
        json.dumps(
            {
                "console_port": console_port.value,
                "sso_port": sso_port.value,
                "cookie_name": cookie_name.value,
                "cookie_value": cookie_value.value,
            }
        ),
        encoding="utf-8",
    )
    print(
        f"console=127.0.0.1:{console_port.value} sso=127.0.0.1:{sso_port.value}",
        file=sys.stderr,
        flush=True,
    )

    # Shut down when the parent closes our stdin. That signal survives the
    # mach wrapper; SIGTERM does not -- it stops mach and leaves this process,
    # and therefore both servers, running. The handler above stays as a
    # fallback for a direct signal.
    stop = threading.Event()

    def _wait_for_eof() -> None:
        with suppress(Exception):
            sys.stdin.read()
        stop.set()

    threading.Thread(target=_wait_for_eof, daemon=True).start()

    with suppress(KeyboardInterrupt):
        while not stop.is_set() and console.is_alive() and sso.is_alive():
            time.sleep(0.2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
