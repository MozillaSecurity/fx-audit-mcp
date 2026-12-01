#!/usr/bin/env python3
"""The fork's console handler, extended with what an audit needs.

Imports `felt_tests` at module scope, so this is only importable under the
checkout's `mach python` -- `console_launcher` is the only importer. The
decisions it makes live in `console_patch`, which is importable anywhere and
carries the tests.

One addition the stock handler cannot express: `extra_prefs` in the config
response, which it hardcodes. That response is the only way a pref reaches
the browser Felt spawns, because Felt chooses that browser's profile.

Deliberately a subclass. Every other endpoint, and the entire session
handshake, stays the fork's own code -- the point of running their servers
rather than reimplementing them. This edits one field.

The class is defined at module scope on purpose: it is handed to
multiprocessing.Process, and a class built inside a function cannot be
pickled if the start method is forkserver or spawn.
"""

from __future__ import annotations

import os

# pylint: disable=import-error
# Both resolve only under the checkout's `mach python`, which is how this
# module is ever loaded.
from console_patch import (  # type: ignore[import-not-found]
    PREFS_ENV,
    inject_extra_prefs,
    parse_prefs_env,
    wants_config,
)
from felt_tests import ConsoleHttpHandler  # type: ignore[import-not-found]


class AuditConsoleHandler(ConsoleHttpHandler):  # type: ignore[misc]
    """ConsoleHttpHandler plus injectable prefs."""

    def reply(
        self,
        payload: str,
        code: int = 200,
        status: str = "Success",
        contentType: str | None = None,  # noqa: N803 - the fork's spelling
    ) -> None:
        """Add the run's prefs on the way out of the config endpoint.

        Overriding the shared reply helper rather than reimplementing
        `/api/browser/config` keeps the fork responsible for the rest of that
        response, which is most of what makes a session work.
        """
        if wants_config(self.path) and code == 200:
            payload = inject_extra_prefs(
                payload, parse_prefs_env(os.environ.get(PREFS_ENV))
            )
        super().reply(payload, code, status, contentType)
